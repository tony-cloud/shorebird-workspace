#!/usr/bin/env python3
"""Exercise the signed iOS identity binding against a small bootstrap archive."""

from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

import signed_ios_overlay as overlay


class SignedOverlayTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root / 'stage'
        self.archive = self.root / 'bootstrap-sources.zip'
        self.identity = 'AB12' * 10
        self.selection = {'cli_revision': 'a' * 40, 'flutter_revision': 'b' * 40}
        self.sources = {name: name.encode() + b'=' + overlay.IDENTITY_TOKEN + b'\n'
                        for name in overlay.IDENTITY_FILES}
        self.sources[overlay.RELEASER] = b'signed IPA only'
        self.sources['pubspec.lock'] = b'keep this lock'
        policy = patch.object(overlay, 'SIGNED_RELEASE_SHA256', sha256(self.sources[overlay.RELEASER]).hexdigest())
        policy.start()
        self.addCleanup(policy.stop)
        for name, content in self.sources.items():
            path = self.stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.pack()

    def pack(self, *, extra=()):
        with zipfile.ZipFile(self.archive, 'w') as archive:
            for name, content in [*self.sources.items(), *extra]:
                archive.writestr(name, content)
        data = self.archive.read_bytes()
        self.pin = sha256(data).hexdigest()
        self.catalog = {'artifacts': [{'path': 'tools/bootstrap-sources.zip', 'size': len(data), 'sha256': self.pin}]}

    def apply(self):
        return overlay.apply(self.stage, self.archive, self.pin, self.selection, self.catalog, self.identity)

    def test_exact_identity_only_binding_and_reproducible_audit(self):
        record = self.apply()
        files = {}
        for name, original in self.sources.items():
            expected = original
            if name in overlay.IDENTITY_FILES:
                expected = name.encode() + b'=' + self.identity.encode() + b'\n'
                files[name] = {'old_sha256': sha256(original).hexdigest(), 'new_sha256': sha256(expected).hexdigest()}
            self.assertEqual((self.stage / name).read_bytes(), expected)
        self.assertEqual(record, {'schema_version': 2, 'kind': 'identity-only', 'bootstrap_sources_sha256': self.pin,
                                  **self.selection, 'files': files})
        self.assertEqual(record, overlay.audit(self.archive, self.pin, self.selection, self.catalog, self.identity))
        with self.assertRaisesRegex(overlay.OverlayError, 'staged source'):
            self.apply()

    def test_requires_both_pins_and_exact_archive_bytes(self):
        original = self.pin
        self.pin = '0' * 64
        with self.assertRaisesRegex(overlay.OverlayError, 'signed catalog'):
            self.apply()
        self.pin = original
        self.archive.write_bytes(b'x' + self.archive.read_bytes()[1:])
        with self.assertRaisesRegex(overlay.OverlayError, 'independent SHA-256'):
            self.apply()
        self.catalog['artifacts'] *= 2
        with self.assertRaisesRegex(overlay.OverlayError, 'signed catalog'):
            self.apply()

    def test_rejects_incorrect_certificate_and_missing_or_repeated_tokens(self):
        for value in ('', 'A' * 39, 'a' * 40, 'g' * 40, 'A' * 40 + '\n'):
            with self.subTest(value=value), self.assertRaisesRegex(overlay.OverlayError, 'fingerprint'):
                overlay.audit(self.archive, self.pin, self.selection, self.catalog, value)
        for count in (0, 2):
            self.sources[overlay.IDENTITY_FILES[-1]] = overlay.IDENTITY_TOKEN * count
            self.pack()
            with self.subTest(count=count), self.assertRaisesRegex(overlay.OverlayError, 'placeholder'):
                self.apply()

    def test_even_a_pinned_archive_must_have_unique_sources_and_approved_ipa_policy(self):
        name = overlay.IDENTITY_FILES[0]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            self.pack(extra=[(name, self.sources[name])])
        with self.assertRaisesRegex(overlay.OverlayError, 'exactly one bootstrap source'):
            self.apply()
        self.sources[overlay.RELEASER] = b'permit unsigned draft'
        self.pack()
        with self.assertRaisesRegex(overlay.OverlayError, 'signed distribution IPA'):
            self.apply()

    def test_staged_tampering_rejected_before_any_replacement(self):
        for changed in (overlay.IDENTITY_FILES[-1], overlay.RELEASER):
            path = self.stage / changed
            path.write_bytes(b'altered')
            with self.subTest(changed=changed), self.assertRaisesRegex(overlay.OverlayError, 'staged source'):
                self.apply()
            path.write_bytes(self.sources[changed])
            for name, expected in self.sources.items():
                self.assertEqual((self.stage / name).read_bytes(), expected)

    def test_cannot_bind_through_links(self):
        name = overlay.IDENTITY_FILES[-1]
        outside = self.root / 'external'
        outside.write_bytes(self.sources[name])
        path = self.stage / name
        for link in (os.symlink, os.link):
            path.unlink()
            link(outside, path)
            with self.subTest(link=link), self.assertRaises((OSError, overlay.OverlayError)):
                self.apply()
            self.assertEqual(outside.read_bytes(), self.sources[name])


if __name__ == '__main__':
    unittest.main()
