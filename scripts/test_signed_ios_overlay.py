#!/usr/bin/env python3
"""Exercise the offline signed iOS source projection using two small Git repos."""

from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import signed_ios_overlay as overlay


def write(root, name, data):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def git(repo, *args):
    return subprocess.check_output(
        ['/usr/bin/git', '-C', str(repo), '-c', 'user.name=Overlay Test',
         '-c', 'user.email=overlay@example.invalid', *args],
        env={'PATH': os.defpath, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull},
    ).decode().strip()


def commit(repo):
    git(repo, 'add', '.')
    git(repo, 'commit', '-m', 'Test source projection')
    return git(repo, 'rev-parse', 'HEAD')


def replacement(name):
    token = overlay.IDENTITY_TOKEN if name in overlay.IDENTITY_FILES else b''
    return b'reviewed ' + name.encode() + token


class SignedOverlayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.workspace = Path(temp.name)
        cls.base = {}
        cls.reviewed = {}
        cls.extra_pin = {}
        public = {}
        for key, folder in reversed(overlay.REPOS.items()):
            repo = cls.workspace / folder
            repo.mkdir()
            git(repo, 'init', '--template=', '--object-format=sha1')
            flutter = folder == 'flutter'
            pin = 'bin/internal/' + ('shorebird_artifact_trust.json' if flutter else 'flutter.version')
            test = 'packages/' + ('flutter_tools' if flutter else 'shorebird_cli') + '/test/tool_test.dart'
            paths = {name: name.removeprefix('flutter/') for name in overlay.FILES
                     if name.startswith('flutter/') == flutter}
            for name in paths.values():
                write(repo, name, b'producer')
            write(repo, pin, b'public')
            write(repo, test, b'original test')
            public[key] = commit(repo)
            for name, path in paths.items():
                write(repo, path, replacement(name))
            write(repo, test, b'reviewed test')
            cls.reviewed[key] = commit(repo)
            write(repo, pin, b'unapproved pin')
            cls.extra_pin[key] = commit(repo)
            git(repo, 'checkout', '--quiet', '--detach', public[key])
            write(repo, pin, b'local signer' if flutter else (cls.base['flutter_revision'] + '\n').encode())
            cls.base[key] = commit(repo)
            write(repo, next(iter(paths.values())), b'dirty checkout')
        for attr, value in [('PUBLIC', public), ('SIGNED_RELEASE_SHA256', sha256(replacement(overlay.RELEASER)).hexdigest())]:
            override = patch.object(overlay, attr, value)
            override.start()
            cls.addClassCleanup(override.stop)
        cls.raw = overlay.prepare(cls.workspace, cls.workspace, cls.reviewed)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root / 'install'
        for name in overlay.FILES:
            write(self.stage, name, b'producer')
        self.archive = write(self.root, 'overlay.json', self.raw)
        self.digest = sha256(self.raw).hexdigest()

    def apply(self, raw):
        self.archive.write_bytes(raw)
        return overlay.apply(self.stage, self.archive, sha256(raw).hexdigest(), self.base)

    def test_deterministic_offline_projection_without_git_or_checkout_bytes(self):
        self.assertEqual(overlay.prepare(self.workspace, self.workspace, self.reviewed), self.raw)
        unrelated = write(self.stage, 'flutter/bin/internal/shorebird_artifact_trust.json', b'protected')
        with patch.object(overlay, '_git', side_effect=AssertionError('offline installer invoked Git')):
            record = self.apply(self.raw)
        self.assertEqual(record['base'], self.base)
        self.assertEqual(record['reviewed'], self.reviewed)
        self.assertEqual(record['files'].keys(), overlay.FILES)
        for name, audit in record['files'].items():
            self.assertEqual((self.stage / name).read_bytes(), replacement(name))
            self.assertEqual(audit, {'old_sha256': sha256(b'producer').hexdigest(),
                                     'new_sha256': sha256(replacement(name)).hexdigest()})
        self.assertEqual(unrelated.read_bytes(), b'protected')

    def test_public_pin_changes_are_never_projected(self):
        for key in self.reviewed:
            with self.subTest(key=key), self.assertRaisesRegex(overlay.OverlayError, 'unapproved Git change'):
                overlay.prepare(self.workspace, self.workspace, self.reviewed | {key: self.extra_pin[key]})

    def test_rejects_wrong_digest_selection_and_altered_review_proof(self):
        with self.assertRaisesRegex(overlay.OverlayError, 'SHA-256'):
            overlay.apply(self.stage, self.archive, '0' * 64, self.base)
        with self.assertRaisesRegex(overlay.OverlayError, 'producer selection'):
            overlay.apply(self.stage, self.archive, self.digest, self.reviewed)
        for item, value in [('objects', {self.reviewed['cli_revision']: 'AA=='}),
                            ('reviewed', {'flutter_revision': 'a' * 40}),
                            ('sources', {overlay.RELEASER: 'unsigned draft'})]:
            archive = json.loads(self.raw)
            archive[item].update(value)
            with self.subTest(item=item), self.assertRaises(overlay.OverlayError):
                self.apply(overlay.canonical_json(archive))
        with patch.object(overlay, 'SIGNED_RELEASE_SHA256', '0' * 64):
            with self.assertRaisesRegex(overlay.OverlayError, 'signed distribution IPA'):
                self.apply(self.raw)

    def test_rejects_duplicate_keys_and_unapproved_or_aliased_destinations(self):
        with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
            self.apply(b'{"schema_version":1,' + self.raw[1:])
        for path in ('pubspec.lock', 'flutter/DEPS', '../outside', 'bin/internal/shorebird_artifact_trust.json',
                     'bin/../bin/internal/shorebird_bootstrap.sh', 'flutter/bin/cache/dart-sdk/bin/dart'):
            archive = json.loads(self.raw)
            archive['sources'][path] = 'extra'
            with self.subTest(path=path), self.assertRaises(overlay.OverlayError):
                self.apply(overlay.canonical_json(archive))

    def test_verifies_all_preimages_before_replacing_any(self):
        changed = self.stage / max(overlay.FILES)
        changed.write_bytes(b'wrong preimage')
        with self.assertRaisesRegex(overlay.OverlayError, 'staged source'):
            self.apply(self.raw)
        for name in overlay.FILES:
            if self.stage / name != changed:
                self.assertEqual((self.stage / name).read_bytes(), b'producer')

    def test_rejects_symlink_and_hardlink_sources(self):
        outside = write(self.root, 'outside', b'producer')
        path = self.stage / overlay.RELEASER
        for link in (os.symlink, os.link):
            path.unlink()
            link(outside, path)
            with self.subTest(link=link), self.assertRaises((OSError, overlay.OverlayError)):
                self.apply(self.raw)
            self.assertEqual(outside.read_bytes(), b'producer')
        alias = self.root / 'alias'
        alias.symlink_to(self.archive)
        with self.assertRaises(OSError):
            overlay.apply(self.stage, alias, self.digest, self.base)


if __name__ == '__main__':
    unittest.main()
