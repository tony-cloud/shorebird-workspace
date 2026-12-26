"""Exercise the acceptance harness without attaching images or signing files."""

import json
from pathlib import Path
import stat
from subprocess import CompletedProcess
import tempfile
from unittest import TestCase
from unittest.mock import patch

import verify_signed_ios_install as acceptance


class AdmissionTest(TestCase):
    root = Path('/private/installation') / ('a' * 64) / 'darwin-arm64'
    cli = root.parent.parent / 'shorebird'
    pins = dict(expected_sha256='b' * 64, expected_requirement=acceptance.launcher.requirement('C' * 40))

    def test_verified_cli_checks_protected_paths(self):
        with (patch.object(acceptance.launcher, 'verified_cli', return_value=self.cli) as admit,
              patch.object(acceptance, 'run', return_value=CompletedProcess([], 0, b'', b'')) as run):
            acceptance.verify(self.root, self.pins)
            admit.assert_called_once_with(self.root, **self.pins)
            run.assert_called_once_with(self.cli, '--verify-install', self.root,
                                        *(self.root / path for path in acceptance.TOOLS), check=False)

    def test_macos_checks_the_full_interpreter_and_matching_error_paths(self):
        profile = acceptance.launcher.MACOS
        pins = self.pins | dict(scope=profile.scope, expected_requirement=acceptance.launcher.requirement(
            'C' * 40, scope=profile.scope))
        with (patch.object(acceptance.launcher, 'verified_cli', return_value=self.cli) as admit,
              patch.object(acceptance, 'run', return_value=CompletedProcess([], 0, b'', b'')) as run):
            acceptance.verify(self.root, pins)
            admit.assert_called_once_with(self.root, **pins)
            run.assert_called_once_with(self.cli, '--verify-install', self.root,
                                        *(self.root / path for path in acceptance.MAC_TOOLS), check=False)
        self.assertIn('Versions/A/FlutterMacOS', ' '.join(acceptance.MAC_TOOLS))
        self.assertNotIn('ios-release', ' '.join(acceptance.MAC_TOOLS))
        self.assertIn('signed macOS launcher: digest mismatch',
                      acceptance.expected_error(profile.record, self.root, profile))
        for tool in acceptance.MAC_TOOLS:
            self.assertIn('Incorrect installed digest', acceptance.expected_error(tool, self.root, profile))

    def test_bad_hash_never_executes_candidate_and_requires_signature_rejection(self):
        error = ValueError(f'Invalid signed iOS launcher bytes: {self.cli}')
        with (patch.object(acceptance.launcher, 'verified_cli', side_effect=error),
              patch.object(acceptance, 'run', return_value=CompletedProcess([], 1)) as run):
            acceptance.reject_cli(self.root, self.pins)
            run.assert_called_once_with('/usr/bin/codesign', '--verify', '--strict', '-R',
                                        '=' + self.pins['expected_requirement'], self.cli, check=False)
            run.return_value = CompletedProcess([], 0)
            with self.assertRaisesRegex(ValueError, 'Developer ID'):
                acceptance.reject_cli(self.root, self.pins)

    def test_wrong_rejection_is_not_evidence_of_tampering(self):
        reason = acceptance.expected_error(acceptance.TOOLS[0], self.root)
        different = acceptance.expected_error(acceptance.TOOLS[1], self.root)
        with (patch.object(acceptance.launcher, 'verified_cli', return_value=self.cli),
              patch.object(acceptance, 'run') as run):
            for status, stderr in ((0, reason), (-9, reason), (1, 'read-only mount required'), (1, different)):
                run.return_value = CompletedProcess([], status, b'', stderr.encode())
                with self.subTest(status=status, reason=stderr), self.assertRaisesRegex(ValueError, 'Expected'):
                    acceptance.verify(self.root, self.pins, reason)
            run.return_value = CompletedProcess([], 1, b'', f'{reason}\nverification failed\n'.encode())
            acceptance.verify(self.root, self.pins, reason)

    def test_mount_device_must_be_the_scratch_apfs_volume(self):
        mount = Path('/private/scratch/image')
        entry = {'mount-point': str(mount), 'dev-entry': '/dev/disk15s1'}
        other = dict(entry, **{'mount-point': '/Volumes/Other'})
        whole = dict(entry, **{'dev-entry': '/dev/disk15'})
        self.assertEqual(acceptance.attached_device({'system-entities': [other, entry]}, mount), '/dev/disk15s1')
        for entries in ([], [other], [entry, entry], [whole]):
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, 'Cannot identify'):
                acceptance.attached_device({'system-entities': entries}, mount)


class MutationTest(TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.scratch = Path(directory.name).resolve()
        self.mount = self.scratch / 'mounted'
        self.mount.mkdir()
        self.member = self.mount / 'member'
        self.outside = self.scratch / 'outside'
        self.outside.write_bytes(b'source')

    def test_same_size_digest_change_keeps_read_only_modes(self):
        self.member.write_bytes(b'payload')
        self.member.chmod(0o555)
        acceptance.mutate(self.mount, self.member, 'member')
        self.assertEqual(self.member.read_bytes(), b'qayload')
        self.assertEqual(stat.S_IMODE(self.member.stat().st_mode), 0o555)

    def test_retarget_never_writes_through_state_link(self):
        self.member.symlink_to(self.outside)
        acceptance.mutate(self.mount, self.member, acceptance.STATE)
        self.assertEqual(self.member.readlink(), self.scratch / 'other-state')
        self.assertEqual(self.outside.read_bytes(), b'source')

    def test_rejects_source_aliases_and_hardlinks(self):
        self.member.symlink_to(self.outside)
        link = self.mount / 'alias'
        link.symlink_to(self.scratch)
        hardlink = self.mount / 'hardlink'
        hardlink.hardlink_to(self.outside)
        for path in (self.outside, self.member, link / 'outside', hardlink):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'Unsafe scratch'):
                acceptance.mutate(self.mount, path, 'member')
        self.assertEqual(self.outside.read_bytes(), b'source')

    def test_wrong_scope_and_account_are_parseable_metadata(self):
        for case, key, value in ((acceptance.SCOPE, 'scope', acceptance.launcher.SCOPE),
                                 (acceptance.launcher.RECORD, 'build_uid', 0)):
            self.member.write_text(json.dumps({key: value}))
            acceptance.mutate(self.mount, self.member, case)
            self.assertNotEqual(json.loads(self.member.read_bytes())[key], value)
