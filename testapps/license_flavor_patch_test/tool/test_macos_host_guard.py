"""Guarded launch controls. Only the synthetic scratch probe runs a child."""
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import macos_interpreter_e2e as fixture
import macos_variant_e2e as variant


class GuardTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix='macos-guard-unit-')
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name).resolve()
        home = mock.patch.object(Path, 'home', return_value=self.work / 'host-home')
        home.start()
        self.addCleanup(home.stop)
        self.app = self.work / 'released/Test.app'
        self.runner = self.app / 'Contents/MacOS/Runner'
        self.runner.parent.mkdir(parents=True)
        self.runner.write_bytes(b'inert fixture')
        self.framework = self.app / 'Contents/Frameworks/FlutterMacOS.framework'
        self.engine = self.framework / 'Versions/A/FlutterMacOS'
        self.engine.parent.mkdir(parents=True)
        (self.framework / 'FlutterMacOS').symlink_to('Versions/A/FlutterMacOS')
        self.state = dict(schema=fixture.SCHEMA, session='bcd012345678', work_dir=str(self.work),
                          bundle_id='org.tonycloud.shorebird-macos-ffi.bcd012345678',
                          released_app=str(self.app), arch='arm64')
        fixture.save(self.work, self.state)
        self.info = {'CFBundleIdentifier': self.state['bundle_id'], 'CFBundleExecutable': 'Runner',
                     'ShorebirdMacOSStorageMode': 'isolated-user-v1'}
        self.plist = self.app / 'Contents/Info.plist'
        self.plist.write_bytes(plistlib.dumps(self.info))
        self.engine.write_bytes(self.image())
        self.inspection = {'evidence_directory': str(self.work), 'signatures': [
            {'path': str(self.app),
             'dependencies': '\t@rpath/FlutterMacOS.framework/Versions/A/FlutterMacOS (compatibility version 1.0)'},
            {'path': str(self.engine), 'sha256': fixture.digest(self.engine)}]}

    @staticmethod
    def image(*, cpu=0x0100000c):
        # Inert 64-bit Mach-O header, one read-only link-edit segment, two
        # strings. No executable segments, entry point or real signature.
        strings = b'ShorebirdMacOSStorageMode\0isolated-user-v1\0'
        header = struct.pack('<8I', 0xfeedfacf, cpu, 0, 6, 1, 72, 0, 0)
        segment = struct.pack('<II16sQQQQIIII', 0x19, 72, b'__LINKEDIT', 0, 4096,
                              104, len(strings), 1, 1, 0, 0)
        return header + segment + strings

    def test_privileged_and_mismatched_ids_rejected_before_read_or_spawn(self):
        for uid, euid in ((0, 0), (0, 501), (501, 0), (501, 502)):
            with self.subTest(uid=uid, euid=euid), mock.patch.object(os, 'getuid', return_value=uid), \
                    mock.patch.object(os, 'geteuid', return_value=euid), \
                    mock.patch.object(Path, 'read_text', side_effect=AssertionError('should not read')):
                with self.assertRaisesRegex(ValueError, 'unprivileged'):
                    fixture.app_launch_command(self.work, self.state)
                with self.assertRaisesRegex(ValueError, 'unprivileged'):
                    fixture.prepare(None, self.work / 'unused')
                with self.assertRaisesRegex(ValueError, 'unprivileged'):
                    fixture.remove_owned_container(self.work)

    def test_host_paths_and_redirected_container_ancestors_fail_closed(self):
        for name in ('Application Support', 'ApPlIcAtIoN sUpPoRt'):
            with self.assertRaisesRegex(ValueError, 'Application Support'):
                fixture.load(self.work / name / 'unused')
        for component in ('Library', 'Library/Containers'):
            home = self.work / component.replace('/', '-')
            redirect = home / component
            redirect.parent.mkdir(parents=True)
            redirect.symlink_to(self.work / 'foreign', target_is_directory=True)
            with self.subTest(component=component), mock.patch.object(Path, 'home', return_value=home):
                root = home / 'Library/Containers' / self.state['bundle_id']
                with self.assertRaisesRegex(ValueError, 'redirected'):
                    fixture.container_file(self.state, 'ffi-status.json')
                with self.assertRaisesRegex(ValueError, 'redirected'):
                    fixture.remove_owned_container(root)
                with mock.patch.object(fixture, 'require_guard'), \
                        mock.patch.object(fixture, 'inspect_app') as inspect, \
                        self.assertRaisesRegex(ValueError, 'redirected'):
                    fixture.app_launch_command(self.work, self.state, engine_code_sha256='a' * 64)
                inspect.assert_not_called()

    def test_missing_guard_fails_before_inspection(self):
        with mock.patch.object(fixture.sys, 'platform', 'darwin'), \
                mock.patch.object(fixture.platform, 'machine', return_value='arm64'), \
                mock.patch.object(fixture, 'SANDBOX_EXEC', str(self.work / 'absent')), \
                mock.patch.object(fixture, 'inspect_app') as inspect:
            with self.assertRaisesRegex(ValueError, 'sandbox-exec'):
                fixture.app_launch_command(self.work, self.state, engine_code_sha256='a' * 64)
            inspect.assert_not_called()

    def test_missing_or_wrong_storage_mode_and_bundle_fail_before_inspection(self):
        with mock.patch.object(fixture, 'require_guard'), mock.patch.object(fixture, 'inspect_app') as inspect:
            for change in ({'ShorebirdMacOSStorageMode': ''}, {'ShorebirdMacOSStorageMode': True},
                           {'ShorebirdMacOSStorageMode-macos': 'isolated-user-v1'},
                           {'ShorebirdMacOSStorageMode~mac': 'unexpected'},
                           {'CFBundleIdentifier': 'org.tonycloud.shorebird-macos-ffi.000000000000'}, {}):
                info = dict(self.info, **change)
                if not change:
                    del info[fixture.STORAGE_KEY]
                self.plist.write_bytes(plistlib.dumps(info))
                with self.subTest(change=change), self.assertRaises(ValueError):
                    fixture.app_launch_command(self.work, self.state, engine_code_sha256='a' * 64)
            inspect.assert_not_called()

    def test_pins_signature_canaries_and_architecture_are_mandatory(self):
        with mock.patch.object(fixture, 'require_guard'), \
                mock.patch.object(fixture, 'inspect_app', return_value=self.inspection) as inspect, \
                mock.patch.object(fixture.subprocess, 'run', return_value=mock.Mock(returncode=0)) as strip:
            for value in ('', None, 'x' * 64, 'a' * 63):
                with self.subTest(pin=value), self.assertRaisesRegex(ValueError, 'independent'):
                    fixture.app_launch_command(self.work, self.state, engine_code_sha256=value)
            inspect.assert_not_called()
            for image in (self.image(cpu=0x01000007), b'\xca\xfe\xba\xbe' + self.image(),
                          self.image().replace(b'ShorebirdMacOSStorageMode', b'X' * 25),
                          self.image().replace(b'isolated-user-v1', b'isolated-user-v0')):
                self.engine.write_bytes(image)
                self.inspection['signatures'][1]['sha256'] = fixture.digest(self.engine)
                with self.assertRaises(ValueError):
                    fixture.app_launch_command(self.work, self.state, engine_code_sha256='a' * 64)
            strip.assert_not_called()
            self.engine.write_bytes(self.image())
            self.inspection['signatures'][1]['sha256'] = fixture.digest(self.engine)
            with self.assertRaisesRegex(ValueError, 'independent engine pin'):
                fixture.app_launch_command(self.work, self.state, engine_code_sha256='a' * 64)
            inspect.side_effect = ValueError('signature refused')
            with self.assertRaisesRegex(ValueError, 'signature refused'):
                fixture.app_launch_command(self.work, self.state, engine_code_sha256='a' * 64)

    def test_guard_wraps_verified_native_runner_and_variant_control(self):
        with mock.patch.object(fixture, 'require_guard'), \
                mock.patch.object(fixture, 'inspect_app', return_value=self.inspection) as inspect, \
                mock.patch.object(fixture.subprocess, 'run', return_value=mock.Mock(returncode=0)) as strip:
            source = self.work / 'independent-engine'
            source.write_bytes(self.image())
            pin = fixture.engine_code_digest(source, self.state)
            options = dict(identity_sha1='B' * 40, engine_code_sha256=pin)
            command = fixture.app_launch_command(self.work, self.state, **options)
            self.assertEqual(command, ['/usr/bin/sandbox-exec', '-p', fixture.SANDBOX_PROFILE, str(self.runner)])
            self.assertIn('(deny file-read* file-write*', command[2])
            self.assertEqual(self.inspection['engine_code_sha256'], pin)
            inspect.assert_called_once_with(self.work, self.state, self.app, 'B' * 40)
            for call in strip.call_args_list:
                self.assertEqual(call.args[0][:2], ['/usr/bin/codesign', '--remove-signature'])
                self.assertNotIn(call.args[0][2], (source, self.engine))
            self.state.update(variant_schema=variant.SCHEMA, key_ids={'pro': 'p', 'enterprise': 'e'},
                              cleanup_fence=10)
            fixture.save(self.work, self.state)
            with self.assertRaisesRegex(ValueError, 'Cleanup'):
                variant.app_launch_command(self.work, self.state, **options)
            with self.assertRaisesRegex(ValueError, 'independent'):
                variant.app_launch_command(self.work, self.state, deletion=True)
            self.assertEqual(variant.app_launch_command(self.work, self.state, deletion=True, **options), command)
            self.inspection['signatures'][0]['dependencies'] = 'Wrong.framework/Wrong'
            with self.assertRaisesRegex(ValueError, 'does not link'):
                variant.app_launch_command(self.work, self.state, deletion=True, **options)

    def test_stale_inspection_and_redirected_framework_are_rejected(self):
        self.engine.write_bytes(self.image() + b'new bytes')
        with self.assertRaisesRegex(ValueError, 'differs from the inspected'):
            fixture.verify_engine(self.app, self.state, self.inspection, 'a' * 64)
        alias = self.framework / 'FlutterMacOS'
        alias.unlink()
        alias.symlink_to(self.runner)
        with self.assertRaisesRegex(ValueError, 'layout'):
            fixture.verify_engine(self.app, self.state, self.inspection, 'a' * 64)


@unittest.skipUnless(sys.platform == 'darwin', 'Requires macOS Seatbelt')
class SandboxProbeTest(unittest.TestCase):
    def test_isolated_file_policy_and_child_inheritance(self):
        fixture.require_user()
        with tempfile.TemporaryDirectory(prefix='shorebird-sandbox-probe-') as directory:
            root = Path(directory).resolve()
            blocked = root / 'synthetic/Library/Application Support'
            blocked.mkdir(parents=True)
            (blocked / 'sentinel').write_bytes(b'private synthetic fixture')
            mixed = root / 'ApPlIcAtIoN sUpPoRt'
            mixed.mkdir()
            (mixed / 'sentinel').write_bytes(b'private synthetic fixture')
            (root / 'alias').symlink_to(blocked, target_is_directory=True)
            allowed = root / 'Application Support Extra'
            allowed.mkdir()
            script = """
import errno, os, sys
from pathlib import Path
root = Path(sys.argv[1])
for path in (root/'synthetic/Library/Application Support', root/'ApPlIcAtIoN sUpPoRt', root/'alias'):
    for op in (path.stat, lambda: (path/'sentinel').stat(), lambda: (path/'sentinel').read_bytes(),
               lambda: (path/'new').write_bytes(b'forbidden'), lambda: (path/'sentinel').unlink()):
        try:
            op()
        except OSError as error:
            if error.errno not in (errno.EPERM, errno.EACCES):
                raise
        else:
            raise RuntimeError('Sandbox allowed a prohibited operation')
allowed = root/'Application Support Extra'/sys.argv[2]
allowed.write_bytes(b'allowed')
if allowed.read_bytes() != b'allowed':
    raise RuntimeError('Sibling access failed')
if sys.argv[2] == 'child':
    import subprocess
    subprocess.run([sys.executable, '-I', '-S', '-c', sys.argv[3], str(root), 'grandchild'], check=True)
"""
            result = subprocess.run([fixture.SANDBOX_EXEC, '-p', fixture.SANDBOX_PROFILE,
                                     sys.executable, '-I', '-S', '-c', script, str(root), 'child', script],
                                    cwd=root, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in ('child', 'grandchild'):
                self.assertEqual((allowed / name).read_bytes(), b'allowed')
            self.assertEqual((blocked / 'sentinel').read_bytes(), b'private synthetic fixture')


if __name__ == '__main__':
    unittest.main()
