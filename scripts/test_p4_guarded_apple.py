"""Disposable macOS P4 controls with inert files and synthetic identities."""

from datetime import datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

import p4_apple_lifecycle as apple
import p4_guarded_apple as guarded


class GuardedAppleTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name).resolve()
        self.run = SimpleNamespace(work=self.work, app_id=str(uuid.uuid4()), project=self.work / 'app',
                                   args=SimpleNamespace(observation_timeout=1), processes=[], event=Mock(),
                                   stop=Mock(), wait_for=lambda fn, *_: fn(), validate_status=lambda x: x,
                                   receipt={'apple_disposable': {}}, flutter=self.work / 'flutter')
        self.guard = guarded._guard()
        self.host = self.make_host()
        self.storage = self.host.storage
        self.cert = b'public certificate'
        self.signer = hashlib.sha1(self.cert).hexdigest().upper()
        self.now = datetime(2026, 12, 27)
        self.profile = {
            'Platform': ['OSX'], 'TeamIdentifier': [apple.TEAM], 'ProvisionsAllDevices': True,
            'ApplicationIdentifierPrefix': ['ABC123DEF4'], 'UUID': str(uuid.uuid4()),
            'CreationDate': self.now - timedelta(days=1), 'ExpirationDate': self.now + timedelta(days=1),
            'DeveloperCertificates': [self.cert], 'Entitlements': {'com.apple.application-identifier': self.host.group},
        }

    def make_host(self):
        host = guarded.GuardedApple(self.run)
        host.uid = os.getuid()
        host.home = self.work / 'synthetic'
        host.container = host.home / 'Library/Containers' / guarded.BUNDLE_ID
        host.storage = host.container / 'Data' / self.guard.EVIDENCE_RELATIVE
        host.group = 'ABC123DEF4.' + guarded.BUNDLE_ID
        host.engine_pin = 'a' * 64
        return host

    def mark_owned(self, host):
        host.launched = True
        host.first_nonce = uuid.uuid4().hex
        host.storage.mkdir(parents=True)
        (host.storage / 'p4-owner').write_text(
            f'{host.run_id}\n{host.uid}\n{host.group}\n{self.run.app_id}\n{host.first_nonce}\n')
        host.payload.mkdir(parents=True)
        (host.payload / 'state').write_bytes(b'test')
        host.container_inode = host.owner()

    def test_only_concrete_or_scoped_disposable_profiles_are_admitted(self):
        for bundle in (guarded.BUNDLE_ID, guarded.WILDCARD, apple.BUNDLE_ID, '*', 'org.tonycloud.*'):
            profile = {**self.profile, 'Entitlements': {'com.apple.application-identifier': 'ABC123DEF4.' + bundle}}
            if bundle in (guarded.BUNDLE_ID, guarded.WILDCARD):
                self.assertEqual(guarded.profile_claims(profile, self.signer, self.now),
                                 (self.host.group, profile['UUID'], apple.wire.H(self.cert)))
            else:
                with self.assertRaises(apple.AppleError):
                    guarded.profile_claims(profile, self.signer, self.now)
            if bundle == apple.BUNDLE_ID:
                self.assertEqual(apple.profile_claims(profile, self.signer, self.now)[0], 'ABC123DEF4.' + bundle)
            else:
                with self.assertRaises(apple.AppleError):
                    apple.profile_claims(profile, self.signer, self.now)
        for changes in ({'TeamIdentifier': [apple.TEAM, 'OTHER']}, {'ProvisionsAllDevices': False},
                        {'ApplicationIdentifierPrefix': ['AAAAAAAAAA']}, {'DeveloperCertificates': [b'other']},
                        {'ExpirationDate': self.now}, {'Entitlements': {**self.profile['Entitlements'],
                                                                      'com.apple.security.cs.allow-jit': True}}):
            with self.subTest(changes=changes), self.assertRaises(apple.AppleError):
                guarded.profile_claims({**self.profile, **changes}, self.signer, self.now)

    def test_project_uses_real_abi_and_scope_qualified_provider_before_engine(self):
        account = self.work / 'account.dart'
        account.write_text('const androidUpdateDiagnostics = false;')
        self.run.apple_managed_command = Mock()
        with patch.object(self.host, 'check_user'):
            self.host.prepare('1.0.0+1', account)
        project = self.run.project
        self.assertIn('--enforce-lockfile', self.run.apple_managed_command.call_args.args[1])
        self.assertEqual((project / 'pubspec.lock').read_bytes(),
                         (guarded.LIVE / 'macos/pubspec.lock').read_bytes())
        runner = project / 'macos/Runner'
        swift = (runner / 'MainFlutterWindow.swift').read_text()
        self.assertLess(swift.index('try observation.begin()'), swift.index('FlutterViewController()'))
        self.assertNotIn('Application Support', swift)
        self.assertNotIn(apple.BUNDLE_ID, swift)
        self.assertIn('Library/ShorebirdHostTest', swift)
        self.assertIn('guard Darwin.mkdir(support.path, 0o700) == 0', swift)
        self.assertNotIn('createDirectory(at: support', swift)
        self.assertIn('let scopedAlias = scope + ":" + alias', swift)
        self.assertIn('"open-shorebird.install.v3:" + scopedAlias', swift)
        self.assertIn('"open-shorebird.key-cache.v3:" + scopedAlias', swift)
        self.assertIn('SecItemCopyMatching(passwords as CFDictionary, nil) == errSecItemNotFound', swift)
        self.assertIn('SecItemDelete(exact as CFDictionary)', swift)
        self.assertNotIn('SecItemDelete(passwords', swift)
        self.assertIn(self.run.app_id, swift)
        self.assertIn(self.host.group, swift)
        self.assertIn(self.host.run_id, swift)
        self.assertEqual(plistlib.loads((runner / 'Info.plist').read_bytes())[self.guard.STORAGE_KEY],
                         self.guard.STORAGE_MODE)
        self.assertEqual(plistlib.loads((runner / 'Release.entitlements').read_bytes()), self.host.entitlements)
        dart = (project / 'lib/main.dart').read_text()
        self.assertEqual(dart.count("debugPrint('" + self.host.observation_tag.decode()), 3)
        self.assertNotIn(apple.DaliMaster.observation_tag.decode(), dart)
        for token in ('shorebird_begin_installation_enrollment_v3', 'shorebird_complete_installation_enrollment_v3',
                      'shorebird_update_with_result', 'shorebird_selection_status_json', 'RenderParagraph',
                      "action == 'cleanup'", 'windowVisible', 'data_marker'):
            self.assertIn(token, dart)
        self.assertEqual(self.host.source_snapshot, self.host.native_source_snapshot())
        (project / 'pubspec.lock').write_text('changed')
        self.assertNotEqual(self.host.source_snapshot, self.host.native_source_snapshot())

    def test_signing_and_readback_cover_the_real_runner_and_both_frameworks(self):
        from p4_apple_host_sign import APP_FRAMEWORK, FLUTTER_FRAMEWORK, NativeTools
        host = self.host
        host.profile = b'synthetic profile'
        host.profile_digest = apple.wire.H(host.profile)
        host.certificate = apple.wire.H(self.cert)
        host.signer_sha1 = self.signer
        app = self.work / guarded.APP_NAME
        runner = app / guarded.RUNNER
        runner.parent.mkdir(parents=True)
        runner.write_bytes(bytes.fromhex('cffaedfe'))
        info = {'CFBundleIdentifier': guarded.BUNDLE_ID, 'CFBundleExecutable': runner.name,
                self.guard.STORAGE_KEY: self.guard.STORAGE_MODE}
        (app / 'Contents/Info.plist').write_bytes(plistlib.dumps(info))
        for name in (APP_FRAMEWORK, FLUTTER_FRAMEWORK):
            framework = app / name
            version = framework / 'Versions/A'
            version.mkdir(parents=True)
            (version / framework.stem).write_bytes(runner.read_bytes())
            (framework / framework.stem).symlink_to('Versions/A/' + framework.stem)
        yaml = app / apple.PACKAGED_YAML
        yaml.parent.mkdir(parents=True)
        yaml.write_bytes(b'\nauto_update: false\n')
        self.run.command = Mock(side_effect=lambda name, *a, **kw: (
            b'arm64\n' if name == 'check-disposable-slice' else
            b'\t@rpath/FlutterMacOS.framework/Versions/A/FlutterMacOS (compatibility version 1.0)\n'))
        signed = []
        signed_claims = host.entitlements

        def native_command(tool, *args, **kwargs):
            self.assertEqual(tool, 'codesign')
            if '--sign' not in args:
                self.assertNotIn('--keychain', args)
            output = b''
            if '--sign' in args:
                self.assertIn(self.signer, args)
                self.assertEqual(args[args.index('--keychain') + 1], host.home / 'Library/Keychains/login.keychain-db')
                self.assertIn('--timestamp', args)
                self.assertIn('runtime', args)
                signed.append(args[-1])
            elif '--verbose=4' in args:
                output = (b'TeamIdentifier=43FN6K7B4C\nCodeDirectory v=20500 flags=0x10000(runtime)\n'
                          b'Timestamp=synthetic\n')
            elif '--entitlements' in args:
                output = plistlib.dumps(signed_claims if args[-1] == app else {})
            elif str(args[1]).startswith('--extract-certificates='):
                Path(str(args[1]).split('=', 1)[1] + '0').write_bytes(self.cert)
            else:
                self.assertIn('--verify', args)
                self.assertIn(apple.DEVELOPER_ID, args)
            return SimpleNamespace(stdout=output)

        with patch.object(host, 'check_user'), patch.object(NativeTools, 'run', side_effect=native_command), \
                patch.object(guarded, 'verify_engine_binary', return_value=host.engine_pin) as measure:
            host.sign_app(app)
            self.assertEqual(signed, [app / APP_FRAMEWORK, app / FLUTTER_FRAMEWORK, app])
            result = host.verify_signed_app(app)
            self.assertTrue(result['hardened_runtime'])
            self.assertEqual(measure.call_count, 2)
            self.assertEqual(result['engine_code_sha256'], host.engine_pin)
            signed_claims['com.apple.security.cs.allow-jit'] = True
            with self.assertRaisesRegex(apple.AppleError, 'entitlements'):
                host.verify_signed_app(app)
            del signed_claims['com.apple.security.cs.allow-jit']
            (app / apple.PROFILE).write_bytes(b'foreign profile')
            with self.assertRaisesRegex(apple.AppleError, 'profile'):
                host.verify_signed_app(app)
            (app / apple.PROFILE).write_bytes(host.profile)
            (app / 'Contents/Frameworks/Unexpected').write_bytes(runner.read_bytes())
            with self.assertRaisesRegex(apple.AppleError, 'nested code'):
                host.sign_app(app)
            self.assertEqual(len(signed), 3)

    def test_refusal_requires_no_live_dart_entry_and_rejects_legacy_output_as_observation(self):
        self.host.read_launch_log = lambda: b'P4_LIVE {"nonce":"matching"}\n'
        with self.assertRaisesRegex(apple.AppleError, 'entry point'):
            self.host.refused_start(('matching', 100))
        self.host.read_launch_log = lambda: b'P4_DALIMASTER {"nonce":"matching"}\n'
        with self.assertRaisesRegex(apple.AppleError, 'P4 Live process exited before'):
            self.host.read_observation(('matching', 100), self.run.wait_for)

    def test_no_launch_or_container_access_for_wrong_user(self):
        for uid, euid in ((0, 0), (0, 501), (501, 0), (502, 501)):
            with patch.object(os, 'getuid', return_value=uid), patch.object(os, 'geteuid', return_value=euid), \
                    patch.object(self.host, 'clean_slot') as slot, patch.object(guarded.subprocess, 'Popen') as spawn:
                with self.assertRaises(apple.AppleInputError):
                    self.host.preflight()
                with self.assertRaises(ValueError):
                    self.host.start('update')
                self.host.cleanup()
                slot.assert_not_called()
                spawn.assert_not_called()

    def test_preflight_checks_public_pins_without_mutating_container(self):
        host = self.host
        host.home.mkdir()
        public = self.work / 'synthetic.provisionprofile'
        public.write_bytes(b'synthetic public profile')
        self.run.args = SimpleNamespace(apple_profile=public, apple_identity=self.signer,
                                        apple_profile_sha256=apple.wire.H(public.read_bytes()),
                                        apple_leaf_sha256=apple.wire.H(self.cert), engine_code_sha256=host.engine_pin)
        published_home = str(self.work / 'publisher-home')
        self.run.env = {'HOME': published_home}

        def command(step, argv, **kwargs):
            self.assertEqual(kwargs.get('env', self.run.env)['HOME'], published_home)
            if step == 'verify-disposable-developer-id-profile':
                self.assertNotIn(host.login_keychain, argv)
                return plistlib.dumps(self.profile)
            self.assertEqual(argv, ['/usr/bin/security', 'find-identity', '-v', '-p', 'codesigning',
                                    host.home / 'Library/Keychains/login.keychain-db'])
            return f'  1) {self.signer} "Developer ID Application: Synthetic ({apple.TEAM})"\n'.encode()

        self.run.command = Mock(side_effect=command)
        with patch.object(self.guard, 'require_guard'), patch.object(host, 'check_user'), \
                patch('pwd.getpwuid', return_value=SimpleNamespace(pw_dir=str(host.home))), \
                patch.object(guarded, 'datetime') as clock:
            clock.now.return_value = self.now
            host.preflight()
            self.assertEqual(self.run.env, {'HOME': published_home})
            self.assertEqual(self.run.receipt['host']['app_group'], host.group)
            self.assertEqual(self.run.receipt['apple_disposable']['certificate_sha256'], self.run.args.apple_leaf_sha256)
            for field in ('apple_profile_sha256', 'apple_leaf_sha256'):
                with patch.object(self.run.args, field, '0' * 64), self.assertRaises(apple.AppleInputError):
                    host.preflight()
            host.cleanup()
            self.assertFalse(host.container.exists())

    def test_redirected_login_keychain_is_not_used(self):
        keychains = self.host.home / 'Library/Keychains'
        keychains.parent.mkdir(parents=True)
        keychains.symlink_to(self.work / 'foreign', target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'redirected'):
            _ = self.host.login_keychain

    def test_stale_container_and_redirected_controls_block_first_launch(self):
        self.assertEqual(self.host.clean_slot(), b'')
        self.storage.mkdir(parents=True)
        with self.assertRaises(apple.AppleError):
            self.host.clean_slot()
        (self.storage / 'p4-clean').symlink_to(self.work / 'unowned')
        with self.assertRaises(ValueError):
            self.host.clean_slot()
        for component in ('ApPlIcAtIoN sUpPoRt', 'Application Support'):
            with self.assertRaises(ValueError):
                guarded.direct(self.work / component / 'unused')

    def pin_shell(self):
        shell = self.host.container.lstat()
        self.run.args.apple_empty_shell = f'{shell.st_uid}:{shell.st_dev}:{shell.st_ino}'

    def test_only_the_exact_approved_shell_with_absent_storage_allows_first_launch(self):
        host = self.host
        self.run.args.apple_empty_shell = '1:2:3'
        with self.assertRaisesRegex(apple.AppleError, 'Missing disposable app container'):
            host.clean_slot()
        self.storage.parent.mkdir(parents=True)
        sibling = host.container / 'unrelated'
        sibling.write_bytes(b'untouched')
        shell = host.container.lstat()
        for pin in (None, '', f'{shell.st_uid + 1}:{shell.st_dev}:{shell.st_ino}',
                    f'{shell.st_uid}:{shell.st_dev + 1}:{shell.st_ino}',
                    f'{shell.st_uid}:{shell.st_dev}:{shell.st_ino + 1}'):
            self.run.args.apple_empty_shell = pin
            with self.subTest(pin=pin), self.assertRaises(apple.AppleError):
                host.clean_slot()
        self.pin_shell()
        with patch.object(Path, 'iterdir', side_effect=AssertionError('unexpected enumeration')):
            self.assertEqual(host.clean_slot(), b'')
        with patch.object(host, 'uid', shell.st_uid + 1), self.assertRaisesRegex(apple.AppleError, 'Foreign'):
            host.clean_slot()
        with patch.object(host, 'storage', sibling), self.assertRaisesRegex(apple.AppleError, 'path'):
            host.clean_slot()
        self.storage.mkdir()
        with self.assertRaisesRegex(apple.AppleError, 'already contains'):
            host.clean_slot()
        self.assertEqual(list(self.storage.iterdir()), [])
        self.assertEqual(sibling.read_bytes(), b'untouched')

    def test_pinned_shell_rejects_redirection_and_replacement_before_or_after_claim(self):
        host = self.host
        host.container.mkdir(parents=True)
        self.pin_shell()
        data = host.container / 'Data'
        data.symlink_to(self.work / 'absent', target_is_directory=True)
        with self.assertRaisesRegex(apple.AppleError, 'redirected'):
            host.clean_slot()
        data.unlink()
        self.assertEqual(host.clean_slot(), b'')
        self.mark_owned(host)
        original = host.container.rename(self.work / 'original')
        host.container.mkdir()
        with self.assertRaisesRegex(apple.AppleError, 'approved shell'):
            host.clean_slot()
        with patch.object(host, 'check_user'), patch.object(host, 'start') as start, \
                self.assertRaisesRegex(apple.AppleError, 'approved shell'):
            host.cleanup()
        start.assert_not_called()
        self.assertTrue((original / 'Data' / self.guard.EVIDENCE_RELATIVE / 'p4-owner').is_file())
        self.run.event.assert_not_called()

    def test_early_exit_before_ownership_cannot_confirm_cleanup_or_enroll_a_shell(self):
        host = self.host
        self.storage.parent.mkdir(parents=True)
        self.pin_shell()
        self.assertEqual(host.clean_slot(), b'')
        host.launched = True
        with patch.object(host, 'check_user'), patch.object(host, 'start') as start, \
                self.assertRaisesRegex(apple.AppleError, 'ownership evidence'):
            host.cleanup()
        start.assert_not_called()
        self.run.event.assert_not_called()
        self.assertFalse(self.storage.exists())

    def test_build_home_is_excluded_from_recursive_fixture_cleanup(self):
        (self.work / 'home').mkdir()
        self.assertEqual(self.host.cleanup_files(), [])

    def test_cleanup_proof_allows_only_fresh_enrollment_and_preserves_container(self):
        host = self.host
        self.mark_owned(host)
        sibling = host.container / 'unrelated'
        sibling.write_bytes(b'untouched')
        host.remove_payload(uuid.uuid4().hex)
        self.assertEqual(sibling.read_bytes(), b'untouched')
        self.assertTrue(host.container.is_dir())
        self.assertEqual([x.name for x in self.storage.iterdir()], ['p4-clean'])
        with self.assertRaises(apple.AppleError):
            self.make_host().clean_slot()
        self.run.app_id = str(uuid.uuid4())
        new = self.make_host()
        self.assertEqual(new.clean_slot(), (self.storage / 'p4-clean').read_bytes())
        self.pin_shell()
        with self.assertRaisesRegex(apple.AppleError, 'already contains'):
            new.clean_slot()
        del self.run.args.apple_empty_shell
        with self.assertRaises(apple.AppleError):
            host.clean_slot()
        new.payload.mkdir(parents=True)
        with self.assertRaises(apple.AppleError):
            new.clean_slot()

    def test_keychain_confirmation_gates_storage_cleanup_and_fences_launch(self):
        host = self.host
        self.mark_owned(host)
        host.original = self.work / guarded.APP_NAME
        host.saw_installation_key = True
        self.run.receipt['apple_disposable']['distribution_measurements'] = {'engine_code_sha256': host.engine_pin}
        nonce = uuid.uuid4().hex
        with patch.object(host, 'check_user'), patch.object(host, 'start', return_value=(nonce, 22)) as start, \
                patch.object(host, 'read_observation') as read:
            for result in ({'cleanup': False, 'marker_present': True}, {'cleanup': True, 'marker_present': False}):
                read.return_value = ({**result, 'nonce': nonce}, '')
                with self.assertRaisesRegex(apple.AppleError, 'Keychain cleanup'):
                    host.cleanup()
                self.assertTrue(host.payload.exists())
                self.assertFalse((host.storage / 'p4-clean').exists())
            read.return_value = ({'cleanup': True, 'marker_present': True, 'nonce': nonce}, '')
            host.cleanup()
            start.assert_called_with('cleanup')
            self.assertIn(nonce, (host.storage / 'p4-clean').read_text())
            self.assertFalse(host.payload.exists())
            self.assertEqual(self.run.event.call_args.kwargs['cleanup_nonce'], nonce)
        with patch.object(host, 'check_user'), self.assertRaisesRegex(apple.AppleError, 'unexpected'):
            host.start('probe')

    def test_cleanup_rejects_marker_or_payload_redirection_without_touching_sibling(self):
        self.mark_owned(self.host)
        sibling = self.work / 'unrelated'
        sibling.write_bytes(b'untouched')
        link = self.host.payload / 'link'
        link.symlink_to(sibling)
        with self.assertRaises(apple.AppleError):
            self.host.remove_payload(uuid.uuid4().hex)
        link.unlink()
        (self.storage / 'p4-owner').write_bytes(b'foreign')
        with self.assertRaises(apple.AppleError):
            self.host.remove_payload(uuid.uuid4().hex)
        self.assertEqual(sibling.read_bytes(), b'untouched')
        self.assertTrue((self.host.payload / 'state').is_file())
        self.assertFalse((self.storage / 'p4-clean').exists())

    def test_fresh_signed_measurements_required_for_direct_guarded_exec(self):
        host = self.host
        host.app = self.work / guarded.APP_NAME
        host.installed = {'engine_code_sha256': host.engine_pin}
        with patch.object(host, 'check_user'), patch.object(host, 'verify_signed_app',
                return_value=host.installed) as verify, patch.object(guarded.subprocess, 'Popen') as spawn:
            nonce, pid = host.start('update')
            self.assertEqual(spawn.call_args.args[0], [self.guard.SANDBOX_EXEC, '-p', self.guard.SANDBOX_PROFILE,
                             host.app / guarded.RUNNER, '--p4-live', host.run_id, nonce, 'update', self.run.app_id])
            self.assertEqual(pid, spawn.return_value.pid)
            self.assertEqual(set(spawn.call_args.kwargs['env']), {'PATH', 'LC_ALL'})
            verify.return_value = {'engine_code_sha256': 'b' * 64}
            with self.assertRaisesRegex(apple.AppleError, 'changed'):
                host.start('probe')
            self.assertEqual(verify.call_count, 2)
            spawn.assert_called_once()

    def test_observations_require_live_process_exact_nonce_rendering_provider_and_persistent_data(self):
        host = self.host
        self.mark_owned(host)
        nonce = uuid.uuid4().hex
        event = {'content': 'paid-first', 'running': 1, 'next': 1, 'result': None, 'selection': None,
                 'data_marker': host.first_nonce, 'nonce': nonce, 'rendered': True,
                 'provider': {'store': 'AppleDataProtectionKeychain', 'group': host.group,
                              'signing': ['device_local_keychain'], 'wrapping': ['device_local_keychain'],
                              'wrapped_entries': 1}}
        host.process = Mock(pid=100)
        host.process.poll.return_value = None
        host.read_launch_log = lambda: b'P4_LIVE ' + json.dumps(event).encode() + b'\n'
        details = host.report((nonce, 100), 'offline', ui=True)
        self.assertEqual(details['rendered_content'], 'paid-first')
        self.assertEqual(details['app_data_sha256'], apple.wire.H(host.first_nonce.encode()))
        for change in ({'rendered': False}, {'data_marker': uuid.uuid4().hex},
                       {'provider': {**event['provider'], 'group': 'foreign'}}):
            with patch.dict(event, change), self.assertRaises(apple.AppleError):
                host.report((nonce, 100), 'offline', ui=True)
        host.process.poll.return_value = 1
        with self.assertRaises(apple.AppleError):
            host.report((nonce, 100), 'offline', ui=True)
        with self.assertRaises(apple.AppleError):
            host.report((uuid.uuid4().hex, 100), 'offline', ui=True)

    def test_engine_pin_requires_thin_arm64_canaries_and_normalized_digest(self):
        from p4_apple_host_sign import NativeTools
        engine = self.work / 'inert-engine'
        header = bytes.fromhex('cffaedfe0c000001')
        strings = b'ShorebirdMacOSStorageMode\0isolated-user-v1\0'
        with patch.object(NativeTools, 'code_digest', return_value=self.host.engine_pin) as digest:
            for data in (b'wrongcpu' + strings, header + b'isolated-user-v1\0', header + strings[:-3]):
                engine.write_bytes(data)
                with self.assertRaises(apple.AppleError):
                    guarded.verify_engine_binary(engine, self.host.engine_pin, self.work)
            digest.assert_not_called()
            engine.write_bytes(header + strings)
            self.assertEqual(guarded.verify_engine_binary(engine, self.host.engine_pin, self.work),
                             self.host.engine_pin)
            with self.assertRaisesRegex(apple.AppleError, 'independently pinned'):
                guarded.verify_engine_binary(engine, 'b' * 64, self.work)
            digest.side_effect = subprocess.TimeoutExpired(['codesign', 'private-input'], 180)
            with self.assertRaisesRegex(apple.AppleError, 'engine command timed out') as failure:
                guarded.verify_engine_binary(engine, self.host.engine_pin, self.work)
            self.assertNotIn('private-input', str(failure.exception))


if __name__ == '__main__':
    unittest.main()
