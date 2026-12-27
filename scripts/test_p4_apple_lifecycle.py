"""Focused Apple harness checks without launching DaliMaster or changing Keychain."""

from datetime import datetime, timedelta
import hashlib
import http.client
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import p4_apple_lifecycle as apple
import p4_dalimaster_guest as guest
import p4_lifecycle as harness


class FixtureBleTests(unittest.TestCase):
    web_import = "import 'package:universal_ble/src/universal_ble_web/universal_ble_web.dart';\n"
    web_branch = '    if (kIsWeb) return UniversalBleWeb.instance;\n'
    header = "import 'dart:async';\nclass UniversalBle {\n  static UniversalBlePlatform _defaultPlatform() {\n"
    native = (
        '    if (defaultTargetPlatform == TargetPlatform.linux) {\n'
        '      return UniversalBleLinux.instance;\n'
        '    }\n'
        '    return UniversalBlePigeonChannel.instance;\n'
        '  }\n}\n'
    )
    source = web_import + header + web_branch + native

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.project = Path(directory.name)
        self.path = self.project / 'packages/universal_ble/lib/src/universal_ble.dart'
        self.path.parent.mkdir(parents=True)

    def test_preserves_native_selection(self):
        self.path.write_text(self.source)
        apple.exclude_fixture_web_ble(self.project)
        self.assertEqual(self.path.read_text(), self.header + self.native)

    def test_rejects_drift_before_writing(self):
        for anchor in (self.web_import, self.web_branch, 'UniversalBlePigeonChannel.instance'):
            for replacement in ('', anchor * 2):
                source = self.source.replace(anchor, replacement)
                with self.subTest(anchor=anchor, replacement=replacement):
                    self.path.write_text(source)
                    with self.assertRaises(apple.AppleError):
                        apple.exclude_fixture_web_ble(self.project)
                    self.assertEqual(self.path.read_text(), source)

    def test_rejects_redirected_source(self):
        original = self.project / 'original.dart'
        original.write_text(self.source)
        self.path.symlink_to(original)
        with self.assertRaises(apple.AppleError):
            apple.exclude_fixture_web_ble(self.project)
        self.assertEqual(original.read_text(), self.source)


class FixtureXcodeTests(unittest.TestCase):
    upload_id = '4935459555978542117E0892'
    title = 'FlutterFire: "flutterfire upload-crashlytics-symbols"'
    reference = f'\t\t\t\t{upload_id} /* {title} */,\n'
    definition = (
        f'\t\t{upload_id} /* {title} */ = {{\n'
        '\t\t\tisa = PBXShellScriptBuildPhase;\n'
        '\t\t\tname = "FlutterFire: \\"flutterfire upload-crashlytics-symbols\\"";\n'
        '\t\t\tshellPath = /bin/sh;\n'
        '\t\t\tshellScript = "\\nflutterfire upload-crashlytics-symbols --platform=macos --default-config=default\\n";\n'
        '\t\t};\n'
    )

    def project(self, reference='', definition='', test_reference=''):
        orphan = self.definition.replace(self.upload_id, '72FA2E372FB2D2C500E415BB')
        return (
            '// !$*UTF8*$!\n{\n\tobjects = {\n'
            '\t\t33CC10EC2044A3C60003C045 /* Runner */ = {\n'
            '\t\t\tisa = PBXNativeTarget;\n'
            '\t\t\tbuildPhases = (\n'
            '\t\t\t\t3399D490228B24CF009A79C7 /* ShellScript */,\n'
            f'{reference}'
            '\t\t\t);\n'
            '\t\t\tname = Runner;\n'
            '\t\t};\n'
            '\t\t331C80D4294CF70F00263BE5 /* RunnerTests */ = {\n'
            '\t\t\tisa = PBXNativeTarget;\n'
            '\t\t\tbuildPhases = (\n'
            '\t\t\t\t331C80D1294CF70F00263BE5 /* Sources */,\n'
            f'{test_reference}'
            '\t\t\t);\n'
            '\t\t\tname = RunnerTests;\n'
            '\t\t};\n'
            '\t\t331C80D1294CF70F00263BE5 /* Sources */ = {\n'
            '\t\t\tisa = PBXSourcesBuildPhase;\n'
            '\t\t};\n'
            '\t\t3399D490228B24CF009A79C7 /* ShellScript */ = {\n'
            '\t\t\tisa = PBXShellScriptBuildPhase;\n'
            '\t\t\tshellScript = "macos_assemble.sh embed";\n'
            '\t\t};\n'
            f'{definition}'
            f'{orphan}'
            '\t};\n}\n'
        )

    def test_removes_only_the_runner_upload_and_is_idempotent(self):
        source = self.project(self.reference, self.definition)
        normalized = apple.remove_fixture_crashlytics_upload(source)
        self.assertEqual(normalized, self.project())
        self.assertEqual(apple.remove_fixture_crashlytics_upload(normalized), normalized)

    def test_rejects_unexpected_or_ambiguous_upload(self):
        other_id = '72FA2E362FB2D2C500E415BB'
        for source, error in (
            (self.project(self.reference), 'Unexpected Runner build phase reference'),
            (self.project(self.reference, self.definition.replace('--platform=macos', '--platform=ios')),
             'Unexpected Runner Crashlytics upload phase'),
            (self.project(self.reference, self.definition, self.reference), 'additional references'),
            (self.project(self.reference + self.reference.replace(self.upload_id, other_id),
                          self.definition + self.definition.replace(self.upload_id, other_id)),
             'Expected one Runner Crashlytics upload phase'),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(apple.AppleError, error):
                apple.remove_fixture_crashlytics_upload(source)


class FixturePodfileTests(unittest.TestCase):
    require_line = "require File.expand_path(File.join('packages', 'flutter_tools', 'bin', 'podhelper'), flutter_root)\n"

    def test_binds_only_the_pinned_load_and_is_idempotent(self):
        prefix = '# The Podfile will require the Flutter helper.\n'
        tail = "target 'Runner' do\n  use_frameworks!\n  use_modular_headers!\nend\n"
        source = prefix + self.require_line + tail
        result = apple.bind_fixture_podhelper(source)
        template = apple.ROOT / 'flutter/packages/flutter_tools/templates/cocoapods/Podfile-macos'
        template_binding = template.read_text().split('selected_flutter_root = flutter_root\n', 1)[1]
        template_binding = 'selected_flutter_root = flutter_root\n' + template_binding.split('\n\n', 1)[0] + '\n'
        self.assertEqual(result, prefix + template_binding + tail)
        self.assertEqual(apple.bind_fixture_podhelper(result), result)

    def test_rejects_ambiguous_unexpected_or_partial_bindings(self):
        for source in (
            '',
            self.require_line * 2,
            self.require_line + "Kernel.require('pod' + 'helper')\n",
            self.require_line.replace('require File', 'load File'),
            self.require_line.replace('flutter_root)', 'selected_flutter_root)'),
        ):
            with self.subTest(source=source), self.assertRaisesRegex(apple.AppleError, 'CocoaPods helper load'):
                apple.bind_fixture_podhelper(source)

    @unittest.skipUnless(Path('/usr/bin/ruby').is_file(), 'requires system Ruby')
    def test_refuses_foreign_generated_root_before_ruby_loads_its_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            podfile = work / 'macos/Podfile'
            generated = podfile.parent / 'Flutter/ephemeral/Flutter-Generated.xcconfig'
            generated.parent.mkdir(parents=True)
            body = (
                'def flutter_root\n'
                "  settings = File.expand_path('Flutter/ephemeral/Flutter-Generated.xcconfig', __dir__)\n"
                '  File.foreach(settings) do |line|\n'
                '    matches = line.match(/FLUTTER_ROOT=(.*)/)\n'
                '    return matches[1].strip if matches\n'
                '  end\n'
                'end\n'
                + self.require_line
            )
            podfile.write_text(apple.bind_fixture_podhelper(body))
            marker = work / 'helper-ran'
            admitted, foreign = work / 'admitted', work / 'foreign'
            for root in (admitted, foreign):
                helper = root / 'packages/flutter_tools/bin/podhelper.rb'
                helper.parent.mkdir(parents=True)
                helper.write_text(f'File.write({json.dumps(str(marker))}, {json.dumps(root.name)})\n')

            def evaluate(root, env):
                generated.write_text(f'FLUTTER_ROOT={root}\n')
                return subprocess.run(['/usr/bin/ruby', '--disable-gems', str(podfile)], env=env,
                                      stdin=subprocess.DEVNULL, capture_output=True, text=True)

            managed = {'SHOREBIRD_MANAGED_FLUTTER_ROOT': str(admitted)}
            rejected = evaluate(foreign, managed)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn('The generated FLUTTER_ROOT must match the admitted Apple installation.', rejected.stderr)
            self.assertFalse(marker.exists())
            accepted = evaluate(admitted, managed)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(marker.read_text(), 'admitted')
            unmanaged = evaluate(foreign, {})
            self.assertEqual(unmanaged.returncode, 0, unmanaged.stderr)
            self.assertEqual(marker.read_text(), 'foreign')


class LaunchDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.run_state = SimpleNamespace(
            args=SimpleNamespace(build_diagnostics=True, observation_timeout=1), event=Mock(), stop=Mock(),
        )
        self.app = apple.DaliMaster(self.run_state)
        self.app.launch_log = Path(directory.name) / 'launch.log'
        self.app.process = Mock(pid=123)
        self.app.process.poll.return_value = None
        self.started = ('secret-nonce', 123)

    @staticmethod
    def wait_once(check, seconds, reason):
        result = check()
        if not result:
            raise harness.LifecycleError(reason)
        return result

    def test_early_exit_emits_only_fixed_categories_and_stop_removes_log(self):
        log = self.app.launch_log
        log.write_bytes(
            b'Failed to initialize Flutter engine: error 7\nFailed to run an initialized engine: error 8\n'
            b'Shorebird interpreter installation rejected: /private/sentinel\nCould not create root isolate.\n'
            b'Unhandled Exception: Bearer secret-token\nFailed to send message to Flutter engine on channel secret\n'
            b'P4_DALIMASTER {"nonce":"","failed":true}\n'
        )
        self.app.process.poll.return_value = 1
        with self.assertRaisesRegex(apple.AppleError, 'exited before'):
            self.app.read_observation(self.started, self.wait_once)
        self.run_state.event.assert_called_once_with('macos-launch-failure', categories=[
            'early-exit', 'engine-init', 'engine-run', 'interpreter-refusal', 'isolate-startup',
            'dart-exception', 'flutter-channel', 'p4-empty-nonce',
        ])
        self.app.stop_app()
        self.assertFalse(log.exists())

    def test_timeout_does_not_accept_or_disclose_unrelated_observations(self):
        self.app.launch_log.write_bytes(
            b'P4_DALIMASTER {"nonce":"sentinel","failed":true}\n'
            b'P4_DALIMASTER {"nonce":"","failed":false}\n'
        )
        with self.assertRaisesRegex(harness.LifecycleError, 'timed out'):
            self.app.read_observation(self.started, self.wait_once)
        self.run_state.event.assert_called_once_with('macos-launch-failure', categories=['timeout'])

    def test_dalimaster_refusal_leaves_shutdown_to_the_host(self):
        self.run_state.wait_for = self.wait_once
        self.app.launch_log.write_bytes(b'Shorebird installed policy refused (config_digest_mismatch).\n')
        self.assertEqual(self.app.refused_start(self.started)['code'], 'config_digest_mismatch')
        self.run_state.stop.assert_not_called()
        self.run_state.event.assert_called_once()

    def test_empty_nonce_does_not_prove_channel_failure_or_satisfy_observation(self):
        self.app.launch_log.write_bytes(b'P4_DALIMASTER {"nonce":"","failed":true}\n')
        with self.assertRaisesRegex(harness.LifecycleError, 'timed out'):
            self.app.read_observation(self.started, self.wait_once)
        self.run_state.event.assert_called_once_with('macos-launch-failure', categories=['timeout', 'p4-empty-nonce'])

    def test_disabled_diagnostics_and_matching_probe_failure_emit_nothing(self):
        self.app.launch_log.write_bytes(b'Unhandled Exception: sentinel\n')
        self.run_state.args.build_diagnostics = False
        with self.assertRaisesRegex(harness.LifecycleError, 'timed out'):
            self.app.read_observation(self.started, self.wait_once)
        self.run_state.args.build_diagnostics = True
        self.app.launch_log.write_bytes(b'P4_DALIMASTER {"nonce":"secret-nonce","failed":true}\n')
        with self.assertRaisesRegex(apple.AppleError, 'probe failed'):
            self.app.read_observation(self.started, self.wait_once)
        self.run_state.event.assert_not_called()


class AppleLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 4)
        self.group = '12345ABCDE.' + apple.BUNDLE_ID

    def test_managed_apple_inventory_detects_changes_and_ignores_only_state(self):
        with tempfile.TemporaryDirectory() as directory:
            identity = 'a' * 64
            root = Path(directory).resolve() / identity / apple.HOST
            authority = root / apple.install_toolchain.CACHE_AUTHORITY
            inventory = root / apple.install_toolchain.MANIFEST
            state = root / apple.STATE_LEAF
            state.mkdir(parents=True)
            files = {
                apple.install_toolchain.CACHE_AUTHORITY: apple.catalog.canonical_json({
                    'schema_version': 1, 'layout': apple.IMMUTABLE_LAYOUT, 'build_uid': 501,
                }),
                'bin/shorebird': b'publisher',
                'flutter/bin/flutter': b'flutter',
            }
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
                if name != apple.install_toolchain.CACHE_AUTHORITY:
                    path.chmod(0o755)
            inventory.write_bytes(apple.install_toolchain._manifest(
                root, set(files), mutable=apple.install_toolchain.APPLE_MUTABLE,
            ))
            volumes = Mock()
            volumes.read_file.side_effect = lambda path, limit=-1: (path.read_bytes() if limit == -1 else
                                                                   path.read_bytes()[:limit])
            with patch.object(apple.os, 'getuid', return_value=501), \
                 patch.object(apple.os, 'geteuid', return_value=501) as effective_uid, \
                 patch.object(apple.BootVolumes, 'live', return_value=volumes), \
                 patch.object(apple.ManagedAppleCache, 'verify_ancestors'), \
                 patch.object(apple.install_toolchain, '_assert_apple_permissions') as permissions:
                cache = apple.ManagedAppleCache.open(root, 'sha256:' + identity)
                permissions.assert_called_with(root, 0, 501, volumes=volumes)
                self.assertEqual(cache.evidence()['protected_inventory_sha256'], apple.sha256(inventory))
                (state / 'ordinary-lock').touch()
                cache.verify()
                (root / 'bin/shorebird').write_bytes(b'changed')
                with self.assertRaisesRegex(apple.AppleError, 'inventory changed'):
                    cache.verify()
                (root / 'bin/shorebird').write_bytes(files['bin/shorebird'])
                with patch.object(volumes, 'read_file', side_effect=apple.AppleVolumeError('wrong opened mount')):
                    with self.assertRaisesRegex(apple.AppleError, 'wrong opened mount'):
                        cache.verify()
                authority.write_bytes(authority.read_bytes().replace(b'501', b'502'))
                with self.assertRaisesRegex(apple.AppleError, 'inventory changed'):
                    cache.verify()
                effective_uid.return_value = 0
                with self.assertRaisesRegex(apple.AppleInputError, 'nonroot'):
                    cache.verify()

    def test_managed_command_rechecks_protected_inventory_on_command_failure(self):
        test_run = harness.Lifecycle.__new__(harness.Lifecycle)
        test_run.apple_cache = Mock()
        test_run.command = Mock(side_effect=harness.LifecycleError('stock command failed'))
        test_run.event = Mock()
        test_run.apple_cache.evidence.return_value = {'build_uid': 501}
        with self.assertRaisesRegex(harness.LifecycleError, 'stock command failed'):
            test_run.apple_managed_command('build', ['flutter', 'build', 'macos'])
        self.assertEqual(test_run.apple_cache.verify.call_count, 2)
        test_run.event.assert_called_once_with(
            'protected-apple-inventory-verified', step='build', build_uid=501,
        )

    def test_apple_dependencies_call_only_stock_offline_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            test_run = harness.Lifecycle.__new__(harness.Lifecycle)
            test_run.install = Path(directory).resolve()
            test_run.flutter = test_run.install / 'flutter/bin/flutter'
            test_run.selected = {'toolchain_id': 'sha256:' + 'a' * 64, 'catalog_sha256': 'b' * 64}
            test_run.receipt = {}
            members = ('patch', 'macos-full-engine', 'macos-full-gen-snapshot')
            test_run.apple_cache = SimpleNamespace(names=frozenset(members))
            for member in members:
                (test_run.install / member).write_text(member)

            def resolved(_step, argv, **_):
                self.assertIn('--offline', argv)
                if 'precache' in argv:
                    self.assertIn('--macos', argv)
                    return b''
                tool = argv[argv.index('--tool') + 1]
                path = test_run.install / tool
                return apple.wire.canonical_json({
                    **test_run.selected, 'host': apple.HOST, 'path': str(path), 'size': path.stat().st_size,
                    'sha256': apple.sha256(path),
                })

            test_run.apple_managed_command = Mock(side_effect=resolved)
            with patch.object(harness, 'staged_artifact_origin') as mirror:
                test_run.prepare_apple_build_dependencies()
                mirror.assert_not_called()
            self.assertEqual(test_run.apple_managed_command.call_count, 4)
            self.assertEqual(test_run.receipt['build_dependencies']['resolution'], 'offline verify-only')
            self.assertEqual(set(test_run.receipt['build_dependencies']['tools']), set(members))

    def test_profile_requires_exact_identity_concrete_group_and_current_all_device_scope(self):
        certificate = b'public test certificate'
        signer = hashlib.sha1(certificate).hexdigest().upper()
        profile_id = 'a1b2c3d4-0123-4567-89ab-0123456789cd'
        profile = {
            'Platform': ['OSX'], 'TeamIdentifier': [apple.TEAM], 'ProvisionsAllDevices': True,
            'UUID': profile_id.upper(), 'CreationDate': self.now - timedelta(days=1),
            'ExpirationDate': self.now + timedelta(days=1), 'DeveloperCertificates': [certificate],
            'Entitlements': {'com.apple.application-identifier': self.group},
        }
        for spelling in (profile_id, profile_id.upper(), profile_id.capitalize()):
            with self.subTest(spelling=spelling):
                self.assertEqual(apple.profile_claims({**profile, 'UUID': spelling}, signer, self.now),
                                 (self.group, spelling, apple.wire.H(certificate)))
        for invalid_id in (
            '{' + profile_id + '}', profile_id.replace('-', ''), ' ' + profile_id, profile_id + '\n',
            'g' + profile_id[1:], profile_id.encode(), 1234, None,
        ):
            with self.subTest(invalid_id=invalid_id), self.assertRaisesRegex(apple.AppleError, 'Invalid.*UUID'):
                apple.profile_claims({**profile, 'UUID': invalid_id}, signer, self.now)
        for mutation in (
            {'Platform': ['iOS']}, {'ProvisionsAllDevices': False},
            {'DeveloperCertificates': [b'different']}, {'ExpirationDate': self.now},
            {'Entitlements': {'com.apple.application-identifier': self.group + '*'}},
            {'Entitlements': {**profile['Entitlements'], 'com.apple.security.get-task-allow': True}},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(apple.AppleError):
                apple.profile_claims({**profile, **mutation}, signer, self.now)

    def test_signing_and_wrapping_metadata_is_bound_to_signed_group(self):
        info = {
            'store': 'AppleDataProtectionKeychain', 'group': self.group,
            'signing': ['secure_enclave_reported'], 'wrapping': ['device_local_keychain'], 'wrapped_entries': 1,
        }
        self.assertEqual(apple.validate_provider(info, self.group), info)
        for bad in ({'group': self.group + '.else'}, {'wrapped_entries': 0}, {'signing': ['unknown']}):
            with self.subTest(bad=bad), self.assertRaises(apple.AppleError):
                apple.validate_provider({**info, **bad}, self.group)

    def test_publisher_key_release_requires_token_and_every_authorized_tuple_field(self):
        keys = apple.ArtifactKeys()
        raw_key = b'K' * 32
        scope = {'app_id': 'fixture', 'release_version': '1.0.0+1'}
        statement = SimpleNamespace(digest='1' * 64, payload={
            'release': scope, 'target_id': '2' * 64, 'platform': apple.PLATFORM,
            'runtime_profile': apple.RUNTIME, 'encryption': 'artifact-aes-256-gcm',
            'artifact_key_id': 'id-a', 'artifact': {'sha256': '3' * 64}, 'offline_expires_at': None,
        })
        grant = {
            'statement_sha256': statement.digest, 'target_id': '2' * 64, 'installation_key_id': 'install',
            'descriptor': {'target': {'artifact_hash': '3' * 64, 'artifact_key_id': 'id-a'},
                           'entitlement_revision': 'current', 'offline_valid_until': '200'},
        }
        binding = {'installation_key_id': 'install', 'binding_revision': '1'}
        query = {**scope, 'client_id_hash': 'bound'}
        keys.remember(statement, 'id-a', raw_key)
        keys.authorize(query, grant, binding, statement, 300)
        body = {
            **query, **binding, 'target_id': '2' * 64, 'entitlement_revision': 'current',
            'statement_sha256': '1' * 64, 'artifact_sha256': '3' * 64, 'requested_key_id': 'id-a',
        }
        bearer = 'Bearer ' + keys.token
        with patch.object(apple.time, 'time', return_value=100):
            self.assertEqual(keys.resolve(bearer, body), (200, raw_key))
            self.assertEqual(keys.resolve('Bearer invalid', body), (403, b''))
            self.assertEqual(keys.resolve(bearer, {**body, 'unused': 'bad'}), (403, b''))
            for field in body:
                self.assertEqual(keys.resolve(bearer, {**body, field: 'wrong'}), (403, b''))
        with patch.object(apple.time, 'time', return_value=200):
            self.assertEqual(keys.resolve(bearer, body), (403, b''))
        keys.clear_authorization()
        self.assertEqual(keys.resolve(bearer, body), (403, b''))
        self.assertNotIn(keys.token, repr(keys))
        self.assertNotIn(raw_key.decode(), repr(keys))

    def test_unowned_local_container_does_not_trigger_launch_or_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            run = SimpleNamespace(app_id='test', stop=Mock(), event=Mock())
            app = apple.DaliMaster(run)
            app.container = Path(directory) / 'unowned'
            app.container.mkdir()
            app.uid = app.container.stat().st_uid
            app.group = self.group
            (app.container / 'user-data').touch()
            app.app = Path(directory) / apple.APP_NAME
            with self.assertRaisesRegex(apple.AppleError, 'ownership'):
                app.cleanup()
            self.assertTrue((app.container / 'user-data').exists())
            run.stop.assert_not_called()

    def test_publisher_https_listener_uses_a_separate_ca_and_refuses_missing_credential(self):
        with tempfile.TemporaryDirectory() as directory:
            tls = harness.fixture_tls(Path(directory))
            keys = apple.ArtifactKeys()
            listener = apple.KeyListener(keys, harness.tls_server(
                tls['provider-ip-leaf.pem'], tls['provider-ip-leaf-key.pem'],
            ))
            try:
                wrong = http.client.HTTPSConnection(
                    '127.0.0.1', listener.server_port, timeout=5,
                    context=harness.tls_client(tls['update-ca.pem']),
                )
                try:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        wrong.request('POST', apple.PROVIDER_PATH)
                finally:
                    wrong.close()
                right = http.client.HTTPSConnection(
                    '127.0.0.1', listener.server_port, timeout=5,
                    context=harness.tls_client(tls['provider-ca.pem']),
                )
                try:
                    right.request('POST', apple.PROVIDER_PATH, b'{}', {'Content-Type': 'application/json'})
                    response = right.getresponse()
                    self.assertEqual((response.status, response.read()), (403, b''))
                    right.request('GET', apple.PROVIDER_PATH)
                    response = right.getresponse()
                    self.assertEqual(response.status, 501)
                    response.read()
                finally:
                    right.close()
                self.assertEqual(keys.matching, [(403, '')])
                self.assertEqual(keys.activity_since((0, 0, 0)), (2, [(403, '')], []))
            finally:
                listener.stop()

    def test_unverified_guest_bind_cannot_negotiate_tls_and_closes_the_recorder(self):
        with tempfile.TemporaryDirectory() as directory:
            test_run = harness.Lifecycle.__new__(harness.Lifecycle)
            test_run.tls = harness.fixture_tls(Path(directory))
            test_run.client_tls = harness.tls_client(test_run.tls['update-ca.pem'])
            test_run.go_port = 1
            test_run.apple = object()
            opened = []

            def reject_bind(port):
                opened.append(port)
                with socket.create_connection(('127.0.0.1', port), timeout=0.2) as raw:
                    with self.assertRaises(TimeoutError):
                        test_run.client_tls.wrap_socket(raw, server_hostname='127.0.0.1')
                raise apple.AppleError('Guest had a non-loopback listener')

            test_run.host = SimpleNamespace(connect_runtime=reject_bind)
            with self.assertRaisesRegex(apple.AppleError, 'non-loopback'):
                test_run.start_proxy()
            self.assertFalse(test_run.proxy_thread.is_alive())
            with socket.socket() as raw:
                raw.settimeout(0.5)
                self.assertNotEqual(raw.connect_ex(('127.0.0.1', opened[0])), 0)

    def test_provider_barrier_holds_an_authorized_https_key_response(self):
        with tempfile.TemporaryDirectory() as directory:
            tls = harness.fixture_tls(Path(directory))
            keys = apple.ArtifactKeys()
            statement, secret = '1' * 64, b'K' * 32
            body = {field: statement for field in apple.PROVIDER_FIELDS}
            keys.published[statement] = {}, secret
            keys.authorized = body
            keys.deadline = int(apple.time.time()) + 60
            listener = apple.KeyListener(keys, harness.tls_server(
                tls['provider-ip-leaf.pem'], tls['provider-ip-leaf-key.pem'],
            ))
            responses = []

            def request_key():
                client = http.client.HTTPSConnection(
                    '127.0.0.1', listener.server_port, timeout=5,
                    context=harness.tls_client(tls['provider-ca.pem']),
                )
                try:
                    client.request('POST', apple.PROVIDER_PATH, apple.wire.canonical_json(body), {
                        'Content-Type': 'application/json', 'Authorization': 'Bearer ' + keys.token,
                    })
                    reply = client.getresponse()
                    responses.append((reply.status, reply.read()))
                finally:
                    client.close()

            requester = threading.Thread(target=request_key, daemon=True)
            try:
                with keys.hold_resolution(statement) as barrier:
                    requester.start()
                    self.assertTrue(barrier.entered.wait(5))
                    self.assertEqual(keys.activity_since((0, 0, 0)), (1, [(200, statement)], []))
                    self.assertFalse(responses)
                    keys.clear_authorization()
                requester.join(timeout=5)
                self.assertEqual(responses, [(200, secret)])
                harness.wait_for(
                    lambda: keys.activity_since((0, 0, 0)) == (1, [(200, statement)], [statement]),
                    5, 'HTTPS publisher did not record a completed key write',
                )
            finally:
                listener.stop()

    def test_ssh_preflight_keeps_publisher_on_host_and_authenticates_the_guest(self):
        with tempfile.TemporaryDirectory() as directory:
            known = Path(directory) / 'known_hosts'
            known.write_text('public fixture\n')
            args = SimpleNamespace(apple_vm_ssh='fixture@mac.test', apple_vm_known_hosts=known,
                                   apple_vm_ssh_port=45679,
                                   apple_vm_ssh_key=None)
            command = Mock(return_value=b'501\t26.7.2\tVirtualMac2,1\n')
            adapter = guest.ParallelsDaliMaster(
                SimpleNamespace(args=args, command=command, work=Path(directory).resolve()),
            )
            outcome = adapter.preflight_runtime()
            self.assertEqual(outcome['hardware_model'], 'VirtualMac2,1')
            self.assertIn('StrictHostKeyChecking=yes', command.call_args.args[1])
            self.assertIn('BatchMode=yes', command.call_args.args[1])
            self.assertIn('Port=45679', command.call_args.args[1])
            scoped_pin = Path(directory).resolve() / 'guest-known-hosts'
            self.assertIn('UserKnownHostsFile=' + str(scoped_pin), command.call_args.args[1])
            self.assertEqual(scoped_pin.read_bytes(), known.read_bytes())
            original_sha = outcome['ssh_known_hosts_sha256']
            known.write_text('changed outside the fixture\n')
            self.assertEqual(apple.sha256(scoped_pin), original_sha)
            self.assertIsNone(adapter.guest_state)
            args.apple_vm_ssh = '-oProxyCommand=unsafe'
            with self.assertRaises(apple.AppleInputError):
                adapter.preflight_runtime()

    def test_guest_container_cleanup_preserves_unknown_data(self):
        adapter = guest.ParallelsDaliMaster(SimpleNamespace())
        adapter.guest_state = '/private/tmp/p4-dalimaster-guest.ABC12345'
        adapter.slots['original'] = {}
        adapter.remote = Mock(return_value=b'present\n')
        adapter.owner = Mock(return_value=None)
        with self.assertRaisesRegex(apple.AppleError, 'ownership'):
            adapter.cleanup()
        adapter.cleanup()
        self.assertEqual([call.args[0] for call in adapter.remote.call_args_list],
                         ['has-container', 'remove-scratch'])

    def test_cleanup_requires_the_previously_observed_installation_marker(self):
        app = apple.DaliMaster(SimpleNamespace())
        self.assertTrue(app.confirm_cleanup({'cleanup': True, 'marker_present': False}))
        app.saw_installation_key = True
        self.assertFalse(app.confirm_cleanup({'cleanup': True, 'marker_present': False}))
        self.assertTrue(app.confirm_cleanup({'cleanup': True, 'marker_present': True}))

    def test_guest_launch_checks_the_authenticated_publisher_payload_digests(self):
        run = SimpleNamespace(app_id='test-app', event=Mock(),
                              wait_for=lambda check, *_: check())
        adapter = guest.ParallelsDaliMaster(run)
        adapter.group = self.group
        adapter.slot = 'original'
        adapter.remote = Mock()
        adapter.guest_pid = Mock(return_value=901)
        adapter.slots['original'] = {
            'executable_sha256': '1' * 64,
            'libusb_sha256': '2' * 64,
            'packaged_yaml_sha256': '3' * 64,
        }
        nonce, pid = adapter.start('probe')
        self.assertEqual(pid, 901)
        adapter.remote.assert_called_once_with(
            'start', 'original', nonce, self.group, 'test-app', 'probe', apple.DEVELOPER_ID,
            '1' * 64, '2' * 64, '3' * 64,
        )

    def test_apple_publish_preserves_free_baseline_and_uses_distinct_artifact_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            run = harness.Lifecycle.__new__(harness.Lifecycle)
            run.project = run.work = Path(directory)
            run.app_id, run.origin, run.platform = 'test', 'https://127.0.0.1:1234', 'macos'
            run.tls = {'update-ca.der': run.work / 'ca.der'}
            run.tls['update-ca.der'].write_bytes(b'ca')
            run.apple = apple.DaliMaster(run)
            source = run.project / 'shorebird.yaml'

            def settings():
                return {key: json.loads(value) for key, value in
                        (line.split(': ', 1) for line in source.read_text().splitlines())}

            run.write_yaml()
            original = settings()
            self.assertEqual(original['aot_patch_runtime_mode'], 'dart-bytecode-interpreter')
            self.assertIs(original['aot_patch_full_replacement'], True)
            self.assertEqual(original['aot_patch_base_flavor_id'], 'free')
            self.assertEqual(original['aot_patch_base_license_type'], 'free')
            self.assertNotIn('aot_patch_license_type', original)
            self.assertNotIn('aot_patch_key_hex', original)
            ids = []

            def capture(step, *args, extra_env):
                self.assertEqual(settings(), {**original, 'aot_patch_license_type': 'paid'})
                self.assertEqual(args[args.index('--variant') + 1], variant)
                ids.append(extra_env['SHOREBIRD_AOT_PATCH_KEY_ID'])
                self.assertRegex(extra_env['SHOREBIRD_AOT_PATCH_KEY_HEX'], r'^[0-9a-f]{64}$')
                raise harness.LifecycleError('captured publication')

            run.cli_run = capture
            for variant in ('paid-first', 'paid-second'):
                with self.assertRaisesRegex(harness.LifecycleError, 'captured publication'):
                    run.publish(variant, variant)
                self.assertEqual(settings(), original)
            self.assertEqual(ids[0], original['aot_patch_key_id'])
            self.assertTrue(all(ids))
            self.assertNotEqual(*ids)


if __name__ == '__main__':
    unittest.main()
