#!/usr/bin/env python3
"""Focused harness checks. No service, toolchain or emulator is started."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import ipaddress
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import ssl
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch as mock_patch
import venv
import zipfile

import p4_lifecycle as live
import p4_local_scope
import selection_v3 as wire


@contextmanager
def fixture_ancestor_modes(directory, *, protected):
    """Use real writable ancestors for rejection, or model one on protected hosts."""
    writable = []
    for parent in directory.parents:
        mode = parent.lstat().st_mode
        if mode & 0o022 and not mode & stat.S_ISVTX:
            writable.append(parent)
    if protected and not writable:
        yield None
        return
    if writable and not protected:
        yield writable[0]
        return

    real_lstat = Path.lstat

    def lstat(path):
        info = real_lstat(path)
        row = list(info)
        if protected and path in writable:
            row[stat.ST_MODE] &= ~0o022
        elif not protected and path == directory.parent:
            row[stat.ST_MODE] = (info.st_mode | 0o020) & ~stat.S_ISVTX
        else:
            return info
        return os.stat_result(row)

    with mock_patch.object(Path, 'lstat', lstat):
        yield directory.parent if not protected else None


class LifecycleTests(unittest.TestCase):
    def test_clean_base_diagnoses_admission_update_and_provisioning_separately(self):
        provider = {'signing': [], 'wrapping': [], 'wrapped_entries': 0}
        event = {'result': 0, 'integrity': {'outcome': 'passed'}, 'provider': provider}
        traffic = live.DeviceTraffic(attempts=['check'], operations=[('check', 200)])
        live.check_clean_base(event, traffic)
        for change, reason in (({'integrity': {'outcome': 'unknown'}}, 'admission'),
                               ({'result': -1}, 'SHOREBIRD_NO_UPDATE'), ({'result': False}, 'SHOREBIRD_NO_UPDATE'),
                               ({'provider': {**provider, 'signing': ['key']}}, 'created installation keys'),
                               ({'provider': {**provider, 'wrapping': ['key']}}, 'created installation keys')):
            with self.subTest(change=change), self.assertRaisesRegex(live.LifecycleError, reason):
                live.check_clean_base({**event, **change}, traffic)
        for operation in ('challenge', 'redeem'):
            with self.subTest(operation=operation), self.assertRaisesRegex(live.LifecycleError, 'provisioning'):
                live.check_clean_base(event, live.DeviceTraffic(attempts=[operation]))

    def test_issuer_imports_installed_packages_outside_working_directory(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root)
            (work / 'yaml.py').write_text('raise RuntimeError("shadowed PyYAML")')
            args = live.parser().parse_args(['--runtime', 'native-aot', '--database', 'sqlite'])
            run = live.Lifecycle(args, work)
            run.preflight_issuer_python()
            event = json.loads(run.log.read_text().splitlines()[0])
            self.assertNotIn('-P', event['argv'])

    def test_issuer_and_signer_keep_symlinked_venv(self):
        with tempfile.TemporaryDirectory() as root:
            env = Path(root).resolve() / 'issuer venv'
            venv.EnvBuilder(symlinks=True).create(env)
            python = env / 'bin/python'
            self.assertTrue(python.is_symlink())
            key = env / 'dummy-key'
            key.touch(mode=0o600)
            probe = (
                'import json, sys, p4_lifecycle as live; '
                'print(json.dumps([str(live.PYTHON), live.signer("root", live.Path(sys.argv[1]))[0]]))'
            )
            output = subprocess.check_output([python, '-B', '-c', probe, key],
                                             cwd=live.ROOT / 'scripts', stderr=subprocess.DEVNULL)
            self.assertEqual(json.loads(output), [str(python), str(python)])

            args = live.parser().parse_args(['--runtime', 'native-aot', '--database', 'sqlite'])
            run = live.Lifecycle(args, Path(root))
            with mock_patch.object(live, 'PYTHON', python):
                with self.assertRaisesRegex(live.InputRequired, 'PyYAML and cryptography'):
                    run.preflight()
            self.assertNotIn('Traceback', run.log.read_text())

    def test_release_status_requires_canonical_platform_and_consistent_legacy_status(self):
        run = live.Lifecycle.__new__(live.Lifecycle)
        run.api = Mock()
        run.app_route = '/app'
        run.receipt = {'release_id': 4}
        for platform in ('android', 'macos'):
            run.platform = platform
            for status, other in (('draft', 'active'), ('active', 'draft')):
                release = {'id': 4, 'selection_protocol': 3, 'version': live.VERSION,
                           'platforms': {platform: {'status': status}},
                           'platform_statuses': {} if status == 'draft' else {platform: status}}
                run.api.send.return_value = {'releases': [release]}
                with self.subTest(platform=platform, status=status):
                    self.assertEqual(run.checked_release(status), release)
                for change in ({'platforms': {}}, {'platforms': {platform: {}}},
                               {'platforms': {platform: {'status': other}}},
                               {'platform_statuses': {platform: other}}, {'id': 5}):
                    with self.subTest(platform=platform, status=status, change=change):
                        run.api.send.return_value = {'releases': [{**release, **change}]}
                        with self.assertRaises(live.LifecycleError):
                            run.checked_release(status)

    def test_android_pubspec_bundles_shorebird_configuration(self):
        self.assertIn('\nflutter:\n  assets:\n    - shorebird.yaml\n', live.ANDROID_PUBSPEC)
        self.assertEqual(live.ANDROID_PUBSPEC.count('shorebird.yaml'), 1)

    def test_android_children_use_private_home_and_temp_before_sdk_startup(self):
        with tempfile.TemporaryDirectory(prefix="p4 user's work ") as root:
            work = live.fresh_dir(Path(root))
            args = live.parser().parse_args(['--runtime', 'native-aot', '--database', 'sqlite'])
            with mock_patch.dict(os.environ, HOME='/unused', JAVA_TOOL_OPTIONS='-Duser.home=/unused',
                                 GRADLE_USER_HOME='/unused', _JAVA_OPTIONS='-Djava.io.tmpdir=/unused'):
                run = live.Lifecycle(args, work)
            probe = ('import json, os, pathlib, tempfile; '
                     'print(json.dumps([str(pathlib.Path.home()), tempfile.gettempdir(), dict(os.environ)]))')
            home, tmp, env = json.loads(run.command('probe', [live.PYTHON, '-I', '-B', '-c', probe], capture=True))
            self.assertEqual(home, str(work / 'home'))
            self.assertEqual(tmp, str(work / 'tmp'))
            for key in ('TMPDIR', 'TMP', 'TEMP'):
                self.assertEqual(env[key], tmp)
            self.assertEqual(env['ANDROID_USER_HOME'], str(work / 'home/.android'))
            self.assertEqual(env['GRADLE_USER_HOME'], str(work / 'gradle-home'))
            for key in ('HOME', 'ANDROID_USER_HOME', 'GRADLE_USER_HOME', 'TMPDIR'):
                self.assertEqual(Path(env[key]).stat().st_mode & 0o777, 0o700)
            self.assertEqual(env['PATH'], os.environ['PATH'])
            self.assertNotIn('_JAVA_OPTIONS', env)
            self.assertEqual(shlex.split(env['JAVA_TOOL_OPTIONS']),
                             [f'-Duser.home={home}', f'-Djava.io.tmpdir={tmp}', '-XX:-UsePerfData'])
            run.cleanup()
            self.assertFalse(Path(env['ANDROID_USER_HOME']).exists())

    def test_interpreter_defers_home_to_apple_login_preflight(self):
        with tempfile.TemporaryDirectory() as root:
            args = live.parser().parse_args(['--runtime', 'interpreter', '--database', 'sqlite'])
            run = live.Lifecycle(args, Path(root))
            for key in ('HOME', 'ANDROID_USER_HOME', 'JAVA_TOOL_OPTIONS'):
                self.assertNotIn(key, run.env)
            self.assertFalse((Path(root) / 'home').exists())

    def test_loopback_tls_uses_fresh_server_leaves_and_isolated_roots(self):
        from cryptography import x509

        def handshake(server_context, ca, hostname):
            to_client, to_server = ssl.MemoryBIO(), ssl.MemoryBIO()
            client = live.tls_client(ca).wrap_bio(to_client, to_server, server_hostname=hostname)
            server = server_context.wrap_bio(to_server, to_client, server_side=True)
            for _ in range(10):
                for peer in (client, server):
                    try:
                        peer.do_handshake()
                    except ssl.SSLWantReadError:
                        pass
                if client.version() and server.version():
                    return
            self.fail('TLS handshake did not finish')

        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            paths = live.fixture_tls(Path(first))
            fresh = live.fixture_tls(Path(second))
            now = datetime.now(timezone.utc)
            for leaf, root, wrong in (('ip-leaf', 'update-ca', 'provider-ca'),
                                      ('provider-ip-leaf', 'provider-ca', 'update-ca')):
                with self.subTest(leaf=leaf):
                    pem = paths[leaf + '.pem']
                    self.assertNotEqual(live.digest(pem), live.digest(fresh[leaf + '.pem']))
                    self.assertEqual(live.digest(paths[root + '.der']), live.digest(fresh[root + '.der']))
                    cert = x509.load_pem_x509_certificate(pem.read_bytes())
                    self.assertLess(cert.not_valid_before_utc, now)
                    self.assertGreater(cert.not_valid_after_utc, now)
                    self.assertEqual(cert.not_valid_after_utc - cert.not_valid_before_utc, timedelta(days=1))
                    extension = cert.extensions.get_extension_for_class
                    self.assertFalse(extension(x509.BasicConstraints).value.ca)
                    self.assertEqual(list(extension(x509.ExtendedKeyUsage).value),
                                     [x509.ExtendedKeyUsageOID.SERVER_AUTH])
                    self.assertEqual(list(extension(x509.SubjectAlternativeName).value),
                                     [x509.IPAddress(ipaddress.IPv4Address('127.0.0.1'))])
                    server = live.tls_server(pem, paths[leaf + '-key.pem'])
                    handshake(server, paths[root + '.pem'], '127.0.0.1')
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        handshake(server, paths[wrong + '.pem'], '127.0.0.1')
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        handshake(server, paths[root + '.pem'], '127.0.0.2')

    def test_tls_inputs_are_private(self):
        with tempfile.TemporaryDirectory() as root:
            paths = live.fixture_tls(Path(root))
            self.assertNotEqual(live.digest(paths['update-ca.der']), live.digest(paths['provider-ca.der']))
            for path in paths.values():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_fresh_work_refuses_previous_state_or_replaced_directory(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            work = path / 'empty'
            self.assertEqual(live.fresh_dir(work), work.resolve())
            link = path / 'link'
            link.symlink_to(work, target_is_directory=True)
            with self.assertRaises(live.LifecycleError):
                live.fresh_dir(link)
            (work / 'retained').touch()
            with self.assertRaises(live.LifecycleError):
                live.fresh_dir(work)

    def test_tampered_apk_preserves_service_origin_and_removes_old_signatures(self):
        with tempfile.TemporaryDirectory() as root:
            original = Path(root) / 'fixture.apk'
            output = Path(root) / 'tampered.apk'
            yaml = 'assets/flutter_assets/shorebird.yaml'
            signed = b'base_url: https://127.0.0.1:12345\nauto_update: false\nshorebird_build_manifest: token\n'
            with zipfile.ZipFile(original, 'w') as archive:
                archive.writestr(yaml, signed)
                archive.writestr('META-INF/SIGNER.RSA', b'old signature')
                archive.writestr('lib/arm64-v8a/libapp.so', b'stays identical')
            live.mutate_apk_configuration(original, output)
            with zipfile.ZipFile(output) as archive:
                self.assertEqual(archive.read(yaml), signed.replace(b'false', b'true'))
                self.assertEqual(archive.read('lib/arm64-v8a/libapp.so'), b'stays identical')
                self.assertNotIn('META-INF/SIGNER.RSA', archive.namelist())

    def test_wrong_signer_replaces_only_the_online_envelope(self):
        fixture = live.ROOT / 'testdata/selection-v3'
        response = None
        for path in (fixture / 'certificates').glob('*.json'):
            doc = json.loads(path.read_bytes())
            try:
                wire.open_signed('online-selection', doc)
            except (wire.WireError, TypeError):
                continue
            response = {'version': 3, 'selection': doc, 'delegation': {}, 'statement': None}
            break
        self.assertIsNotNone(response)
        peer = live.wrong_signer(response)
        original = wire.open_signed('online-selection', response['selection'])
        changed = wire.open_signed('online-selection', peer['selection'])
        self.assertNotEqual(original.payload['signer_key_id'], changed.payload['signer_key_id'])
        self.assertEqual({**changed.payload, 'signer_key_id': original.payload['signer_key_id']},
                         original.payload)
        self.assertEqual(peer['delegation'], response['delegation'])
        self.assertEqual(peer['statement'], response['statement'])

    def test_receipt_command_redacts_secret_references(self):
        command = ['sign', '--signer', 'private', '--output', '/tmp/redacted.json']
        self.assertEqual(live.display_argv(command),
                         ['sign', '--signer', '<private fixture reference>', '--output', '/tmp/redacted.json'])

    @staticmethod
    def diagnostic_run(root, *flags):
        args = live.parser().parse_args(['--database', 'sqlite', '--runtime', 'native-aot',
                                         '--build-timeout', '10', *flags])
        run = live.Lifecycle(args, Path(root))
        run.project.mkdir()
        run.cli = live.PYTHON
        run.cli_env = {**run.env, 'SHOREBIRD_TOKEN': 'sb_api_sentinel', 'PYTHONDONTWRITEBYTECODE': '1'}
        return run

    def test_android_update_failure_records_only_static_categories(self):
        with tempfile.TemporaryDirectory() as root:
            run = self.diagnostic_run(root, '--build-diagnostics')
            run.proxy = SimpleNamespace(current=live.DeviceTraffic(
                attempts=['authority'], operations=[('authority', 200)]))
            host = object.__new__(live.Android)
            host.run, host.data_marker = run, None
            event = {'nonce': 'private-nonce', 'content': 'base', 'running': 0, 'next': 0,
                     'result': -1, 'provider': None, 'selection': None, 'data_marker': 'a' * 32}
            host.command = Mock(return_value=(
                b'Authorization: Bearer private-token\nhttps://private.invalid/private-path\n'
                b'Updater initialization refused (private-code)\n'
                b'I flutter : P4_UPDATE update-scope\n'
                b'I flutter : P4_UPDATE private-token\n'
                b'P4_LIVE ' + json.dumps(event).encode()))
            report = run.work / 'android-diagnostics.json'
            with self.assertRaisesRegex(live.LifecycleError, 'missing check'), run.stage('installed'):
                observed = host.report(('private-nonce', '12345'), 'installed')
                self.assertEqual(observed['result'], -1)
                self.assertFalse(report.exists())
                raise live.LifecycleError('missing check')
            host.command.assert_called_once_with('read-app-observation', 'logcat', '-d', '--pid', '12345',
                                                 capture=True, check=False)
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(report.read_bytes()), {
                'categories': ['authority-ok-no-check', 'update-failed', 'update-scope', 'updater-initialization-refused']})
            for text in (run.log.read_text(), json.dumps(run.receipt)):
                for value in ('private-token', 'private.invalid', 'private-code', 'authority-ok-no-check'):
                    self.assertNotIn(value, text)

    def test_android_update_diagnostics_reject_untrusted_labels(self):
        self.assertTrue({'update-challenge', 'update-key-unavailable', 'update-binding'}
                        <= live.ANDROID_UPDATE_FAILURES)
        self.assertEqual(live.android_findings(
            b'P4_UPDATE update-trust-unverified https://private.invalid/path\n'
            b'P4_UPDATE update-challenge private\nP4_UPDATE update-binding: private\n'
            b'P4_UPDATE update-key-unavailable-extra\n'
            b'P4_UPDATE update-lock-unsupported: /private/lock\n'
            b'P4_UPDATE update-scope\xff\nP4_UPDATE /private/path\n'
            b'P4_UPDATE update-journal-clock: private-token\nP4_UPDATE update-unknown-extra'), set())
        for label in live.ANDROID_UPDATE_FAILURES:
            self.assertEqual(live.android_findings(b'I flutter : P4_UPDATE ' + label.encode()), {label})

    def test_android_update_diagnostics_require_opt_in(self):
        for flags, expected in (([], 'false'), (['--build-diagnostics'], 'true')):
            with tempfile.TemporaryDirectory() as root:
                run = self.diagnostic_run(root, *flags)
                run.tls = {'update-ca.pem': Path(__file__)}
                run.origin = 'https://private.invalid'
                run.account_session = 'private-token'
                config = run.work / 'account_config.dart'
                run.write_account_config(config)
                self.assertIn(f'const androidUpdateDiagnostics = {expected};', config.read_text())

    def test_android_diagnostics_ignore_unmatched_text_and_limit_tail(self):
        self.assertEqual(live.android_findings(
            b'Installed authority expired' + b'x' * live.BUILD_TAIL_BYTES +
            b'\nAuthorization: Bearer sentinel\nPatch check response: private\n'
            b'private.dart:34:2: Error: Undefined name'), set())
        self.assertEqual(live.android_findings(
            b'Missing installed authority: sentinel\nError checking for update: secret\n'
            b'Error completing installation enrollment: credential\ndlopen failed: /private/lib.so\n' * 100),
            {'authority-error', 'check-error', 'provisioning-error', 'loader-error'})

    def test_android_missing_pid_preserves_failure_and_never_reads_unscoped_logs(self):
        for failure in (b'', live.LifecycleError('app-process-id exited 1')):
            for enabled in (True, False):
                with self.subTest(failure=failure, enabled=enabled), tempfile.TemporaryDirectory() as root:
                    run = self.diagnostic_run(root)
                    run.args.build_diagnostics = enabled
                    host = object.__new__(live.Android)
                    host.run = run
                    host.command = Mock(side_effect=[b'', b'Status: ok', failure])
                    message = str(failure) if failure else 'did not stay up'
                    with self.assertRaisesRegex(live.LifecycleError, message), run.stage('installed'):
                        host.start('update')
                    self.assertEqual(host.command.call_count, 3)
                    report = run.work / 'android-diagnostics.json'
                    self.assertEqual(report.exists(), enabled)
                    if enabled:
                        self.assertEqual(json.loads(report.read_bytes()), {'categories': ['app-pid-unavailable']})

    def test_android_expected_refusal_does_not_pollute_later_failure(self):
        with tempfile.TemporaryDirectory() as root:
            run = self.diagnostic_run(root, '--build-diagnostics')
            run.proxy = SimpleNamespace(current=live.DeviceTraffic(
                attempts=['authority', 'check', 'challenge'],
                operations=[('authority', 200), ('check', 403), ('challenge', 401)]))
            host = object.__new__(live.Android)
            host.run = run
            host.command = Mock(return_value=b'Error checking for update: secret\n'
                                             b'P4_LIVE {"nonce":"other","failed":true}\n'
                                             b'P4_LIVE {"nonce":"current","failed":true}')
            report = run.work / 'android-diagnostics.json'
            with run.stage('expected-refusal'):
                run.android_failures.add('update-failed')
            self.assertFalse(report.exists())
            with self.assertRaisesRegex(live.LifecycleError, 'public API failed'), run.stage('installed'):
                host.report(('current', '12345'), 'installed')
            self.assertEqual(json.loads(report.read_bytes()), {
                'categories': ['check-error', 'check-http-error', 'fixture-api-failed', 'provisioning-http-error']})

    def test_failed_cli_build_classifies_both_tails_without_recording_output(self):
        with tempfile.TemporaryDirectory() as root:
            run = self.diagnostic_run(root, '--build-diagnostics')
            (run.project / 'release').write_text(r'''
import os, sys
for stream in (sys.stdout, sys.stderr):
    print('Permission denied', 'x' * 2_000_000, file=stream, flush=True)
print('\x1b[31m/Users/sentinel/private.dart:34:2: Error:\x1b[0m Undefined name', os.environ['SHOREBIRD_TOKEN'])
print('Command: echo', *sys.argv[1:])
print('error: Authorization: Bearer secret https://sentinel.invalid?proof=secret', 'a' * 64)
print('error: -----BEGIN PRIVATE KEY-----\nprivate-data\n-----END PRIVATE KEY-----')
print('error: unlabeled-sentinel')
print('Execution failed for task :app:private-task', file=sys.stderr)
print('Could not resolve all files for configuration secret', file=sys.stderr)
sys.exit(7)
''')
            with self.assertRaisesRegex(live.LifecycleError, 'stock-native-release exited 7'):
                run.cli_run('stock-native-release', 'release', 'android', '-Dproof=sentinel',
                            '--dart-define=KEY=sentinel', '--dart-define', 'A=sentinel')
            report = run.work / 'build-diagnostics.json'
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(report.read_bytes()), {
                'operation': 'release', 'exit_code': 7,
                'stdout': {'categories': ['dart-symbol'], 'locations': ['*.dart:34:2']},
                'stderr': {'categories': ['gradle-dependencies', 'gradle-task'], 'locations': []},
            })
            for text in (run.log.read_text(), json.dumps(run.receipt)):
                for value in ('sentinel', 'secret', 'private-data', 'private-task', 'dart-symbol',
                              'build-diagnostics', 'a' * 64):
                    self.assertNotIn(value, text)
            run.cleanup()
            self.assertTrue(report.exists())

    def test_cold_launch_reports_only_fixed_categories(self):
        with tempfile.TemporaryDirectory() as root:
            run = self.diagnostic_run(root)
            tool = run.work / 'xcrun'
            tool.write_text("""#!/bin/sh
echo "sentinel.swift:123:45: error: $*"
echo "The request was denied by service delegate. Device is locked. Bearer sentinel" >&2
exit 1
""")
            tool.chmod(0o700)
            run.env['PATH'] = root
            report = run.work / 'build-diagnostics.json'
            argv = ['xcrun', 'devicectl', 'device', 'process', 'launch', '--device', 'sentinel-device',
                    'sentinel.bundle', '--', '--bench-token', 'sentinel-token']
            for enabled in (False, True):
                run.args.build_diagnostics = enabled
                with self.assertRaisesRegex(live.LifecycleError, 'cold-launch-base_check exited 1'):
                    run.command('cold-launch-base_check', argv)
                self.assertEqual(report.exists(), enabled)
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(report.read_bytes()), {
                'operation': 'cold-launch', 'exit_code': 1,
                'stdout': {'categories': [], 'locations': []},
                'stderr': {'categories': ['device-locked', 'launch-denied'], 'locations': []},
            })
            self.assertNotIn('sentinel', run.log.read_text())
            self.assertNotIn('sentinel', json.dumps(run.receipt))

    def test_nested_apple_launch_denial_identifies_only_the_lock_reason(self):
        denial = (b'Failed to launch sentinel (com.apple.dt.CoreDeviceError Code=10002)\n'
                  b'    FBSOpenApplicationServiceErrorDomain Code=1 RequestDenied\n')
        for reason, locked in (
                (b'FBSOpenApplicationErrorDomain Code=7 Locked', True),
                (b'(FBSOpenApplicationErrorDomain error 7.)\n    BSErrorCodeDescription = Locked', True),
                (b'The device "sentinel" must be unlocked before launching the application.', True),
                (b'FBSOpenApplicationErrorDomain Code=7 Unlocked', False),
                (b'FBSOpenApplicationErrorDomain Code=7 Device is not locked', False),
                (b'FBSOpenApplicationErrorDomain Code=71 Locked', False),
                (b'OtherDomain Code=7 Locked', False),
                (b'FBSOpenApplicationErrorDomain Code=7 ' + b'x' * 256 + b' Locked', False),
                (b'The device is unlocked.', False)):
            with self.subTest(reason=reason):
                categories = ['device-locked', 'launch-denied'] if locked else ['launch-denied']
                self.assertEqual(live.build_findings(denial + reason, 'cold-launch'),
                                 {'categories': categories, 'locations': []})

    def test_launch_signatures_are_specific_to_device_failures(self):
        for message, category in (
                (b'Unable to find a device matching sentinel', 'device-unavailable'),
                (b'Developer Mode is disabled', 'developer-mode-disabled'),
                (b'The application is not installed', 'app-not-installed'),
                (b'Operation timed out', 'launch-timeout')):
            with self.subTest(message=message):
                self.assertEqual(live.build_findings(message, 'cold-launch'),
                                 {'categories': [category], 'locations': []})
                self.assertEqual(live.build_findings(message)['categories'], [])

    def test_build_diagnostics_only_for_opted_in_failed_builds(self):
        with tempfile.TemporaryDirectory() as root:
            run = self.diagnostic_run(root)
            report = run.work / 'build-diagnostics.json'
            for action in ('release', 'release-finalize'):
                (run.project / action).write_text("print('Failed to build macOS app.')\nraise SystemExit(2)")
                with self.assertRaises(live.LifecycleError):
                    run.cli_run('stock-' + action, action)
                self.assertFalse(report.exists())
                run.args.build_diagnostics = True
            (run.project / 'patches').write_text("import sys\nprint('receipt')\nprint('error', file=sys.stderr)")
            self.assertEqual(run.cli_run('stock-patch-rollback', 'patches', 'rollback', capture=True), b'receipt\n')
            (run.project / 'patch').write_text("print('Failed to build macOS app.')")
            self.assertEqual(run.cli_run('stock-patch-paid', 'patch'), b'')
            self.assertFalse(report.exists())

    def test_apple_patch_failure_keeps_cache_checks_and_never_overwrites_files(self):
        with tempfile.TemporaryDirectory() as root:
            run = self.diagnostic_run(root, '--build-diagnostics')
            run.apple = True
            run.apple_cache = Mock()
            run.apple_cache.evidence.return_value = {}
            (run.project / 'patch').write_text(
                "print('Command PhaseScriptExecution failed with a nonzero exit code')\n"
                "print('** BUILD FAILED **')\nraise SystemExit(1)")
            report = run.work / 'build-diagnostics.json'
            for attempt in range(2):
                with self.assertRaisesRegex(live.LifecycleError, 'stock-patch-paid exited 1'):
                    run.cli_run('stock-patch-paid', 'patch', 'macos')
                self.assertEqual(run.apple_cache.verify.call_count, 2 * (attempt + 1))
                if not attempt:
                    self.assertEqual(json.loads(report.read_bytes())['stdout']['categories'],
                                     ['xcode-script', 'xcode-build'])
                    report.unlink()
                    target = run.work / 'protected'
                    target.write_bytes(b'unchanged')
                    report.symlink_to(target)
            self.assertEqual(target.read_bytes(), b'unchanged')

    def test_build_timeout_retains_only_safe_findings_and_stops_child(self):
        with tempfile.TemporaryDirectory() as root:
            run = self.diagnostic_run(root, '--build-diagnostics')
            run.args.build_timeout = 1
            (run.project / 'release').write_text(
                "import time\nprint('flutter pub get failed: sentinel', flush=True)\ntime.sleep(30)")
            with mock_patch.object(run, 'stop', wraps=run.stop) as stop:
                with self.assertRaisesRegex(live.LifecycleError, 'stock-native-release did not complete'):
                    run.cli_run('stock-native-release', 'release')
                self.assertIsNotNone(stop.call_args.args[0].returncode)
            report = (run.work / 'build-diagnostics.json').read_bytes()
            self.assertEqual(json.loads(report)['stdout']['categories'], ['pub-resolution'])
            self.assertNotIn(b'sentinel', report)

    def test_observations_exclude_unrecognized_values(self):
        with self.assertRaises(live.LifecycleError):
            live.validate_provider({'signing': ['private'], 'wrapping': [], 'wrapped_entries': 0})
        with self.assertRaises(live.LifecycleError):
            live.validate_status({'version': 3, 'generation': '2', 'next_reason': 'private'})

    def test_scope_stays_constant_across_stock_release_and_patch(self):
        base = live.source_settings('app', 'https://127.0.0.1:7890', b'root')
        patch = live.source_settings('app', 'https://127.0.0.1:7890', b'root', 'paid')
        self.assertEqual(base['aot_patch_app_build_id'], '1.0.0+1')
        self.assertEqual(base['aot_patch_runtime_mode'], 'native-aot')
        self.assertEqual(patch.pop('aot_patch_license_type'), 'paid')
        self.assertEqual(base, patch)

    def test_adb_listener_requires_exact_owned_pid_and_loopback_endpoint(self):
        port = 60234
        self.assertTrue(live.adb_listener_owner(b'p123\nn127.0.0.1:60234\n', 123, port))
        self.assertFalse(live.adb_listener_owner(b'p123\nn127.0.0.1:60243\n', 123, port))
        self.assertFalse(live.adb_listener_owner(b'p456\nn127.0.0.1:60234\n', 123, port))
        self.assertFalse(live.adb_listener_owner(b'p123\np456\nn127.0.0.1:60234\n', 123, port))
        self.assertFalse(live.adb_listener_owner(b'p123\nn127.0.0.1:60234\nn*:60234\n', 123, port))

    def test_server_build_requires_clean_vcs_provenance(self):
        metadata = (b'/tmp/server: go1.26.10\n'
                    b'\tpath\tgithub.com/shorebird-server/cmd/server\n'
                    b'\tdep\tmodernc.org/sqlite\tv1.33.1\th1:fake=\n')
        revision = b'\tbuild\tvcs.revision=' + b'a' * 40 + b'\n'
        clean = b'\tbuild\tvcs.modified=false\n'
        self.assertEqual(live.server_build_info(metadata + revision + clean), {
            'go_version': 'go1.26.10', 'vcs_revision': 'a' * 40, 'vcs_modified': False,
            'sqlite_module_version': 'v1.33.1',
        })
        for value in (metadata, metadata + revision, metadata + clean,
                      metadata + revision + b'\tbuild\tvcs.modified=true\n'):
            with self.subTest(value=value), self.assertRaises(live.LifecycleError):
                live.server_build_info(value)

    def test_local_scope_requires_independent_bytes_in_installed_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory).resolve()
            install = private / 'install'
            installed = install / p4_local_scope.SCOPE_PATH
            independent = private / 'local-scope.json'
            transfer = private / 'transfer'
            transfer.mkdir()
            manifest = install / live.install_toolchain.MANIFEST
            selection = {
                'toolchain_id': 'sha256:' + 'a' * 64, 'catalog_sha256': 'b' * 64,
                'security_profile': 'hardened', 'diversification_profile_id': None,
            }
            scope = p4_local_scope.create_scope(selection, b'signer', b'release', b'producer record')
            independent.write_bytes(live.catalog.canonical_json(scope))

            def inspect(scope_path, signer=b'signer'):
                return live.installed_local_scope(install, scope_path, transfer, selection, signer, b'release')

            self.assertIsNone(inspect(None))
            installed.parent.mkdir(parents=True)
            installed.write_bytes(b'other scope')
            with self.assertRaises(live.InputRequired):
                inspect(None)
            with (fixture_ancestor_modes(private, protected=False) as ancestor,
                  self.assertRaises(p4_local_scope.ScopeError) as failure):
                inspect(independent)
            self.assertEqual(str(failure.exception), f'unprotected ancestor of the independent local P4 scope: {ancestor}')
            with fixture_ancestor_modes(private, protected=True):
                with self.assertRaisesRegex(live.LifecycleError, 'differs from the independent scope'):
                    inspect(independent)
                installed.write_bytes(independent.read_bytes())
                manifest.write_text('')
                with self.assertRaisesRegex(live.LifecycleError, 'missing from the managed installation inventory'):
                    inspect(independent)
                manifest.write_text(live.install_toolchain._member_row(install, p4_local_scope.SCOPE_PATH))
                self.assertEqual(inspect(independent), scope)
                with self.assertRaises(p4_local_scope.ScopeError):
                    inspect(independent, b'other signer')

            inside_transfer = transfer / independent.name
            inside_transfer.write_bytes(independent.read_bytes())
            for path in (inside_transfer, installed):
                with self.assertRaisesRegex(p4_local_scope.ScopeError, 'outside the transfer and installation trees'):
                    inspect(path)
            alias = private / 'alias.json'
            alias.symlink_to(independent)
            parsed = live.parser().parse_args(['--local-scope', str(alias)])
            with self.assertRaisesRegex(p4_local_scope.ScopeError, 'only real directories and files'):
                inspect(parsed.local_scope)
            independent.chmod(0o622)
            with (fixture_ancestor_modes(private, protected=True),
                  self.assertRaisesRegex(p4_local_scope.ScopeError, 'installer-controlled regular file')):
                inspect(independent)

    def test_local_record_needs_identical_inventory_and_transfer_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory).resolve()
            install, transfer = private / 'install', private / 'transfer'
            installed = install / p4_local_scope.RECORD_PATH
            supplied = transfer / p4_local_scope.RECORD_FILE
            installed.parent.mkdir(parents=True)
            transfer.mkdir()
            manifest = install / live.install_toolchain.MANIFEST
            selected, signed_catalog, scope = {}, {}, {}

            def inspect():
                live.installed_local_record(install, transfer, selected, signed_catalog, scope)

            installed.write_bytes(b'local record')
            with self.assertRaisesRegex(live.LifecycleError, 'missing from the managed install or transfer store'):
                inspect()
            supplied.write_bytes(b'other record')
            with self.assertRaisesRegex(live.LifecycleError, 'differs between the managed install and transfer store'):
                inspect()
            supplied.write_bytes(installed.read_bytes())
            manifest.write_text('')
            with self.assertRaisesRegex(live.LifecycleError, 'missing from the managed installation inventory'):
                inspect()
            manifest.write_text(live.install_toolchain._member_row(install, p4_local_scope.RECORD_PATH))
            with mock_patch.object(p4_local_scope, 'validate_record') as validate:
                inspect()
            validate.assert_called_once_with(b'local record', selected, signed_catalog, scope)

    def test_storage_observation_records_only_authorization_presence(self):
        request = live.Proxy.__new__(live.Proxy)
        request.server = SimpleNamespace(current=live.DeviceTraffic(), storage_authorization=[])
        request.path = '/storage/dl/fixture?presign=private'
        request.send_bytes = Mock()
        for headers in ({'Authorization': 'Bearer private'}, {}, {'Authorization': ''}):
            request.headers = {**headers, 'Transfer-Encoding': 'chunked'}
            request.forward()
        self.assertEqual(request.server.storage_authorization, [True, False, True])

    def test_challenge_hook_preserves_response_and_only_runs_for_valid_success(self):
        keys = live.ROOT / 'testdata/selection-v3/keys'
        body = (keys / 'native-challenge-request.json').read_bytes()
        original = b' ' + (keys / 'native-challenge-response.json').read_bytes() + b'\n'

        def forward(raw, hook, status=200, path=live.CHALLENGE):
            request = live.Proxy.__new__(live.Proxy)
            request.command, request.path = 'POST', path
            request.server = SimpleNamespace(current=live.DeviceTraffic(), before_challenge=hook,
                                             client=None, upstream=1234, server_port=1235)
            request.rfile, request.wfile = io.BytesIO(body), io.BytesIO()
            request.headers = {'Content-Length': str(len(body)), 'Host': '127.0.0.1:1235'}
            request.send_response, request.send_header, request.end_headers = Mock(), Mock(), Mock()
            headers = {'Cache-Control': 'no-store', 'Content-Type': 'application/json',
                       'Content-Length': str(len(raw))}
            response = Mock(status=status, getheader=headers.get, read=io.BytesIO(raw).read)
            with mock_patch.object(live.http.client, 'HTTPSConnection') as connection:
                connection.return_value.getresponse.return_value = response
                request.forward()
                connection.return_value.close.assert_called_once()
            if request.send_response.called:
                request.send_response.assert_called_once_with(status)
                request.end_headers.assert_called_once()
                for key, value in headers.items():
                    request.send_header.assert_any_call(key, value)
            return request

        hook = Mock()
        self.assertEqual(forward(original, hook).wfile.getvalue(), original)
        hook.assert_called_once_with(json.loads(body), json.loads(original))
        hook.reset_mock()
        for raw in (b'{}', b'x' * 8193, original + b' ' * 8192):
            self.assertEqual(forward(raw, None).wfile.getvalue(), raw)
            rejected = forward(raw, hook)
            rejected.send_response.assert_not_called()
            self.assertFalse(rejected.wfile.getvalue())
        self.assertEqual(forward(b'forbidden', hook, 403).wfile.getvalue(), b'forbidden')
        self.assertEqual(forward(b'other', hook, path=live.REDEEM).wfile.getvalue(), b'other')
        hook.assert_not_called()
        hook.side_effect = live.LifecycleError('not ready')
        blocked = forward(original, hook)
        blocked.send_response.assert_not_called()
        self.assertFalse(blocked.wfile.getvalue())

    def test_cleanup_attempts_later_resources_after_errors(self):
        actions = [('owned-socket', Mock(side_effect=OSError('redacted'))),
                   ('owned-process', Mock(side_effect=live.LifecycleError('redacted'))),
                   ('private-file', Mock())]
        self.assertEqual(live.cleanup_actions(actions), ['owned-socket', 'owned-process'])
        for _, action in actions:
            action.assert_called_once()

    def test_build_artifact_origin_requires_independent_https(self):
        self.assertEqual(live.artifact_origin('https://artifacts.example.test/d/'),
                         'https://artifacts.example.test/d')
        for origin in ('http://example.test', 'https://example.test/?credential=private',
                       'https://user@example.test', 'https://127.0.0.1:4321'):
            with self.subTest(origin=origin), self.assertRaises(live.LifecycleError):
                live.artifact_origin(origin)

    def test_transfer_mirror_exposes_only_catalog_bound_custom_paths(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            toolchain_id = 'sha256:' + 'a' * 64
            signed = {'toolchain_id': toolchain_id, 'artifacts': [
                {'class': 'custom-toolchain', 'revision': 'b' * 40,
                 'path': 'flutter_infra_release/flutter/$engine/android-arm64-release/darwin-arm64.zip',
                 'members': {'sha256': 'c' * 64}},
                {'class': 'official', 'revision': 'd' * 40, 'path': 'tools/not-local.zip', 'members': None},
            ]}
            routes = live.staged_artifact_routes(root, signed)
            prefix = '/shorebird/toolchains/' + 'a' * 64
            self.assertIn(prefix + '/artifact-catalog.v4.json.sig', routes)
            self.assertIn(prefix + '/members/' + 'c' * 64 + '.tsv', routes)
            archive = routes[prefix + '/flutter_infra_release/flutter/' + 'b' * 40 +
                             '/android-arm64-release/darwin-arm64.zip']
            self.assertNotIn(prefix + '/tools/not-local.zip', routes)
            self.assertNotIn('/private-keys', routes)
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b'artifact')
            self.assertTrue(live.staged_artifact_file(archive))
            link = archive.with_name('symlink.zip')
            link.symlink_to(archive)
            self.assertFalse(live.staged_artifact_file(link))

    def test_offline_cache_verification_runs_after_warm_listener_stops(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            internal = root / 'bin/internal'
            internal.mkdir(parents=True)
            toolchain_id, catalog_digest, upstream = 'sha256:' + 'a' * 64, 'b' * 64, 'c' * 40
            (internal / 'shorebird_install.tsv').write_text(f'{toolchain_id}\tdarwin-arm64\n')
            endpoint = 'http://127.0.0.1:12345'
            active = False

            @contextmanager
            def staged_source(path, signed):
                nonlocal active
                self.assertEqual(path, root)
                self.assertEqual(signed, {'toolchain_id': toolchain_id})
                active = True
                yield endpoint, SimpleNamespace(downloads=7, authorization_seen=False)
                active = False

            def command(step, argv, *, env=None, capture=False):
                environment = env or run.env
                self.assertNotIn('SHOREBIRD_ARTIFACT_OFFLINE', environment)
                if active:
                    self.assertEqual(environment['SHOREBIRD_ARTIFACT_BASE_URL'], endpoint)
                    self.assertNotIn('--offline', argv)
                else:
                    self.assertEqual(environment['SHOREBIRD_ARTIFACT_BASE_URL'], live.WARMED_ARTIFACT_ORIGIN)
                if 'precache' in argv:
                    self.assertNotIn('--no-universal', argv)
                if step == 'local-gradle-version':
                    return b'Gradle 9.3.1\n'
                if capture:
                    self.assertIn('--offline', argv)
                    return live.wire.canonical_json({
                        'toolchain_id': toolchain_id, 'catalog_sha256': catalog_digest, 'host': 'darwin-arm64',
                        'sha256': 'd' * 64, 'upstream_engine_revision': upstream,
                        'official_maven_url': 'https://storage.googleapis.com/download.flutter.io',
                    })
                return b''

            run = live.Lifecycle.__new__(live.Lifecycle)
            run.selected = {'toolchain_id': toolchain_id, 'catalog_sha256': catalog_digest,
                            'upstream_engine_revision': upstream}
            run.install = root
            run.flutter = root / 'flutter/bin/flutter'
            run.gradle = '/fixture/bin/gradle'
            run.external_artifact_origin = None
            run.args = SimpleNamespace(transfer_store=root)
            run.signed_catalog = {'toolchain_id': toolchain_id}
            run.env = {'SHOREBIRD_ARTIFACT_BASE_URL': live.WARMED_ARTIFACT_ORIGIN}
            run.receipt = {}
            run.command = Mock(side_effect=command)
            run.event = Mock()
            with mock_patch.object(live, 'staged_artifact_origin', staged_source):
                run.prepare_build_dependencies()
            self.assertFalse(active)
            self.assertEqual(run.command.call_count, 7)
            self.assertEqual(run.receipt['build_dependencies']['warm_source'], 'verified local transfer store')

    def test_durable_grant_checks_generation_digest_epoch_and_target(self):
        accepted = {'version': 3, 'generation': '2', 'epoch': '3', 'grant_sha256': 'a' * 64,
                    'patch_number': '4', 'next_reason': 'ready'}
        self.assertEqual(live.validate_status(accepted), accepted)
        grant = ({'generation': '2', 'descriptor': {'epoch': '3', 'target': {'patch_number': '4'}}}, 'a' * 64)
        live.Lifecycle.check_installed_grant({'selection': accepted}, grant)
        with self.assertRaises(live.LifecycleError):
            live.Lifecycle.check_installed_grant({'selection': {**accepted, 'grant_sha256': 'b' * 64}}, grant)

    def test_disposable_regrant_requires_the_activated_artifact_and_fresh_key_exchange(self):
        run = live.Lifecycle.__new__(live.Lifecycle)
        run.disposable = True
        run.patches = {'paid-first': {'patch_number': 1}}
        target = dict(patch_number='1', artifact_hash='a' * 64)
        grant = dict(generation='1', statement_sha256='b' * 64,
                     descriptor=dict(epoch='9', target=target, offline_valid_until=None))
        run.current_grant = grant, 'c' * 64
        run.synchronize = Mock(return_value=grant)
        run.check_apple_key_service = Mock()
        state = dict(generation='1', grant_sha256='c' * 64, epoch='9', patch_number='1', next_reason='ready')
        app = dict(next=1, result=1, selection=state, provider=dict(wrapping=['key'], wrapped_entries=4))
        previous = {**grant, 'descriptor': dict(grant['descriptor'], epoch='7')}
        actions = ['authority', 'check', 'challenge', 'redeem']

        def check(activated=(previous, 'd' * 64), *, observed=app, attempts=actions, delivery=None):
            ops = [(name, 200) for name in attempts if name != 'delivery']
            if delivery is not None:
                ops.append(('delivery', delivery))
            traffic = live.DeviceTraffic(attempts=attempts, operations=ops)
            run.check_paid_update('paid-first', run.current_grant, observed, traffic, 3, activated=activated)

        check()
        run.check_apple_key_service.assert_called_once_with(3, expected=grant['statement_sha256'])
        check(None, attempts=actions + ['delivery'], delivery=200)
        for prior in (None, (previous, 'c' * 64), (grant, 'd' * 64),
                      (dict(previous, generation='2'), 'd' * 64),
                      (dict(previous, statement_sha256='e' * 64), 'd' * 64),
                      (dict(previous, descriptor=dict(previous['descriptor'],
                                                      target=dict(target, artifact_hash='e' * 64))), 'd' * 64)):
            with self.subTest(prior=prior), self.assertRaises(live.LifecycleError):
                check(prior)
        for changes in (dict(attempts=actions + ['delivery']), dict(delivery=404),
                        dict(attempts=actions[:-1]), dict(attempts=['authority', 'check', 'redeem']),
                        dict(observed=dict(app, result=True)), dict(observed=dict(app, next=0)),
                        dict(observed=dict(app, selection=dict(state, next_reason='content_unavailable')))):
            with self.subTest(changes=changes), self.assertRaises(live.LifecycleError):
                check(**changes)
        run.disposable = False
        with self.assertRaises(live.LifecycleError):
            check()

    def test_stock_patch_action_checks_cli_receipt_and_go_state(self):
        run = live.Lifecycle.__new__(live.Lifecycle)
        run.app_id = '7f91ab8a-6111-49c3-911a-06f40931e0b7'
        run.release_route = f'/api/v1/apps/{run.app_id}/releases/1'
        run.patches = {'paid': {'patch_id': 7, 'patch_number': 5}}
        run.authority = SimpleNamespace(generation='3', signed=SimpleNamespace(digest='a' * 64))
        run.event = Mock()
        run.cli_run = Mock(return_value=wire.canonical_json({
            'status': 'success',
            'data': {
                'app_id': run.app_id, 'release_version': live.VERSION, 'patch_number': 5, 'action': 'rollback',
                'receipt': {
                    'version': 3, 'generation': '3', 'delegation_sha256': 'a' * 64,
                    'request_id': '7714df6d-7ca3-46b7-9fcf-010d2b8a41c5', 'patch_id': '7', 'action': 'rollback',
                },
            },
        }))
        listed = {'patch_id': 7, 'patch_number': 5, 'is_rolled_back': True}
        run.api = SimpleNamespace(send=Mock(return_value={'patches': [listed]}))
        run.set_patch_eligibility('paid', 'rollback')
        run.cli_run.assert_called_once_with(
            'stock-patch-rollback', 'patches', 'rollback', '--app-id', run.app_id,
            '--release-version', live.VERSION, '--patch-number', '5', '--json', capture=True)
        run.api.send.assert_called_once_with('GET', run.release_route + '/patches')
        listed['is_rolled_back'] = False
        with self.assertRaisesRegex(live.LifecycleError, 'Go service did not record'):
            run.set_patch_eligibility('paid', 'rollback')



class DisposableAppleTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name).resolve()
        self.argv = ['--runtime', 'interpreter', '--apple-disposable', '--database', 'sqlite',
                     '--work-dir', str(self.work / 'run'), '--output', str(self.work / 'receipt'),
                     '--apple-profile', str(self.work / 'public-profile'), '--apple-identity', 'A' * 40,
                     '--apple-leaf-sha256', 'b' * 64, '--apple-profile-sha256', 'c' * 64,
                     '--cli-sha256', 'd' * 64, '--engine-code-sha256', 'e' * 64]
        self.args = live.parser().parse_args(self.argv)

    def test_opt_in_and_all_independent_pins_required_before_any_work(self):
        from contextlib import redirect_stderr
        from io import StringIO
        invalid = [self.argv + [flag, 'other'] for flag in (
            '--apple-vm-ssh', '--apple-isolated-user', '--dalimaster-source', '--apple-signing-session')]
        invalid += [[item for item in self.argv if item != '--apple-disposable'],
                    ['--runtime', 'native-aot', *self.argv[2:]]]
        for name in ('--apple-profile', '--apple-identity', '--apple-leaf-sha256', '--apple-profile-sha256',
                     '--cli-sha256', '--engine-code-sha256'):
            index = self.argv.index(name)
            invalid.append(self.argv[:index] + self.argv[index + 2:])
        with mock_patch.object(live, 'fresh_dir') as start, redirect_stderr(StringIO()):
            for argv in invalid:
                with self.subTest(argv=argv), self.assertRaises(SystemExit):
                    live.main(argv)
            start.assert_not_called()

    def test_empty_shell_requires_disposable_mode_and_exact_decimal_pin(self):
        from contextlib import redirect_stderr
        from io import StringIO
        flag = '--apple-empty-shell'
        pin = '501:16777300:4567'
        self.assertEqual(live.parser().parse_args([*self.argv, flag, pin]).apple_empty_shell, pin)
        with mock_patch.object(live, 'fresh_dir') as start, redirect_stderr(StringIO()):
            for invalid in ('', '501', '501:2', '0501:2:3', '501:0:3', '501:2:03', '501:2:3:4'):
                with self.subTest(pin=invalid), self.assertRaises(SystemExit):
                    live.main([*self.argv, flag, invalid])
            with self.assertRaises(SystemExit):
                live.main(['--runtime', 'interpreter', '--apple-isolated-user', 'user', flag, pin])
            start.assert_not_called()

    def test_only_go_metadata_probe_omits_home_and_user_configuration(self):
        run = live.Lifecycle(self.args, self.work)
        run.server_bin = self.work / 'server'
        original = run.env.copy()
        with (mock_patch.object(live.shutil, 'which', return_value='/usr/bin/go'),
              mock_patch.object(run, 'command', return_value=b'build info') as command):
            self.assertEqual(run.read_go_build_info(), b'build info')
        self.assertEqual(command.call_args.args, ('go-server-build-info', ['/usr/bin/go', 'version', '-m', run.server_bin]))
        env = command.call_args.kwargs['env']
        self.assertTrue(command.call_args.kwargs['capture'])
        self.assertTrue({'HOME', 'XDG_CONFIG_HOME', 'TEST_TELEMETRY_DIR'}.isdisjoint(env))
        self.assertEqual((env['GOENV'], env['GOTOOLCHAIN']), ('off', 'local'))
        self.assertEqual(env['TMPDIR'], str(self.work / 'tmp'))
        self.assertEqual(run.env, original)
        self.assertEqual(run.env['HOME'], str(self.work / 'home/publisher'))
        self.assertEqual(run.env['XDG_CONFIG_HOME'], str(self.work / 'config'))

    @unittest.skipUnless(shutil.which('go'), 'Go needed to inspect a real embedded build record')
    def test_go_metadata_probe_leaves_disposable_home_clean_for_guarded_cleanup(self):
        import p4_guarded_apple as guarded
        run = live.Lifecycle(self.args, self.work)
        run.apple = run.host = guarded.GuardedApple(run)
        # The installed Go command is itself a Go binary with embedded build metadata.
        run.server_bin = Path(shutil.which('go')).resolve()
        self.assertIn(b'\tpath\tcmd/go', run.read_go_build_info())
        self.assertEqual(list((self.work / 'home').iterdir()), [])
        run.cleanup()
        self.assertFalse((self.work / 'home').exists())

    def test_native_timeout_always_writes_closed_redacted_receipt(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from p4_apple_host_sign import NativeTools

        for when in ('signing', 'cleanup', 'both'):
            with self.subTest(when=when):
                work, output = self.work / when, self.work / (when + '.json')
                argv = [*self.argv, '--work-dir', str(work), '--output', str(output)]
                failure = subprocess.TimeoutExpired(
                    ['codesign', '--sign', 'sensitive-identity'], 5,
                    output=b'sensitive-command-output', stderr=b'sensitive-command-error')

                def execute(run):
                    with run.stage('stock-release-and-finalize', 'stock-publisher'):
                        if when != 'cleanup':
                            NativeTools(work).run('codesign')
                    run.status = 'passed'

                def cleanup(run):
                    if when != 'signing':
                        NativeTools(work).run('codesign')

                logs = StringIO()
                with (mock_patch.object(live.signed_macos, 'check_directories'),
                      mock_patch.object(live.Lifecycle, 'run', execute),
                      mock_patch.object(live.Lifecycle, 'cleanup', cleanup),
                      mock_patch.object(NativeTools, 'run', side_effect=failure),
                      redirect_stdout(logs), redirect_stderr(logs)):
                    self.assertEqual(live.main(argv), 1)
                receipt = json.loads(output.read_bytes())
                self.assertEqual((receipt['status'], receipt['live_gate']), ('failed', 'closed'))
                self.assertEqual(receipt['cleanup'], 'complete' if when == 'signing' else 'failed')
                if when != 'cleanup':
                    self.assertEqual(receipt['reason'], 'TimeoutExpired')
                    self.assertEqual(receipt['failed_stage'], 'stock-release-and-finalize')
                self.assertNotIn('sensitive-', logs.getvalue() + output.read_text() + (work / 'events.ndjson').read_text())

    def test_guarded_paths_reject_support_and_aliases_before_resolution(self):
        signed = live.signed_macos
        alias = self.work / 'alias'
        alias.symlink_to(self.work, target_is_directory=True)
        for path in (self.work / 'APpliCation SuppOrt' / 'input', alias / 'input',
                     Path('relative'), self.work / '..' / 'other'):
            with self.subTest(path=path), mock_patch.object(Path, 'resolve') as resolve:
                with self.assertRaises(live.apple.AppleInputError):
                    signed.check_paths(SimpleNamespace(source=path))
                resolve.assert_not_called()
        with mock_patch.object(live.install_toolchain, 'signed_apple_volume') as check:
            with (fixture_ancestor_modes(self.work, protected=False) as ancestor,
                  self.assertRaises(live.install_toolchain.InstallError) as failure):
                signed.check_directories(self.args.work_dir, self.args.output)
            self.assertEqual(str(failure.exception), f'installer does not control deployment path {ancestor}')
            check.reset_mock()
            with fixture_ancestor_modes(self.work, protected=True):
                signed.check_directories(self.args.work_dir, self.args.output)
            self.assertEqual(check.call_count, 2)
            check.side_effect = live.install_toolchain.InstallError('foreign volume')
            with self.assertRaisesRegex(ValueError, 'foreign volume'):
                signed.check_directories(self.args.work_dir, self.args.output)

    def test_signed_producer_admits_only_matching_sdk_trust_and_identity_binding(self):
        signed, installer = live.signed_macos, live.install_toolchain
        source_sha = '1' * 64
        name = 'bound.sh'
        source = self.work / name
        source.write_bytes(b'bound')
        releaser = self.work / signed.overlay.RELEASER
        releaser.parent.mkdir(parents=True)
        releaser.write_bytes(b'release')
        audit = {'files': {name: {'new_sha256': live.digest(source)}}}
        record = {'sdk_members_sha256': '2' * 64, 'signing_identity': 'D' * 40,
                  'overlay': audit, 'overlay_sha256': wire.H(live.catalog.canonical_json(audit))}
        cache = signed.SignedMacOSCache(self.work, {}, b'', frozenset(), record)
        selected = {'catalog_sha256': '3' * 64, 'dart_sdk_revision': '4' * 40}
        catalog = {'artifacts': [{'path': installer.SOURCES, 'sha256': source_sha}]}
        lock = {'assets': {'dart-sdk-darwin-arm64.zip': {'members': {'sha256': '2' * 64}}}}
        for prefix in ('bin/internal', 'flutter/bin/internal'):
            directory = self.work / prefix
            directory.mkdir(parents=True)
            for filename in (installer.CATALOG, installer.CATALOG + '.sig', 'toolchain_security.json',
                             'shorebird_release_trust.json', 'shorebird_artifact_trust.json',
                             'shorebird_dart_sdk.pins'):
                (directory / filename).write_text(filename)

        def verify():
            cache.check_producer(self.work, selected, b'scope', catalog,
                                 b'shorebird_artifact_trust.json', b'shorebird_release_trust.json')

        with (mock_patch.object(signed.dart_sdk_lock, 'from_verified_local_catalog', return_value=lock),
              mock_patch.object(signed.dart_sdk_lock, 'render', return_value='shorebird_dart_sdk.pins'),
              mock_patch.object(signed.overlay, 'audit', return_value=audit),
              mock_patch.object(signed.overlay, 'binding_files', return_value=(name,)),
              mock_patch.object(signed.overlay, 'signed_release_sha256', return_value=live.digest(releaser)),
              mock_patch.object(signed.launcher, 'verify_install') as launcher):
            verify()
            launcher.assert_called_once_with(self.work)
            for member in (source, releaser, directory / 'shorebird_release_trust.json',
                           directory / 'shorebird_artifact_trust.json', directory / 'shorebird_dart_sdk.pins',
                           directory / installer.CATALOG, directory / 'toolchain_security.json'):
                with self.subTest(path=member):
                    original = member.read_bytes()
                    member.write_bytes(b'bad')
                    with self.assertRaises(live.apple.AppleError):
                        verify()
                    member.write_bytes(original)
            record['overlay_sha256'] = '5' * 64
            with self.assertRaisesRegex(live.apple.AppleError, 'source binding'):
                verify()

    def test_signed_admission_precedes_inventory_and_binds_local_scope(self):
        signed = live.signed_macos
        root = self.work / 'mount' / ('1' * 64) / 'darwin-arm64'
        self.args.managed_install = root
        selected = dict(toolchain_id='sha256:' + '1' * 64, catalog_sha256='2' * 64)
        scope = b'independent'
        with mock_patch.object(signed.launcher, 'verify_install', side_effect=ValueError('rejected')) as verify:
            with self.assertRaisesRegex(ValueError, 'rejected'):
                signed.SignedMacOSCache.open(self.args, selected, scope)
            verify.assert_called_once_with(root, scope=p4_local_scope.APPLE_SCOPE,
                                           expected_sha256='d' * 64, expected_requirement=signed.launcher.requirement(
                                               'A' * 40, scope=p4_local_scope.APPLE_SCOPE))
        record = root / live.install_toolchain.SIGNED_MACOS_RECORD
        record.parent.mkdir(parents=True)
        state = self.work / 'state'
        state.mkdir(mode=0o700)
        link = root / live.install_toolchain.APPLE_STATE
        link.parent.mkdir(parents=True)
        link.symlink_to(state)
        (root / live.install_toolchain.MANIFEST).write_bytes(b'')
        expected = dict(schema_version=1, layout=live.install_toolchain.SIGNED_MACOS_LAYOUT,
                        scope=p4_local_scope.APPLE_SCOPE, scope_sha256=wire.H(scope),
                        selection_sha256=wire.H(live.catalog.canonical_json(selected)),
                        signing_identity='A' * 40, build_uid=os.geteuid(), state=str(state), **selected)
        record.write_bytes(live.catalog.canonical_json(expected))
        with (mock_patch.object(signed.launcher, 'verify_install') as verify,
              mock_patch.object(live.install_toolchain, 'signed_apple_volume')):
            cache = signed.SignedMacOSCache.open(self.args, selected, scope)
            self.assertEqual(cache.cli, self.work / 'mount/shorebird')
            cache.verify()
            self.assertEqual(verify.call_count, 2)
            for key, value in (('scope', p4_local_scope.IOS_SCOPE), ('scope_sha256', 'f' * 64),
                               ('signing_identity', 'C' * 40), ('build_uid', os.geteuid() + 1)):
                with self.subTest(key=key):
                    record.write_bytes(live.catalog.canonical_json({**expected, key: value}))
                    with self.assertRaisesRegex(live.apple.AppleError, 'deployment differs'):
                        signed.SignedMacOSCache.open(self.args, selected, scope)

    def test_signed_apple_dependencies_require_offline_launcher_and_pinned_engine(self):
        import p4_guarded_apple as guarded
        self.args.preflight_only = True
        run = live.Lifecycle(self.args, self.work)
        run.preflight = Mock()
        run.start_database = Mock()
        run.apple = Mock()
        run.install = self.work / 'install'
        run.flutter = run.install / 'flutter/bin/flutter'
        run.cli = self.work / 'shorebird'
        run.selected = dict(toolchain_id='sha256:' + '1' * 64, catalog_sha256='2' * 64)
        marker = run.install / 'bin/internal/shorebird_install.tsv'
        marker.parent.mkdir(parents=True)
        marker.write_text(run.selected['toolchain_id'] + '\tdarwin-arm64\n')
        run.apple_cache = Mock()
        run.apple_cache.names = {'patch', 'macos-full-engine', 'macos-full-gen-snapshot'}
        run.apple_cache.evidence.return_value = {}
        self.assertEqual(run.env['HOME'], str(self.work / 'home/publisher'))
        self.assertEqual(run.env['SHOREBIRD_ARTIFACT_BASE_URL'], 'https://local.invalid')
        self.assertEqual(run.env['SHOREBIRD_ARTIFACT_OFFLINE'], '1')

        def resolver(step, command, **options):
            self.assertEqual(command[:2], [run.cli, '--flutter'])
            self.assertIn('--offline', command)
            if 'precache' in command:
                return b''
            tool = command[command.index('--tool') + 1]
            path = run.install / tool
            path.write_text(tool)
            return wire.canonical_json(dict(path=str(path), host='darwin-arm64',
                                            size=path.stat().st_size, sha256=live.digest(path), **run.selected))

        run.command = Mock(side_effect=resolver)
        with mock_patch.object(guarded, 'verify_engine_binary', return_value='e' * 64) as measure:
            run.run()
        measure.assert_called_once_with(run.install / 'macos-full-engine', 'e' * 64, self.work / 'tmp')
        self.assertEqual(run.apple_cache.verify.call_count, 8)
        self.assertEqual(run.status, 'input-ready')
        self.assertEqual(run.receipt['evidence_class'], 'input-validation')
        run.start_database.assert_not_called()
        with mock_patch.object(guarded, 'verify_engine_binary', side_effect=live.apple.AppleError('engine differs')):
            with self.assertRaisesRegex(live.apple.AppleError, 'engine differs'):
                run.run()
        run.start_database.assert_not_called()

    def test_disposable_release_and_patch_use_signed_final_host_and_no_usb_evidence(self):
        run = live.Lifecycle(self.args, self.work)
        run.apple = Mock(external_signing=None)
        run.apple_name = 'p4_live.app'
        run.apple.native_source_snapshot.return_value = run.apple.source_snapshot
        run.apple.verify_signed_app.return_value = {'engine_code_sha256': 'e' * 64}
        run.apple.verify_comparison.return_value = {'manifest_sha256': 'f' * 64}
        run.apple.artifact_key_ids = {'paid-first': 'key'}
        run.receipt['apple_disposable'] = {}
        run.checked_release = Mock(return_value={'id': 123})
        run.app_route = '/app'
        run.read_authority = Mock()
        run.verify_packaged_yaml = Mock(return_value=b'policy')
        run.write_yaml = Mock()
        run.authority_sign = Mock()
        run.apple_release_root = b'pin'
        run.authority, run.target = Mock(), {}
        run.selected = {'min_delegations_version': 1}
        run.patch_key = [{'key_id': 'publisher'}]
        run.api = Mock()
        run.api.send.return_value = {'patches': [dict(patch_id=1, patch_number=1,
                                                       artifacts=[dict(platform='macos', arch=live.ARCH)])]}

        def command(step, args):
            self.assertEqual(step, 'copy-signed-disposable-release')
            policy = args[-1] / live.apple.PACKAGED_YAML
            policy.parent.mkdir(parents=True)
            policy.write_bytes(b'policy')

        def cli(step, *args, **kwargs):
            if step == 'stock-prepare-external-host-approval':
                live.write_json(self.work / 'release-approval/final-hosts.json', {'macos': str(run.distribution)})
            if step == 'stock-patch-paid-first':
                live.write_json(self.work / 'publish-paid-first/publication.json', {'envelopes': {live.ARCH: {}}})

        run.command = command
        run.cli_run = Mock(side_effect=cli)
        run.release()
        calls = run.cli_run.call_args_list
        self.assertIn('--stage-only', calls[0].args)
        self.assertIn('--no-codesign', calls[0].args)
        self.assertEqual(calls[1].args[1:], calls[2].args[1:-2])
        self.assertIn('macos=' + str(self.work / run.apple_name), calls[2].args)
        self.assertEqual(calls[2].args[-2], '--authority-envelope')
        run.authority_sign.assert_called_once()
        statement = SimpleNamespace(digest='statement', payload=dict(
            patch_number='1', variant_id='paid-first', license_type='paid', signer_key_id='publisher',
            artifact={'sha256': 'a' * 64}, transport={'sha256': 'b' * 64}))
        with mock_patch.object(live.wire, 'verify_statement', return_value=statement):
            run.publish('paid-first', 'paid-first')
        self.assertEqual(run.apple.sign_app.call_count, 2)
        self.assertIn('--no-codesign', calls[-1].args)
        run.apple.verify_comparison.assert_called_once()
        run.apple.keys.remember.assert_called_once()
        self.assertNotIn('dalimaster', run.receipt)
        self.assertEqual(run.installed_evidence, 'installed-macos-disposable')


if __name__ == '__main__':
    unittest.main()
