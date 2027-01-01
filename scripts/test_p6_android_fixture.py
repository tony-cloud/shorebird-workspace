"""Check the direct paid fixture without starting a server, signer or Android device."""

from __future__ import annotations

from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

import p4_lifecycle as p4
import p6_android_apk as apk
import p6_android_fixture as fixture


class FixtureTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.enterContext(patch.object(fixture, 'VOLUME', self.root))

    def test_reject_linked_input_or_output_ancestor(self):
        directory = self.root / 'private'
        directory.mkdir()
        (directory / 'input').write_bytes(b'input')
        (self.root / 'alias').symlink_to(directory, target_is_directory=True)
        for path in (self.root / 'alias/input', self.root / 'private/../private/input',
                     self.root.parent, self.root / 'Application Support'):
            with self.subTest(path=path), self.assertRaises(p4.LifecycleError):
                fixture.direct(path)

    def test_preflight_checks_android_tools_and_jars_before_execution(self):
        run = self.make_run()
        tools = ('platform-tools/adb', 'emulator/emulator', 'emulator/netsimd', 'cmdline-tools/latest/bin/avdmanager',
                 'bin/java', 'bin/javac', 'bin/keytool', 'bin/dart', 'bin/dartaotruntime', 'tools/gen_snapshot')
        build = ('aapt', 'aapt2', 'd8', 'apksigner', 'zipalign', 'lib/apksigner.jar', 'lib/d8.jar')
        paths = [*(self.root / name for name in tools), *(run.build_tools / name for name in build)]
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch(mode=0o700)
        fixture.check_tools(run)
        for path in paths:
            with self.subTest(path=path):
                original = path.rename(path.with_suffix('.real'))
                path.symlink_to(original)
                with self.assertRaisesRegex(p4.LifecycleError, 'link'):
                    fixture.check_tools(run)
                path.unlink()
                original.rename(path)

    def test_cross_check_extracted_fixture_against_independent_archive_digest(self):
        folder = self.root / 'fixture'
        folder.mkdir()
        identity = 'sha256:' + '1' * 64
        version = '1.0.0-sb.' + '1' * 64
        links = {name: 'd' * 40 for name in fixture.MODULES}
        manifest = dict(workspace_revision='e' * 40, testing_only=True, maven_version=version,
                        toolchain_id=identity, gitlinks=links, heads=links)
        p4.write_json(folder / 'manifest.json', manifest)
        for name in ('args.gn', 'toolchain_security.json'):
            (folder / name).write_text(name)
        for module in fixture.engine.MODULES:
            package = folder / 'download.flutter.io/io/flutter' / module / version
            package.mkdir(parents=True)
            for suffix in ('pom', 'jar'):
                (package / f'{module}-{version}.{suffix}').write_text(module)
        fixture.engine.write_checksums(folder, version)
        archive = folder.with_suffix('.zip')
        with zipfile.ZipFile(archive, 'w') as output:
            for path in folder.rglob('*'):
                if path.is_file():
                    output.write(path, path.relative_to(folder))
        digest = p4.digest(archive)
        self.assertEqual(fixture.checked_fixture(folder, digest, identity), manifest)
        with self.assertRaisesRegex(p4.LifecycleError, 'supplied digest'):
            fixture.checked_fixture(folder, '0' * 64, identity)
        (folder / 'args.gn').write_text('different')
        with self.assertRaisesRegex(p4.LifecycleError, 'Extracted'):
            fixture.checked_fixture(folder, digest, identity)

    def make_run(self):
        args = fixture.parser().parse_args([
            '--database', 'sqlite', '--toolchain-id', 'sha256:' + '1' * 64,
            '--fixture-archive-sha256', 'a' * 64,
            *(part for name in (*fixture.INPUTS, 'llvm_strip', 'work_dir')
              for part in ('--' + name.replace('_', '-'), str(self.root))),
        ])
        return fixture.Fixture(args, self.root)

    def test_real_project_source_and_isolated_environment(self):
        with patch.dict(os.environ, SHOREBIRD_TOKEN='unused', PATH='/untrusted'):
            run = self.make_run()
            with fixture.isolated(run.env):
                self.assertNotIn('SHOREBIRD_TOKEN', os.environ)
                self.assertNotIn('/untrusted', os.environ['PATH'])
                for name in ('TMPDIR', 'HOME', 'CFFIXED_USER_HOME', 'ANDROID_USER_HOME', 'XDG_CACHE_HOME'):
                    self.assertTrue(Path(os.environ[name]).is_relative_to(self.root))
            self.assertEqual(os.environ['SHOREBIRD_TOKEN'], 'unused')
        run.app_id, run.origin, run.account_session = 'fixture', 'https://127.0.0.1:35555', 'private'
        run.verifier_env = {}
        run.tls = {}
        for name in ('update-ca.pem', 'update-ca.der'):
            run.tls[name] = self.root / name
            run.tls[name].write_text(name)
        artifact = self.root / 'input'
        artifact.write_bytes(b'placeholder')
        result = apk.Apk(artifact, artifact, artifact, artifact, artifact, 'c' * 64,
                         artifact, artifact, 'b' * 64, artifact)
        # Test roots and tracked sources can live on different volumes in CI.
        with patch.object(apk, 'build', return_value=result), patch.object(fixture, 'direct', side_effect=lambda p: p):
            self.assertEqual(run.prepare_app(), result)
        with patch.object(apk, 'local', side_effect=lambda p: p):
            self.assertEqual(p4.wire._compiled_yaml(apk.validate_source(run))['selection_protocol'], 3)
        self.assertEqual(run.verifier_env, {'SHOREBIRD_ANDROID_SIGNING_CERT_SHA256': 'b' * 64})

    def test_enrollment_uses_single_live_exchange_and_drops_callback(self):
        run = self.make_run()
        run.proxy = SimpleNamespace()
        run.api = Mock()
        proof = p4.DeviceTraffic(operations=[('challenge', 200), ('redeem', 200)])

        def enroll(action, content, **options):
            self.assertEqual((action, content, options), ('enroll', 'base', {'ui': True}))
            self.assertEqual(run.proxy.bind_installation, run.bind)
            run.binding = {'binding_revision': '1'}
            return {'result': True, 'provider': {'signing': ['software'], 'wrapping': []}}, proof

        run.launch = enroll
        run.enroll()
        self.assertIsNone(run.proxy.bind_installation)
        run.api.send.assert_not_called()
        proof.operations.pop()
        with self.assertRaisesRegex(p4.LifecycleError, 'Provider enrollment'):
            run.enroll()
        self.assertIsNone(run.proxy.bind_installation)

    def test_cold_starts_require_new_pid_and_same_ordinary_package_uid(self):
        android = fixture.Android.__new__(fixture.Android)
        android.app_uid, android.pids = None, []
        start = self.enterContext(patch.object(p4.Android, 'start'))

        def launch(pid, uid, package_uid=None):
            start.return_value = ('nonce', str(pid))
            android.command = Mock(side_effect=[
                f'   PID    UID\n {pid} {uid}\n'.encode(),
                f'package:{p4.PACKAGE} uid:{uid if package_uid is None else package_uid}\n'.encode(),
            ])
            return android.start('probe')

        for uid in (0, 1000, 2000, 9999, 20000, 110100):
            with self.subTest(uid=uid), self.assertRaisesRegex(p4.LifecycleError, 'ordinary'):
                launch(1234, uid)
        with self.assertRaisesRegex(p4.LifecycleError, 'ordinary'):
            launch(1234, 10100, 10101)
        self.assertEqual(launch(1234, 10100), ('nonce', '1234'))
        with self.assertRaisesRegex(p4.LifecycleError, 'ordinary'):
            launch(1234, 10100)
        with self.assertRaisesRegex(p4.LifecycleError, 'ordinary'):
            launch(1235, 10101)
        launch(1235, 10100)
        self.assertEqual(android.pids, [1234, 1235])
        self.assertEqual(android.app_uid, 10100)

    def grant_clock(self, times):
        run = self.make_run()
        assigned = ({'descriptor': {'not_before': '100'}}, 'digest')
        run.current_grant = ({'descriptor': {'not_before': '50'}}, 'old')
        def accept_assignment(*args, **kwargs):
            run.current_grant = assigned

        assign = self.enterContext(patch.object(p4.Lifecycle, 'assign', side_effect=accept_assignment))
        run.android = Mock()
        run.android.command.side_effect = times
        run.launch = Mock(return_value=({}, None))
        run.check_paid_update = Mock()
        run.check_installed_grant = Mock()
        sleep = self.enterContext(patch.object(fixture.time, 'sleep'))
        return run, assign, sleep

    def test_device_clock_lag_delays_only_the_single_paid_update(self):
        run, assign, sleep = self.grant_clock([b'98\n', b'99\n', b'100\n'])
        def launch(*args, **kwargs):
            self.assertEqual(run.android.command.call_count, 3)
            return {}, None

        run.launch.side_effect = launch
        result = run.apply_paid('paid-first', 'base')
        self.assertEqual(result[0]['descriptor']['not_before'], '100')
        assign.assert_called_once()
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual([c.args[0] for c in run.launch.call_args_list], ['update', 'probe'])
        for call in run.android.command.call_args_list:
            self.assertEqual(call.args, ('grant-device-time', 'shell', 'date', '+%s'))

    def test_ready_device_clock_needs_one_observation(self):
        run, assign, sleep = self.grant_clock([b'101\r\n'])
        run.assign('paid-first')
        assign.assert_called_once()
        run.android.command.assert_called_once()
        sleep.assert_not_called()

    def test_invalid_device_clock_fails_before_update(self):
        run, _, sleep = self.grant_clock([b'', b'99\n100\n', b'-1', b'253402300800', b'100 private'])
        for _ in range(5):
            with self.assertRaisesRegex(p4.LifecycleError, 'invalid UTC'):
                run.apply_paid('paid-first', 'base')
            self.assertEqual(run.clock_issue, 'invalid-device-time')
        run.launch.assert_not_called()
        sleep.assert_not_called()

    def test_persistent_device_clock_lag_fails_before_update(self):
        run, assign, _ = self.grant_clock([b'99\n'])
        with patch.object(fixture.time, 'monotonic', side_effect=[0, 1, 16]), \
                self.assertRaisesRegex(p4.LifecycleError, 'did not reach'):
            run.apply_paid('paid-first', 'base')
        self.assertEqual(run.clock_issue, 'grant-not-yet-valid-on-device')
        assign.assert_called_once()
        run.launch.assert_not_called()

    def test_paid_delivery_requires_assignment_signed_image_and_complete_exchange(self):
        run = self.make_run()
        run.authority = Mock()
        run.patch_key = ({'key_id': 'key'}, [])
        run.payload_hashes = {'paid_sha256': '3' * 64}
        run.patches = {'paid-first': {'patch_number': 1}}
        grant = {'generation': '2', 'statement_sha256': '1' * 64,
                 'descriptor': {'epoch': '1', 'offline_valid_until': None, 'target': {'patch_number': '1'}}}
        assigned = run.current_grant = (grant, '2' * 64)
        run.synchronize = Mock(return_value=grant)
        event = {'next': 1, 'result': 1, 'provider': {'wrapping': ['software'], 'wrapped_entries': 1},
                 'selection': {'generation': '2', 'epoch': '1', 'grant_sha256': assigned[1], 'patch_number': '1'}}
        signed = SimpleNamespace(digest=grant['statement_sha256'], payload={
            'artifact': {'sha256': '3' * 64}, 'license_type': 'paid', 'variant_id': 'paid-first',
            'signer_key_id': 'key'})
        self.enterContext(patch.object(p4.wire, 'verify_statement', return_value=signed))

        def check(ops):
            traffic = p4.DeviceTraffic(selection={'statement': {}}, attempts=ops,
                                       operations=[(operation, 200) for operation in ops])
            run.check_paid_update('paid-first', assigned, event, traffic, None)

        operations = ['authority', 'check', 'delivery', 'challenge', 'redeem']
        check(operations)
        expected = {'generation': '2', 'epoch': '1', 'grant_sha256': assigned[1], 'patch_number': '1'}
        self.assertEqual(run.grants, {'assignment': expected, 'signed_check': expected})
        for missing in operations:
            with self.subTest(missing=missing), self.assertRaises(p4.LifecycleError):
                check([name for name in operations if name != missing])
        signed.payload['artifact']['sha256'] = 'x' * 64
        with self.assertRaisesRegex(p4.LifecycleError, 'signed paid image'):
            check(operations)

    def test_owned_cleanup_and_gate_precede_any_evidence(self):
        self.enterContext(patch.object(fixture, 'validate_paths', return_value=self.root))
        record = p4.json_file(p4.ROOT / 'docs/validation/hardening-p6-android-repair-20261230.json')
        record.pop('cleanup')
        run = Mock(env={'TMPDIR': str(self.root)})
        run.run.return_value = record
        self.enterContext(patch.object(fixture, 'Fixture', return_value=run))
        run.cleanup.side_effect = p4.LifecycleError('cleanup failed')
        with self.assertRaisesRegex(p4.LifecycleError, 'cleanup failed'):
            fixture.execute(None)
        self.assertEqual(list(self.root.iterdir()), [])
        run.summary.assert_not_called()
        run.cleanup.side_effect = None
        run.summary.return_value = {'schema': 'fixture'}
        record['unsigned_statement_probe']['statement_signatures_sent'] = 1
        with self.assertRaisesRegex(p4.LifecycleError, 'replay'):
            fixture.execute(None)
        self.assertEqual(list(self.root.iterdir()), [])
        record['unsigned_statement_probe']['statement_signatures_sent'] = 0
        fixture.execute(None)
        self.assertEqual({p.name for p in self.root.iterdir()}, {fixture.REPAIR, fixture.RECEIPT, fixture.REPORT})
        self.assertTrue(p4.json_file(self.root / fixture.REPORT)['valid'])
        self.assertEqual(p4.json_file(self.root / fixture.REPAIR)['cleanup'], 'complete')

    def test_failure_reports_only_scoped_paid_checks_and_allowlisted_updater_codes(self):
        run = self.make_run()
        run.phase = 'paid-delivery-and-offline-recovery'
        run.android_failures = {'update-journal', 'update-failed', 'private-raw-log'}
        run.installation = 'private-id'
        run.patches = {'paid-first': {'patch_number': 1}}
        grant = {'generation': '1', 'descriptor': {
            'target': {'patch_number': '1'}, 'offline_valid_until': None, 'epoch': '1'}}
        assigned = run.current_grant = (grant, 'private-hash')
        run.check = Mock(return_value=(*assigned, {'client_id_hash': run.installation}))
        traffic = p4.DeviceTraffic(attempts=['check', 'redeem', 'private-path'],
                                   operations=[('check', 200), ('redeem', 403), ('private-path', 404)])
        run.proxy = SimpleNamespace(current=traffic)
        event = {'result': -1, 'next': 0, 'selection': {'next_reason': 'not_yet_valid'},
                 'provider': {'wrapping': [], 'wrapped_entries': 0, 'signing': ['private-key']}}
        with self.assertRaisesRegex(p4.LifecycleError, 'Paid update lacks'):
            run.check_paid_update('paid-first', assigned, event, traffic, None)
        with redirect_stderr(io.StringIO()) as output:
            run.failure_diagnostic()
        serialized = output.getvalue()
        self.assertNotIn('private', serialized)
        detail = json.loads(serialized.removeprefix('Android fixture diagnostic '))
        self.assertEqual(detail['http']['redeem'], {'attempts': 1, 'statuses': [403]})
        self.assertEqual(detail['updater'], ['update-failed', 'update-journal'])
        self.assertEqual(detail['paid'], {
            'assignment_matches': True, 'verified_check': True, 'checked_patch_matches': True,
            'unbounded': True, 'next_matches': False, 'redeemed': False, 'wrapping': False,
            'wrapped_entries': False, 'selection_matches': False, 'selection_ready': False,
            'next_reason': 'not_yet_valid', 'result': -1,
        })
        event['selection']['next_reason'] = 'private-reason'
        with self.assertRaises(p4.LifecycleError):
            run.check_paid_update('paid-first', assigned, event, traffic, None)
        self.assertIsNone(run.paid_checks['next_reason'])

    def test_shutdown_requires_clean_lsof_no_match_on_every_port(self):
        run = self.make_run()
        run.lsof = '/usr/sbin/lsof'
        run.go_port, run.pg_port = 41000, 41001
        run.server = Mock()
        run.proxy = SimpleNamespace(server_port=41002)
        device = fixture.Android.__new__(fixture.Android)
        device.run, device.adb_process, device.process = run, Mock(), Mock()
        device.adb_port, device.console = 41003, 5554
        self.enterContext(patch.object(p4.Lifecycle, 'cleanup'))
        idle = self.enterContext(patch.object(fixture, 'wait_netsim_idle'))
        invoke = self.enterContext(patch.object(subprocess, 'run'))
        invoke.return_value = subprocess.CompletedProcess([], 1, b'', b'')
        device.confirm_adb_stopped()
        idle.assert_called_once_with(run)
        run.cleanup()
        self.assertEqual([call.args[0][3] for call in invoke.call_args_list],
                         [f'-iTCP:{p}' for p in (41003, 5554, 5555, 41000, 41002, 41001)])
        for status, out, err in ((0, b'', b''), (1, b'p123', b''), (1, b'', b'warning'), (2, b'', b'')):
            invoke.return_value = subprocess.CompletedProcess([], status, out, err)
            with self.subTest(status=status, out=out, err=err), self.assertRaises(p4.LifecycleError):
                device.confirm_adb_stopped()
        invoke.side_effect = subprocess.TimeoutExpired('lsof', 5)
        with self.assertRaises(subprocess.TimeoutExpired):
            device.confirm_adb_stopped()
        self.assertEqual(idle.call_count, 6)

    def test_only_inspect_the_staged_network_simulator_and_reject_ambiguous_output(self):
        run = self.make_run()
        run.lsof = '/usr/sbin/lsof'
        helper = run.sdk / 'emulator/netsimd'
        helper.parent.mkdir()
        helper.touch()
        invoke = self.enterContext(patch.object(subprocess, 'run'))
        invoke.return_value = subprocess.CompletedProcess([], 1, b'', b'')
        self.assertTrue(fixture.netsim_idle(run))
        self.assertEqual(invoke.call_args.args[0], [run.lsof, '-nP', '-a', '-d', 'txt', '-Fp', helper])
        invoke.return_value = subprocess.CompletedProcess([], 0, b'p1234\nftxt\n', b'')
        self.assertFalse(fixture.netsim_idle(run))
        run.android = Mock()
        with patch.object(p4.Lifecycle, 'spawn') as spawn, self.assertRaisesRegex(p4.LifecycleError, 'in use'):
            run.spawn('emulator', [])
        spawn.assert_not_called()
        for status, out, err in ((0, b'', b''), (1, b'p123\n', b''), (1, b'', b'warning'), (2, b'', b'')):
            invoke.return_value = subprocess.CompletedProcess([], status, out, err)
            with self.subTest(status=status, out=out, err=err), self.assertRaises(p4.LifecycleError):
                fixture.netsim_idle(run)

    def test_network_simulator_must_stay_idle_even_after_late_activity(self):
        clock = [0]
        self.enterContext(patch.object(fixture.time, 'monotonic', side_effect=lambda: clock[0]))
        self.enterContext(patch.object(fixture.time, 'sleep', side_effect=lambda _: clock.__setitem__(0, clock[0] + 1)))
        inspect = self.enterContext(patch.object(fixture, 'netsim_idle', side_effect=[True, False, True, True, True]))
        fixture.wait_netsim_idle(None)
        self.assertEqual(clock[0], 4)
        inspect.side_effect = None
        inspect.return_value = True
        fixture.wait_netsim_idle(None)
        self.assertEqual(clock[0], 6)
        inspect.return_value = False
        with self.assertRaisesRegex(p4.LifecycleError, 'did not become idle'):
            fixture.wait_netsim_idle(None)
        self.assertEqual(clock[0], 66)

    def test_summary_excludes_service_credentials_and_local_paths(self):
        run = self.make_run()
        run.patch_tool = self.root / 'patch'
        run.patch_tool.write_bytes(b'patch')
        run.release_pin = lambda: b'pin'
        run.app_id = 'fixture-app'
        run.patch_key = ({'key_id': 'sha256:' + 'b' * 64}, ['private'])
        run.manifest = {'workspace_revision': 'd' * 40, 'libflutter_sha256': 'e' * 64}
        run.enrollment, run.delivery, run.payload_hashes = [], [], {}
        run.android = SimpleNamespace(app_uid=10100, pids=[100, 101])
        run.grants, run.offline = {}, {}
        run.receipt.update(database_runtime={'driver': 'sqlite', 'path': str(self.root)},
                           service_origin='https://127.0.0.1:1234', workspace_source={},
                           inputs={'server_build': {}, 'server_sha256': 'f' * 64, 'password': 'private'})
        evidence = {'cleanup': 'complete', 'artifact_sha256': '2' * 64, 'installed_grant': {},
                    'unsigned_statement_probe': {'statement_sha256': 'a' * 64}}
        receipt = run.summary(evidence)
        self.assertEqual(receipt['schema'], 'open-shorebird.p6-android-fixture')
        for forbidden in (str(self.root), '127.0.0.1', 'private', 'p4-lifecycle', 'stock-publisher'):
            self.assertNotIn(forbidden, json.dumps(receipt))


if __name__ == '__main__':
    unittest.main()
