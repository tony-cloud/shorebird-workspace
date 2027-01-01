"""Check the direct paid fixture without starting a server, signer or Android device."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

import p4_lifecycle as p4
import p6_android_apk as apk
import p6_android_fixture as fixture
import p6_android_publisher as publisher
import p6_android_transition_evidence as transitions

INSTALLATION_KEY = 'p256-sha256:' + '1' * 64


def challenge_pair(run, now):
    enroll = run.phase == 'account-binding'
    grant, digest = run.current_grant
    request = dict(version=3, action='enroll' if enroll else 'native-key', app_id=run.app_id,
                   release_version=p4.VERSION, target_id=run.target_id, client_id_hash=run.installation,
                   generation=run.authority.generation, epoch='0' if enroll else grant['descriptor']['epoch'],
                   grant_sha256=None if enroll else digest, installation_key_id=INSTALLATION_KEY,
                   requested_key_id=INSTALLATION_KEY if enroll else p4.wire.b64url(b'x' * 12))
    challenge = {k: v for k, v in request.items() if k != 'version'}
    challenge.update(audience=run.origin, binding_revision='1', expires_at=str(now + 60),
                     nonce=p4.wire.b64(b'y' * 32))
    return request, dict(version=3, challenge=challenge)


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
        second = self.root / 'second'
        second.write_bytes(b'second')
        result = apk.Apk(apk=artifact, base=artifact, paid=artifact, paid_second=second, engine=artifact,
                         yaml=artifact, manifest_sha256='c' * 64, keystore=artifact, password=artifact,
                         signer_sha256='b' * 64, verifier=artifact)
        # Test roots and tracked sources can live on different volumes in CI.
        with patch.object(apk, 'build', return_value=result), patch.object(fixture, 'direct', side_effect=lambda p: p):
            self.assertEqual(run.prepare_app(), result)
        self.assertEqual(run.payload_hashes['paid_second_sha256'], p4.digest(second))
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
        android.app_uid, android.pids, android.nonces = None, [], set()
        start = self.enterContext(patch.object(p4.Android, 'start'))

        def launch(pid, uid, package_uid=None, nonce=None):
            start.return_value = (nonce or f'{pid:032x}', str(pid))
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
        self.assertEqual(launch(1234, 10100), (f'{1234:032x}', '1234'))
        with self.assertRaisesRegex(p4.LifecycleError, 'nonce'):
            launch(1235, 10100, nonce=f'{1234:032x}')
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
        run.record_transition = Mock()
        run.assert_storage_credentials = Mock()
        run.offline_boot = Mock()
        sleep = self.enterContext(patch.object(fixture.time, 'sleep'))
        return run, assign, sleep

    def test_device_clock_lag_delays_only_the_single_paid_update(self):
        run, assign, sleep = self.grant_clock([b'98\n', b'99\n', b'100\n'])
        def launch(*args, **kwargs):
            self.assertEqual(run.android.command.call_count, 3)
            return {}, None

        run.launch.side_effect = launch
        run.paid_step('assign-first', 'paid-first', 'base', 'offline-first')
        self.assertEqual(run.current_grant[0]['descriptor']['not_before'], '100')
        assign.assert_called_once()
        self.assertEqual(sleep.call_count, 2)
        run.launch.assert_called_once_with('update', 'base', ui=True)
        run.offline_boot.assert_called_once_with('offline-first', 'paid-first')
        for call in run.android.command.call_args_list:
            self.assertEqual(call.args, ('grant-device-time', 'shell', 'date', '+%s'))

    def test_ready_device_clock_needs_one_observation(self):
        run, assign, sleep = self.grant_clock([b'101\r\n'])
        run.assign('paid-first')
        assign.assert_called_once()
        run.android.command.assert_called_once()
        sleep.assert_not_called()

    def test_initial_base_waits_for_the_verified_grant_before_forwarding_and_removes_hook(self):
        run, _, sleep = self.grant_clock([b'98\n', b'100\n'])
        traffic = p4.DeviceTraffic(query={'request': {}}, selection={'signed': 'original'})
        run.proxy = SimpleNamespace(current=traffic, authorize_delivery=None)
        run.check = Mock(return_value=({'descriptor': {'not_before': '100'}}, 'digest', {'client_id_hash': 'id'}))
        event = dict(result=0, integrity={'outcome': 'passed'},
                     provider={'signing': [], 'wrapping': [], 'wrapped_entries': 0})

        def launch(*args, **kwargs):
            run.proxy.authorize_delivery(traffic.query, traffic.selection)
            self.assertEqual(run.android.command.call_count, 2)
            self.assertEqual(traffic.selection, {'signed': 'original'})
            return event, traffic

        run.launch.side_effect = launch
        run.initial_base()
        run.check.assert_called_once_with(traffic, 'base')
        run.launch.assert_called_once_with('update', 'base', ui=True)
        sleep.assert_called_once()
        self.assertIsNone(run.proxy.authorize_delivery)
        run.check.side_effect = p4.LifecycleError('invalid signature')
        with self.assertRaisesRegex(p4.LifecycleError, 'invalid signature'):
            run.initial_base()
        self.assertEqual(run.android.command.call_count, 2)
        self.assertIsNone(run.proxy.authorize_delivery)

    def challenge_clock(self):
        run = self.make_run()
        run.origin, run.app_id = 'https://127.0.0.1:3443', '11111111-1111-4111-8111-111111111111'
        run.installation, run.target_id = '7' * 64, '3' * 64
        run.authority = SimpleNamespace(generation='1')
        run.phase = 'account-binding'
        run.current_grant = ({'descriptor': {'epoch': '1'}}, '2' * 64)
        run.binding = dict(binding_revision='1', installation_key_id=INSTALLATION_KEY)
        run.android = Mock()
        clock = SimpleNamespace(elapsed=0, time=lambda: 100)
        clock.monotonic = lambda: clock.elapsed
        clock.sleep = lambda seconds: setattr(clock, 'elapsed', clock.elapsed + seconds)
        self.enterContext(patch.object(fixture, 'time', clock))
        return run, clock, challenge_pair(run, 100)

    def test_challenge_waits_for_device_then_logs_only_clock_deltas(self):
        run, _, pair = self.challenge_clock()
        run.android.command.side_effect = [b'99\n', b'100\n']
        with redirect_stderr(io.StringIO()) as output:
            run.before_challenge(*pair)
        timing = json.loads(output.getvalue().removeprefix('Android challenge timing '))
        self.assertEqual(timing, dict(phase='account-binding', outcome='ready', polls=2,
                                      initial_delta_seconds=-1, final_delta_seconds=0, elapsed_ms=200))
        self.assertEqual(run.challenge_timings, [timing])
        for call in run.android.command.call_args_list:
            self.assertEqual(call.args, ('challenge-device-time', 'shell', 'date', '+%s'))
        self.assertIsNone(fixture.CHALLENGE_DEADLINE.get())

    def test_extra_challenges_keep_one_failure_and_block_acceptance(self):
        run, _, _ = self.challenge_clock()
        run.android.command.return_value = b'100'
        with redirect_stderr(io.StringIO()) as output:
            for phase in fixture.CHALLENGE_PHASES:
                run.phase = phase
                run.before_challenge(*challenge_pair(run, 100))
            run.require_challenge_windows()
            for _ in range(20):
                with self.assertRaises(p4.LifecycleError):
                    run.before_challenge(*challenge_pair(run, 100))
            with self.assertRaises(p4.LifecycleError):
                run.require_challenge_windows()
        self.assertEqual(run.android.command.call_count, 5)
        self.assertEqual(len(run.challenge_timings), 6)
        self.assertEqual(run.challenge_timings[-1]['outcome'], 'invalid-context')
        self.assertEqual(output.getvalue().count('Android challenge timing '), 6)

    def test_concurrent_enrollment_challenges_cannot_share_a_phase_or_retry(self):
        run, _, pair = self.challenge_clock()
        run.android.command.return_value = b'100'
        barrier = threading.Barrier(8, timeout=5)

        def attempt(_):
            barrier.wait()
            try:
                run.before_challenge(*pair)
            except p4.LifecycleError:
                return False
            return True

        with redirect_stderr(io.StringIO()) as output, ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(8))), 1)
            run.phase = 'assign-first'
            with self.assertRaises(p4.LifecycleError):
                run.before_challenge(*challenge_pair(run, 100))
        run.android.command.assert_called_once()
        self.assertEqual([row['outcome'] for row in run.challenge_timings], ['ready', 'invalid-context'])
        self.assertEqual(output.getvalue().count('Android challenge timing '), 2)

    def test_challenge_rejects_invalid_context_expiry_unavailable_and_bad_clock(self):
        run, _, pair = self.challenge_clock()
        for raw, outcome in ((b'160\n', 'expired'), (b'99 secret', 'invalid-device-time'),
                             (p4.LifecycleError('private'), 'device-time-unavailable')):
            run.challenge_timings.clear()
            run.clock_issue = None
            run.android.command.side_effect = [raw]
            with self.subTest(outcome=outcome), redirect_stderr(io.StringIO()) as output:
                with self.assertRaises(p4.LifecycleError):
                    run.before_challenge(*pair)
                run.failure_diagnostic()
                self.assertNotIn('private', output.getvalue())
                self.assertNotIn(INSTALLATION_KEY, output.getvalue())
                failure = json.loads(output.getvalue().splitlines()[-1].removeprefix('Android fixture diagnostic '))
                self.assertEqual(failure['challenge_timings'][0]['outcome'], outcome)
        run.android.command.reset_mock()
        for field, value in (('audience', 'https://other.test'), ('binding_revision', '2'),
                             ('expires_at', '100'), ('expires_at', '161')):
            run.challenge_timings.clear()
            with self.subTest(field=field), patch.dict(pair[1]['challenge'], {field: value}), \
                    redirect_stderr(io.StringIO()), self.assertRaises(p4.wire.WireError):
                run.before_challenge(*pair)
        run.android.command.assert_not_called()

    def test_challenge_deadline_bounds_last_poll_and_rejects_a_late_success(self):
        run, clock, pair = self.challenge_clock()

        def delayed(*args, **kwargs):
            if clock.elapsed == 0:
                clock.elapsed = 4.9
                return b'99'
            if clock.elapsed < 9:
                clock.elapsed = 9.4
                return b'99'
            self.assertAlmostEqual(kwargs['timeout'], 0.4)
            clock.elapsed = 10
            return b'100'

        run.android.command.side_effect = delayed
        with redirect_stderr(io.StringIO()), self.assertRaisesRegex(p4.LifecycleError, 'challenge window'):
            run.before_challenge(*pair)
        self.assertEqual(run.challenge_timings[0]['outcome'], 'timeout')
        self.assertEqual(run.challenge_timings[0]['polls'], 3)
        self.assertIsNone(fixture.CHALLENGE_DEADLINE.get())

    def test_invalid_device_clock_fails_before_update(self):
        run, _, sleep = self.grant_clock([b'', b'99\n100\n', b'-1', b'253402300800', b'100 private'])
        for _ in range(5):
            with self.assertRaisesRegex(p4.LifecycleError, 'invalid UTC'):
                run.paid_step('assign-first', 'paid-first', 'base', 'offline-first')
            self.assertEqual(run.clock_issue, 'invalid-device-time')
        run.launch.assert_not_called()
        sleep.assert_not_called()

    def test_persistent_device_clock_lag_fails_before_update(self):
        run, assign, _ = self.grant_clock([b'99\n'])
        with patch.object(fixture.time, 'monotonic', side_effect=[0, 1, 16]), \
                self.assertRaisesRegex(p4.LifecycleError, 'did not reach'):
            run.paid_step('assign-first', 'paid-first', 'base', 'offline-first')
        self.assertEqual(run.clock_issue, 'grant-not-yet-valid-on-device')
        assign.assert_called_once()
        run.launch.assert_not_called()

    def test_paid_delivery_requires_assignment_signed_image_and_complete_exchange(self):
        run = self.make_run()
        run.authority = Mock()
        run.patch_key = ({'key_id': 'key'}, [])
        run.publications = {'paid-first': {'artifact_sha256': '3' * 64, 'statement_sha256': '1' * 64,
                                           'transport_sha256': '4' * 64}}
        run.patches = {'paid-first': {'patch_number': 1}}
        grant = {'generation': '2', 'statement_sha256': '1' * 64,
                 'descriptor': {'epoch': '1', 'offline_valid_until': None, 'target': {'patch_number': '1'}}}
        assigned = run.current_grant = (grant, '2' * 64)
        run.synchronize = Mock(return_value=grant)
        event = {'next': 1, 'result': 1, 'provider': {'wrapping': ['software'], 'wrapped_entries': 1},
                 'selection': {'generation': '2', 'epoch': '1', 'grant_sha256': assigned[1], 'patch_number': '1',
                               'next_reason': 'ready'}}
        signed = SimpleNamespace(digest=grant['statement_sha256'], payload={
            'artifact': {'sha256': '3' * 64}, 'license_type': 'paid', 'variant_id': 'paid-first',
            'signer_key_id': 'key', 'transport': {'sha256': '4' * 64}})
        self.enterContext(patch.object(p4.wire, 'verify_statement', return_value=signed))

        def check(ops):
            traffic = p4.DeviceTraffic(selection={'statement': {}}, attempts=ops,
                                       operations=[(operation, 200) for operation in ops])
            return run.check_paid_update('paid-first', assigned, event, traffic, None)

        operations = ['authority', 'check', 'delivery', 'challenge', 'redeem']
        self.assertEqual(check(operations), signed.payload)
        for bad in (operations[::-1], operations + ['challenge'], operations + ['events']):
            with self.subTest(ops=bad), self.assertRaises(p4.LifecycleError):
                check(bad)
        for field, value in (('next_reason', 'not_yet_valid'), ('result', True)):
            with self.subTest(field=field), patch.dict(event if field == 'result' else event['selection'],
                                                       {field: value}), self.assertRaises(p4.LifecycleError):
                check(operations)
        for missing in operations:
            with self.subTest(missing=missing), self.assertRaises(p4.LifecycleError):
                check([name for name in operations if name != missing])
        signed.payload['artifact']['sha256'] = 'x' * 64
        with self.assertRaisesRegex(p4.LifecycleError, 'signed paid image'):
            check(operations)

    def test_check_requires_accepted_prior_and_enrolled_key_even_on_a_valid_signed_response(self):
        run = self.make_run()
        run.authority = SimpleNamespace(generation='1', signed=SimpleNamespace(digest='d' * 64))
        run.target_id = 'a' * 64
        run.binding = {'installation_key_id': 'bound-key'}
        previous = {'epoch': '4', 'grant_sha256': 'b' * 64}
        run.transitions.append({'selection': previous})
        prior = dict(previous, generation='1', delegation_sha256='d' * 64)
        query = {'channel': 'stable', 'prior': prior}
        grant = {'target_id': run.target_id, 'installation_key_id': 'bound-key',
                 'descriptor': {'target': {'kind': 'patch'}, 'offline_valid_until': None}}
        checked = grant, 'c' * 64, query
        self.enterContext(patch.object(p4.Lifecycle, 'check', return_value=checked))
        self.assertEqual(run.check(None, 'patch'), checked)
        for document, field, value in ((prior, 'epoch', '3'), (prior, 'grant_sha256', None),
                                       (prior, 'delegation_sha256', 'e' * 64), (query, 'channel', 'beta'),
                                       (grant, 'installation_key_id', 'other'), (grant, 'target_id', 'f' * 64)):
            with self.subTest(field=field), patch.dict(document, {field: value}), self.assertRaises(p4.LifecycleError):
                run.check(None, 'patch')

    def test_rollforward_cannot_change_the_base_grant_or_request_paid_delivery(self):
        run = self.make_run()
        run.current_grant = ({'descriptor': {'epoch': '5'}}, 'original')
        run.launch = Mock(return_value=({'result': 0}, p4.DeviceTraffic(attempts=['authority', 'check', 'delivery'])))
        run.synchronize = Mock()
        self.enterContext(patch.object(publisher, 'eligibility'))
        with self.assertRaisesRegex(p4.LifecycleError, 'exchange'):
            run.change_eligibility('rollforward')

        def changed(*args):
            run.current_grant = ({'descriptor': {'epoch': '6'}}, 'replacement')

        run.synchronize.side_effect = changed
        with self.assertRaisesRegex(p4.LifecycleError, 'preserve'):
            run.change_eligibility('rollforward')

    def test_direct_run_records_all_transitions_and_replays_against_the_final_repair(self):
        run = self.make_run()
        sample = p4.ROOT / 'docs/validation/android-paid-3504-20270101/sqlite'
        evidence = p4.json_file(sample / fixture.REPAIR)
        summary = p4.json_file(sample / fixture.RECEIPT)
        summary.update(version=2, paid_second_sha256='a' * 64, apk_size='1024',
                       manifest_sha256=evidence['artifact_verification']['manifests'][0]['manifest_sha256'])
        run.patch_key = ({'key_id': summary['patch_signer_key_id']}, [])
        run.payload_hashes = {'packaged_engine_sha256': evidence['engine_sha256']}
        run.target_id = transitions.target_id(summary)
        run.authority = SimpleNamespace(generation='1', signed=SimpleNamespace(digest='d' * 64))
        authority = dict(generation='1', delegation_sha256='d' * 64)
        run.port, run.distribution = 1234, 'local.apk'
        run.origin, run.app_id = 'https://127.0.0.1:1234', summary['app_id']
        run.proxy = SimpleNamespace(storage_authorization=[False], authorize_delivery=None, before_challenge=None)
        run.preflight = run.start_database = run.bootstrap_service = run.verify_android_yaml = Mock()
        run.prepare_app = Mock()
        android = Mock(app_uid=summary['app_uid'], pids=[])
        self.enterContext(patch.object(fixture, 'Android', return_value=android))
        self.enterContext(patch.object(publisher, 'release'))
        run.wait_device_time = Mock()

        def publish(owner, _artifacts, variant):
            first = variant == 'paid-first'
            owner.patches[variant] = dict(patch_id=10 if first else 11, patch_number=1 if first else 2)
            return dict(**owner.patches[variant], variant=variant, transport_sha256=('b' if first else 'c') * 64,
                        statement_sha256=summary['statement_sha256'] if first else 'e' * 64,
                        artifact_sha256=summary['paid_sha256'] if first else summary['paid_second_sha256'])

        def grant(epoch, variant):
            paid = run.publications.get(variant, {})
            target = dict(kind='patch' if paid else 'base', artifact_hash=paid.get('artifact_sha256'),
                          patch_number=str(paid['patch_number']) if paid else None)
            descriptor = dict(epoch=str(epoch), variant_id=variant if paid else 'free', not_before=str(epoch),
                              target=target, license_type='paid' if paid else 'free', offline_valid_until=None)
            return (dict(**authority, descriptor=descriptor, target_id=run.target_id,
                         installation_key_id=INSTALLATION_KEY if paid else None, statement_sha256=paid.get('statement_sha256')),
                    f'{epoch:064x}')

        def assign(variant, **_):
            run.current_grant = grant(int(run.current_grant[0]['descriptor']['epoch']) + 1, variant)

        def eligibility(owner, variant, action):
            self.assertEqual(variant, 'paid-first')
            self.assertEqual(owner.transitions[-1]['stage'], 'offline-lower' if action == 'rollback' else 'offline-base')
            return dict(**authority, version=3, action=action, patch_id='10',
                        request_id='12345678-1234-4123-8123-12345678900' + ('1' if action == 'rollback' else '2'))

        self.enterContext(patch.object(publisher, 'publish', side_effect=publish))
        self.enterContext(patch.object(publisher, 'eligibility', side_effect=eligibility))
        assign_api = self.enterContext(patch.object(p4.Lifecycle, 'assign', side_effect=assign))
        check = self.enterContext(patch.object(p4.Lifecycle, 'check'))
        statement = self.enterContext(patch.object(p4.wire, 'verify_statement'))
        provider = evidence['launches'][0]['provider']
        numbers = {'base': 0, 'paid-first': 1, 'paid-second': 2}

        def launch(action, content, *, ui):
            index = len(run.transitions)
            stage, before, after, result, attempts = transitions.STAGES[index]
            expected = 'enroll' if stage == 'enroll' else 'update' if attempts else 'probe'
            self.assertEqual((action, content, ui), (expected, before, True))
            if stage == 'enroll':
                run.binding = {'binding_revision': '1', 'installation_key_id': INSTALLATION_KEY}
            if stage == 'clean-base':
                accepted = grant(1, 'base')
            elif stage == 'rollback':
                accepted = grant(5, 'base')
            else:
                accepted = run.current_grant
            previous = run.transitions[-1]['selection'] if index else dict(epoch='0', grant_sha256=None)
            prior = dict(**authority, epoch=previous['epoch'], grant_sha256=previous['grant_sha256'])
            request = dict(prior=prior, client_id_hash='7' * 64, channel='stable')
            traffic = run.proxy.current = p4.DeviceTraffic(
                attempts=list(attempts), operations=[(op, 200) for op in attempts],
                query={'request': request}, selection={'statement': 'private-response'})
            check.return_value = (*accepted, request)
            if stage == 'clean-base':
                run.proxy.authorize_delivery(traffic.query, traffic.selection)
            else:
                self.assertIsNone(run.proxy.authorize_delivery)
            if 'challenge' in attempts:
                now = int(fixture.time.time())
                android.command.return_value = str(now).encode()
                run.proxy.before_challenge(*challenge_pair(run, now))
            if after != 'base':
                paid = run.publications[after]
                statement.return_value = SimpleNamespace(digest=paid['statement_sha256'], payload=dict(
                    artifact={'sha256': paid['artifact_sha256']}, transport={'sha256': paid['transport_sha256']},
                    variant_id=after, license_type='paid', signer_key_id=run.patch_key[0]['key_id']))
            selection = dict(**run.grant_identity(accepted), version=3,
                             next_reason='selected_base' if after == 'base' else 'ready')
            keys = provider if index > 1 else dict(provider, wrapping=[], wrapped_entries=0,
                                                    signing=provider['signing'] if index else [])
            android.pids.append(30000 + index)
            return dict(content=before, rendered_content=before, running=numbers[before], next=numbers[after],
                        selection=selection, result=result, provider=keys, integrity={'outcome': 'passed'},
                        app_data_sha256=evidence['expected_data_sentinel_sha256'], nonce=f'{index:032x}',
                        process_id=android.pids[-1]), traffic

        def repair(owner, recovered, _mutator):
            self.assertEqual(owner.transitions[-1]['stage'], 'offline-regrant')
            self.assertEqual(recovered['selection']['epoch'], '6')
            evidence['installed_grant'] = run.grant_identity(owner.current_grant)
            probe = evidence['unsigned_statement_probe']
            probe['grant_sha256'] = owner.current_grant[1]
            android.pids.extend(row['process_id'] for row in (probe, *evidence['launches']))
            return evidence

        run.launch = launch
        self.enterContext(patch.object(fixture.repair, 'exercise', side_effect=repair))
        with redirect_stderr(io.StringIO()) as log:
            result = run.run()
        self.assertEqual(log.getvalue().count('Android challenge timing '), 5)
        self.assertIsNone(run.proxy.before_challenge)
        self.assertEqual([call.args[0] for call in assign_api.call_args_list],
                         ['paid-first', 'paid-second', 'paid-first', 'paid-first'])
        self.assertEqual(android.offline.call_count, 5)
        self.assertEqual(run.wait_device_time.call_count, 6)
        summary.update(transitions=run.transitions, publications=list(run.publications.values()),
                       installed_grant=result['installed_grant'], process_ids=android.pids, distinct_processes=18)
        serialized = json.dumps(summary)
        self.assertNotIn('private-', serialized)
        self.assertNotIn(INSTALLATION_KEY, serialized)
        transitions.check_transitions(json.loads(serialized), result)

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
        replay = self.enterContext(patch.object(transitions, 'check_transitions'))
        record['unsigned_statement_probe']['statement_signatures_sent'] = 1
        with self.assertRaisesRegex(p4.LifecycleError, 'replay'):
            fixture.execute(None)
        self.assertEqual(list(self.root.iterdir()), [])
        record['unsigned_statement_probe']['statement_signatures_sent'] = 0
        replay.side_effect = ValueError('invalid transitions')
        with self.assertRaisesRegex(ValueError, 'invalid transitions'):
            fixture.execute(None)
        self.assertEqual(list(self.root.iterdir()), [])
        replay.side_effect = None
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
        run.payload_hashes = {}
        run.android = SimpleNamespace(app_uid=10100, pids=[100, 101])
        run.target = {'primary': {'size': '123'}, 'manifest_sha256': '8' * 64}
        run.receipt.update(database_runtime={'driver': 'sqlite', 'path': str(self.root)},
                           service_origin='https://127.0.0.1:1234', workspace_source={},
                           inputs={'server_build': {}, 'server_sha256': 'f' * 64, 'password': 'private'})
        evidence = {'cleanup': 'complete', 'artifact_sha256': '2' * 64, 'installed_grant': {},
                    'unsigned_statement_probe': {'statement_sha256': 'a' * 64}}
        receipt = run.summary(evidence)
        self.assertEqual(receipt['schema'], 'open-shorebird.p6-android-fixture')
        self.assertEqual(receipt['version'], 2)
        for forbidden in (str(self.root), '127.0.0.1', 'private', 'p4-lifecycle', 'stock-publisher'):
            self.assertNotIn(forbidden, json.dumps(receipt))


if __name__ == '__main__':
    unittest.main()
