"""Exercise the Android repair driver without starting a device or a signing process."""

import base64
from copy import deepcopy
import io
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

import hardened_lifecycle as hardened
import p4_lifecycle as p4
import p6_android_repair as repair
import verify_export_surface as surface


class RepairTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        run = self.run_fixture = p4.Lifecycle.__new__(p4.Lifecycle)
        run.work, run.project, run.log = work, work, None
        run.phase = 'p6-android-repair'
        run.args = SimpleNamespace(observation_timeout=1, build_diagnostics=False)
        run.android_failures = set()
        run.distribution = work / 'published-release.apk'
        run.keystore, run.keystore_password = work / 'private-key', work / 'private-password'
        run.verifier_env = {'SHOREBIRD_ANDROID_SIGNING_CERT_SHA256': 'f' * 64}
        run.flutter = work / 'flutter'
        run.signer_cert = 'f' * 64
        run.selected = dict(security_profile='hardened', toolchain_id='sha256:' + 'a' * 64,
                            release_root='private-root', min_delegations_version=2)
        modules = [dict(platform='android', arch='aarch64', measurement='sha256:' + 'a' * 64)]
        raw = json.dumps(dict(modules=modules, contract_version=2, development_exceptions=False)).encode()
        encoded = base64.urlsafe_b64encode(raw).decode().rstrip('=')
        run.installed_yaml = (
            'base_url: https://127.0.0.1:1234\nauto_update: false\nsecurity_profile: hardened\n'
            f'toolchain_id: {run.selected["toolchain_id"]}\nshorebird_build_manifest: v2.{encoded}.sig.trust\n'
        ).encode()
        run.verify_android_yaml = Mock(return_value=run.installed_yaml)
        with zipfile.ZipFile(run.distribution, 'w') as apk:
            apk.writestr(hardened.LOADER_PATHS['android'], run.installed_yaml)
            apk.writestr(repair.ENGINE, b'engine')
        run.target = dict(platform='android', arch='aarch64', runtime_profile='native-aot',
                          manifest_sha256=p4.wire.H(raw))
        self.verifier = dict(verified=True, content_verified=True, distribution_verified=True,
                             distribution={'status': 'verified', 'private': 'private-detail'}, stage='final-host',
                             manifests=[dict(path=hardened.LOADER_PATHS['android'], manifest_sha256=p4.wire.H(raw))],
                             modules=modules)
        run.receipt = dict(host=dict(platform='android', environment='emulator', avd='fixture',
                                     api_level=34, abi=repair.ABI),
                           apk=dict(sha256=p4.digest(run.distribution)),
                           inputs=dict(apk_signer_certificate_sha256=run.signer_cert),
                           workspace_source={'workspace': dict(head='b' * 40, dirty=True)})
        run.proxy = SimpleNamespace(current=p4.DeviceTraffic())
        run.patches = {'paid-first': {'patch_number': 1}}
        run.port = 1234
        run.installation = 'installation'
        grant = dict(generation='4', statement_sha256='c' * 64,
                     descriptor=dict(epoch='2', target=dict(patch_number='1')))
        run.current_grant = grant, 'd' * 64
        run.check = Mock(return_value=(*run.current_grant, {'client_id_hash': run.installation}))
        self.recovered = dict(
            nonce='0' * 32, process_id=100, content='paid-first', rendered_content='paid-first',
            running=1, next=1, result=None, app_data_sha256=p4.wire.H(b'9' * 32),
            selection=dict(version=3, generation='4', epoch='2', grant_sha256='d' * 64,
                           patch_number='1', next_reason='ready'),
            provider=dict(store='AndroidKeyStore', signing=['software'], wrapping=['software'], wrapped_entries=9),
        )
        android = run.android = p4.Android.__new__(p4.Android)
        android.run, android.avd, android.reversed = run, 'fixture', run.port
        android.data_marker, android.tools = '9' * 32, work
        android.process, android.owns_listener = Mock(), Mock(return_value=True)
        android.process.poll.return_value = None
        android.command, run.command = Mock(side_effect=self.adb), Mock(side_effect=self.command)
        self.starts, self.installs = [], []
        self.inject = lambda index, event, traffic: None
        self.messages = ['Integrity check passed (102 us)\nIntegrity check passed (8 us)',
                         'Integrity check passed (100 us)\nIntegrity check passed (7 us)',
                         'integrity check failed: config_digest_mismatch (127 us)',
                         'integrity check failed: module_mismatch (42 us)',
                         'Integrity check passed (130 us)\nIntegrity check passed (10 us)']
        required = set(surface.PLATFORM_BUDGETS['android'].required_shorebird_substrings)
        symbols = sorted(required.union(surface.V3_PROVIDER_REQUIRED_EXPORTS,
                                        (f'shorebird_public_{i}' for i in range(10))))
        record = dict(basename='libflutter.so', os='android', arch='arm64', role='runtime', format='elf',
                      sha256=p4.wire.H(b'engine'), size=6, elf_debug_info=False, export_count=len(symbols),
                      export_counts=dict(boringssl=0, dart_api=0, rust_internal=0, shorebird=len(symbols)),
                      exports_by_category={'shorebird': symbols})
        record['container'] = [str(work / 'private-engine')]
        self.enterContext(patch.object(repair, 'inventory', return_value=dict(
            errors=[], inputs=[str(work)], record_count=1, records=[record])))
        self.enterContext(patch.object(hardened, 'flip_measured_byte', return_value=b'Engine'))

    def command(self, step, argv, **kwargs):
        if step == 'verify-p6-android-final-host':
            self.assertIn('--record-manifest=' + self.run_fixture.target['manifest_sha256'], argv)
            self.assertIn('--stage=final-host', argv)
            self.assertEqual(kwargs['env']['SHOREBIRD_RELEASE_ROOT'], 'private-root')
            self.assertNotIn('SHOREBIRD_TOKEN', kwargs['env'])
            return json.dumps(self.verifier).encode()
        if step == 'verify-distribution-apk-signer':
            return ('Signer #1 certificate SHA-256 digest: ' + self.run_fixture.signer_cert).encode()
        if step == 'align-tampered-apk':
            shutil.copyfile(argv[-2], argv[-1])
        elif step == 'sign-tampered-apk':
            self.assertIn('file:' + str(self.run_fixture.keystore_password), argv)
            shutil.copyfile(argv[-1], argv[-2])
        else:
            self.fail(step)

    def adb(self, step, *argv, **kwargs):
        if step == 'confirm-repair-avd':
            return b'fixture'
        if step == 'record-log-boundary':
            return b'1000000000.123456789'
        if step == 'replace-fixture-apk':
            self.assertEqual(argv[:2], ('install', '-r'))
            self.installs.append(Path(argv[-1]))
            return b'Success\n'
        if step == 'cold-start-app':
            self.starts.append((argv[-1], argv[-4], self.run_fixture.android.reversed))
            return b'Status: ok'
        if step == 'app-process-id':
            return str(100 + len(self.starts)).encode()
        if step == 'read-app-observation':
            self.assertEqual(argv, ('logcat', '-d', '--pid', str(100 + len(self.starts)),
                                    '-T', '1000000000.123456789'))
            index = len(self.starts) - 1
            action, nonce, _ = self.starts[-1]
            event = deepcopy(self.recovered)
            event.update(nonce=nonce, data_marker='9' * 32)
            traffic = self.run_fixture.proxy.current
            if action == 'refused-update':
                event.update(content='base', running=0, next=0, provider=None, selection=None, result=-1)
            elif action == 'update':
                self.assertEqual(traffic.mutation, 'unsigned-statement')
                traffic.attempts = ['authority', 'check']
                traffic.operations = [('authority', 200), ('check', 200)]
                traffic.unsigned_statement_served = True
                event['result'] = -1
            self.inject(index, event, traffic)
            return ('private-detail ' + self.messages[index] + '\nP4_LIVE ' + json.dumps(event)).encode()
        if step == 'read-rendered-app':
            return b'P4 content: base' if self.starts[-1][0] == 'refused-update' else b'P4 content: paid-first'
        self.assertIn(step, ('disconnect-private-loopback', 'connect-private-loopback', 'cold-stop-app',
                             'inspect-rendered-app', 'remove-rendered-app-snapshot'))
        return b''

    def exercise(self):
        return repair.exercise(self.run_fixture, self.recovered, p4.tamper_auto_update)

    def test_paid_offline_recovery_and_refusals_record_only_scoped_evidence(self):
        result = self.exercise()
        self.assertTrue(result['accepted'] and result['data_preserved'])
        self.assertEqual(result['data_sentinel_source'], 'android-app-private')
        self.assertEqual([item['variant'] for item in result['launches']], list(hardened.EXPECTED))
        self.assertEqual([item['app_outcome'] for item in result['launches']],
                         ['paid-first', 'base', 'base', 'paid-first'])
        self.assertEqual([port for _, _, port in self.starts], [1234, None, 1234, 1234, None])
        self.assertEqual(result['startup_cost']['samples_us'], [100, 130])
        self.assertEqual(result['launches'][0]['admission_samples_us'], [100, 7])
        self.assertEqual(result['unsigned_statement_probe']['statement_signatures_sent'], 0)
        self.assertEqual(result['unsigned_statement_probe']['provider_callbacks'], 'unobserved')
        self.assertEqual(result['unsigned_statement_probe']['service_operations'], [['authority', 200], ['check', 200]])
        self.assertEqual([path.name for path in self.installs],
                         ['p6-tampered-config.apk', 'p6-replaced-engine.apk', 'published-release.apk'])
        with zipfile.ZipFile(self.installs[0]) as apk:
            self.assertIn(b'base_url: https://127.0.0.1:1234\nauto_update: true', apk.read(hardened.LOADER_PATHS['android']))
        for private in ('private-', '9' * 32, str(self.run_fixture.work), '127.0.0.1'):
            self.assertNotIn(private, json.dumps(result))

    def test_wrong_module_reason_restores_distribution(self):
        self.messages[3] = self.messages[2]
        with self.assertRaisesRegex(repair.LifecycleError, 'replaced-engine'):
            self.exercise()
        self.assertEqual(self.installs[-1], self.run_fixture.distribution)

    def test_refusal_service_request_restores_distribution(self):
        self.inject = lambda i, e, t: t.attempts.append('check') if i == 2 else None
        with self.assertRaisesRegex(repair.LifecycleError, 'tampered-config'):
            self.exercise()
        self.assertEqual(self.installs[-1], self.run_fixture.distribution)

    def test_changed_private_data_restores_distribution(self):
        self.inject = lambda i, e, t: e.update(data_marker='b' * 32) if i == 2 else None
        with self.assertRaisesRegex(p4.LifecycleError, 'Persisted app data changed'):
            self.exercise()
        self.assertEqual(self.installs[-1], self.run_fixture.distribution)

    def test_provider_drift_rejects_even_when_key_count_matches(self):
        self.inject = lambda i, e, t: e['provider'].update(signing=['unknown']) if i == 4 else None
        with self.assertRaisesRegex(repair.LifecycleError, 'AndroidKeyStore'):
            self.exercise()

    def test_reinstalled_grant_must_match_original(self):
        self.inject = lambda i, e, t: e['selection'].update(epoch='3') if i == 4 else None
        with self.assertRaisesRegex(p4.LifecycleError, 'durable grant'):
            self.exercise()

    def test_unsigned_statement_must_not_reach_key_service(self):
        self.inject = lambda i, e, t: t.attempts.append('challenge') if i == 0 else None
        with self.assertRaisesRegex(repair.LifecycleError, 'Unsigned statement'):
            self.exercise()
        self.assertFalse(self.installs)

    def test_unsigned_statement_needs_authority_and_check_success(self):
        self.inject = lambda i, e, t: t.operations.pop(0) if i == 0 else None
        with self.assertRaisesRegex(repair.LifecycleError, 'Unsigned statement'):
            self.exercise()
        self.assertFalse(self.installs)

    def test_reject_unverified_release_before_launch(self):
        self.verifier['distribution_verified'] = False
        with self.assertRaisesRegex(repair.LifecycleError, 'final-host'):
            self.exercise()
        self.assertFalse(self.starts)

    def test_reject_foreign_signer_before_launch(self):
        self.run_fixture.receipt['inputs']['apk_signer_certificate_sha256'] = 'c' * 64
        with self.assertRaisesRegex(repair.LifecycleError, 'distribution'):
            self.exercise()
        self.assertFalse(self.starts)

    def test_proxy_removes_only_the_statement_signatures(self):
        traffic = p4.DeviceTraffic('unsigned-statement')
        proxy = p4.Proxy.__new__(p4.Proxy)
        proxy.server = SimpleNamespace(current=traffic, upstream=1, client=None, authorize_delivery=None)
        proxy.headers, proxy.rfile = {'Content-Length': '2', 'Host': 'localhost'}, io.BytesIO(b'{}')
        proxy.path, proxy.command, proxy.send_bytes = p4.CHECK, 'POST', Mock()
        signed = dict(version=3, statement=dict(payload='original', signatures=['signature']),
                      selection=dict(payload='grant', signatures=['selection-signature']))
        with patch.object(p4.http.client, 'HTTPSConnection') as connect:
            response = connect.return_value.getresponse.return_value
            response.status, response.read.return_value = 200, json.dumps(signed).encode()
            proxy.forward()
        self.assertTrue(traffic.unsigned_statement_served)
        self.assertEqual(traffic.selection, signed)
        self.assertEqual(json.loads(proxy.send_bytes.call_args.args[1]),
                         {**signed, 'statement': dict(payload='original', signatures=[])})


class RepairCliTest(unittest.TestCase):
    def test_repair_requires_full_android_run(self):
        self.assertFalse(p4.parser().parse_args([]).android_p6_repair)
        for flags in (['--runtime', 'interpreter'], ['--runtime', 'native-aot', '--preflight-only'],
                      ['--runtime', 'native-aot', '--android-image', 'other']):
            with self.subTest(flags=flags), patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit):
                p4.main(['--android-p6-repair', *flags])

    def test_sidecar_only_appears_after_successful_cleanup(self):
        for fail in (False, True):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as root, patch.object(p4, 'Lifecycle') as cls:
                output = Path(root) / 'p4.json'
                sidecar = Path(root) / 'work/p6-android-repair.json'
                run = cls.return_value
                run.status, run.receipt, run.repair_evidence = 'passed', {}, {'accepted': True}

                def cleanup():
                    self.assertFalse(sidecar.exists())
                    if fail:
                        raise p4.LifecycleError('cleanup failed')

                run.cleanup.side_effect = cleanup
                status = p4.main(['--runtime', 'native-aot', '--database', 'sqlite', '--android-p6-repair',
                                  '--work-dir', str(sidecar.parent), '--output', str(output)])
                self.assertEqual(status, 1 if fail else 0)
                self.assertEqual(sidecar.exists(), not fail)
                if not fail:
                    self.assertEqual(json.loads(sidecar.read_bytes()), {'accepted': True, 'cleanup': 'complete'})
                self.assertNotIn('accepted', json.loads(output.read_bytes()))


if __name__ == '__main__':
    unittest.main()
