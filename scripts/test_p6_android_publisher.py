"""Offline boundary checks for the direct Android publication fixture."""

from copy import deepcopy
import json
from pathlib import Path
import ssl
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid
import zipfile

import hardened_lifecycle as lifecycle
import p4_lifecycle as p4
import p6_android_publisher as publisher
import selection_v3 as wire


class PublicationTest(unittest.TestCase):
    def setUp(self):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        server = Mock()
        server.poll.return_value = None
        origin = 'https://127.0.0.1:9090'
        self.fixture = SimpleNamespace(
            app_id=str(uuid.uuid4()), selected={'toolchain_id': 'sha256:' + 'a' * 64},
            platform='android', runtime_profile='native-aot', origin=origin, port=9090, go_port=9091,
            server=server, processes=[server], client_tls=tls, api=p4.Api(9090, tls, 'test'),
            proxy=SimpleNamespace(server_address=('127.0.0.1', 9090), upstream=9091),
            server_env=dict(SERVER_HOST='127.0.0.1', SERVER_BASE_URL=origin, STORAGE_DRIVER='local'),
        )

    def test_require_owned_verified_service(self):
        run = self.fixture
        publisher._service(run)
        for obj, key, wrong in ((run, 'origin', 'https://example.invalid'), (run, 'processes', []),
                                (run.api, 'port', 8080), (run.api, 'token', None), (run.proxy, 'upstream', 8080)):
            with self.subTest(field=key), patch.object(obj, key, wrong), self.assertRaises(p4.LifecycleError):
                publisher._service(run)
        run.client_tls.check_hostname = False
        with self.assertRaises(p4.LifecycleError):
            publisher._service(run)
        run.client_tls.check_hostname = True
        run.server.poll.return_value = 1
        with self.assertRaises(p4.LifecycleError):
            publisher._service(run)

    def test_grant_matches_loopback_service_object_kind_and_size(self):
        origin = self.fixture.origin
        for kind in ('packages', 'patches'):
            route = (f'/storage/upload/releases/staging-v3/{kind}/{uuid.uuid4()}'
                     f'?expires={int(time.time()) + 600}&size=49&token=' + 'A' * 43)
            self.assertEqual(publisher._upload_route(origin, origin + route, kind, 49), route)
            for bad in ('https://example.invalid' + route, 'https://127.0.0.1:8080' + route,
                        origin + '@example.invalid' + route, origin + route + '#fragment',
                        origin + route.replace(kind, '../objects'), origin + route.replace(kind, 'wrong'),
                        origin + route.replace('size=49', 'size=48'), origin + route + '&size=49',
                        origin + route.split('?')[0] + '?expires=1&size=49&token=' + 'B' * 43):
                with self.assertRaises(p4.LifecycleError):
                    publisher._upload_route(origin, bad, kind, 49)

    def test_release_metadata_authenticated_storage_anonymous_and_no_redirect(self):
        run = self.fixture
        with patch.object(publisher.http.client, 'HTTPSConnection') as connection:
            conn = connection.return_value
            response = conn.getresponse.return_value
            response.read.return_value = b'{}'
            response.status = 201
            publisher._transfer(run, 'POST', '/metadata', b'a', 1, 'multipart/form-data')
            self.assertEqual(conn.request.call_args.kwargs['headers']['Authorization'], 'Bearer test')
            response.status = 200
            publisher._transfer(run, 'PUT', '/storage/upload/', b'b', 1, 'application/octet-stream')
            self.assertNotIn('Authorization', conn.request.call_args.kwargs['headers'])
            self.assertEqual(connection.call_args.args, ('127.0.0.1', run.port))
            self.assertIs(connection.call_args.kwargs['context'], run.client_tls)
            response.status = 307
            with self.assertRaises(p4.LifecycleError):
                publisher._transfer(run, 'PUT', '/storage/upload/', b'b', 1, 'application/octet-stream')
            self.assertEqual(conn.request.call_count, 3)

    def test_reject_receipt_from_another_request_or_authority(self):
        run = self.fixture
        request = str(uuid.uuid4())
        run.cas = Mock(return_value={'version': 3, 'request_id': request, 'expected_generation': '1',
                                     'expected_delegation_sha256': 'b' * 64})
        receipt = {'version': 3, 'request_id': request, 'generation': '1',
                   'delegation_sha256': 'b' * 64, 'patch_id': '4', 'patch_number': '2'}
        run.api.send = Mock(return_value=receipt)
        self.assertEqual(publisher._mutation(run, 'reserve', '/patches'), receipt)
        for key, value in (('generation', '2'), ('request_id', str(uuid.uuid4())),
                           ('delegation_sha256', 'c' * 64)):
            run.api.send.return_value = {**receipt, key: value}
            with self.assertRaises(p4.LifecycleError):
                publisher._mutation(run, 'reserve', '/patches')

    def package(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        modules = [{'platform': 'android', 'arch': 'aarch64', 'measurement': 'sha256:' + 'd' * 64}]
        raw = wire.canonical_json({'modules': modules, 'contract_version': 2, 'development_exceptions': False})
        compiled = ('security_profile: hardened\ntoolchain_id: ' + self.fixture.selected['toolchain_id'] +
                    '\nshorebird_build_manifest: v2.' + wire.b64url(raw) + '.test.test\n').encode()
        files = SimpleNamespace(base=root / 'base.so', apk=root / 'test.apk', manifest_sha256=wire.H(raw))
        files.base.write_bytes(b'base')
        with zipfile.ZipFile(files.apk, 'w') as apk:
            apk.writestr('lib/arm64-v8a/libapp.so', b'base')
            apk.writestr('lib/arm64-v8a/libflutter.so', b'engine')
            apk.writestr(lifecycle.LOADER_PATHS['android'], compiled)
        scope = publisher._scope(self.fixture, files)
        expected = {'scope': scope, 'signer_sha256': 'e' * 64, 'engine_sha256': wire.H(b'engine'),
                    'yaml_sha256': wire.H(compiled)}
        measured = dict(app_id=self.fixture.app_id, release_version=p4.VERSION, platform='android',
                        arch='aarch64', host_abi_hash=None, base_artifact_hash=wire.H(b'base'),
                        runtime_profile='native-aot')
        report = dict(
            verified=True, content_verified=True, distribution_verified=True, stage='final-host',
            modules=modules, manifests=[dict(path=lifecycle.LOADER_PATHS['android'], manifest_sha256=wire.H(raw))],
            distribution=dict(status='verified', evidence='apk-signing', package=p4.PACKAGE,
                              version_code='1', signer_sha256=[expected['signer_sha256']]),
            publication_targets=[dict(scope=measured, manifest_sha256=wire.H(raw),
                                      compiled_yaml_sha256=wire.H(compiled), baseline_sha256=wire.H(b'base'))])
        return files.apk, expected, report, compiled

    def test_snapshot_verifier_passes_exact_record_and_returns_only_packaged_policy(self):
        apk, expected, report, compiled = self.package()
        with patch.object(publisher.subprocess, 'run') as invoke:
            invoke.return_value.stdout = b'non-report status\n' + json.dumps(report).encode()
            self.assertEqual(publisher._verify(apk, expected['scope'], expected, 'flutter'), compiled)
            self.assertEqual(invoke.call_args.args[0], [
                'flutter', '--no-version-check', 'shorebird-verify-artifact', '--platform=android',
                '--stage=final-host', '--target-arch=aarch64',
                '--record-manifest=' + expected['scope']['target']['manifest_sha256'], f'--artifact={apk}'])
            self.assertTrue(invoke.call_args.kwargs['check'])

    def test_changed_build_inputs_stop_before_release_or_patch_reservation(self):
        apk, expected, _, _ = self.package()
        run = self.fixture
        run.api.send = Mock()
        run.selected['security_profile'] = 'hardened'
        run.signer_cert = expected['signer_sha256']
        run.receipt = {'apk': {'sha256': '0' * 64}}
        run.payload_hashes = {'base_sha256': wire.H(b'base'), 'paid_sha256': wire.H(b'paid')}
        run.distribution = apk
        run.authority = SimpleNamespace(release=expected['scope']['release'])
        run.target = expected['scope']['target']
        artifacts = SimpleNamespace(apk=apk, base=apk.parent / 'base.so', paid=apk.parent / 'paid.so',
                                    signer_sha256=run.signer_cert, manifest_sha256=run.target['manifest_sha256'])
        with self.assertRaisesRegex(p4.LifecycleError, 'before publication'):
            publisher.release(run, artifacts)
        artifacts.paid.write_bytes(b'wrong')
        with self.assertRaisesRegex(p4.LifecycleError, 'native images changed'):
            publisher.publish(run, artifacts)
        run.api.send.assert_not_called()

    def test_snapshot_rejects_changed_scope_base_engine_policy_or_apk(self):
        apk, expected, _, _ = self.package()
        changed = deepcopy(expected['scope'])
        changed['target']['arch'] = 'arm'
        with self.assertRaises(p4.LifecycleError):
            publisher._verify(apk, changed, expected, 'unused')
        for field in ('engine_sha256', 'yaml_sha256', 'base_artifact_hash', 'primary'):
            altered = deepcopy(expected)
            if field == 'primary':
                altered['scope']['target']['primary']['size'] = '1'
            elif field == 'base_artifact_hash':
                altered['scope']['target'][field] = '0' * 64
            else:
                altered[field] = '0' * 64
            with self.subTest(field=field), self.assertRaises(p4.LifecycleError):
                publisher._verify(apk, altered['scope'], altered, 'unused')

    def test_reject_verified_report_for_different_signer_or_target(self):
        _, expected, report, compiled = self.package()
        target = report['publication_targets'][0]
        for obj, field, wrong in ((report['distribution'], 'signer_sha256', ['0' * 64]),
                                  (target['scope'], 'app_id', str(uuid.uuid4())),
                                  (target, 'baseline_sha256', '0' * 64),
                                  (target, 'compiled_yaml_sha256', '0' * 64),
                                  (target, 'manifest_sha256', '0' * 64)):
            with self.subTest(field=field), patch.dict(obj, {field: wrong}), self.assertRaises(p4.LifecycleError):
                publisher._check_report(json.dumps(report), compiled, expected['scope'], expected['signer_sha256'])


if __name__ == '__main__':
    unittest.main()
