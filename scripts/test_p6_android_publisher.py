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
            patches={}, event=Mock(), app_route='/apps/test', release_route='/apps/test/releases/8',
            receipt={'release_id': 8},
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

    def publications(self):
        run = self.fixture
        apk, expected, _, run.installed_yaml = self.package()
        run.work, run.distribution, run.patch_tool = apk.parent, apk, 'diff-tool'
        run.verify_android_yaml = Mock()
        run.target = expected['scope']['target']
        run.target_id = wire.target_id(**expected['scope'])
        run.authority = SimpleNamespace(release=expected['scope']['release'])
        run.authority_document = {'delegation': {}}
        run.patch_key = ({'key_id': 'sha256:' + 'c' * 64}, [])
        files = SimpleNamespace(apk=apk, base=run.work / 'base.so', paid=run.work / 'first.so',
                                paid_second=run.work / 'second.so', manifest_sha256=run.target['manifest_sha256'])
        files.paid.write_bytes(b'first')
        files.paid_second.write_bytes(b'second')
        run.payload_hashes = dict(paid_sha256=p4.digest(files.paid), paid_second_sha256=p4.digest(files.paid_second))
        rows = []
        run.api.send = Mock(return_value={'patches': rows})
        self.enterContext(patch.object(publisher, '_issuer', side_effect=lambda *args: args[2:]))
        self.enterContext(patch.object(publisher, '_upload'))

        def command(step, argv):
            if step == 'rust-native-diff':
                _, base, image, diff = argv
                self.assertEqual(base, files.base)
                diff.write_bytes(b'diff-' + image.read_bytes())
            else:
                self.assertEqual(step, 'approve-native-patch')
                payload = p4.json_file(argv[argv.index('--payload') + 1])
                self.assertEqual(payload['artifact'], publisher._blob(argv[argv.index('--artifact') + 1]))
                p4.write_json(argv[0], payload)

        run.command = command

        def verify(payload, authority, now, *, registering):
            self.assertIs(authority, run.authority)
            self.assertTrue(registering)
            return wire.Signed('patch-artifact', wire.canonical_json(payload), payload, ())

        self.enterContext(patch.object(wire, 'verify_statement', side_effect=verify))

        def mutation(run, kind, route, **fields):
            if kind == 'reserve':
                return dict(patch_id=str(40 + len(rows)), patch_number=str(5 + len(rows)))
            if kind == 'artifact-create':
                payload = fields['statement']
                patch_id = 40 + len(rows)
                artifact = dict(id=patch_id + 10, patch_id=patch_id, platform='android', arch=p4.ARCH,
                                hash=payload['artifact']['sha256'], size=int(payload['transport']['size']))
                rows.insert(0, dict(patch_id=patch_id, patch_number=int(payload['patch_number']), release_id=8,
                                    is_rolled_back=False, artifacts=[artifact]))
                return dict(artifact_id=str(artifact['id']), upload_url='unused')
            if kind == 'mapping':
                self.assertEqual(route, run.release_route + '/variants/' + ('paid-first' if len(rows) == 1 else 'paid-second'))
                self.assertEqual(fields['target']['artifact_hash'], rows[0]['artifacts'][0]['hash'])

        return files, rows, mutation

    def test_signed_native_patches_share_base_and_recheck_both_projections(self):
        run = self.fixture
        files, rows, mutation = self.publications()
        with patch.object(publisher, '_mutation', side_effect=mutation):
            first = publisher.publish(run, files)
            second = publisher.publish(run, files, 'paid-second')
        for index, (record, image) in enumerate(((first, files.paid), (second, files.paid_second))):
            variant = ('paid-first', 'paid-second')[index]
            directory = run.work / ('publish-' + variant)
            signed = p4.json_file(directory / 'statement.json')
            self.assertEqual((signed['variant_id'], signed['patch_number']), (variant, str(5 + index)))
            self.assertEqual(record, dict(variant=variant, patch_id=40 + index, patch_number=5 + index,
                                          statement_sha256=wire.H(wire.canonical_json(signed)),
                                          artifact_sha256=p4.digest(image),
                                          transport_sha256=wire.H(b'diff-' + image.read_bytes())))
        for item, key, wrong in ((rows[1], 'patch_id', 41), (rows[1], 'patch_number', 6),
                                 (rows[1]['artifacts'][0], 'hash', second['artifact_sha256']),
                                 (rows[0]['artifacts'][0], 'size', 1), (rows[0], 'is_rolled_back', True)):
            with self.subTest(key=key), patch.dict(item, {key: wrong}), self.assertRaises(p4.LifecycleError):
                publisher._check_patches(run, run.patches)

    def test_reject_reused_image_and_nonincreasing_reservation(self):
        run = self.fixture
        files, _, mutation = self.publications()
        with patch.object(publisher, '_mutation', side_effect=mutation):
            publisher.publish(run, files)
        with patch.object(publisher, '_mutation') as reserve:
            with patch.object(files, 'paid_second', files.paid), self.assertRaisesRegex(p4.LifecycleError, 'images'):
                publisher.publish(run, files, 'paid-second')
            reserve.assert_not_called()
            reserve.return_value = dict(patch_id='41', patch_number='5')
            with self.assertRaisesRegex(p4.LifecycleError, 'increasing'):
                publisher.publish(run, files, 'paid-second')

    def test_eligibility_checks_authenticated_receipt_and_both_server_records(self):
        run = self.fixture
        files, rows, mutation = self.publications()
        with patch.object(publisher, '_mutation', side_effect=mutation):
            publisher.publish(run, files)
            publisher.publish(run, files, 'paid-second')
        for action in ('rollback', 'rollforward'):
            request = str(uuid.uuid4())
            run.cas = Mock(return_value=dict(version=3, request_id=request, expected_generation='3',
                                             expected_delegation_sha256='e' * 64))
            receipt = dict(version=3, request_id=request, generation='3', delegation_sha256='e' * 64,
                           action=action, patch_id='40')
            for key, wrong in (('action', 'promote'), ('patch_id', '41'), ('generation', '4'),
                               ('delegation_sha256', 'a' * 64), ('request_id', str(uuid.uuid4()))):
                run.api.send = Mock(return_value={**receipt, key: wrong})
                with self.subTest(key=key), self.assertRaisesRegex(p4.LifecycleError, 'receipt'):
                    publisher.eligibility(run, 'paid-first', action)
                self.assertEqual(run.api.send.call_count, 1)
            run.api.send = Mock(side_effect=[receipt, {'patches': rows}])
            with self.assertRaisesRegex(p4.LifecycleError, 'eligibility'):
                publisher.eligibility(run, 'paid-first', action)
            rows[1]['is_rolled_back'] = action == 'rollback'
            run.api.send = Mock(side_effect=[receipt, {'patches': rows}])
            self.assertEqual(publisher.eligibility(run, 'paid-first', action), receipt)
            self.assertEqual(run.api.send.call_args_list[0].args,
                             ('POST', run.release_route + '/patches/40/' + action, {**run.cas.return_value, 'action': action}))
            run.api.send.assert_called_with('GET', run.release_route + '/patches')
            self.assertIs(run.patches['paid-first']['is_rolled_back'], action == 'rollback')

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
