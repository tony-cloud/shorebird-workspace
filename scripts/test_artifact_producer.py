#!/usr/bin/env python3
"""P2 distribution, provenance, member safety and immutable staging tests."""

from __future__ import annotations

import base64
import argparse
import copy
import hashlib
import io
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError
import zipfile

import artifact_catalog as ac
import artifact_members as members
import artifact_producer as producer
import build_hardened_artifact_inputs as native
from artifact_routes import (BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, CATALOG_V4, ENGINE_PREFIX, IOS_RELEASE_ROUTE,
                             maven_route, sdk_route)
import dart_sdk_lock as sdk
import generate_p2_fixtures as fixtures
from package_android_maven import check_pom, package
import package_macos_framework as macos
import release_trust as release
from test_inventory_release_binaries import build_macho
from test_ios_interpreter_route import write_graph
from validate_hardening_contracts import canonical_json, validate_artifact_catalog


class CatalogV4Fixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory(prefix='p2-fixture-tests-')
        cls.addClassCleanup(directory.cleanup)
        cls.root = Path(directory.name) / 'fixture'
        fixtures.generate(cls.root)
        cls.matrix = ac.strict_loads((cls.root / 'fixtures.json').read_bytes())['distributions']

    def fixture(self, profile='hardened'):
        expected = self.matrix[profile]
        local = self.root / expected['distribution_path'] / 'bin' / 'internal'
        store = self.root / expected['store_path']
        descriptor = ac.strict_loads((local / 'toolchain_security.json').read_bytes())
        root = base64.b64decode(descriptor['release_root'])
        trust_bundle = (local / 'shorebird_release_trust.json').read_bytes()
        trust = ac.strict_loads((local / ac.TRUST_FILE.name).read_bytes())
        verified = release.verify_bundle(trust_bundle, root, descriptor['min_delegations_version'], production=True)
        return expected, store, trust, verified, trust_bundle

    def verify(self, profile='hardened', *, data=None, signature=None, **overrides):
        expected, store, trust, verified, _ = self.fixture(profile)
        pins = {field: expected[field] for field in ('engine_revision', 'upstream_engine_revision', 'toolchain_id',
                                                    'catalog_sha256', 'diversification_profile_id')}
        pins.update(release_trust=verified, profile=profile)
        pins.update(overrides)
        return ac.verify_catalog((store / CATALOG_V4).read_bytes() if data is None else data,
                                 (store / (CATALOG_V4 + '.sig')).read_bytes() if signature is None else signature,
                                 trust, **pins)[0]

    def test_same_engine_distinct_catalogs_maven_and_installed_sdk_bytes(self):
        distinct = {name: set() for name in ('catalog', 'identity', 'sdk', 'patch', 'font', 'pom', 'jar')}
        for profile, expected in self.matrix.items():
            catalog = self.verify(profile)
            self.assertEqual(catalog['engine_revision'], fixtures.ENGINE)
            self.assertEqual(catalog['contract_version'], 4)
            self.assertEqual(catalog['origins']['project-artifacts']['base_url'], fixtures.CUSTOM_URL)
            routes = {entry['path']: entry for entry in catalog['artifacts']}
            for route in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES):
                self.assertEqual((routes[route]['host'], routes[route]['platform']), ('any', 'any'))
                self.assertTrue(routes[route]['required'] and routes[route]['members'])
            for route in producer.OFFICIAL_COMPANIONS:
                self.assertEqual((routes[route]['revision'], routes[route]['class']),
                                 (fixtures.UPSTREAM, 'official-unchanged'))
            distinct['catalog'].add(expected['catalog_sha256'])
            distinct['identity'].add(expected['toolchain_id'])
            lock = sdk.check(self.root / expected['distribution_path'])
            self.assertEqual(lock['contract_version'], '2')
            self.assertEqual(len(lock['assets']), 6)
            self.assertEqual(lock['catalog_sha256'], expected['catalog_sha256'])
            common = self.root / expected['store_path']
            for name, route in (
                    ('sdk', sdk_route('linux-x64')), ('patch', 'tools/patch-linux-x64.zip'),
                    ('font', ENGINE_PREFIX + 'darwin-arm64/font-subset.zip'),
                    ('pom', maven_route('flutter_embedding_release', 'pom', custom=True)),
                    ('jar', maven_route('flutter_embedding_release', 'jar', custom=True))):
                entry = next(item for item in catalog['artifacts'] if item['path'] == route)
                path = common / producer.relative_path(entry, catalog)
                self.assertEqual(ac._sha256_file(path), (entry['sha256'], entry['size']))
                distinct[name].add(entry['sha256'])
                if name in ('sdk', 'patch', 'font'):
                    index = common / 'members' / (entry['members']['sha256'] + '.tsv')
                    self.assertEqual(ac._sha256_file(index), (entry['members']['sha256'], entry['members']['size']))
                    self.assertEqual(members.render(members.measure_zip(path)), index.read_bytes())
                if name == 'pom':
                    self.assertEqual(check_pom(path, 'flutter_embedding_release', expected['custom_version']),
                                     {'arm64_v8a_release', 'armeabi_v7a_release', 'x86_64_release'})
        self.assertTrue(all(len(values) == 2 for values in distinct.values()), distinct)

    def test_source_closure_rejects_missing_flutter_workspace_lock(self):
        _, store, _, _, _ = self.fixture()
        source = members.measure_zip(store / BOOTSTRAP_SOURCES)
        packages = members.measure_zip(store / BOOTSTRAP_PACKAGES)
        entries = {
            BOOTSTRAP_SOURCES: {'tooling_proof': {'cli_lock_sha256': source['pubspec.lock'].sha256}},
            BOOTSTRAP_PACKAGES: {'tooling_proof': {
                'flutter_lock_sha256': packages['flutter/packages/flutter_tools/pubspec.lock'].sha256}},
        }
        source.pop('flutter/pubspec.lock')
        with self.assertRaisesRegex(producer.ProducerError, r'required file or lock digest for flutter/pubspec\.lock'):
            producer._check_tooling_closure(entries, {BOOTSTRAP_SOURCES: source, BOOTSTRAP_PACKAGES: packages},
                                            fixtures.FIXTURE_LOCK, None, fixture=True)

    def test_mixed_pair_wrong_identity_profile_lineage_and_pins(self):
        _, diversified, _, _, _ = self.fixture('hardened-diversified')
        for kwargs, error in (
                ({'toolchain_id': self.matrix['hardened-diversified']['toolchain_id']}, 'toolchain_id differs'),
                ({'toolchain_id': None}, 'toolchain_id differs'),
                ({'upstream_engine_revision': fixtures.ENGINE}, 'upstream_engine_revision differs'),
                ({'catalog_sha256': '0' * 64}, 'catalog_sha256 differs'),
                ({'signature': (diversified / (CATALOG_V4 + '.sig')).read_bytes()}, 'different catalog digest'),
                ({'profile': 'hardened-diversified', 'diversification_profile_id': 'sha256:' + 'b' * 64},
                 'another diversification profile')):
            with self.subTest(kwargs=kwargs.keys()), self.assertRaisesRegex(ac.CatalogError, error):
                self.verify(**kwargs)
        with self.assertRaisesRegex(ac.CatalogError, 'requires a hardened catalog'):
            self.verify('hardened', data=(diversified / CATALOG_V4).read_bytes())

    def test_changed_canonical_bytes_and_expired_delegation(self):
        _, store, _, _, bundle = self.fixture()
        original = (store / CATALOG_V4).read_bytes()
        tampered = original.replace(b'custom.shorebird.test', b'custom.example.test')
        with self.assertRaisesRegex(ac.CatalogError, 'catalog_sha256 differs'):
            self.verify(data=tampered)
        with self.assertRaisesRegex(ac.CatalogError, 'not in canonical JSON form'):
            self.verify(data=original + b'\n')
        with self.assertRaisesRegex(ac.CatalogError, 'expired'):
            self.verify(at='2046-01-01T00:00:00Z')
        unrelated_key = ac.ed25519_public_key(b'\x0f' * 32)
        wrong_root = release.root_payload([unrelated_key], version=1, threshold=1, expires_at='2040-01-01T00:00:00Z')
        with self.assertRaisesRegex(release.TrustError, 'threshold'):
            release.verify_bundle(bundle, canonical_json(wrong_root), production=True)

    def test_v4_rejects_unknown_fields_unsafe_routes_and_wrong_hosts(self):
        original = self.verify()
        cases = (
            ('tools/patch-linux-x64.zip', {'host': 'linux-arm64'}, 'host and platform'),
            (sdk_route('linux-x64'), {'members': None}, 'need a member index'),
            (sdk_route('linux-x64'), {'path': ENGINE_PREFIX + '../artifacts.zip'}, 'unsafe engine route'),
            (sdk_route('linux-x64'), {'members': {'sha256': 'a' * 64, 'size': 4, 'extra': True}}, 'unknown property'),
            (maven_route('flutter_embedding_release', 'jar', custom=True),
             {'path': maven_route('flutter_embedding_release', 'jar', custom=False)}, 'module and version'),
        )
        for route, change, expected in cases:
            with self.subTest(route=route, change=change):
                catalog = copy.deepcopy(original)
                entry = next(item for item in catalog['artifacts'] if item['path'] == route)
                entry.update(change)
                self.assertIn(expected, '\n'.join(validate_artifact_catalog(catalog)))

    def test_v2_lock_rejects_missing_index_host_and_wrong_profile(self):
        distribution = self.root / self.matrix['hardened']['distribution_path']
        text = (distribution / sdk.LOCK_PATH).read_text()
        row = next(line for line in text.splitlines() if line.startswith('asset dart-sdk-linux-x64.zip'))
        for changed, message in (
            (text.replace(row + '\n', ''), 'each supported host'),
            (text.replace(row, ' '.join(row.split()[:4])), 'each supported host'),
            (text.replace('security_profile hardened\n', 'security_profile hardened-diversified\n'),
             'disagrees with security_profile'),
            (text + 'toolchain_id sha256:' + 'f' * 64 + '\n', 'duplicate toolchain_id'),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(sdk.LockError, message):
                sdk.parse(changed)

    def test_signed_universal_vector_has_only_unsuffixed_arm64_route(self):
        directory = self.root.parent / 'universal'
        fixtures.generate(directory, universal_analyzer=True)
        expected = ac.strict_loads((directory / 'fixtures.json').read_bytes())['distributions']['hardened']
        store = directory / expected['store_path']
        data = (store / CATALOG_V4).read_bytes()
        _, _, trust, verified, _ = self.fixture()
        catalog, _ = ac.verify_catalog(data, (store / (CATALOG_V4 + '.sig')).read_bytes(), trust,
                                       profile='hardened', release_trust=verified,
                                       engine_revision=expected['engine_revision'],
                                       upstream_engine_revision=expected['upstream_engine_revision'],
                                       toolchain_id=expected['toolchain_id'], catalog_sha256=expected['catalog_sha256'])
        route = 'tools/analyze-snapshot-macos-arm64'
        entries = [entry for entry in catalog['artifacts'] if entry['path'].startswith(route)]
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0]['path'], entries[0]['host'], entries[0]['platform']),
                         (route, 'any', 'darwin-arm64'))
        binary = store / route
        self.assertEqual(ac._sha256_file(binary), (entries[0]['sha256'], entries[0]['size']))
        producer._verify_analyzer(binary, 'any', require_program=False)
        with self.assertRaisesRegex(producer.ProducerError, 'no executable Mach-O program entry'):
            producer._verify_analyzer(binary, 'any')
        tampered_bytes = bytearray(binary.read_bytes())
        tampered_bytes[8:12] = bytes.fromhex('01000007')
        tampered = self.root.parent / 'wrong-fat-cpu'
        tampered.write_bytes(tampered_bytes)
        with self.assertRaisesRegex(producer.ProducerError, 'inconsistent macOS analyzer FAT header'):
            producer._verify_analyzer(tampered, 'any', require_program=False)


class IosProducerTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='p2-ios-producer-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.args = self.root / 'ios_release' / 'args.gn'
        self.args.parent.mkdir()
        self.selection = {'fork': {'flutter': {'revision': 'b' * 40}}, 'dart_sdk_revision': fixtures.DART,
                          'engine_revision': fixtures.ENGINE, 'toolchain_id': 'sha256:' + 'c' * 64,
                          'diversification_profile_id': 'sha256:' + 'd' * 64}
        profile = 'hardened-diversified'
        self.description = {'security_profile': profile, 'gn': {'shorebird_security_profile': profile,
                                                               'dart_bytecode_profile': 'private-profile'}}
        source = fixtures._fixture_build_args(IOS_RELEASE_ROUTE, 'ios-arm64', self.description, self.selection)
        self.raw = (source + '# retain original bytes in digest\n').encode()
        self.args.write_bytes(self.raw)
        self.archive = self.root / producer.relative_path({'path': IOS_RELEASE_ROUTE}, self.selection)
        self.files = fixtures._archive_entries(IOS_RELEASE_ROUTE, 'any', profile)
        self.files[producer._IOS_ENGINE] = (stat.S_IFREG | 0o755, b'measured iOS engine')
        fixtures._zip(self.archive, self.files)
        self.engine = self.args.parent / producer._IOS_ENGINE
        self.engine.parent.mkdir(parents=True)
        self.engine.write_bytes(self.files[producer._IOS_ENGINE][1])

    def measure(self, args, **options):
        return producer.measure_output(self.selection, self.description, self.root, IOS_RELEASE_ROUTE,
                                       'any', 'ios-arm64', args, **options)['component_args']['ios-arm64']

    def test_ios_measurement_binds_actual_args_and_graph(self):
        write_graph(self.args.parent)
        evidence = self.measure(self.args)
        self.assertEqual(evidence['raw_sha256'], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(evidence['diversification_profile_id'], self.selection['diversification_profile_id'])
        self.assertNotIn(b'private-profile', canonical_json(evidence))
        for name in ('shorebird_use_interpreter', 'shorebird_enable_aot_patching'):
            self.assertNotIn(name.encode(), self.raw)
            self.assertNotIn(name, evidence['fields'])
        for name in ('dart_enable_aot_patching', 'dart_enable_shorebird_interpreter', 'dart_mixed_mode',
                     'shorebird_mixed_mode'):
            self.assertEqual(evidence['fields'][name], 'true')
        for before, after, field in ((b'private-profile', b'wrong', 'dart_bytecode_profile'),
                                     (b'b' * 40, b'e' * 40, 'engine_version')):
            self.args.write_bytes(self.raw.replace(before, after))
            with self.subTest(field=field), self.assertRaisesRegex(producer.ProducerError, field):
                self.measure(self.args)

    def test_ios_requires_graph_and_cannot_reuse_component_evidence(self):
        evidence = self.measure(self.args, fixture=True)
        with self.assertRaisesRegex(producer.ProducerError, 'invalid iOS interpreter route'):
            self.measure(self.args)
        with self.assertRaisesRegex(producer.ProducerError, 'invalid iOS interpreter route'):
            self.measure(None, component_gn={'ios-arm64': self.args})
        with self.assertRaisesRegex(producer.ProducerError, 'actual args.gn'):
            self.measure(None, component_evidence={'ios-arm64': evidence})
        write_graph(self.args.parent)
        alternate = self.args.with_name('alternate.gn')
        self.args.rename(alternate)
        with self.assertRaisesRegex(producer.ProducerError, 'actual args.gn'):
            self.measure(alternate)

    def test_ios_measurement_requires_the_built_and_archived_device_engine(self):
        write_graph(self.args.parent)
        self.engine.unlink()
        with self.assertRaisesRegex(producer.ProducerError, 'missing producer object'):
            self.measure(self.args)
        self.engine.write_bytes(self.files.pop(producer._IOS_ENGINE)[1])
        fixtures._zip(self.archive, self.files)
        with self.assertRaisesRegex(producer.ProducerError, 'expected an executable regular file'):
            self.measure(self.args)

    def test_record_cli_rejects_an_engine_from_another_ios_build(self):
        write_graph(self.args.parent)
        record = self.root / 'producer.json'
        command = ['--profile', self.description['security_profile'], '--upstream-engine-revision', fixtures.UPSTREAM,
                   'record', '--payload-dir', str(self.root), '--artifact', IOS_RELEASE_ROUTE, 'any', 'ios-arm64',
                   str(self.args), '--output', str(record)]
        with (patch.object(producer, '_production_selection', return_value=(self.selection, self.description)),
              patch.object(sys, 'stderr', new_callable=io.StringIO) as errors,
              patch.object(sys, 'stdout', new_callable=io.StringIO)):
            replaced = {producer._IOS_ENGINE: (stat.S_IFREG | 0o755, b'replaced iOS engine')}
            fixtures._zip(self.archive, self.files | replaced)
            self.assertEqual(producer.main(command), 1)
            self.assertIn('differs from the verified iOS build output', errors.getvalue())
            self.assertFalse(record.exists())
            fixtures._zip(self.archive, self.files)
            self.assertEqual(producer.main(command), 0)
        measured = ac.strict_loads(record.read_bytes())
        self.assertEqual(measured['contract_version'], 3)
        self.assertEqual(measured['artifacts'][0]['sha256'], ac._sha256_file(self.archive)[0])

    def test_authenticated_ios_evidence_accepts_only_current_or_canonical_legacy_fields(self):
        evidence = self.measure(self.args, fixture=True)
        current = evidence['fields']
        legacy = dict(current, shorebird_use_interpreter='true', shorebird_enable_aot_patching='false')

        def validate(fields):
            producer._validate_gn_evidence(dict(evidence, fields=fields), self.description,
                                           IOS_RELEASE_ROUTE, 'ios-arm64', self.selection)

        validate(current)
        validate(legacy)
        for changes in ({'shorebird_use_interpreter': 'true'}, {'shorebird_enable_aot_patching': 'false'},
                        {'shorebird_use_interpreter': 'false', 'shorebird_enable_aot_patching': 'false'},
                        {'shorebird_use_interpreter': 'true', 'shorebird_enable_aot_patching': 'true'},
                        {'shorebird_use_interpreter': True, 'shorebird_enable_aot_patching': False},
                        {'unknown': 'false'}, {'dart_enable_aot_patching': 'false'}):
            with self.subTest(changes=changes), self.assertRaisesRegex(producer.ProducerError, 'GN evidence'):
                validate(current | changes)
        for fields in (current, legacy):
            with self.assertRaisesRegex(producer.ProducerError, 'GN evidence'):
                validate({k: v for k, v in fields.items() if k != 'dart_mixed_mode'})


class ProvenanceTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='p2-producer-tests-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.route = 'tools/patch-linux-arm64.zip'
        self.revision = 'a' * 40
        self.output = self.root / 'producer.json'
        self.output.write_bytes(b'raw measured record bytes')
        policy = self.root / 'policy.json'
        policy.write_bytes(canonical_json({
            'schema': producer.POLICY_SCHEMA, 'contract_version': 1, 'source_ref': 'refs/heads/main',
            'run_id': 42, 'run_attempt': 2, 'producers': [{
                'workflow': '.github/workflows/produce-linux-arm64.yml', 'workflow_revision': 'b' * 40,
                'allow_self_hosted': False, 'routes': [self.route],
            }],
        }))
        self.provenance = producer.GitHubProvenance(policy, self.revision)

    def test_producer_strings_and_unsigned_sidecar_cannot_authorize(self):
        with self.assertRaisesRegex(producer.ProducerError, 'missing independently authenticated'):
            self.provenance(self.output, self.output, [{'path': self.route}])
        self.output.with_suffix('.json.sigstore.jsonl').write_text('{}\n')
        with patch.object(producer.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, b'')):
            with self.assertRaisesRegex(producer.ProducerError, 'attestation failed'):
                self.provenance(self.output, self.output, [{'path': self.route}])

    def test_certificate_run_and_subject_must_match_protected_policy(self):
        self.output.with_suffix('.json.sigstore.jsonl').write_text('{}\n')
        subject = hashlib.sha256(self.output.read_bytes()).hexdigest()
        proof = [{'verificationResult': {
            'signature': {'certificate': {'runInvocationURI': self.provenance.invocation,
                                          'sourceRepositoryDigest': self.revision}},
            'statement': {'subject': [{'digest': {'sha256': subject}}]},
        }}]
        with patch.object(producer.subprocess, 'run', return_value=subprocess.CompletedProcess(
                [], 0, canonical_json(proof))) as verify:
            self.provenance(self.output, self.output, [{'path': self.route}])
            command = verify.call_args.args[0]
            for flag in ('--source-ref', '--source-digest', '--signer-workflow', '--signer-digest',
                         '--deny-self-hosted-runners'):
                self.assertIn(flag, command)
            self.assertIn(self.revision, command)
        for mode in ('wrong-run', 'wrong-source', 'wrong-subject'):
            changed = copy.deepcopy(proof)
            result = changed[0]['verificationResult']
            if mode == 'wrong-run':
                result['signature']['certificate']['runInvocationURI'] += '5'
            if mode == 'wrong-source':
                result['signature']['certificate']['sourceRepositoryDigest'] = '1' * 40
            if mode == 'wrong-subject':
                result['statement']['subject'][0]['digest']['sha256'] = '0' * 64
            with self.subTest(mode=mode), patch.object(producer.subprocess, 'run', return_value=(
                    subprocess.CompletedProcess([], 0, canonical_json(changed)))):
                with self.assertRaisesRegex(producer.ProducerError, 'attestation failed'):
                    self.provenance(self.output, self.output, [{'path': self.route}])

    def test_legacy_gn_args_wrong_profile_and_wrong_sources_are_rejected(self):
        description = {'security_profile': 'hardened', 'gn': {'shorebird_security_profile': 'hardened',
                                                             'shorebird_toolchain_id': 'sha256:' + '1' * 64}}
        route = ENGINE_PREFIX + 'linux-x64-release/artifacts.zip'
        flags = b'shorebird_security_profile = "legacy"\nflutter_runtime_mode = "release"\n'
        build = {'fork': {'flutter': {'revision': 'b' * 40}}, 'dart_sdk_revision': fixtures.DART,
                 'diversification_profile_id': None}
        with self.assertRaisesRegex(producer.ProducerError, 'invalid producer args.gn'):
            producer.check_build_args(description, route, 'linux-x64', flags, selection=build)
        selection = {'engine_revision': fixtures.ENGINE, 'security_profile': 'hardened', 'fork': {'flutter': 'a'}}
        for changes in ({'fork': {'flutter': 'b'}}, {'security_profile': 'hardened-diversified'}):
            record = producer.producer_record({**selection, **changes}, [])
            self.output.write_bytes(canonical_json(record))
            with self.assertRaisesRegex(producer.ProducerError, 'producer sources, toolchain profile or policy'):
                producer._check_record(self.output, selection)

    def test_gn_args_bind_source_target_and_kernel_mode(self):
        description = {'security_profile': 'hardened', 'gn': {'shorebird_security_profile': 'hardened'}}
        selection = {'fork': {'flutter': {'revision': 'b' * 40}}, 'dart_sdk_revision': fixtures.DART,
                     'diversification_profile_id': None}
        cases = (
            (sdk_route('windows-arm64'), 'windows-arm64', 'dart_enable_shorebird_interpreter', 'false'),
            (sdk_route('windows-x64'), 'windows-x64', 'dart_sdk_verification_hash', '"bad"'),
            (ENGINE_PREFIX + 'linux-arm64/artifacts.zip', 'linux-arm64', 'engine_version', '"' + 'c' * 40 + '"'),
            (ENGINE_PREFIX + 'windows-arm64/font-subset.zip', 'windows-arm64', 'dart_version', '"' + 'c' * 40 + '"'),
            (ENGINE_PREFIX + 'flutter_patched_sdk_product.zip', 'linux-x64', 'dart_runtime_mode', '"develop"'),
            (ENGINE_PREFIX + 'linux-x64-release/artifacts.zip', 'linux-x64', 'target_cpu', '"arm64"'),
            (ENGINE_PREFIX + 'linux-x64-release/artifacts.zip', 'linux-x64', 'shorebird_use_interpreter', 'true'),
            (ENGINE_PREFIX + 'android-arm64-release/artifacts.zip', 'android-arm64', 'shorebird_enable_aot_patching',
             'false'),
            (ENGINE_PREFIX + 'ios-release/artifacts.zip', 'ios-arm64', 'ios_use_simulator', 'true'),
        )
        for route, target, field, wrong in cases:
            with self.subTest(route=route, field=field):
                source = fixtures._fixture_build_args(route, target, description, selection)
                producer.check_build_args(description, route, target, source.encode(), selection=selection)
                rows = [line for line in source.splitlines() if not line.startswith(field + ' = ')]
                rows.append(f'{field} = {wrong}')
                with self.assertRaisesRegex(producer.ProducerError, field):
                    producer.check_build_args(description, route, target, '\n'.join(rows).encode(), selection=selection)

    def test_composition_rejects_missing_second_config_and_different_bytes(self):
        route = ENGINE_PREFIX + 'darwin-x64-release/gen_snapshot.zip'
        with self.assertRaisesRegex(producer.ProducerError, 'args.gn for each component'):
            producer.measure_output({'engine_revision': fixtures.ENGINE}, {}, self.root, route,
                                    'any', 'darwin-x64', self.output)
        binary = {arch: arch.encode() for arch in ('arm64', 'x64')}
        archive = self.root / 'gen_snapshot.zip'
        fixtures._zip(archive, {f'gen_snapshot_{arch}': fixtures._file(data) for arch, data in binary.items()})
        digests = {f'darwin-{arch}': hashlib.sha256(data).hexdigest() for arch, data in binary.items()}
        producer._check_component_output(archive, {'path': route, 'component_binaries': digests})
        digests['darwin-arm64'] = 'a' * 64
        with self.assertRaisesRegex(producer.ProducerError, 'differ from the authenticated producer inputs'):
            producer._check_component_output(archive, {'path': route, 'component_binaries': digests})

    def test_the_windows_sdk_gn_includes_compiler_snapshot_for_shorebird_interpreter(self):
        gn = (ac.ROOT / 'dart-sdk/sdk/BUILD.gn').read_text(encoding='utf-8')
        start = gn.index('# dart2bytecode is an AOT snapshot')
        snapshot = gn[start:gn.index('if (dart_target_arch !=', start)]
        self.assertIn('dart_dynamic_modules || dart_enable_shorebird_interpreter ||', snapshot)
        self.assertIn('../utils/dart2bytecode:dart2bytecode', snapshot)

    def test_sdk_options_pass_through_the_actual_dart_gn_generator(self):
        # BuildGnCommand's only external dependency is the GN binary's
        # existence. The actual Dart option parser and argument generator run.
        script = '''
import re
import sys
from unittest.mock import patch
options = sys.argv[1:]
sys.argv[0] = 'tools/gn.py'
sys.path.insert(0, 'tools')
import gn
parsed = gn.parse_args([sys.argv[0], *options])
if parsed is None:
    raise RuntimeError('Dart GN options were refused')
with patch.object(gn.os.path, 'isfile', return_value=True):
    command = gn.BuildGnCommand(parsed, 'release', parsed.arch[0], 'host', parsed.sanitizer[0], 'out/Check')
value = next(argument.removeprefix('--args=') for argument in command if argument.startswith('--args='))
keys = re.findall(r'(?:^| )([A-Za-z_][A-Za-z_0-9]*)=', value)
assert len(keys) == len(set(keys)), 'duplicate GN assignments'
assert 'dart_dynamic_modules=false' in value
assert 'verify_sdk_hash=true' in value
assert 'dart_enable_shorebird_interpreter=true' in value
assert 'dart_sdk_verification_hash=' in value
'''
        build = {'dart_sdk_revision': fixtures.DART}
        for arch in ('arm64', 'x64'):
            options = native.sdk_gn_options(build, {'gn': {}}, arch)
            subprocess.run([sys.executable, '-c', script, *options], cwd=ac.ROOT / 'dart-sdk', check=True)

    def test_private_gn_is_validated_and_excluded_from_public_composition_and_records(self):
        build = {'fork': {'flutter': {'revision': 'b' * 40}}, 'dart_sdk_revision': fixtures.DART,
                 'engine_revision': fixtures.ENGINE, 'toolchain_id': 'sha256:' + 'c' * 64,
                 'diversification_profile_id': None}
        for profile in ('hardened', 'hardened-diversified'):
            with self.subTest(profile=profile):
                secret_profile = 'encoded-profile-should-never-be-published=='
                secret_seed = 'seed-should-never-be-published'
                selected = {**build, 'diversification_profile_id': 'sha256:' + 'd' * 64
                            if profile == 'hardened-diversified' else None}
                description = {'security_profile': profile, 'gn': {'shorebird_security_profile': profile}}
                if profile == 'hardened-diversified':
                    description['gn']['dart_bytecode_profile'] = secret_profile
                release = self.root / profile / 'private'
                release.mkdir(parents=True)
                route = ENGINE_PREFIX + 'darwin-arm64-release/FlutterMacOS.framework.zip'
                args = fixtures._fixture_build_args(route, 'darwin-arm64', description, selected)
                args = (args + f'unrelated_private_seed = "{secret_seed}"\n').encode()
                (release / 'args.gn').write_bytes(args)
                framework = release / 'FlutterMacOS.framework/Versions/A/FlutterMacOS'
                framework.parent.mkdir(parents=True)
                framework.write_bytes(b'framework binary')
                fixtures._zip(release / 'zip_archives/darwin-arm64-release/FlutterMacOS.framework.zip',
                              {macos.ENGINE: fixtures._file(b'framework binary'),
                               'LICENSE.zip_macos_flutter_framework.md': fixtures._file(b'license')})
                stripped = release / 'staged'
                stripped.write_bytes(b'stripped framework')
                stripped.chmod(0o755)
                for name in ('universal/gen_snapshot_arm64', 'analyze_snapshot_arm64',
                             'artifacts_arm64/analyze_snapshot_arm64', 'artifacts_x64/analyze_snapshot_arm64'):
                    path = release / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b'executable fixture')
                builder = native.Build.__new__(native.Build)
                builder.out = self.root / profile / 'public'
                builder.engine = self.root
                builder.host, builder.arch = 'darwin-arm64', 'arm64'
                builder.selection, builder.description = selected, description
                builder.payload = builder.out / 'payload'
                builder.artifacts = []
                builder.options = argparse.Namespace()
                with patch.object(macos, 'stage_engine', return_value=stripped), patch.object(
                        native, 'run'), patch.object(native, 'ninja'), patch.object(
                        native, '_production_selection', return_value=(selected, description)):
                    builder.macos(release)
                    builder.finish('native')
                self.assertEqual(set(child.name for child in builder.out.iterdir()),
                                 {'payload', 'records', 'macos-composition.zip'})
                record = (builder.out / 'records/native-darwin-arm64.json').read_bytes()
                self.assertEqual(framework.read_bytes(), b'framework binary')
                with zipfile.ZipFile(builder._path(route)) as archive:
                    self.assertEqual(archive.read(macos.ENGINE), stripped.read_bytes())
                    self.assertEqual(archive.read('LICENSE.zip_macos_flutter_framework.md'), b'license')
                with zipfile.ZipFile(builder.out / 'macos-composition.zip') as archive:
                    self.assertEqual(archive.read(macos.ENGINE), stripped.read_bytes())
                    self.assertNotIn('args.gn', archive.namelist())
                    archive_contents = b''.join(archive.read(name) for name in archive.namelist())
                    evidence = ac.strict_loads(archive.read('gn-evidence.json'))
                for secret in (secret_profile, secret_seed):
                    self.assertNotIn(secret.encode(), record + archive_contents)
                self.assertEqual(evidence['raw_sha256'], hashlib.sha256(args).hexdigest())
                producer._validate_gn_evidence(evidence, description, route, 'darwin-arm64', selected)

                # Authenticated records are the only source of evidence at staging.
                record_path = builder.out / 'records/native-darwin-arm64.json'
                self.provenance.allowed[0]['routes'] = [entry['path'] for entry in builder.artifacts]
                with patch.object(ac, 'sign_catalog') as sign:
                    with self.assertRaisesRegex(producer.ProducerError, 'missing independently authenticated'):
                        producer.stage_distribution(selection=selected, description=description,
                                                    payload=builder.payload, records=[record_path],
                                                    authenticate=self.provenance, signing_key=self.output,
                                                    trust=b'', trust_bundle=b'', custom_base_url=fixtures.CUSTOM_URL,
                                                    official_base_url=fixtures.OFFICIAL_URL,
                                                    destination=builder.out / 'unsigned')
                    sign.assert_not_called()
                evidence['fields']['target_cpu'] = '"x64"'
                with self.assertRaisesRegex(producer.ProducerError, 'authenticated GN evidence disagrees'):
                    producer._validate_gn_evidence(evidence, description, route, 'darwin-arm64', selected)
                if profile == 'hardened-diversified':
                    wrong = args.replace(secret_profile.encode(), b'incorrect-encoded-profile')
                    with self.assertRaisesRegex(producer.ProducerError, 'dart_bytecode_profile') as rejected:
                        producer.check_build_args(description, route, 'darwin-arm64', wrong, selection=selected)
                    self.assertNotIn(secret_profile, str(rejected.exception))
                    self.assertNotIn('incorrect-encoded-profile', str(rejected.exception))
                    with patch.dict(native.os.environ, {'GITHUB_ACTIONS': 'true'}), patch('builtins.print') as output:
                        native.mask_profile_for_actions(description)
                        output.assert_called_once_with(f'::add-mask::{secret_profile}', flush=True)

    def test_official_archive_http_error_identifies_selected_origin_and_route_only(self):
        route = f'flutter_infra_release/flutter/{fixtures.UPSTREAM}/sky_engine.zip'
        with patch.object(producer.urllib.request, 'build_opener') as build:
            build.return_value.open.side_effect = HTTPError('https://elsewhere.invalid/?secret', 404,
                                                            'untrusted text', {}, None)
            with self.assertRaises(producer.ProducerError) as failure:
                producer._measure_official_archive(self.root / 'missing.zip', fixtures.OFFICIAL_URL, route)
        self.assertEqual(str(failure.exception), f'official archive GET {fixtures.OFFICIAL_URL}/{route} failed with HTTP 404')

    def test_official_companion_rejects_both_same_origin_and_cross_origin_redirects(self):
        with patch.object(producer.urllib.request, 'build_opener') as build:
            def reject_redirect(*args, **kwargs):
                for target in ('https://official.shorebird.test/other', 'https://mirror.shorebird.test/other'):
                    with self.assertRaisesRegex(producer.ProducerError, 'returned a redirect'):
                        build.call_args.args[0].redirect_request(args[0], None, 302, '', {}, target)
                raise producer.ProducerError('redirect cases rejected')

            build.return_value.open.side_effect = reject_redirect
            with self.assertRaisesRegex(producer.ProducerError, 'redirect cases rejected'):
                producer._measure_official_companions(self.root / 'official', {
                    'upstream_engine_revision': fixtures.UPSTREAM, 'toolchain_id': 'sha256:' + 'a' * 64,
                }, fixtures.OFFICIAL_URL)

    def test_missing_required_routes_prevents_any_signing(self):
        with patch.object(ac, 'sign_catalog') as signer:
            with self.assertRaisesRegex(producer.ProducerError, 'missing custom routes'):
                producer.stage_distribution(selection={}, description={}, payload=self.root,
                                            records=[], authenticate=self.provenance, signing_key=self.output,
                                            trust=b'', trust_bundle=b'', custom_base_url=fixtures.CUSTOM_URL,
                                            official_base_url=fixtures.OFFICIAL_URL, destination=self.root / 'out')
            signer.assert_not_called()
            self.assertFalse((self.root / 'out').exists())

    def test_immutable_staging_retries_identical_and_preserves_prior_bytes(self):
        destination = self.root / 'distribution'
        for index in range(3):
            stage = self.root / f'stage-{index}'
            stage.mkdir()
            (stage / 'payload').write_bytes(b'other' if index == 2 else b'original')
            if index == 2:
                with self.assertRaisesRegex(producer.ProducerError, 'different bytes'):
                    producer.publish_ready(stage, destination)
            else:
                producer.publish_ready(stage, destination)
            self.assertEqual((destination / 'payload').read_bytes(), b'original')


class MacOSReleaseTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.release = Path(temporary.name)
        self.source = self.release / macos.ENGINE
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(self.engine(debug=True))
        self.args = self.release / 'args.gn'
        self.args.write_text('target_os = "mac"\ntarget_cpu = "arm64"\n'
                             'flutter_runtime_mode = "release"\nis_debug = false\n')

    @staticmethod
    def engine(*, debug=False, export='_shorebird_init', uuid=b'a' * 16, signed=True, cpu=0x0100000C):
        data = bytearray(build_macho([export], cpu=cpu, segment=b'__DWARF' if debug else b'__TEXT'))
        count, size = struct.unpack_from('<II', data, 16)
        commands = struct.pack('<II16s', 0x1b, 24, uuid)
        if signed:
            commands += struct.pack('<IIII', 0x1d, 16, 0, 0)
        struct.pack_into('<II', data, 16, count + 1 + signed, size + len(commands))
        data[32 + size:32 + size + len(commands)] = commands
        return bytes(data)

    def test_strips_only_release_copy_and_checks_linker_signature(self):
        target = self.release / 'FlutterMacOS'

        def run(command, *, check):
            if command[0] == '/usr/bin/xcrun':
                target.write_bytes(self.engine())

        with patch.object(macos.subprocess, 'run', side_effect=run) as calls:
            self.assertEqual(macos.stage_engine(self.release, 'arm64', self.source, self.release), target)
        self.assertEqual(calls.call_args_list, [
            call(['/usr/bin/xcrun', 'strip', '-N', '-o', str(target), str(self.source)], check=True),
            call(['/usr/bin/codesign', '--verify', '--strict', str(target)], check=True)])
        self.assertEqual(target.read_bytes(), self.engine())
        self.assertEqual(self.source.read_bytes(), self.engine(debug=True))

    def test_unsigned_intel_release_keeps_its_unsigned_status(self):
        self.args.write_text(self.args.read_text().replace('"arm64"', '"x64"'))
        intel = dict(cpu=0x01000007, signed=False)
        self.source.write_bytes(self.engine(debug=True, **intel))
        target = self.release / 'FlutterMacOS'
        with patch.object(macos.subprocess, 'run', side_effect=lambda *a, **kw: target.write_bytes(
                self.engine(**intel))) as run:
            macos.stage_engine(self.release, 'x64', self.source, self.release)
        run.assert_called_once()
        self.assertEqual(target.read_bytes(), self.engine(**intel))

    def test_rejects_unstripped_drifted_and_unsigned_output(self):
        for kwargs, error in (({'debug': True}, 'debug information'), ({'uuid': b'b' * 16}, 'UUID'),
                              ({'export': '_different'}, 'exports'), ({'signed': False}, 'signature')):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as scratch:
                def run(command, *, check):
                    (Path(scratch) / 'FlutterMacOS').write_bytes(self.engine(**kwargs))
                with patch.object(macos.subprocess, 'run', side_effect=run), self.assertRaisesRegex(ValueError, error):
                    macos.stage_engine(self.release, 'arm64', self.source, Path(scratch))

    def test_rejects_signed_framework_or_debug_mode_before_strip(self):
        with patch.object(macos.subprocess, 'run') as run:
            (self.source.parent / '_CodeSignature').mkdir()
            with self.assertRaisesRegex(ValueError, 'before framework signing'):
                macos.stage_engine(self.release, 'arm64', self.source, self.release)
            self.args.write_text(self.args.read_text().replace('"release"', '"debug"'))
            with self.assertRaisesRegex(ValueError, 'release build'):
                macos.stage_engine(self.release, 'arm64', self.source, self.release)
            run.assert_not_called()


class MemberIndexTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='p2-members-tests-')
        self.addCleanup(directory.cleanup)
        self.archive = Path(directory.name) / 'members.zip'

    def test_font_tool_archives_index_current_and_legacy_members(self):
        for host in ('linux-x64', 'darwin-arm64', 'windows-arm64'):
            route = ENGINE_PREFIX + f'{host}/font-subset.zip'
            entries = fixtures._archive_entries(route, host, 'hardened')
            tool = 'font-subset.exe' if host.startswith('windows-') else 'font-subset'
            expected = {tool, 'LICENSE.font_subset.md'}
            if host.startswith('darwin-'):
                expected.add('without_entitlements.txt')
            self.assertEqual(set(entries), expected)
            for legacy in (False, True):
                with self.subTest(host=host, legacy=legacy):
                    if legacy:
                        entries['const_finder.dart.snapshot'] = fixtures._file(b'legacy kernel')
                    fixtures._zip(self.archive, entries)
                    indexed = producer._checked_members(self.archive, route, host)
                    self.assertEqual(set(indexed), set(entries))
                    for name, (_, contents) in entries.items():
                        self.assertEqual(indexed[name].sha256, hashlib.sha256(contents).hexdigest())

    def test_font_archives_require_the_host_tool_and_a_valid_snapshot_if_present(self):
        route = ENGINE_PREFIX + 'linux-x64/font-subset.zip'
        tool = fixtures._script('font tool')
        regular = fixtures._file(b'bytes')
        snapshot = 'const_finder.dart.snapshot'
        for entries, error in (
            ({snapshot: regular}, 'missing regular member font-subset'),
            ({'font-subset': fixtures._file(b'')}, 'missing regular member font-subset'),
            ({'font-subset': regular}, 'not executable'),
            ({'font-subset': tool, snapshot: fixtures._file(b'')}, 'missing regular member const_finder'),
            ({'font-subset': tool, snapshot: (stat.S_IFLNK | 0o777, b'font-subset')}, 'missing regular member const_finder'),
            ({'font-subset': tool, snapshot + '/': (stat.S_IFDIR | 0o755, b'')}, 'missing regular member const_finder'),
        ):
            with self.subTest(entries=entries), self.assertRaisesRegex(producer.ProducerError, error):
                fixtures._zip(self.archive, entries)
                producer._checked_members(self.archive, route, 'linux-x64')
        fixtures._zip(self.archive, {'font-subset': tool})
        with self.assertRaisesRegex(producer.ProducerError, 'missing regular member font-subset.exe'):
            producer._checked_members(self.archive, ENGINE_PREFIX + 'windows-x64/font-subset.zip', 'windows-x64')

    def test_confined_multihop_framework_links_have_exact_digest(self):
        fixtures._zip(self.archive, fixtures._framework(b'binary', macos=True))
        indexed = members.measure_zip(self.archive)
        data = members.render(indexed)
        restored = members.parse(data)
        name = next(path for path in indexed if path.endswith('/Versions/Current'))
        self.assertEqual((restored[name].kind, restored[name].size, restored[name].sha256),
                         ('L', 1, hashlib.sha256(b'A').hexdigest()))
        self.assertEqual(members.render(restored), data)

    def test_unsafe_paths_collisions_cyclic_links_and_unlisted_special_nodes(self):
        regular = fixtures._file(b'payload')
        link = stat.S_IFLNK | 0o777
        cases = (
            ({'../outside': regular}, 'unsafe member'), ({'/outside': regular}, 'unsafe member'),
            ({'C:/outside': regular}, 'unsafe member'), ({'windows\\abs': regular}, 'unsafe member|ambiguous or encrypted'),
            ({'COM1.txt': regular}, 'unsafe member'), ({'dot.': regular}, 'unsafe member'),
            ({'A/a': regular, 'a/b': regular}, 'host-colliding'),
            ({'é/file': regular, 'e\u0301/file': regular}, 'portable ASCII'),
            ({'dir/file': regular, 'dir': regular}, 'traverses non-directory'),
            ({'dir': (link, b'target'), 'dir/file': regular, 'target/other': regular}, 'traverses non-directory'),
            ({'good': regular, 'link': (link, b'../good')}, 'link escapes'),
            ({'good': regular, 'link': (link, b'not-present')}, 'dangling link'),
            ({'one': (link, b'two'), 'two': (link, b'one')}, 'cyclic'),
            ({'special': (stat.S_IFIFO | 0o644, b'')}, 'special ZIP node'),
        )
        for entries, error in cases:
            with self.subTest(entries=entries.keys()), self.assertRaisesRegex(members.MemberError, error):
                fixtures._zip(self.archive, entries)
                members.measure_zip(self.archive)

    def test_duplicate_and_truncated_index_fails(self):
        line = b'F\t1\t' + b'a' * 64 + b'\tlib/foo\n'
        for data, error in ((line * 2, 'unique'), (line[:-1], 'end with LF'),
                            (line.replace(b'\t1\t', b'\t01\t'), 'canonical size')):
            with self.subTest(error=error), self.assertRaisesRegex(members.MemberError, error):
                members.parse(data)

    def test_sdk_links_are_host_limited_and_stay_inside_the_installed_sdk(self):
        link = stat.S_IFLNK | 0o777
        fixtures._zip(self.archive, {'dart-sdk/bin/dart': fixtures._file(b'byte'),
                                     'dart-sdk/bin/link': (link, b'dart')})
        self.assertEqual(members.measure_zip(self.archive, sdk_host='linux-x64')['dart-sdk/bin/link'].kind, 'L')
        with self.assertRaisesRegex(members.MemberError, 'unsupported SDK link'):
            members.measure_zip(self.archive, sdk_host='windows-x64')
        fixtures._zip(self.archive, {'LICENSE.dart_sdk_archive.md': fixtures._file(b'license'),
                                     'dart-sdk/link': (link, b'../LICENSE.dart_sdk_archive.md')})
        with self.assertRaisesRegex(members.MemberError, 'link escapes archive'):
            members.measure_zip(self.archive, sdk_host='linux-x64')

    def test_rejects_unavailable_zip_compression_methods(self):
        with zipfile.ZipFile(self.archive, 'w', compression=zipfile.ZIP_BZIP2) as archive:
            archive.writestr('regular', b'payload')
        with self.assertRaisesRegex(members.MemberError, 'unsupported ZIP compression'):
            members.measure_zip(self.archive)


class MavenPackageTest(unittest.TestCase):
    def test_full_id_package_and_external_version_rejection(self):
        with tempfile.TemporaryDirectory(prefix='p2-maven-test-') as directory:
            root = Path(directory)
            module = 'arm64_v8a_release'
            identity = 'sha256:' + '1' * 64
            fixtures._zip(root / f'{module}.jar', {'META-INF/fixture.txt': fixtures._file(b'bytes')})
            package(root, root / 'maven', fixtures.ENGINE, module, toolchain_id=identity)
            version = '1.0.0-sb.' + identity[7:]
            destination = root / 'maven' / 'download.flutter.io/io/flutter' / module / version
            self.assertEqual(sorted(child.name for child in destination.iterdir()),
                             [f'{module}-{version}.jar', f'{module}-{version}.pom'])
            self.assertEqual(check_pom(destination / f'{module}-{version}.pom', module, version), set())
            pom = root / 'wrong-graph.pom'
            data = fixtures._pom(module, version, ('x86_64_release',))
            pom.write_bytes(data.replace(f'<version>{version}</version><scope>'.encode(),
                                         f'<version>1.0.0-{fixtures.UPSTREAM}</version><scope>'.encode()))
            with self.assertRaisesRegex(ValueError, 'dependency must be in the selected release closure'):
                check_pom(pom, module, version)


if __name__ == '__main__':
    unittest.main()
