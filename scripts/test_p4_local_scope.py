import base64
from contextlib import contextmanager
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import artifact_catalog as ac
import artifact_producer as producer
from artifact_routes import (BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, materialize_route, sdk_route,
                             toolchain_base)
import dart_sdk_lock as sdk
import install_toolchain as installer
from p4_local_producer import LocalBuild
import p4_local_scope as local
from validate_hardening_contracts import toolchain_id


class LocalP4ScopeTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.selection = {
            'security_profile': 'hardened',
            'diversification_profile_id': None, 'engine_revision': 'b' * 40,
            'upstream_engine_revision': 'c' * 40, 'dart_sdk_revision': 'd' * 40,
            'flutter_revision': 'e' * 40, 'cli_revision': 'f' * 40,
            'min_delegations_version': 2, 'release_root': base64.b64encode(b'root pin').decode('ascii'),
        }
        fork = {name: {'revision': rev, 'repository': f'https://github.invalid/{name}'} for name, rev in (
            ('flutter', self.selection['flutter_revision']), ('shorebird_cli', self.selection['cli_revision']),
            ('dart_sdk', self.selection['dart_sdk_revision']), ('workspace', 'a' * 40), ('updater', '1' * 40),
        )}
        self.selection['toolchain_id'] = toolchain_id({
            'contract_version': 1, 'security_profile': 'hardened', 'diversification_profile_id': None,
            'toolchain': {'engine_revision': self.selection['engine_revision']}, 'fork': fork,
        })
        self.build = {key: value for key, value in self.selection.items() if key not in (
            'release_root', 'flutter_revision', 'cli_revision')}
        self.build.update(release_root_sha256='sha256:' + local.sha256(b'root pin'), fork=fork)
        self.description = {'security_profile': 'hardened', 'gn': {
            'shorebird_security_profile': 'hardened', 'shorebird_toolchain_id': self.selection['toolchain_id'],
            'shorebird_release_root': self.selection['release_root'], 'shorebird_release_min_delegations_version': 2,
        }}
        self.catalog, self.artifacts = self.make_transfer()
        self.selection['catalog_sha256'] = local.sha256(ac.canonical_json(self.catalog))
        self.record = local.make_record(self.build, self.artifacts)
        self.scope = local.create_scope(self.selection, b'signer policy', b'release trust', self.record)
        self.scope_path = self.root / 'scope.json'
        self.scope_path.write_bytes(ac.canonical_json(self.scope))
        self.payload = self.root / toolchain_base(self.selection['toolchain_id'])
        (self.payload / local.RECORD_FILE).write_bytes(self.record)

    def make_transfer(self):
        build = self.build
        index_bytes = b'indexed archive'
        index = {'sha256': local.sha256(index_bytes), 'size': len(index_bytes)}
        payload = self.root / toolchain_base(build['toolchain_id'])
        (payload / 'members').mkdir(parents=True)
        (payload / 'members' / f'{index["sha256"]}.tsv').write_bytes(index_bytes)
        records = []
        rows = []
        for route, (host, target) in local.CUSTOM.items():
            path = payload / materialize_route(route, build['engine_revision'], build['toolchain_id'])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(route, encoding='ascii')
            proof = None
            if route == BOOTSTRAP_SOURCES:
                proof = {'cli_revision': self.selection['cli_revision'],
                         'flutter_revision': self.selection['flutter_revision'], 'cli_lock_sha256': '1' * 64}
            if route == BOOTSTRAP_PACKAGES:
                proof = {'cli_lock_sha256': '1' * 64, 'flutter_lock_sha256': '2' * 64,
                         'sdk_host': local.HOST, 'sdk_sha256': local.sha256(sdk_route(local.HOST).encode())}
            actual_targets = {local.HOST} if route in local.PLATFORM_DILLS else producer.component_targets(route, target)
            record = {'path': route, 'host': host, 'platform': target, 'sha256': local.sha256(route.encode()),
                      'size': len(route), 'configuration': producer.configuration(route), 'component_binaries': {},
                      'analyzer_execution': None, 'tooling_proof': proof, 'component_args': {
                          actual: {'raw_sha256': '3' * 64, 'diversification_profile_id': None,
                                   'fields': producer._expected_build_args(self.description, route, actual, build)}
                          for actual in actual_targets}}
            records.append(record)
            rows.append(producer._entry(record, build['engine_revision'], index if route.endswith('.zip') else None))
        rows.extend({'path': route, 'host': 'any', 'platform': 'darwin-x64', 'sha256': '4' * 64, 'size': 1,
                     'origin': 'flutter-official', 'class': 'official-unchanged', 'required': True,
                     'members': None, 'revision': build['upstream_engine_revision']} for route in local.OFFICIAL)
        return ac.build_v4_catalog(build, 'https://local.invalid', 'https://official.invalid', rows), records

    def test_independent_scope_binds_catalog_signer_and_root(self):
        scope = local.read_scope(self.scope_path)
        local.validate_scope_binding(scope, self.selection, b'signer policy', b'release trust')
        for selection, signer, trust in (
            ({**self.selection, 'catalog_sha256': '1' * 64}, b'signer policy', b'release trust'),
            ({**self.selection, 'release_root': 'different'}, b'signer policy', b'release trust'),
            (self.selection, b'wrong signer', b'release trust'),
            (self.selection, b'signer policy', b'wrong trust'),
        ):
            with self.assertRaises(local.ScopeError):
                local.validate_scope_binding(scope, selection, signer, trust)
        for field, value in (('host', 'darwin-x64'), ('target', 'android-x64'), ('execution', 'interpreter'),
                             ('provenance', 'github'), ('scope', 'unscoped')):
            with self.subTest(field=field), self.assertRaises(local.ScopeError):
                local.parse_scope(ac.canonical_json({**scope, field: value}))

    def test_single_sdk_is_allowed_only_for_explicit_matching_scope(self):
        selected = self.selection
        with self.assertRaisesRegex(sdk.LockError, 'no required custom SDK archive'):
            sdk.from_verified_catalog(self.catalog, selected['catalog_sha256'], selected['dart_sdk_revision'])
        scope = self.scope_path.read_bytes()
        lock = sdk.from_verified_local_catalog(self.catalog, selected['catalog_sha256'],
                                               selected['dart_sdk_revision'], scope)
        rendered = sdk.render(lock)
        with self.assertRaisesRegex(sdk.LockError, 'matching protected local P4 scope'):
            sdk.parse(rendered)
        with self.assertRaisesRegex(sdk.LockError, 'matching protected local P4 scope'):
            sdk.parse(rendered, local_scope_sha256='0' * 64)
        self.assertEqual(sdk.parse(rendered, local_scope_sha256=local.sha256(scope))['assets'].keys(),
                         {'dart-sdk-darwin-arm64.zip'})
        for extra in ('\nbase_url https://local.invalid/release', '\n' + next(row for row in rendered.splitlines()
                if row.startswith('asset ')).replace('darwin-arm64', 'linux-x64')):
            with self.assertRaises(sdk.LockError):
                sdk.parse(rendered + extra + '\n', local_scope_sha256=local.sha256(scope))
        standard = '\n'.join(row for row in rendered.replace('contract_version 3', 'contract_version 2').splitlines()
                             if not row.startswith('local_scope'))
        with self.assertRaisesRegex(sdk.LockError, 'each supported host'):
            sdk.parse(standard)

    def test_standard_staging_rejects_local_provenance_before_authentication(self):
        record = self.root / 'local.json'
        record.write_bytes(self.record)
        validate = mock.Mock()
        with self.assertRaisesRegex(producer.ProducerError, 'invalid producer record fields'):
            producer.stage_distribution(selection=self.build, description=self.description, payload=self.payload,
                records=[record], authenticate=validate, signing_key=self.root / 'irrelevant.pem', trust=b'',
                trust_bundle=b'', custom_base_url='https://local.invalid', official_base_url='https://official.invalid',
                destination=self.root / 'standard-output')
        validate.assert_not_called()

    def test_catalog_demands_four_maven_pairs_and_signed_shared_companions(self):
        local.validate_catalog(self.catalog)
        self.assertTrue(set(local.OFFICIAL) < set(producer.OFFICIAL_COMPANIONS))
        for missing in (*local.OFFICIAL, next(row['path'] for row in self.catalog['artifacts'] if row['path'].endswith('.pom'))):
            with self.subTest(missing=missing), self.assertRaisesRegex(local.ScopeError, 'routes differ'):
                local.validate_catalog({**self.catalog, 'artifacts': [row for row in self.catalog['artifacts']
                                                                    if row['path'] != missing]})
        invalid = [{**row, 'revision': self.selection['engine_revision']} if row['path'] == local.OFFICIAL[0] else row
                   for row in self.catalog['artifacts']]
        with self.assertRaisesRegex(local.ScopeError, 'upstream revision'):
            local.validate_catalog({**self.catalog, 'artifacts': invalid})

    def test_platform_dill_requires_actual_darwin_gn(self):
        row = next(row for row in self.artifacts if row['path'] == local.PLATFORM_DILLS[0])
        wrong_args = {'linux-x64': next(iter(row['component_args'].values()))}
        invalid = local.make_record(self.build, [{**row, 'component_args': wrong_args}
            if item is row else item for item in self.artifacts])
        scope = local.create_scope(self.selection, b'signer policy', b'release trust', invalid)
        with self.assertRaisesRegex(local.ScopeError, 'actual GN target'):
            local.validate_record(invalid, self.selection, self.catalog, scope)

        fields = row['component_args'][local.HOST]['fields']
        args = '\n'.join(f'{key}={value}' for key, value in {**fields, 'target_os': '"linux"'}.items()).encode()
        with self.assertRaisesRegex(producer.ProducerError, 'target_os'):
            producer.check_build_args(self.description, row['path'], local.HOST, args, selection=self.build)

    def test_local_transfer_rejects_modified_custom_binary(self):
        store = installer.Store(self.root, None, self.selection, offline=True, loopback=False)
        for directory, valid in (('preflight', True), ('modified', False)):
            private = self.root / directory
            private.mkdir()
            if valid:
                self.assertEqual(installer._local_transfer(store, private, self.catalog, self.selection, self.scope),
                                 self.record)
            else:
                route = local.SNAPSHOTTERS[0]
                binary = self.payload / materialize_route(route, self.selection['engine_revision'],
                                                         self.selection['toolchain_id'])
                binary.write_bytes(b'x' * binary.stat().st_size)
                with self.assertRaisesRegex(installer.InstallError, 'signed catalog'):
                    installer._local_transfer(store, private, self.catalog, self.selection, self.scope)

    def test_wrong_host_and_online_or_fixture_install_stop_before_store_reads(self):
        args = SimpleNamespace(local_scope=self.scope_path, host='linux-x64', bundle=self.root,
                               offline=True, base_url=None, fixture=False)
        with self.assertRaisesRegex(local.ScopeError, 'native darwin-arm64'):
            installer._local_inputs(args, self.selection)
        with mock.patch.object(local, 'require_host'):
            for overrides in ({'offline': False}, {'fixture': True}, {'base_url': 'https://bad.invalid'},
                              {'bundle': None}):
                with self.subTest(overrides=overrides), self.assertRaisesRegex(installer.InstallError, 'offline non-fixture'):
                    installer._local_inputs(SimpleNamespace(**{**vars(args), **overrides}), self.selection)

    def test_local_sdk_rechecks_fresh_output_inside_the_build_lock(self):
        build = LocalBuild.__new__(LocalBuild)
        build.sdk_output = self.root / 'xcodebuild/ReleaseARM64'

        @contextmanager
        def lock(path):
            self.assertEqual(path, build.sdk_output.parent / '.p4-local-producer-build.lock')
            build.sdk_output.mkdir()
            yield

        with (mock.patch.object(producer, '_destination_lock', side_effect=lock) as acquire,
              mock.patch('build_hardened_artifact_inputs.Build.sdk') as build_sdk):
            with self.assertRaisesRegex(producer.ProducerError, 'fresh SDK output'):
                build.sdk()
            acquire.assert_called_once()
            build_sdk.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'protected POSIX scope path')
    def test_independent_scope_path_rejects_transfer_symlink_and_shared_write(self):
        root = self.root.resolve()
        transfer = root / 'transfer'
        transfer.mkdir()
        protected = root / 'installer-pins'
        protected.mkdir(mode=0o700)
        expected = self.scope_path.read_bytes()
        path = protected / 'scope.json'
        path.write_bytes(expected)
        options = {'transfer': transfer, 'managed_root': root / 'managed', 'installer_uid': os.geteuid()}
        self.assertEqual(local.read_independent_scope(path, **options), expected)
        link = protected / 'alias.json'
        link.symlink_to(path)
        for alias in (link, transfer / 'scope.json'):
            if not alias.is_symlink():
                alias.write_bytes(expected)
            with self.assertRaises(local.ScopeError):
                local.read_independent_scope(alias, **options)
        path.chmod(0o664)
        with self.assertRaisesRegex(local.ScopeError, 'installer-controlled'):
            local.read_independent_scope(path, **options)
        path.chmod(0o644)
        protected.chmod(0o775)
        with self.assertRaisesRegex(local.ScopeError, 'unprotected ancestor'):
            local.read_independent_scope(path, **options)

    @unittest.skipUnless(sys.platform == 'darwin' and platform.machine() == 'arm64', 'native Darwin arm64 bootstrap')
    def test_native_launcher_checks_protected_local_scope_before_dispatch(self):
        root = self.root / self.selection['toolchain_id'][7:] / local.HOST
        internal = root / 'flutter/bin/internal'
        fixture = ac.ROOT / 'flutter/bin/internal'
        lock = sdk.from_verified_local_catalog(self.catalog, self.selection['catalog_sha256'],
                                               self.selection['dart_sdk_revision'], self.scope_path.read_bytes())
        for relative in installer.MUTABLE:
            (root / relative).mkdir(parents=True)
        installer._write(root, 'flutter/bin/cache/engine.stamp', self.selection['engine_revision'].encode())
        installer._write(root, local.SCOPE_PATH, self.scope_path.read_bytes())
        installer._write(root, local.RECORD_PATH, self.record)
        installer._write(root, '.shorebird-install/selection.json', ac.canonical_json(self.selection))
        for prefix in ('bin/internal', 'flutter/bin/internal'):
            files = {
                'shorebird_install.tsv': f'{self.selection["toolchain_id"]}\t{local.HOST}\n'.encode(),
                'shorebird_dart_sdk.pins': sdk.render(lock).encode(),
                'shorebird_artifact_trust.json': b'signer policy', 'shorebird_release_trust.json': b'release trust',
                installer.CATALOG: ac.canonical_json(self.catalog),
                'shorebird_sdk_members.pl': (fixture / 'shorebird_sdk_members.pl').read_bytes(),
                'toolchain_security.json': ac.canonical_json({
                    'schema': 'open-shorebird.toolchain-security', 'contract_version': 2,
                    'toolchain_id': self.selection['toolchain_id'], 'security_profile': 'hardened',
                    'release_root': self.selection['release_root'], 'min_delegations_version': 2,
                    'development_exceptions': False,
                }),
            }
            for name, data in files.items():
                installer._write(root, f'{prefix}/{name}', data)
        index = lock['assets']['dart-sdk-darwin-arm64.zip']['members']['sha256']
        installer._write(root, f'flutter/bin/internal/members/{index}.tsv', b'indexed archive')
        manifest = installer._manifest(root, set(installer._inventory(root)))
        installer._write(root, installer.MANIFEST, manifest)
        command = ['/bin/bash', '-c', 'source "$1"; shorebird_bootstrap_describe "$2"; '
                   'shorebird_bootstrap_verify_installation "$3"', 'test',
                   str(fixture / 'shorebird_bootstrap.sh'), str(internal), str(root)]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        (root / local.SCOPE_PATH).write_text('changed', encoding='utf-8')
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
