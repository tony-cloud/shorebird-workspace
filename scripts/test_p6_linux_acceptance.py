#!/usr/bin/env python3
"""Offline replay of paid Linux P6 receipt fixtures on either architecture."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

import hardened_lifecycle as lifecycle
import inventory_release_binaries as inventory
from selection_v3_schema import MAX_INT, MAX_PATCH_NUMBER
import verify_export_surface as exports
import verify_p6_acceptance_gate as gate

RUNNER = 'license_flavor_patch_test'
ENGINE = 'lib/libflutter_linux_gtk.so'
CONFIG = lifecycle.LOADER_PATHS['linux']
TARGET = 'linux-x64:hardened'


def _proof(nonce):
    return dict(nonce=nonce, uids=[1001] * 4, user_namespace='user:[4026531837]',
                no_new_privs=1, cap_ambient=0, cap_inheritable=0, cap_effective=0, cap_permitted=0)


def _surface(arch, engine):
    names = set(exports.PLATFORM_BUDGETS['linux'].required_shorebird_substrings)
    names.update(exports.V3_PROVIDER_REQUIRED_EXPORTS)
    names.update(f'shorebird_public_{i}' for i in range(15 - len(names)))
    record = dict(
        basename='libflutter_linux_gtk.so', container=[ENGINE], format='elf', role='runtime',
        os='linux', arch=arch, sha256=engine, size=512, slice_size=512, fat=False,
        debug_info=False, elf_debug_info=False, **inventory.classify_route(None),
        **inventory.summarize_exports(names, strip_underscore=False),
    )
    summary = {key: record[key] for key in (
        'sha256', 'basename', 'role', 'os', 'arch', 'format', 'size', 'slice_size', 'origin',
        'debug_info', 'export_count', 'export_counts',
    )}
    return dict(
        tool='scripts/inventory_release_binaries.py', format_version=1, errors=[], inputs=[ENGINE],
        record_count=1, records=[record], unique_binary_count=1,
        unique_binaries=[dict(summary, occurrences=1, roles=['runtime'], routes=[], official_substitution=['not-routed'])],
    )


def _receipt(arch='x64', runs=5, *, generation=3, epoch=4, patch_number=5):
    native = gate.MODULE_ARCH[arch]
    module = dict(platform='linux', arch=native, measurement='sha256:' + 'a' * 64)
    release = dict(security_profile='hardened', security_development_exceptions='false',
                   toolchain_id='sha256:' + 'b' * 64, manifest_contract_version=2,
                   manifest_sha256='c' * 64, modules=[module])
    artifact = dict(
        verified=True, content_verified=True, distribution_verified=True, stage='final-host',
        distribution={'status': 'verified'}, modules=[module],
        manifests=[dict(path=CONFIG, manifest_sha256=release['manifest_sha256'])],
    )
    files = {name: str(index) * 64 for index, name in enumerate((
        RUNNER, 'lib/libapp.so', ENGINE, CONFIG, 'data/flutter_assets/version.json',
        f'data/flutter_assets/shorebird_release_scope_linux_{native}.json',
    ))}
    distribution = dict(
        status='verified', evidence='linux-protected-installation', runner=RUNNER, files=files,
        manifest_sha256=release['manifest_sha256'], elf_loader='standard-flutter-needed-and-origin-lib',
        runtime_admission='unmeasured', install_root_sha256='6' * 64, receipt_sha256='7' * 64,
    )
    surface = _surface(arch, files[ENGINE])
    verdict = exports.evaluate_inventory(surface, require_v3_provider_exports=True)
    marker = '8' * 64
    evidence = lifecycle.Evidence(
        'linux', RUNNER, release=release, environment='vm', abi=f'linux-{arch}',
        in_place_repair=True, data_sentinel_source='desktop-file', expected_data_sentinel_sha256=marker,
        artifact_verification=artifact, surface=surface, surface_verdict=verdict,
    )
    grant = dict(generation=str(generation), epoch=str(epoch), patch_number=str(patch_number), grant_sha256='9' * 64)
    selection = dict(grant, version=3, next_reason='ready')
    for variant, (_, code) in lifecycle.EXPECTED.items():
        for run in range(1, (1 if code else runs) + 1):
            log = f'integrity check failed: {code}' if code else 'Integrity check passed (16 us)\nIntegrity check passed (8 us)'
            launch = evidence.add(variant, run, log, data_sentinel_sha256=marker)
            launch.app_outcome = 'base' if code else 'pro'
    receipt = evidence.to_json()
    receipt.update(
        engine_sha256=files[ENGINE], config_sha256=files[CONFIG], native_arch=native, distribution=distribution,
        reinstall_distribution=distribution, reinstall_artifact_verification=artifact, reinstall_release=release,
        reinstall_surface=surface, reinstall_surface_verdict=verdict,
        installed_grant=grant, post_rotation_selection=selection, post_rotation_nonce='0' * 32,
        post_rotation_linux_process_proof=_proof('0' * 32), prior_generation=str(generation - 1),
        authority_generation=str(generation), pro_patch_number=str(patch_number), standard_user=True, cleanup='complete',
    )
    for i, row in enumerate(receipt['launches'], 1):
        paid = row['outcome'] == 'passed'
        nonce = f'{i:032x}'
        row.update(
            nonce=nonce, linux_process_proof=_proof(nonce), standard_user=True, offline=True, services_stopped=True,
            dart_started=True, content=row['app_outcome'], result=None, selection=selection if paid else None,
            running=patch_number if paid else 0, next=patch_number if paid else 0,
            engine_sha256='d' * 64 if row['variant'] == 'replaced-engine' else files[ENGINE],
            config_sha256='e' * 64 if row['variant'] == 'tampered-config' else files[CONFIG],
        )
    return json.loads(json.dumps(receipt))


def _report(receipt, target=TARGET, **kwargs):
    return gate.evaluate_acceptance(lifecycles=[(target, receipt, False, False)], **kwargs)


class LinuxAcceptanceTest(unittest.TestCase):
    def rejected(self, receipt, target=TARGET, **kwargs):
        report = _report(receipt, target, **kwargs)
        self.assertFalse(report['valid'])
        self.assertFalse(report['targets'][target]['lifecycle_passed'])
        self.assertIsNone(report['targets'][target]['in_place_repair_data_preserved'])
        self.assertIn(target, report['unadvertised_targets'])
        self.assertEqual(report['production_ready_targets'], [])

    def mutations(self, cases):
        for path, value in cases:
            with self.subTest(path=path, value=value):
                receipt = _receipt()
                *parts, key = path.split('.')
                obj = receipt
                for part in parts:
                    obj = obj[int(part) if part.isdigit() else part]
                if value is ...:
                    del obj[key]
                else:
                    obj[key] = value
                self.rejected(receipt)

    def test_paid_repair_on_both_native_targets(self):
        for arch in ('x64', 'arm64'):
            target = f'linux-{arch}:hardened'
            receipt = _receipt(arch)
            report = _report(receipt, target, require_in_place_repair=True)
            self.assertTrue(report['valid'], report['errors'])
            entry = report['targets'][target]
            self.assertTrue(entry['lifecycle_passed'])
            self.assertTrue(entry['export_surface_passed'])
            self.assertTrue(entry['in_place_repair_data_preserved'])
            self.assertEqual(entry['tier'], 'emulator-or-vm-dev-keys')
            self.assertEqual(report['production_ready_targets'], [])
            for other in ('linux-arm64:hardened', TARGET, 'android-arm64:hardened', 'windows-x64:hardened'):
                if other != target:
                    self.rejected(receipt, other)

    def test_current_elf_inventory_and_reinstall_identity(self):
        self.mutations([
            ('native_arch', 'aarch64'), ('abi', ...), ('subject', 'other'), ('environment', 'host'),
            ('cleanup', ...), ('standard_user', False), ('production_keys', True), ('physical_device', True),
            ('artifact_verification', ...), ('artifact_verification.distribution_verified', False),
            ('release.security_development_exceptions', 'true'), ('release.manifest_contract_version', 3),
            ('release.modules.0.arch', 'aarch64'), ('release.security_profile', 'hardened-diversified'),
            ('distribution.evidence', 'windows-engine-authenticode'), ('distribution.files.extra', 'a' * 64),
            ('distribution.files.license_flavor_patch_test', ...), ('distribution.install_root_sha256', 'bad'),
            ('distribution.manifest_sha256', 'd' * 64), ('distribution.runtime_admission', 'verified'),
            ('distribution.elf_loader', ...), ('engine_sha256', '3' * 64), ('config_sha256', '2' * 64),
            ('reinstall_distribution.receipt_sha256', '6' * 64), ('reinstall_artifact_verification', ...),
            ('reinstall_artifact_verification.verified', 1), ('reinstall_release.toolchain_id', 'sha256:' + '9' * 64),
            ('reinstall_surface.records.0.fat', 0), ('reinstall_surface_verdict.binaries.0.size', 99),
            ('surface', ...), ('surface_verdict', ...), ('surface_verdict.binaries.0.exports_by_category', ...),
            ('surface.records.0.arch', 'arm64'), ('surface.records.0.elf_debug_info', True),
            ('surface.records.0.format', 'pe'), ('surface.unique_binaries.0.occurrences', True),
            ('surface.unique_binaries.0.sha256', 'a' * 64), ('surface.records.0.container', ['/tmp/engine']),
        ])
        receipt = _receipt()
        for key in ('surface', 'reinstall_surface'):
            record = receipt[key]['records'][0]
            names = record['exports_by_category']['shorebird']
            names.remove('shorebird_begin_installation_enrollment_v3')
            names.append('shorebird_unrelated')
            record.update(inventory.summarize_exports(names, strip_underscore=False))
            receipt[key + '_verdict'] = exports.evaluate_inventory(receipt[key])
            self.assertTrue(receipt[key + '_verdict']['accepted'])
        self.rejected(receipt)

    def test_no_downgrade_to_generic_lifecycle(self):
        evidence = lifecycle.Evidence('linux', 'bundle', release=_receipt()['release'])
        for variant, (_, code) in lifecycle.EXPECTED.items():
            line = f'integrity check failed: {code}' if code else 'Integrity check passed (7 us)'
            evidence.add(variant, 1, line).app_outcome = 'observed'
        legacy = evidence.to_json()
        self.assertTrue(_report(legacy)['valid'])
        self.rejected(legacy, require_in_place_repair=True)
        self.rejected(dict(legacy, in_place_repair=True))
        self.rejected(dict(legacy, post_rotation_selection={}))
        self.rejected(dict(legacy, native_arch='x86_64'))
        evidence.in_place_repair = True
        evidence.expected_data_sentinel_sha256 = 'e' * 64
        evidence.data_sentinel_source = 'desktop-file'
        for launch in evidence.launches:
            launch.data_sentinel_sha256 = evidence.expected_data_sentinel_sha256
        self.rejected(evidence.to_json())
        stripped = _receipt()
        for key in ('installed_grant', 'post_rotation_selection', 'in_place_repair', 'data_preserved',
                    'data_sentinel_source', 'expected_data_sentinel_sha256'):
            del stripped[key]
        for row in stripped['launches']:
            del row['selection'], row['data_sentinel_sha256']
        self.rejected(stripped)

    def test_matching_invalid_inventories_do_not_establish_linux_identity(self):
        for field, value in (
            ('format', 'pe'), ('elf_debug_info', None), ('container', ['libflutter_linux_gtk.so']),
            ('export_list_sha256', 'b' * 64), ('published_override', 0), ('fat', True),
        ):
            with self.subTest(field=field):
                receipt = _receipt()
                for key in ('surface', 'reinstall_surface'):
                    receipt[key]['records'][0][field] = value
                self.rejected(receipt)
        receipt = _receipt()
        for key in ('surface', 'reinstall_surface'):
            surface = receipt[key]
            for row in (surface['records'][0], surface['unique_binaries'][0]):
                row['export_counts']['jni'] = 1
                row['export_count'] += 1
            surface['records'][0]['exports_by_category']['jni'] = ['shorebird_admission_open']
            receipt[key + '_verdict'] = exports.evaluate_inventory(surface, require_v3_provider_exports=True)
            self.assertTrue(receipt[key + '_verdict']['accepted'])
        self.rejected(receipt)

    def test_process_proof_bound_to_each_distinct_nonce_and_same_user(self):
        self.mutations([
            ('post_rotation_linux_process_proof', ...), ('post_rotation_nonce', 'a' * 32),
            ('launches.0.linux_process_proof.nonce', 'f' * 32), ('launches.1.linux_process_proof.uids', [0] * 4),
            ('launches.11.linux_process_proof.uids', [1002] * 4),
            ('launches.5.linux_process_proof.no_new_privs', True), ('launches.6.linux_process_proof.cap_ambient', 1),
            ('launches.7.linux_process_proof.cap_permitted', 1), ('launches.8.linux_process_proof.cap_effective', 1),
            ('launches.0.linux_process_proof.cap_inheritable', 1),
            ('launches.9.linux_process_proof.user_namespace', 'user:[999]'),
            ('launches.10.standard_user', False), ('launches.5.offline', False), ('launches.6.services_stopped', ...),
            ('launches.11.service_attempts', ['check']), ('launches.0.service_operations', [['check', 200]]),
        ])
        for replay in ('0' * 32, f'{1:032x}'):
            receipt = _receipt()
            row = receipt['launches'][-1]
            row.update(nonce=replay, linux_process_proof=_proof(replay))
            self.rejected(receipt)

    def test_two_real_base_fallbacks_and_every_paid_launch(self):
        self.rejected(_receipt(runs=4))
        longer = _receipt(runs=6)
        self.assertTrue(_report(longer)['valid'])
        longer['launches'][-1]['running'] = 0
        self.rejected(longer)
        self.mutations([
            ('launches.0.running', 5.0), ('launches.1.result', -1), ('launches.2.selection.version', 3.0),
            ('launches.3.lines', ['Integrity check passed (16 us)', 'Integrity check passed (0 us)']),
            ('launches.4.engine_sha256', 'd' * 64), ('launches.5.config_sha256', '3' * 64),
            ('launches.5.engine_sha256', 'd' * 64), ('launches.6.engine_sha256', 'e' * 64),
            ('launches.6.config_sha256', 'd' * 64), ('launches.7.config_sha256', 'e' * 64),
            ('launches.8.data_sentinel_sha256', '1' * 64), ('launches.9.app_outcome', 'base'),
            ('launches.10.next', 0), ('launches.11.selection.epoch', '3'),
            ('launches.5.lines', ['integrity check failed: config_digest_mismatch123']),
            ('launches.6.lines', ['integrity check failed: config_digest_mismatch']),
        ])
        for index in (5, 6):
            self.mutations([(f'launches.{index}.' + key, value) for key, value in (
                ('dart_started', False), ('app_outcome', 'refused-before-dart'), ('content', 'pro'),
                ('running', False), ('next', 5), ('selection', {}), ('result', ...), ('data_sentinel_sha256', ...),
            )])

    def test_canonical_post_rotation_grant(self):
        self.mutations([
            ('post_rotation_selection.version', 3.0), ('post_rotation_selection.next_reason', 'other'),
            ('prior_generation', '3'), ('authority_generation', '4'), ('pro_patch_number', '6'),
            ('installed_grant.grant_sha256', 'b' * 64), ('installed_grant.epoch', '04'),
        ])
        for key, maximum in (('patch_number', MAX_PATCH_NUMBER), ('generation', MAX_INT), ('epoch', MAX_INT)):
            self.assertTrue(_report(_receipt(**{key: maximum}))['valid'])
            self.rejected(_receipt(**{key: maximum + 1}))

    def test_strict_cli_rejects_duplicate_json_and_unsigned_device_or_production_claims(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            path = Path(tmp) / 'receipt.json'
            spec = f'{TARGET}={path}'
            strict = ['--require-in-place-repair', '--lifecycle', spec]
            raw = json.dumps(_receipt())
            path.write_text(raw, encoding='utf-8')
            self.assertEqual(gate.main(strict), 0)
            self.assertEqual(gate.main([*strict, '--lifecycle', spec]), 1)
            self.assertEqual(gate.main(['--device-lifecycle', spec]), 1)
            self.assertEqual(gate.main(['--production-lifecycle', spec]), 1)
            path.write_text(raw.replace('"offline": true', '"offline": false', 1), encoding='utf-8')
            self.assertEqual(gate.main(strict), 1)
            path.write_text('{"cleanup":"complete",' + raw[1:], encoding='utf-8')
            self.assertEqual(gate.main(strict), 1)


if __name__ == '__main__':
    unittest.main()
