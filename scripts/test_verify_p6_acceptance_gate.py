#!/usr/bin/env python3
"""Tests for the cross-phase evidence inventory."""

from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest

import benchmark_p5_diversification as bench
import hardened_lifecycle as lifecycle
from selection_v3_schema import MAX_INT, MAX_PATCH_NUMBER
import verify_export_surface as surface_gate
import verify_p5_transport_security as transport
import verify_p6_acceptance_gate as gate


VALIDATION = Path(__file__).resolve().parents[1] / 'docs' / 'validation'
ANDROID = 'android-arm64:hardened'
HISTORY = 'p6-android-arm64-lifecycle-20261224'


def _read(name):
    return json.loads((VALIDATION / f'hardening-{name}.json').read_text(encoding='utf-8'))


def _universal_surface():
    surface = _read('p6-macos-arm64-surface-20261224')
    required = set(surface_gate.PLATFORM_BUDGETS['macos'].required_shorebird_substrings)
    required.update(surface_gate.V3_PROVIDER_REQUIRED_EXPORTS)
    for arch, binary in zip(('arm64', 'x64'), surface['binaries']):
        names = sorted(required)
        names.extend(f'shorebird_public_{i}' for i in range(binary['export_counts']['shorebird'] - len(names)))
        binary.update(arch=arch, exports_by_category={'shorebird': ['_' + n for n in names]})
    return surface


def _benchmark(*, load=1.0, candidate_cpu=5):
    def variant(diversified):
        return bench.summarize_samples(
            {f'{k}_bytes': 1024 for k in bench.ARTIFACT_KEYS},
            [dict(result=42, run_index=bench.run_index(i, diversified=diversified),
                  cold_start_inproc_ms=10, install_verify_ms=1, workload_exec_ms=5,
                  workload_cpu_ms=candidate_cpu if diversified else 5, process_wall_ms=20,
                  peak_rss_kib=20000) for i in range(25)],
            sha256={k: ('a' if diversified else 'b') * 64 for k in bench.HASH_KEYS},
        )
    return bench.evaluate_report(variant(False), variant(True), cpu_count=8, load_avg_1m_before=0.5,
                                 load_avg_1m_after=load, host='linux-x86_64')


def _repair(*, generation=3, epoch=4, patch_number=5):
    old = _read(HISTORY)
    release = dict(old['release'], manifest_sha256='1' * 64)
    inventory = old['surface']
    inventory['records'][0]['container'] = ['lib/arm64-v8a/libflutter.so']
    evidence = lifecycle.Evidence(
        'android', 'published-release.apk', release=release, in_place_repair=True,
        environment='emulator', abi='arm64-v8a', artifact_sha256='a' * 64,
        data_sentinel_source='android-app-private', expected_data_sentinel_sha256='b' * 64,
        surface=inventory, surface_verdict=surface_gate.evaluate_inventory(inventory, require_v3_provider_exports=True),
        artifact_verification={
            'verified': True, 'content_verified': True, 'distribution_verified': True,
            'stage': 'final-host', 'distribution': {'status': 'verified'},
            'manifests': [{'path': lifecycle.LOADER_PATHS['android'], 'manifest_sha256': '1' * 64}],
            'modules': [dict(release['modules'][0])],
        },
    )
    for variant, (_, code) in lifecycle.EXPECTED.items():
        log = f'integrity check failed: {code}' if code else 'Integrity check passed (16 us)\nIntegrity check passed (2 us)'
        launch = evidence.add(variant, 1, log, data_sentinel_sha256='b' * 64)
        launch.app_outcome = 'base' if code else 'paid-first'
    receipt = evidence.to_json()
    grant = dict(generation=str(generation), epoch=str(epoch), patch_number=str(patch_number), grant_sha256='d' * 64)
    receipt.update(
        installed_grant=grant, signer_certificate_sha256='e' * 64, cleanup='complete', api_level=34,
        source=dict(head='c' * 40, dirty=True),
        engine_sha256=inventory['records'][0]['sha256'],
        unsigned_statement_probe=dict(
            nonce='0' * 32, process_id=100, result=-1, rendered_content='paid-first', grant_sha256='d' * 64,
            statement_sha256='f' * 64, statement_signatures_sent=0, original_selection_verified=True,
            provider_metadata_unchanged=True, provider_callbacks='unobserved',
            service_attempts=['authority', 'check'], service_operations=[['authority', 200], ['check', 200]],
        ),
    )
    for i, launch in enumerate(receipt['launches'], 1):
        paid = launch['outcome'] == 'passed'
        launch.update(
            content=launch['app_outcome'], rendered_content=launch['app_outcome'],
            running=patch_number if paid else 0, next=patch_number if paid else 0, result=None if paid else -1,
            selection=dict(grant, version=3, next_reason='ready') if paid else None,
            provider=dict(store='AndroidKeyStore', signing=['software'], wrapping=['software'],
                          wrapped_entries=9) if paid else None,
            nonce=str(i) * 32, process_id=100 + i, service_attempts=[], service_operations=[], offline=paid,
            apk_sha256='a' * 64 if paid else str(i) * 64, signer_certificate_sha256='e' * 64,
        )
    return receipt


def _windows_repair(arch='x64', runs=5, *, generation=3, epoch=4, patch_number=5):
    module = dict(platform='windows', arch=gate.MODULE_ARCH[arch], measurement='sha256:' + 'a' * 64)
    release = dict(security_profile='hardened', security_development_exceptions='false',
                   toolchain_id='sha256:' + 'b' * 64, manifest_contract_version=2,
                   manifest_sha256='c' * 64, modules=[module])
    artifact = dict(
        verified=True, content_verified=True, distribution_verified=True, stage='final-host',
        distribution={'status': 'verified'}, modules=[module],
        manifests=[dict(path=lifecycle.LOADER_PATHS['windows'], manifest_sha256=release['manifest_sha256'])],
    )
    names = set(surface_gate.PLATFORM_BUDGETS['windows'].required_shorebird_substrings)
    names.update(surface_gate.V3_PROVIDER_REQUIRED_EXPORTS)
    names.update(f'shorebird_public_{i}' for i in range(15 - len(names)))
    engine, config, signer, marker = (char * 64 for char in 'def0')
    binary = dict(
        basename='flutter_windows.dll', container=['flutter_windows.dll'], format='pe', pe_is_dll=True,
        role='runtime', os='windows', arch=arch, sha256=engine, size=512, debug_info=False,
        export_count=len(names), export_counts=dict(dart_api=0, boringssl=0, rust_internal=0, shorebird=len(names)),
        exports_by_category={'shorebird': sorted(names)},
    )
    summary = {key: binary[key] for key in (
        'sha256', 'basename', 'role', 'os', 'arch', 'format', 'size', 'debug_info', 'export_count', 'export_counts')}
    inventory = dict(errors=[], inputs=['flutter_windows.dll'], record_count=1, records=[binary],
                     unique_binary_count=1, unique_binaries=[dict(summary, occurrences=1, roles=['runtime'])])
    evidence = lifecycle.Evidence(
        'windows', 'released', release=release, environment='vm', abi=f'windows-{arch}',
        in_place_repair=True, data_sentinel_source='desktop-file', expected_data_sentinel_sha256=marker,
        artifact_verification=artifact, surface=inventory,
        surface_verdict=surface_gate.evaluate_inventory(inventory, require_v3_provider_exports=True),
    )
    grant = dict(generation=str(generation), epoch=str(epoch), patch_number=str(patch_number), grant_sha256='1' * 64)
    selection = dict(grant, version=3, next_reason='ready')
    for variant, (_, code) in lifecycle.EXPECTED.items():
        for run in range(1, (1 if code else runs) + 1):
            log = f'integrity check failed: {code}' if code else 'Integrity check passed (16 us)'
            launch = evidence.add(variant, run, log, data_sentinel_sha256=marker)
            launch.app_outcome = 'refused-before-dart' if code else 'pro'
    receipt = evidence.to_json()
    receipt.update(
        engine_sha256=engine, config_sha256=config, signer_certificate_sha256=signer,
        distribution=dict(status='verified', evidence='windows-engine-authenticode', signer_sha256=signer),
        reinstall_artifact_verification=artifact, installed_grant=grant, post_rotation_selection=selection,
        prior_generation=str(generation - 1), authority_generation=str(generation), pro_patch_number=str(patch_number),
        standard_user=True, cleanup='complete',
    )
    for i, launch in enumerate(receipt['launches'], 1):
        paid = launch['outcome'] == 'passed'
        launch.update(
            nonce=f'{i:032x}', standard_user=True, offline=True, services_stopped=True,
            signer_certificate_sha256=signer, dart_started=paid, content='pro' if paid else None,
            running=patch_number if paid else None, next=patch_number if paid else None,
            selection=selection if paid else None,
            engine_sha256='2' * 64 if launch['variant'] == 'replaced-engine' else engine,
            config_sha256='3' * 64 if launch['variant'] == 'tampered-config' else config,
        )
    # Independent observations in the receipt must not alias each other in mutation tests.
    return json.loads(json.dumps(receipt))


def _change(document, path, value):
    *parts, key = path.split('.')
    for part in parts:
        document = document[int(part) if part.isdigit() else part]
    if value is ...:
        del document[key]
    else:
        document[key] = value


class WindowsRepairGateTest(unittest.TestCase):
    def assert_rejected(self, receipt, *, arch='x64', **kwargs):
        target = f'windows-{arch}:hardened'
        report = gate.evaluate_acceptance(lifecycles=[(target, receipt, False, False)], **kwargs)
        self.assertFalse(report['valid'])
        self.assertFalse(report['targets'][target]['lifecycle_passed'])
        self.assertIsNone(report['targets'][target]['in_place_repair_data_preserved'])
        self.assertIn(target, report['unadvertised_targets'])
        self.assertEqual(report['production_ready_targets'], [])

    def test_signed_repair_on_both_windows_abis(self):
        for arch in ('x64', 'arm64'):
            with self.subTest(arch=arch):
                receipt = _windows_repair(arch)
                target = f'windows-{arch}:hardened'
                report = gate.evaluate_acceptance(
                    lifecycles=[(target, receipt, False, False)], require_in_place_repair=True)
                self.assertTrue(report['valid'], report['errors'])
                entry = report['targets'][target]
                self.assertTrue(entry['lifecycle_passed'])
                self.assertTrue(entry['export_surface_passed'])
                self.assertTrue(entry['in_place_repair_data_preserved'])
                self.assertEqual(entry['tier'], 'emulator-or-vm-dev-keys')
                self.assertEqual(report['production_ready_targets'], [])
                receipt['launches'][-1]['selection']['epoch'] = '3'
                self.assert_rejected(receipt, arch=arch)

    def test_all_clean_runs_and_both_refusals_are_required(self):
        for runs in (1, 4):
            with self.subTest(runs=runs):
                self.assert_rejected(_windows_repair(runs=runs), require_in_place_repair=True)
        longer = _windows_repair(runs=6)
        report = gate.evaluate_acceptance(lifecycles=[('windows-x64:hardened', longer, False, False)])
        self.assertTrue(report['valid'], report['errors'])
        del longer['launches'][-2:]
        del longer['startup_cost']['samples_us'][-2:]
        self.assert_rejected(longer)
        missing_refusals = _windows_repair(runs=6)
        del missing_refusals['launches'][6:8]
        self.assert_rejected(missing_refusals)

    def test_generic_windows_receipts_cannot_claim_repair(self):
        evidence = lifecycle.Evidence('windows', 'released', release=_windows_repair()['release'])
        for variant, (_, code) in lifecycle.EXPECTED.items():
            log = f'integrity check failed: {code}' if code else 'Integrity check passed (5 us)'
            evidence.add(variant, 1, log).app_outcome = 'observed'
        target = 'windows-x64:hardened'
        row = (target, evidence.to_json(), False, False)
        legacy = gate.evaluate_acceptance(lifecycles=[row])
        self.assertTrue(legacy['valid'], legacy['errors'])
        self.assertIsNone(legacy['targets'][target]['in_place_repair_data_preserved'])
        self.assert_rejected(row[1], require_in_place_repair=True)
        evidence.in_place_repair = True
        evidence.expected_data_sentinel_sha256 = 'e' * 64
        evidence.data_sentinel_source = 'desktop-file'
        for launch in evidence.launches:
            launch.data_sentinel_sha256 = evidence.expected_data_sentinel_sha256
        marker_only = evidence.to_json()
        self.assertTrue(marker_only['accepted'])
        self.assert_rejected(marker_only)
        self.assert_rejected(marker_only, require_in_place_repair=True)

    def test_repair_requires_matching_signed_windows_module_and_current_v3_inventory(self):
        for key, value in (
            ('abi', ...), ('abi', 'windows-arm64'), ('release.security_development_exceptions', 'true'),
            ('release.modules.0.arch', 'aarch64'), ('artifact_verification', ...),
            ('artifact_verification.stage', 'build'), ('artifact_verification.distribution_verified', False),
            ('artifact_verification.manifests.0.manifest_sha256', 'd' * 64),
            ('artifact_verification.modules.0.measurement', 'sha256:' + '0' * 64),
            ('signer_certificate_sha256', ...), ('distribution.evidence', 'ad-hoc'),
            ('distribution.signer_sha256', 'a' * 64), ('distribution.status', 'pending'),
            ('engine_sha256', '0' * 64), ('surface', ...), ('surface_verdict', ...),
            ('surface.inputs', ['other.exe']), ('surface.records.0.container', ['elsewhere/flutter_windows.dll']),
            ('surface.records.0.format', 'elf'), ('surface.records.0.pe_is_dll', False),
            ('surface.records.0.arch', 'arm64'), ('surface.records.0.sha256', 'a' * 64),
            ('surface.unique_binaries.0.sha256', 'b' * 64), ('surface.unique_binary_count', True),
            ('surface_verdict.binaries.0.exports_by_category', ...),
            ('surface_verdict.binaries.0.sha256', 'c' * 64),
        ):
            with self.subTest(field=key):
                receipt = _windows_repair()
                _change(receipt, key, value)
                self.assert_rejected(receipt)
        receipt = _windows_repair()
        verdict = receipt.pop('surface_verdict')
        self.assert_rejected(receipt, surfaces=[('windows-x64:hardened', verdict)])
        receipt = _windows_repair()
        surface = receipt['surface']
        surface['records'].append(dict(surface['records'][0]))
        surface['record_count'] = 2
        receipt['surface_verdict'] = surface_gate.evaluate_inventory(surface, require_v3_provider_exports=True)
        self.assertTrue(receipt['surface_verdict']['accepted'])
        self.assert_rejected(receipt)
        receipt = _windows_repair()
        exports = receipt['surface']['records'][0]['exports_by_category']['shorebird']
        exports[exports.index('shorebird_set_installation_key_provider_v3')] = 'shorebird_obsolete'
        receipt['surface_verdict'] = surface_gate.evaluate_inventory(receipt['surface'])
        self.assertTrue(receipt['surface_verdict']['accepted'])
        self.assert_rejected(receipt)

    def test_consistent_paid_selections_must_fit_v3_wire_limits(self):
        for field, maximum in (('patch_number', MAX_PATCH_NUMBER), ('generation', MAX_INT), ('epoch', MAX_INT)):
            with self.subTest(field=field):
                receipt = _windows_repair(**{field: maximum})
                report = gate.evaluate_acceptance(lifecycles=[('windows-x64:hardened', receipt, False, False)])
                self.assertTrue(report['valid'], report['errors'])
                self.assert_rejected(_windows_repair(**{field: maximum + 1}))

    def test_rejects_unobserved_stale_or_mismatched_paid_selection(self):
        for key, value in (
            ('installed_grant', ...), ('post_rotation_selection', ...), ('authority_generation', ...),
            ('authority_generation', '2'), ('prior_generation', '3'), ('prior_generation', '1'),
            ('pro_patch_number', '4'), ('installed_grant.patch_number', '05'),
            ('installed_grant.generation', 3), ('installed_grant.epoch', '0'),
            ('installed_grant.grant_sha256', 'bad'), ('post_rotation_selection.grant_sha256', 'e' * 64),
            ('post_rotation_selection.epoch', '1'), ('post_rotation_selection.next_reason', 'refused'),
            ('launches.0.selection.generation', '2'), ('launches.0.selection.version', 3.0),
            ('launches.0.selection.patch_number', '6'), ('launches.0.selection', None),
            ('launches.0.running', True), ('launches.0.content', 'free'), ('launches.0.dart_started', False),
            ('launches.7.selection.grant_sha256', '2' * 64), ('launches.7.app_outcome', 'base'),
            ('launches.7.next', 0), ('launches.7.nonce', '0' * 31 + '1'), ('launches.6.nonce', 'bad'),
        ):
            with self.subTest(field=key):
                receipt = _windows_repair()
                _change(receipt, key, value)
                self.assert_rejected(receipt)

    def test_rejects_privileged_online_or_incomplete_repairs(self):
        for key, value in (
            ('environment', ...), ('environment', 'host'), ('environment', False), ('production_keys', True),
            ('physical_device', True), ('release.production_certified', True), ('standard_user', 1),
            ('launches.5.standard_user', False), ('launches.6.standard_user', ...), ('launches.7.offline', False),
            ('launches.0.services_stopped', ...), ('launches.5.services_stopped', False),
            ('launches.6.services_stopped', 1), ('launches.7.services_stopped', False),
            ('launches.0.service_attempts', []), ('launches.5.service_operations', []),
            ('in_place_repair', False), ('data_preserved', ...), ('data_preserved', False),
            ('expected_data_sentinel_sha256', ...), ('data_sentinel_source', 'android-app-private'),
            ('launches.6.data_sentinel_sha256', 'f' * 64), ('launches.7.data_sentinel_sha256', None),
            ('reinstall_artifact_verification', ...), ('reinstall_artifact_verification.verified', 1),
            ('reinstall_artifact_verification.distribution_verified', False),
            ('reinstall_artifact_verification.modules.0.measurement', 'sha256:' + '0' * 64),
            ('cleanup', 'failed'), ('cleanup', ...),
        ):
            with self.subTest(field=key, value=value):
                receipt = _windows_repair()
                _change(receipt, key, value)
                self.assert_rejected(receipt, require_in_place_repair=True)

    def test_rejects_wrong_mutation_ambiguous_refusal_or_nonidentical_reinstall(self):
        for key, value in (
            ('launches.0.config_sha256', 'c' * 64), ('launches.5.config_sha256', 'e' * 64),
            ('launches.5.engine_sha256', '0' * 64), ('launches.6.engine_sha256', '3' * 64),
            ('launches.6.engine_sha256', 'd' * 64), ('launches.6.config_sha256', '3' * 64),
            ('launches.6.signer_certificate_sha256', 'a' * 64),
            ('launches.5.dart_started', True), ('launches.6.selection', {}), ('launches.6.content', 'base'),
            ('launches.5.app_outcome', 'pro'), ('launches.5.code', 'module_mismatch'),
            ('launches.6.lines', ['integrity check failed: module_mismatch', 'Integrity check passed (1 us)']),
            ('launches.5.lines', ['integrity check failed: config_digest_mismatch', 'unrecognized outcome']),
            ('launches.6.lines', ['integrity check failed: module_mismatch123']),
            ('launches.7.engine_sha256', '2' * 64), ('launches.7.config_sha256', '3' * 64),
            ('launches.7.signer_certificate_sha256', 'a' * 64),
        ):
            with self.subTest(field=key, value=value):
                receipt = _windows_repair()
                _change(receipt, key, value)
                self.assert_rejected(receipt)


class AcceptanceGateTest(unittest.TestCase):
    def test_empty_or_required_inputs_missing(self):
        for kwargs in ({}, {'surfaces': [], 'lifecycles': []}, {'require_in_place_repair': True},
                       {'require_idle_benchmark': True, 'p5_receipt': _read('p5-20261221')},
                       {'require_in_place_repair': True, 'p5_benchmark': _benchmark()}):
            with self.subTest(keys=kwargs.keys()):
                self.assertFalse(gate.evaluate_acceptance(**kwargs)['valid'])

    def test_historical_inventory_preserves_scope(self):
        surfaces = [(path.name.split('-surface-')[0].removeprefix('hardening-p6-') + ':hardened',
                     json.loads(path.read_text(encoding='utf-8')))
                    for path in VALIDATION.glob('hardening-p6-*-surface-2026122[45].json')]
        self.assertEqual(len(surfaces), 10)
        report = gate.evaluate_acceptance(
            p4_matrix=_read('p4-cross-platform-live-20261229'), p5_receipt=_read('p5-20261221'),
            p5_benchmark=_read('p5-benchmark-20261223'), p5_transport=_read('p5-transport-20261223'),
            p5_extraction=_read('p5-extraction-20261223'), p5_multiseed=_read('p5-multiseed-20261223'),
            surfaces=surfaces, lifecycles=[(ANDROID, _read(HISTORY), False, False)],
        )
        self.assertTrue(report['valid'], report['errors'])
        self.assertEqual(report['p4_matrix_status'], 'passed')
        self.assertEqual(report['p5_gate_status'], 'passed_host_and_unit_gate')
        self.assertEqual(report['p5_benchmark_status'], 'historical_v2')
        self.assertEqual(report['p5_transport_status'], 'historical_v2')
        self.assertEqual(report['p5_extraction_status'], 'passed')
        self.assertEqual(report['p5_multiseed_status'], 'passed_compiler')
        self.assertEqual(report['production_ready_targets'], [])
        self.assertEqual(report['targets'][ANDROID]['export_surface_status'], 'historical_counts_only')
        self.assertFalse(report['targets'][ANDROID]['export_surface_passed'])
        self.assertIsNone(report['targets'][ANDROID]['in_place_repair_data_preserved'])
        self.assertIn('ios-arm64:hardened', report['unadvertised_targets'])
        self.assertTrue(report['targets'][ANDROID]['lifecycle_passed'])
        self.assertFalse(gate.evaluate_acceptance(
            lifecycles=[(ANDROID, _read(HISTORY), False, False)], require_in_place_repair=True)['valid'])
        self.assertFalse(gate.evaluate_acceptance(
            p5_benchmark=_read('p5-benchmark-20261223'), require_idle_benchmark=True)['valid'])

    def test_repair_and_unsigned_claims(self):
        receipt = _repair()
        report = gate.evaluate_acceptance(lifecycles=[(ANDROID, receipt, False, False)],
                                          surfaces=[(ANDROID, receipt['surface_verdict'])],
                                          require_in_place_repair=True)
        self.assertTrue(report['valid'], report['errors'])
        self.assertEqual(report['targets'][ANDROID]['tier'], 'emulator-or-vm-dev-keys')
        self.assertTrue(report['targets'][ANDROID]['in_place_repair_data_preserved'])
        self.assertTrue(report['targets'][ANDROID]['export_surface_passed'])
        self.assertEqual(report['production_ready_targets'], [])
        embedded = gate.evaluate_acceptance(lifecycles=[(ANDROID, receipt, False, False)])
        self.assertTrue(embedded['targets'][ANDROID]['export_surface_passed'])
        for device, production in ((True, True), (True, False), (False, True)):
            bad = gate.evaluate_acceptance(lifecycles=[(ANDROID, receipt, device, production)])
            self.assertFalse(bad['valid'])
            self.assertEqual(bad['production_ready_targets'], [])
            self.assertIn(ANDROID, bad['unadvertised_targets'])

    def test_android_consistent_selections_must_fit_v3_wire_limits(self):
        for field, maximum in (('patch_number', MAX_PATCH_NUMBER), ('generation', MAX_INT), ('epoch', MAX_INT)):
            for value, valid in ((1, True), (maximum, True), (maximum + 1, False), (0, False)):
                with self.subTest(field=field, value=value):
                    receipt = _repair(**{field: value})
                    report = gate.evaluate_acceptance(lifecycles=[(ANDROID, receipt, False, False)])
                    self.assertEqual(report['valid'], valid, report['errors'])
                    self.assertEqual(report['targets'][ANDROID]['lifecycle_passed'], valid)
                    self.assertEqual(report['production_ready_targets'], [])

    def test_android_grant_requires_typed_launch_and_probe_fields(self):
        for key, value in (
            ('launches.0.selection.version', 3.0), ('launches.3.selection.version', True),
            ('launches.0.running', True), ('launches.3.next', True),
            ('launches.1.running', False), ('launches.2.next', False),
            ('launches.0.result', False), ('launches.1.result', -1.0), ('launches.2.result', True),
            ('launches.0.offline', 1), ('launches.2.offline', 0), ('source.dirty', 1),
            ('launches.3.provider.wrapped_entries', True), ('launches.0.process_id', True),
            ('unsigned_statement_probe.statement_signatures_sent', False),
            ('unsigned_statement_probe.result', -1.0), ('unsigned_statement_probe.provider_metadata_unchanged', 1),
            ('unsigned_statement_probe.original_selection_verified', 1),
            ('unsigned_statement_probe.service_operations', [['authority', 200.0], ['check', 200]]),
        ):
            with self.subTest(field=key, value=value):
                receipt = _repair(patch_number=1)
                receipt['launches'][0]['provider']['wrapped_entries'] = 1
                receipt['launches'][3]['provider']['wrapped_entries'] = 1
                _change(receipt, key, value)
                report = gate.evaluate_acceptance(lifecycles=[(ANDROID, receipt, False, False)])
                self.assertFalse(report['valid'])
                self.assertFalse(report['targets'][ANDROID]['lifecycle_passed'])
                self.assertEqual(report['production_ready_targets'], [])

    def test_repair_cannot_omit_the_grant_or_zero_the_gate_time(self):
        stripped = _repair()
        for key in ('installed_grant', 'unsigned_statement_probe', 'artifact_verification'):
            del stripped[key]
        for row in stripped['launches']:
            del row['selection']
            del row['provider']
            row['app_outcome'] = 'unknown'
        zero = _repair()
        for row in zero['launches']:
            if row['outcome'] == 'passed':
                row.update(lines=['Integrity check passed (0 us)'], admission_samples_us=[0], micros=0)
        zero['startup_cost'].update(samples_us=[0, 0], min_us=0, max_us=0, p50_us=0, p95_us=0)
        for receipt in (stripped, zero):
            self.assertFalse(gate.evaluate_acceptance(
                lifecycles=[(ANDROID, receipt, False, False)], require_in_place_repair=True)['valid'])

    def test_other_mobile_targets_cannot_claim_a_generic_marker_as_repair(self):
        for target, platform, arch in (('android-x64', 'android', 'x86_64'), ('android-arm', 'android', 'arm'),
                                       ('ios-arm64', 'ios', 'aarch64')):
            with self.subTest(target=target):
                evidence = lifecycle.Evidence(
                    platform, 'release', in_place_repair=True, environment='emulator' if platform == 'android' else 'simulator',
                    abi=gate.TARGET_ABIS[target], artifact_sha256='a' * 64,
                    data_sentinel_source=lifecycle.MOBILE_SOURCES[platform], expected_data_sentinel_sha256='b' * 64,
                    release=dict(_read(HISTORY)['release'], modules=[
                        dict(platform=platform, arch=arch, measurement='sha256:' + 'c' * 64)]),
                )
                for variant, (_, code) in lifecycle.EXPECTED.items():
                    log = f'integrity check failed: {code}' if code else 'Integrity check passed (20 us)'
                    evidence.add(variant, 1, log, data_sentinel_sha256='b' * 64).app_outcome = 'base'
                receipt = evidence.to_json()
                self.assertTrue(receipt['accepted'])
                report = gate.evaluate_acceptance(
                    lifecycles=[(target + ':hardened', receipt, False, False)], require_in_place_repair=True)
                self.assertFalse(report['valid'])
                self.assertIsNone(report['targets'][target + ':hardened']['in_place_repair_data_preserved'])

    def test_rejects_source_and_observation_contradictions(self):
        for key, value in (
            ('schema', 'other'), ('version', True), ('accepted', 1), ('failures', ['failed']),
            ('source', ...), ('source.head', 'bad'), ('source.dirty', 0),
            ('surface.inputs', ['lib/x86_64/libflutter.so']), ('surface.records.0.container', ['other']),
            ('environment', 'physical-device'), ('platform', 'macos'), ('abi', 'x86_64'),
            ('physical_device', True), ('production_keys', True), ('release.toolchain_id', 'invalid'),
            ('release.security_development_exceptions', ...), ('release.security_development_exceptions', None),
            ('release.security_profile', 'hardened-diversified'), ('release.diversification_profile_id', 'sha256:' + '1'*64),
            ('release.manifest_contract_version', 3), ('release.modules.0.arch', 'x86_64'),
            ('release.modules.0.measurement', 'invalid'), ('release.manifest_sha256', 'b'*64),
            ('artifact_sha256', 'bad'), ('artifact_verification.verified', False), ('artifact_verification.stage', 'build'),
            ('artifact_verification.modules.0.measurement', 'sha256:' + '0'*64), ('engine_sha256', '0'*64),
            ('in_place_repair', False), ('data_preserved', False), ('data_sentinel_source', 'desktop-file'),
            ('expected_data_sentinel_sha256', ...), ('launches.2.data_sentinel_sha256', 'bad'),
            ('launches.1.data_sentinel_sha256', 'c'*64), ('launches.0.variant', 'reinstalled'),
            ('launches.1.outcome', 'passed'), ('launches.2.code', 'config_digest_mismatch'),
            ('launches.3.app_outcome', ''), ('launches.0.lines', ['integrity check failed: module_mismatch']),
            ('launches.0.micros', 2), ('launches.3.admission_samples_us', [16]), ('startup_cost.p95_us', 99),
            ('launches.0.selection.epoch', '5'), ('launches.0.running', 0), ('launches.1.provider', {}),
            ('launches.1.app_outcome', 'paid-first'), ('launches.3.provider.wrapped_entries', 0),
            ('launches.3.process_id', 101), ('launches.3.apk_sha256', '1'*64), ('launches.3.nonce', '2'*32),
            ('launches.1.signer_certificate_sha256', 'f'*64), ('launches.2.service_attempts', ['redeem']),
            ('unsigned_statement_probe.statement_signatures_sent', 1), ('unsigned_statement_probe.service_attempts', []),
            ('unsigned_statement_probe.provider_callbacks', 'verified'), ('cleanup', 'failed'),
            ('surface_verdict.accepted', False), ('surface.records.0.sha256', 'a'*64), ('launches', []),
        ):
            with self.subTest(field=key, value=value):
                receipt = _repair()
                _change(receipt, key, value)
                report = gate.evaluate_acceptance(lifecycles=[(ANDROID, receipt, False, False)])
                self.assertFalse(report['valid'])
                self.assertFalse(report['targets'][ANDROID]['lifecycle_passed'])
                self.assertEqual(report['production_ready_targets'], [])

    def test_repair_requires_only_the_measured_engine_and_valid_key_classes(self):
        for classes in (['invented'], ['software'] * 9):
            receipt = _repair()
            for index in (0, 3):
                receipt['launches'][index]['provider']['signing'] = classes
            self.assertFalse(gate.evaluate_acceptance(lifecycles=[(ANDROID, receipt, False, False)])['valid'])
        receipt = _repair()
        for field in ('release', 'artifact_verification'):
            receipt[field]['modules'].append(dict(platform='android', arch='x86_64', measurement='sha256:' + 'b'*64))
        self.assertFalse(gate.evaluate_acceptance(lifecycles=[(ANDROID, receipt, False, False)])['valid'])
        receipt = _repair()
        receipt['surface']['records'].append({'role': 'host-tool'})
        receipt['surface']['record_count'] = 2
        self.assertFalse(gate.evaluate_acceptance(lifecycles=[(ANDROID, receipt, False, False)])['valid'])

    def test_target_and_surface_consistency(self):
        receipt = _repair()
        surface = receipt['surface_verdict']
        row = (ANDROID, receipt, False, False)
        for key in ('ios-arm64:hardened', 'android-x64:hardened', 'unknown', 'android-arm64:arbitrary'):
            self.assertFalse(gate.evaluate_acceptance(lifecycles=[(key, *row[1:])])['valid'])
            self.assertFalse(gate.evaluate_acceptance(surfaces=[(key, surface)])['valid'])
        self.assertFalse(gate.evaluate_acceptance(lifecycles=[row, row])['valid'])
        self.assertFalse(gate.evaluate_acceptance(surfaces=[(ANDROID, surface)] * 2)['valid'])
        self.assertIn(ANDROID, gate.evaluate_acceptance(surfaces=[(ANDROID, surface)])['unadvertised_targets'])
        for key, value in (('accepted', False), ('failures', ['failed']), ('runtime_binary_count', True),
                           ('binaries', []), ('binaries.0.passed', False), ('binaries.0.sha256', 'bad'),
                           ('binaries.0.os', 'linux'), ('binaries.0.arch', 'arm'), ('binaries.0.debug_info', None),
                           ('binaries.0.export_counts.boringssl', 1), ('binaries.0.exports_by_category.shorebird', [])):
            with self.subTest(field=key):
                bad = _repair()['surface_verdict']
                _change(bad, key, value)
                self.assertFalse(gate.evaluate_acceptance(surfaces=[(ANDROID, bad)])['valid'])
        different = _repair()['surface_verdict']
        different['binaries'][0]['sha256'] = '0' * 64
        self.assertFalse(gate.evaluate_acceptance(lifecycles=[row], surfaces=[(ANDROID, different)])['valid'])

    def test_standalone_surface_cannot_prove_its_profile(self):
        surface = _repair()['surface_verdict']
        for verdict in (surface, dict(surface, security_profile='hardened')):
            report = gate.evaluate_acceptance(surfaces=[(ANDROID, verdict)])
            self.assertTrue(report['valid'], report['errors'])
            self.assertEqual(report['targets'][ANDROID]['export_surface_status'], 'profile_unverified')
            self.assertFalse(report['targets'][ANDROID]['export_surface_passed'])
        for profile in (None, 'legacy', 'hardened-diversified'):
            with self.subTest(profile=profile):
                report = gate.evaluate_acceptance(surfaces=[(ANDROID, dict(surface, security_profile=profile))])
                self.assertFalse(report['valid'])
                self.assertEqual(report['targets'][ANDROID]['export_surface_status'], 'invalid')

    def test_profile_credit_requires_a_matching_successful_lifecycle(self):
        target = 'macos-arm64:hardened'
        receipt = _read('p6-macos-lifecycle-20261109')['result']
        surface = _universal_surface()
        surface.update(binaries=surface['binaries'][:1], runtime_binary_count=1)
        for verdict in (surface, dict(surface, security_profile='hardened')):
            for linked in (False, True):
                evidence = dict(receipt, surface_verdict=verdict) if linked else receipt
                report = gate.evaluate_acceptance(
                    surfaces=[(target, verdict)], lifecycles=[(target, evidence, False, False)])
                self.assertTrue(report['valid'], report['errors'])
                self.assertTrue(report['targets'][target]['lifecycle_passed'])
                self.assertEqual(report['targets'][target]['export_surface_passed'], linked)
                self.assertEqual(report['targets'][target]['export_surface_status'],
                                 'passed' if linked else 'profile_unverified')
        unrelated = gate.evaluate_acceptance(
            surfaces=[(target, surface)], lifecycles=[(ANDROID, _repair(), False, False)])
        self.assertTrue(unrelated['valid'], unrelated['errors'])
        self.assertFalse(unrelated['targets'][target]['export_surface_passed'])
        for key, value in (('engine_sha256', '0' * 64), ('cleanup', 'failed')):
            repair = _repair()
            repair[key] = value
            report = gate.evaluate_acceptance(
                surfaces=[(ANDROID, repair['surface_verdict'])], lifecycles=[(ANDROID, repair, False, False)])
            self.assertFalse(report['valid'])
            self.assertFalse(report['targets'][ANDROID]['export_surface_passed'])
            self.assertEqual(report['targets'][ANDROID]['export_surface_status'], 'profile_unverified')

    def test_recomputed_repair_surface_requires_exact_pair_and_engine_digest(self):
        receipt = _repair()
        verdict = receipt.pop('surface_verdict')
        row = (ANDROID, receipt, False, False)
        paired = gate.evaluate_acceptance(lifecycles=[row], surfaces=[(ANDROID, verdict)],
                                          require_in_place_repair=True)
        self.assertTrue(paired['valid'], paired['errors'])
        self.assertTrue(paired['targets'][ANDROID]['export_surface_passed'])
        self.assertTrue(paired['targets'][ANDROID]['in_place_repair_data_preserved'])
        for surfaces in ([], [(ANDROID, dict(verdict, security_profile='hardened'))]):
            rejected = gate.evaluate_acceptance(lifecycles=[row], surfaces=surfaces)
            self.assertFalse(rejected['valid'])
            self.assertFalse(rejected['targets'][ANDROID]['export_surface_passed'])
        receipt['engine_sha256'] = '0' * 64
        mismatch = gate.evaluate_acceptance(lifecycles=[row], surfaces=[(ANDROID, verdict)])
        self.assertFalse(mismatch['valid'])
        self.assertFalse(mismatch['targets'][ANDROID]['export_surface_passed'])
        self.assertIn('engine digest differs', mismatch['errors'][0])

    def test_embedded_surface_uses_validated_diversified_lineage(self):
        target = 'macos-arm64:hardened-diversified'
        receipt = _read('p6-macos-lifecycle-20261109')['result']
        receipt['release'].update(security_profile='hardened-diversified', manifest_contract_version=3,
                                  diversification_profile_id='sha256:' + 'a' * 64)
        surface = _read('p6-macos-arm64-surface-20261224')
        receipt['surface_verdict'] = surface
        row = (target, receipt, False, False)
        result = gate.evaluate_acceptance(lifecycles=[row])
        self.assertTrue(result['valid'], result['errors'])
        self.assertEqual(result['targets'][target]['export_surface_status'], 'historical_counts_only')
        self.assertFalse(gate.evaluate_acceptance(surfaces=[(target, surface)])['valid'])
        paired = gate.evaluate_acceptance(lifecycles=[row], surfaces=[(target, surface)])
        self.assertTrue(paired['valid'], paired['errors'])
        self.assertEqual(paired['targets'][target]['export_surface_status'], 'historical_counts_only')
        self.assertFalse(paired['targets'][target]['export_surface_passed'])
        surface['security_profile'] = 'hardened'
        self.assertFalse(gate.evaluate_acceptance(lifecycles=[row])['valid'])

    def test_unlabelled_diversified_surface_requires_matching_lifecycle_evidence(self):
        target = 'macos-arm64:hardened-diversified'
        receipt = _read('p6-macos-lifecycle-20261109')['result']
        receipt['release'].update(security_profile='hardened-diversified', manifest_contract_version=3,
                                  diversification_profile_id='sha256:' + 'a' * 64)
        surface = _universal_surface()
        surface.update(binaries=surface['binaries'][:1], runtime_binary_count=1)
        linked = dict(receipt, surface_verdict=surface)
        row = (target, linked, False, False)
        paired = gate.evaluate_acceptance(lifecycles=[row], surfaces=[(target, surface)])
        self.assertTrue(paired['valid'], paired['errors'])
        self.assertTrue(paired['targets'][target]['export_surface_passed'])
        binary = surface['binaries'][0]
        inventory = dict(errors=[], record_count=1, records=[dict(binary, role='runtime')])
        measured = dict(receipt, surface=inventory, engine_sha256=binary['sha256'])
        measured_row = (target, measured, False, False)
        result = gate.evaluate_acceptance(lifecycles=[measured_row], surfaces=[(target, surface)])
        self.assertTrue(result['valid'], result['errors'])
        self.assertEqual(result['targets'][target]['export_surface_status'], 'passed')
        self.assertTrue(result['targets'][target]['export_surface_passed'])
        different = dict(surface, binaries=[dict(binary, sha256='0' * 64)])
        mismatch = gate.evaluate_acceptance(lifecycles=[measured_row], surfaces=[(target, different)])
        self.assertFalse(mismatch['valid'])
        self.assertFalse(mismatch['targets'][target]['export_surface_passed'])
        self.assertIn('conflicting surface verdicts', mismatch['errors'][0])
        conflict = dict(linked, surface_verdict=dict(surface, security_profile='hardened-diversified'))
        invalid = dict(linked, release=dict(receipt['release'], diversification_profile_id=None))
        for key, evidence in ((target, receipt), (target, conflict), (target, invalid), (ANDROID, _repair())):
            rejected = gate.evaluate_acceptance(
                lifecycles=[(key, evidence, False, False)], surfaces=[(target, surface)])
            self.assertFalse(rejected['valid'])
            self.assertEqual(rejected['targets'][target]['export_surface_status'], 'invalid')
            self.assertFalse(rejected['targets'][target]['export_surface_passed'])

    def test_standalone_universal_surface_leaves_the_requested_profile_unverified(self):
        arm, intel = 'macos-arm64:hardened', 'macos-x64:hardened'
        for requested, other in ((arm, intel), (intel, arm)):
            report = gate.evaluate_acceptance(surfaces=[(requested, _universal_surface())])
            self.assertTrue(report['valid'], report['errors'])
            self.assertEqual(report['targets'][requested]['export_surface_status'], 'profile_unverified')
            self.assertFalse(report['targets'][requested]['export_surface_passed'])
            self.assertEqual(report['targets'][other]['export_surface_status'], 'missing')
            self.assertFalse(report['targets'][other]['export_surface_passed'])
            self.assertIn(requested, report['unadvertised_targets'])
            self.assertEqual(report['production_ready_targets'], [])
        thin = _universal_surface()
        thin['binaries'].pop()
        thin['runtime_binary_count'] = 1
        self.assertTrue(gate.evaluate_acceptance(surfaces=[(arm, thin)])['valid'])
        self.assertFalse(gate.evaluate_acceptance(surfaces=[(intel, thin)])['valid'])
        diversified = 'macos-arm64:hardened-diversified'
        self.assertFalse(gate.evaluate_acceptance(surfaces=[(diversified, thin)])['valid'])
        thin['security_profile'] = 'hardened-diversified'
        report = gate.evaluate_acceptance(surfaces=[(diversified, thin)])
        self.assertTrue(report['valid'], report['errors'])
        self.assertEqual(report['targets'][diversified]['export_surface_status'], 'profile_unverified')
        self.assertFalse(report['targets'][diversified]['export_surface_passed'])

    def test_universal_surface_rejects_wrong_file_duplicate_or_failed_other_slice(self):
        arm = 'macos-arm64:hardened'
        for key, value in (('arch', 'arm64'), ('arch', 'arm'), ('os', 'ios'), ('basename', 'other'),
                           ('sha256', '0' * 64), ('size', 100), ('debug_info', True), ('passed', False),
                           ('exports_by_category.shorebird', [])):
            with self.subTest(key=key, value=value):
                surface = _universal_surface()
                _change(surface['binaries'][1], key, value)
                report = gate.evaluate_acceptance(surfaces=[(arm, surface)])
                self.assertFalse(report['valid'])
                self.assertFalse(report['targets'][arm]['export_surface_passed'])
        surface = _universal_surface()
        surface['binaries'].append(surface['binaries'][0])
        surface['runtime_binary_count'] = 3
        self.assertFalse(gate.evaluate_acceptance(surfaces=[(arm, surface)])['valid'])
        android = _repair()['surface_verdict']
        android['binaries'].append(dict(android['binaries'][0], arch='x64'))
        android['runtime_binary_count'] = 2
        self.assertFalse(gate.evaluate_acceptance(surfaces=[(ANDROID, android)])['valid'])

    def test_embedded_universal_surface_requires_both_module_bindings_and_selected_abi(self):
        for arch, other in (('arm64', 'x64'), ('x64', 'arm64')):
            target = f'macos-{arch}:hardened'
            receipt = _read('p6-macos-lifecycle-20261109')['result']
            surface = _universal_surface()
            receipt['surface_verdict'] = surface
            receipt['surface'] = dict(errors=[], record_count=2, records=[
                dict(binary, role='runtime') for binary in surface['binaries']])
            modules = receipt['release']['modules']
            modules.append(dict(platform='macos', arch='x86_64', measurement='sha256:' + 'e' * 64))
            row = (target, receipt, False, False)
            self.assertFalse(gate.evaluate_acceptance(lifecycles=[row])['valid'])
            receipt['abi'] = f'darwin-{other}'
            self.assertFalse(gate.evaluate_acceptance(lifecycles=[row])['valid'])
            receipt['abi'] = f'darwin-{arch}'
            report = gate.evaluate_acceptance(lifecycles=[row])
            self.assertTrue(report['valid'], report['errors'])
            self.assertTrue(report['targets'][target]['export_surface_passed'])
            self.assertFalse(report['targets'][f'macos-{other}:hardened']['export_surface_passed'])
            del receipt['surface_verdict']
            paired = gate.evaluate_acceptance(lifecycles=[row], surfaces=[(target, surface)])
            self.assertTrue(paired['valid'], paired['errors'])
            self.assertTrue(paired['targets'][target]['export_surface_passed'])
            self.assertFalse(paired['targets'][f'macos-{other}:hardened']['export_surface_passed'])
            conflict = dict(surface, security_profile='hardened')
            rejected = gate.evaluate_acceptance(lifecycles=[row], surfaces=[(target, conflict)])
            self.assertFalse(rejected['valid'])
            self.assertFalse(rejected['targets'][target]['export_surface_passed'])
            modules.pop(1 if arch == 'arm64' else 0)
            self.assertFalse(gate.evaluate_acceptance(lifecycles=[row])['valid'])

    def test_matrix_requires_distinct_real_cells(self):
        real = _read('p4-cross-platform-live-20261229')
        for key, value in (('schema', 'other'), ('version', True), ('live_gate', 'closed'),
                           ('provider_callbacks', 'verified'), ('cells', real['cells'][:3]),
                           ('cells.0.runtime', 'native-aot'), ('cells.0.database', 'sqlite'),
                           ('cells.0.platform', 'windows'), ('cells.0.abi', 'x64'), ('cells.0.runtime_profile', 'native-aot'),
                           ('cells.1.sqlite_module_version', ...), ('cells.2.postgres_version', 'bad'),
                           ('cells.2.target_id', real['cells'][0]['target_id']), ('cells.1.events_sha256', ...),
                           ('cells.0.receipt_sha256', 'invalid'), ('cells.2.environment', 'device')):
            with self.subTest(field=key):
                bad = _read('p4-cross-platform-live-20261229')
                _change(bad, key, value)
                self.assertFalse(gate.evaluate_acceptance(p4_matrix=bad)['valid'])
        self.assertFalse(gate.evaluate_acceptance(p4_matrix={'status': 'passed', 'live_gate': 'open'})['valid'])

    def test_benchmark_recomputed_from_samples(self):
        idle = gate.evaluate_acceptance(p5_benchmark=_benchmark(), require_idle_benchmark=True)
        self.assertTrue(idle['valid'], idle['errors'])
        self.assertEqual(idle['p5_benchmark_status'], 'passed_idle')
        noisy = _benchmark(load=10.0)
        self.assertEqual(gate.evaluate_acceptance(p5_benchmark=noisy)['p5_benchmark_status'], 'passed_noisy_host')
        self.assertFalse(gate.evaluate_acceptance(p5_benchmark=noisy, require_idle_benchmark=True)['valid'])
        slow = gate.evaluate_acceptance(p5_benchmark=_benchmark(candidate_cpu=8))
        self.assertFalse(slow['valid'])
        self.assertEqual(slow['p5_benchmark_status'], 'over_budget')
        bad = _benchmark()
        for sample in bad['canonical']['samples'][:3]:
            sample['workload_cpu_ms'] = 999
        self.assertFalse(gate.evaluate_acceptance(p5_benchmark=bad)['valid'])

    def test_profile_b_reevaluation_and_host_pairing(self):
        archive = VALIDATION / 'hardening-p5-profile-b-3504-20270101'
        raw = json.loads((archive / 'idle.json').read_bytes())
        old = gate.evaluate_acceptance(p5_benchmark=raw, require_idle_benchmark=True)
        self.assertFalse(old['valid'])
        self.assertEqual(old['p5_benchmark_status'], 'over_budget')
        report = bench.reevaluate_v3(archive / 'idle.json')
        standalone = gate.evaluate_acceptance(p5_benchmark=report, require_idle_benchmark=True)
        self.assertTrue(standalone['valid'], standalone['errors'])
        self.assertEqual(standalone['p5_gate_status'], 'missing')
        self.assertEqual(standalone['p5_benchmark_status'], 'passed_idle')
        self.assertIn('macos-arm64:hardened-diversified', standalone['unadvertised_targets'])

        host = json.loads((archive / 'host.json').read_bytes())
        paired = gate.evaluate_acceptance(p5_receipt=host, p5_benchmark=report, require_idle_benchmark=True)
        self.assertTrue(paired['valid'], paired['errors'])
        self.assertEqual(paired['p5_gate_status'], 'passed_host_and_unit_gate')
        self.assertEqual(paired['production_ready_targets'], [])
        wrong = [_read('p5-host-3504-20270101')]
        for field in ('flutter_version', 'engine_revision', 'source_revisions.flutter', 'source_revisions.dart-sdk'):
            changed = copy.deepcopy(host)
            _change(changed['inputs'], field, 'other')
            wrong.append(changed)
        for other in wrong:
            rejected = gate.evaluate_acceptance(p5_benchmark=report, p5_receipt=other)
            self.assertFalse(rejected['valid'])
            self.assertIn('P5 host profile or release differs', ' '.join(rejected['errors']))
        report['budgets']['startup_p96_max_pct'] = 7.0
        self.assertEqual(gate.evaluate_acceptance(p5_benchmark=report)['p5_benchmark_status'], 'invalid')

    def test_historical_benchmark_requires_consistent_p50_budgets(self):
        for key, value in (
            ('budget_assessment', ...), ('budget_assessment.cpu_within_budget', ...),
            ('budget_assessment.cpu_within_budget', False), ('budget_assessment.rss_within_budget', False),
            ('budget_assessment.cold_start_inproc_within_budget', 1), ('budgets.startup_cpu_max_pct', 50),
            ('deltas.cpu_rusage_p50_pct', 0), ('diversified.peak_rss_kib.p50', 20000),
            ('failures', ['over budget']), ('accepted', False),
        ):
            with self.subTest(key=key, value=value):
                report = _read('p5-benchmark-20261223')
                _change(report, key, value)
                self.assertFalse(gate.evaluate_acceptance(p5_benchmark=report)['valid'])
        report = _read('p5-benchmark-20261223')
        report['diversified']['cpu_rusage_ms']['p95'] = 100
        self.assertEqual(gate.evaluate_acceptance(p5_benchmark=report)['p5_benchmark_status'], 'historical_v2')
        report['diversified']['cpu_rusage_ms']['p50'] = 2 * report['canonical']['cpu_rusage_ms']['p50']
        report['deltas']['cpu_rusage_p50_pct'] = 100.0
        self.assertFalse(gate.evaluate_acceptance(p5_benchmark=report)['valid'])

    def test_transport_checks_and_downgrade_probe(self):
        report = _read('p5-transport-20261223')
        report['http_downgrade_visits'] = 0
        report['dart_https_checks'].append('dart_https_unchanged_envelope_authenticated')
        report['scope'] = 'Loopback HTTPS probe only.'
        self.assertFalse(gate.evaluate_acceptance(p5_transport=report)['valid'])
        report['inventory'] = transport.inventory_transports()
        self.assertEqual(gate.evaluate_acceptance(p5_transport=report)['p5_transport_status'], 'passed')
        for key in ('spki_pin_checks', 'dart_https_checks'):
            for checks in (None, {}, [], report[key][1:], report[key] * 2):
                self.assertFalse(gate.evaluate_acceptance(p5_transport={**report, key: checks})['valid'])
            self.assertFalse(gate.evaluate_acceptance(p5_transport={k: v for k, v in report.items() if k != key})['valid'])
        for visits in (1, False, None):
            self.assertFalse(gate.evaluate_acceptance(p5_transport={**report, 'http_downgrade_visits': visits})['valid'])

    def test_v3_transport_requires_exact_native_passes_and_bounded_claims(self):
        receipt = {
            'schema': 'open-shorebird.p5-transport-evidence', 'version': 3,
            'dart_https_checks': list(transport.DART_CHECKS),
            'spki_pin_checks': list(gate.REQUIRED_P5_SPKI_CHECKS),
            'scope': transport.NATIVE_SCOPE, 'http_downgrade_visits': 0,
            'inventory': transport.inventory_transports(native=True),
            'native_checks': {
                repo: {'source': {'head': sha * 40, 'dirty': False}, 'passed': list(names)}
                for (repo, names), sha in zip(transport.NATIVE_TESTS.items(), 'ab')
            },
        }
        for include_app in (False, True):
            if include_app:
                receipt['inventory']['apps']['dalimaster'] = {
                    'coverage': 'Not tested by this probe', 'detected_network_packages_in_pubspec': ['http'],
                }
            report = gate.evaluate_acceptance(p5_transport=receipt)
            self.assertTrue(report['valid'], report['errors'])
            self.assertEqual(report['p5_transport_status'], 'passed_native_and_dart')
            self.assertEqual(report['production_ready_targets'], [])
            self.assertEqual(len(report['unadvertised_targets']), len(report['targets']))

        invalid = [
            ('version', 2), ('version', 3.0), ('native_checks', ...), ('native_checks', {}),
            ('native_checks.other', {}), ('status', 'failed'), ('production_ready', True),
            ('scope', 'Verified all transports'), ('http_downgrade_visits', False),
            ('dart_https_checks', list(gate.REQUIRED_P5_TRANSPORT_CHECKS)),
            ('dart_https_checks', receipt['dart_https_checks'] + ['plugin_tls']),
            ('spki_pin_checks', receipt['spki_pin_checks'] + ['public_tls_isolation']),
            ('inventory.core_components', transport.inventory_transports()['core_components']),
            ('inventory.core_components.0.public_deps_isolated', True),
            ('inventory.core_components.2.coverage', 'all providers'),
            ('inventory.apps.testapps/p4_live.plugin_owned_network_transports', []),
            ('inventory.apps.dalimaster.coverage', 'verified'),
            ('inventory.apps.dalimaster.detected_network_packages_in_pubspec', ['/tmp/private']),
        ]
        for repo, suite in receipt['native_checks'].items():
            names = suite['passed']
            prefix = 'native_checks.' + repo
            invalid.append((prefix, ...))
            invalid.extend((prefix + '.' + field, value) for field, value in (
                ('source', ...), ('source.dirty', True), ('source.dirty', 0), ('source.head', 'a' * 39),
                ('source.head', '0' * 40), ('source.path', '/tmp/private'), ('failed', 1), ('skipped', []),
                ('passed', None), ('passed', names[1:]), ('passed', names + [names[0]]),
                ('passed', names + ['extra']), ('passed', ['wrong'] + names[1:]),
            ))
        for key, value in invalid:
            with self.subTest(key=key, value=value):
                changed = copy.deepcopy(receipt)
                _change(changed, key, value)
                rejected = gate.evaluate_acceptance(p5_transport=changed)
                self.assertFalse(rejected['valid'])
                self.assertEqual(rejected['p5_transport_status'], 'incomplete')

    def test_p5_lineage_scope_and_validation(self):
        receipt = _read('p5-20261221')
        inputs = receipt['inputs']
        profiles = inputs.pop('private_lineage_profiles')
        for key, note in (
            ('private_lineage_profiles', 'Historical host and unit tests only.'),
            ('development_lineage_profiles',
             'Development profiles, host-only tests. No production key custody verified.'),
        ):
            candidate = dict(receipt, inputs={**inputs, key: profiles})
            with self.subTest(key=key):
                report = gate.evaluate_acceptance(p5_receipt=candidate)
                self.assertTrue(report['valid'], report['errors'])
                self.assertEqual(report['p5_gate_status'], 'passed_host_and_unit_gate')
                host = report['targets']['macos-arm64:hardened-diversified']
                self.assertEqual(host['tier'], 'host-or-unit-only')
                self.assertEqual(host['notes'], [note])
                self.assertEqual(report['production_ready_targets'], [])

            for path, value in (
                (f'inputs.{key}', ...), (f'inputs.{key}', None), (f'inputs.{key}', []),
                (f'inputs.{key}.primary_profile_id', ...),
                (f'inputs.{key}.foreign_alternate_profile_id', ...),
                (f'inputs.{key}.primary_profile_id', 'invalid'),
                (f'inputs.{key}.foreign_alternate_profile_id', 'invalid'),
                (f'inputs.{key}.foreign_alternate_profile_id', profiles['primary_profile_id']),
                ('runtime_matrix.diversified_DiversifiedReleaseARM64.profile_id',
                 profiles['foreign_alternate_profile_id']),
                ('unit_and_contract_suites.1.failed', 1),
            ):
                with self.subTest(key=key, path=path, value=value):
                    bad = copy.deepcopy(candidate)
                    _change(bad, path, value)
                    self.assertFalse(gate.evaluate_acceptance(p5_receipt=bad)['valid'])

        for alternate in (profiles, None):
            with self.subTest(alternate=alternate):
                duplicate = _read('p5-20261221')
                duplicate['inputs']['development_lineage_profiles'] = alternate
                self.assertFalse(gate.evaluate_acceptance(p5_receipt=duplicate)['valid'])

    def test_rejects_partial_or_failed_p5_evidence(self):
        for name, path, key, value in (
            ('p5_receipt', 'p5-20261221', 'runtime_matrix.diversified_DiversifiedReleaseARM64.profile_id', 'wrong'),
            ('p5_extraction', 'p5-extraction-20261223', 'secrets_leaked', False),
            ('p5_extraction', 'p5-extraction-20261223', 'secret_findings', ['seed']),
            ('p5_extraction', 'p5-extraction-20261223', 'diversified_component.profile_id', 'other'),
            ('p5_multiseed', 'p5-multiseed-20261223', 'profiles.failures', ['failed']),
            ('p5_multiseed', 'p5-multiseed-20261223', 'profiles.seed_count', '16'),
            ('p5_multiseed', 'p5-multiseed-20261223', 'compiler', None),
            ('p5_multiseed', 'p5-multiseed-20261223', 'compiler.per_seed.0.component_sha256', 'invalid'),
            ('p5_benchmark', 'p5-benchmark-20261223', 'canonical', {}),
        ):
            with self.subTest(name=name, key=key):
                bad = _read(path)
                _change(bad, key, value)
                self.assertFalse(gate.evaluate_acceptance(**{name: bad})['valid'])
        profiles = dict(_read('p5-multiseed-20261223'), mode='profiles-only', compiler=None)
        self.assertEqual(gate.evaluate_acceptance(p5_multiseed=profiles)['p5_multiseed_status'], 'passed_profiles')

    def test_cli_rejects_bad_input_and_writes_valid_partial_inventory(self):
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            out = Path(td) / 'report.json'
            path = VALIDATION / 'hardening-p5-20261221.json'
            args = ['--p5-receipt', str(path)]
            self.assertEqual(gate.main([*args, '--output', str(out)]), 0)
            report = json.loads(out.read_text(encoding='utf-8'))
            self.assertTrue(report['valid'])
            self.assertEqual(report['p4_matrix_status'], 'missing')
            self.assertEqual(report['production_ready_targets'], [])
            for invalid in ([], args * 2, ['--surface', 'invalid'], ['--p5-transport', str(Path(td) / 'missing')]):
                self.assertEqual(gate.main(invalid), 1)
            raw = Path(td) / 'bad.json'
            for text in ('null', '[]', '{', '{"valid":false,"valid":true}', '{"version": NaN}'):
                raw.write_text(text, encoding='utf-8')
                self.assertEqual(gate.main([*args, '--p4-matrix', str(raw)]), 1)
            raw.write_text(json.dumps(_repair()), encoding='utf-8')
            for flag in ('--device-lifecycle', '--production-lifecycle'):
                self.assertEqual(gate.main([flag, f'{ANDROID}={raw}']), 1)
            self.assertEqual(gate.main(['--lifecycle', f'{ANDROID}={raw}', '--require-in-place-repair']), 0)


if __name__ == '__main__':
    unittest.main()
