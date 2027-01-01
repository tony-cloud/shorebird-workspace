#!/usr/bin/env python3
"""Validate the supplied P4, P5 and P6 evidence as a partial inventory.

Unsigned receipts cannot establish physical custody, production signing or
release readiness. A valid report describes only the checks actually supplied.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import re
import sys

import benchmark_p5_diversification as benchmark
import hardened_lifecycle as lifecycle
import p4_matrix as matrix
from p4_matrix import digest, positive, require
import selection_v3_schema as selection_schema
import verify_export_surface as surface_gate
import verify_p5_transport_security as transport


TARGET_ABIS = {
    'android-arm64': 'arm64-v8a', 'android-arm': 'armeabi-v7a', 'android-x64': 'x86_64',
    'macos-arm64': 'darwin-arm64', 'macos-x64': 'darwin-x64',
    'ios-arm64': 'ios-arm64',
    'linux-arm64': 'linux-arm64', 'linux-x64': 'linux-x64',
    'windows-arm64': 'windows-arm64', 'windows-x64': 'windows-x64',
}
ADVERTISABLE_TARGETS = tuple(f'{target}:hardened' for target in TARGET_ABIS) + (
    'macos-arm64:hardened-diversified',
)
MODULE_ARCH = {'arm64': 'aarch64', 'arm': 'arm', 'x64': 'x86_64'}
RUNTIME_NAMES = {
    'android': 'libflutter.so', 'macos': 'FlutterMacOS', 'ios': 'Flutter',
    'windows': 'flutter_windows.dll', 'linux': 'libflutter_linux_gtk.so',
}
REQUIRED_P5_TRANSPORT_CHECKS = (
    'dart_https_valid_ca_and_host',
    'dart_https_downgrade_redirect_blocked',
    'authenticated_tls_cannot_admit_tampered_artifact',
    'dart_https_wrong_host_rejected',
    'dart_https_untrusted_ca_rejected',
)
REQUIRED_P5_SPKI_CHECKS = (
    'spki_pin_valid_current_and_backup',
    'spki_pin_zero_downtime_rotation_overlap',
    'spki_pin_broken_rotation_rejected',
    'spki_pin_missing_active_cert_rejected',
)
MIN_MULTISEED_COUNT = 16


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _id(value):
    return isinstance(value, str) and value.startswith('sha256:') and digest(value[7:])


def _integer(value, expected):
    return type(value) is int and value == expected


def _schema(receipt, name, version=1):
    require(isinstance(receipt, dict) and receipt.get('schema') == 'open-shorebird.' + name
            and _integer(receipt.get('version'), version), f'expected {name} v{version}')
    require(receipt.get('accepted', True) is True and receipt.get('failures', []) == []
            and receipt.get('errors', []) == [] and receipt.get('status', 'passed') in (
                'passed', 'passed_host_and_unit_gate'), 'receipt reports failures')


def _accepted(receipt):
    require(receipt['accepted'] is True and receipt['failures'] == [], 'missing successful verdict')


def _p4(receipt):
    _schema(receipt, 'p4-matrix')
    require(set(receipt) == {'schema', 'version', 'live_gate', 'provider_callbacks', 'cells'}
            and receipt['live_gate'] == 'open' and receipt['provider_callbacks'] == 'unobserved'
            and isinstance(receipt['cells'], list) and len(receipt['cells']) == 4,
            'expected an open four-cell P4 matrix')
    pending = {(runtime, db) for runtime in matrix.HOSTS for db in matrix.DATABASES}
    identities = set()
    for cell in receipt['cells']:
        runtime, db = cell['runtime'], cell['database']
        require((runtime, db) in pending, 'unknown or duplicate P4 cell')
        pending.remove((runtime, db))
        platform, abi, profile, environments = matrix.HOSTS[runtime]
        if runtime == 'interpreter':
            environments += (matrix.GUARDED_LOGIN,)
        require(cell['platform'] == platform and cell['abi'] == abi
                and cell['runtime_profile'] == profile and cell['environment'] in environments,
                'inconsistent P4 host or runtime profile')
        for field in ('target_id', 'receipt_sha256', 'events_sha256'):
            value = cell[field]
            require(digest(value) and value not in identities, f'invalid or reused P4 {field}')
            identities.add(value)
        version = 'postgres_version' if db == 'postgres' else 'sqlite_module_version'
        pattern = r'[0-9]+(?:\.[0-9]+)+' if db == 'postgres' else r'v[0-9]+(?:\.[0-9]+)+'
        require(set(cell) == {'runtime', 'database', 'platform', 'abi', 'runtime_profile',
                              'environment', 'target_id', 'receipt_sha256', 'events_sha256', version}
                and re.fullmatch(pattern, cell[version]), 'invalid P4 database evidence')
    return 'passed'


def _checks(seen, required, name):
    require(isinstance(seen, list) and all(_text(v) for v in seen)
            and len(seen) == len(set(seen)) and set(required).issubset(seen),
            f'missing or duplicate {name} checks')


def _p5(receipt):
    _schema(receipt, 'hardening-p5-validation')
    require(receipt['status'] == 'passed_host_and_unit_gate'
            and receipt['benchmark']['host'] == 'macos-arm64', 'unexpected P5 status or host')
    inputs = receipt['inputs']
    require(isinstance(inputs, dict), 'invalid P5 inputs')
    lineage = inputs.keys() & {'private_lineage_profiles', 'development_lineage_profiles'}
    require(len(lineage) == 1, 'expected exactly one P5 lineage profile set')
    profiles = inputs[lineage.pop()]
    require(isinstance(profiles, dict), 'invalid P5 lineage profiles')
    primary, foreign = profiles['primary_profile_id'], profiles['foreign_alternate_profile_id']
    require(_id(primary) and _id(foreign) and primary != foreign, 'invalid P5 lineage')
    suites = receipt['unit_and_contract_suites']
    required = ('diversification_profile_derivation_and_rules', 'dart2bytecode_profile_tests',
                'updater_full_suite_including_spki_pins', 'first_party_tls_and_spki_policy_python',
                'dart_io_https_and_transport_inventory')
    _checks([suite['name'] for suite in suites], required, 'P5 host suite')
    for suite in suites:
        require(positive(suite['passed']) and _integer(suite['failed'], 0), 'failed P5 host suite')
        if suite['name'] == 'dart_io_https_and_transport_inventory':
            _checks(suite['checks'], REQUIRED_P5_TRANSPORT_CHECKS, 'HTTPS')
    canonical = receipt['runtime_matrix']['canonical_ReleaseARM64']
    diversified = receipt['runtime_matrix']['diversified_DiversifiedReleaseARM64']
    ffi = diversified['full_replacement_ffi_product_encrypted']
    require(diversified['profile_id'] == primary and ffi['status'] == 'passed'
            and ffi['profile_mismatch_refused_before_key_callback'] is True
            and all(digest(ffi[k]) for k in ('host_abi', 'released_native_sha256', 'base_sha256', 'update_sha256'))
            and diversified['foreign_and_canonical_refusal']['status'] == 'passed',
            'invalid diversified runtime evidence')
    for key in ('body_encrypted', 'structural_encrypted', 'structural_product_encrypted',
                'full_replacement_encrypted', 'full_replacement_product_encrypted',
                'full_replacement_ffi_product_encrypted'):
        require(canonical[key] == 'passed' and (diversified[key] == 'passed'
                or (key == 'body_encrypted' and diversified[key] == 'passed (refused profile mismatch before key callback)')
                or key == 'full_replacement_ffi_product_encrypted'), 'failed P5 runtime case')
    return receipt['status']


def _native_transport(receipt):
    require(set(receipt) == {'schema', 'version', 'dart_https_checks', 'spki_pin_checks', 'native_checks',
                             'inventory', 'http_downgrade_visits', 'scope'}
            and receipt['scope'] == transport.NATIVE_SCOPE
            and len(receipt['dart_https_checks']) == len(REQUIRED_P5_TRANSPORT_CHECKS) + 1
            and len(receipt['spki_pin_checks']) == len(REQUIRED_P5_SPKI_CHECKS),
            'unexpected v3 transport claims')
    suites = receipt['native_checks']
    require(isinstance(suites, dict) and set(suites) == set(transport.NATIVE_TESTS),
            'expected both native TLS suites')
    for repo, names in transport.NATIVE_TESTS.items():
        suite = suites[repo]
        source = suite['source']
        require(set(suite) == {'source', 'passed'} and set(source) == {'head', 'dirty'}
                and re.fullmatch('[0-9a-f]{40}', source['head']) and source['head'] != '0' * 40
                and source['dirty'] is False, f'invalid {repo} source or test evidence')
        _checks(suite['passed'], names, repo)
        require(len(suite['passed']) == len(names), f'unexpected {repo} test claims')

    expected = transport.inventory_transports(native=True)
    apps = receipt['inventory']['apps']
    if 'dalimaster' in apps:
        packages = apps['dalimaster']['detected_network_packages_in_pubspec']
        require(isinstance(packages, list) and len(packages) == len(set(packages))
                and set(packages).issubset(transport.NETWORK_PACKAGES), 'invalid package inventory')
        expected['apps']['dalimaster'] = {
            'detected_network_packages_in_pubspec': packages,
            'coverage': 'Not tested by this probe',
        }
    require(receipt['inventory'] == expected, 'unexpected transport coverage or dependency isolation claim')
    return 'passed_native_and_dart'


def _transport(receipt):
    native = _integer(receipt.get('version'), 3)
    _schema(receipt, 'p5-transport-evidence', 3 if native else 2)
    require(native or 'native_checks' not in receipt, 'v2 cannot report native TLS checks')
    _checks(receipt.get('dart_https_checks'), REQUIRED_P5_TRANSPORT_CHECKS, 'HTTPS')
    _checks(receipt.get('spki_pin_checks'), REQUIRED_P5_SPKI_CHECKS, 'SPKI')
    # The embedded plugin inventory is descriptive and carries no fresh test results.
    positive_control = 'dart_https_unchanged_envelope_authenticated' in receipt['dart_https_checks']
    if not native and not positive_control and 'http_downgrade_visits' not in receipt and 'scope' not in receipt:
        require(isinstance(receipt.get('inventory'), dict) and receipt['inventory'].get('core_components'),
                'missing historical transport inventory')
        return 'historical_v2'
    require(positive_control and _integer(receipt['http_downgrade_visits'], 0),
            'missing HTTPS positive control or unsafe downgrade')
    if native:
        return _native_transport(receipt)
    inventory = receipt['inventory']
    require(_text(receipt['scope']) and isinstance(inventory['core_components'], list)
            and inventory['core_components']
            and all(c['public_deps_isolated'] is None for c in inventory['core_components'])
            and inventory['apps']['testapps/p4_live']['plugin_owned_network_transports'] is None,
            'loopback transport evidence cannot establish plugin coverage or dependency isolation')
    return 'passed'


def _extraction(receipt):
    _schema(receipt, 'p5-extraction-resistance')
    _accepted(receipt)
    require(_integer(receipt['secrets_leaked'], 0) and receipt['secret_findings'] == []
            and _id(receipt['profile_id']) and type(receipt['production_profile']) is bool
            and (receipt['export_surface_passed'] is None or receipt['export_surface_passed'] is True),
            'invalid extraction or secret scan results')
    op = receipt['opcode_permutation']
    fixed, total = op['non_trap_fixed_points'], op['total_public_opcodes']
    require(op['trap_fixed_at_zero'] is True and type(fixed) is int and 0 <= fixed < 16
            and _integer(op['max_allowed_fixed_points'], 15) and positive(total) and total > fixed + 1
            and _integer(op['remapped_opcodes'], total - 1 - fixed)
            and op['opcode_remap_ratio'] == round(op['remapped_opcodes'] / (total - 1), 4),
            'invalid opcode permutation')
    for name, magic, profile, header in (('canonical', 'DBC3', None, 8),
                                         ('diversified', 'DBP3', receipt['profile_id'], 40)):
        component = receipt[name + '_component']
        if component is not None:
            require(component['kind'] == name and component['magic'] == magic
                    and _integer(component['format_version'], 3) and component['profile_id'] == profile
                    and digest(component['sha256']) and _integer(component['header_bytes'], header)
                    and positive(component['size_bytes']) and component['size_bytes'] > header,
                    'invalid component header or digest')
    a, b, delta = receipt['canonical_component'], receipt['diversified_component'], receipt['component_divergence']
    if a is None or b is None:
        require(delta is None, 'divergence without both components')
        return 'passed_profile_only'
    size, changed = a['size_bytes'] - 8, delta['differing_bytes']
    require(a['sha256'] != b['sha256'] and size == b['size_bytes'] - 40
            and _integer(delta['body_bytes'], size) and _integer(delta['header_overhead_bytes'], 32)
            and positive(changed) and changed <= size and delta['byte_divergence_ratio'] == round(changed / size, 4),
            'inconsistent component divergence')
    return 'passed'


def _multiseed(receipt):
    _schema(receipt, 'p5-multiseed-verification')
    _accepted(receipt)
    profiles, compiler = receipt['profiles'], receipt['compiler']
    n, ids = profiles['seed_count'], profiles['profile_ids']
    require(profiles['all_production_valid'] is True and profiles['failures'] == []
            and positive(n) and n >= MIN_MULTISEED_COUNT and _integer(profiles['unique_profile_ids'], n)
            and isinstance(ids, list) and all(_id(k) for k in ids) and len(ids) == len(set(ids)) == n,
            'invalid multi-seed profile evidence')
    distances = profiles['pairwise_hamming']
    require(_integer(distances['pairs'], n * (n - 1) // 2) and distances['min_diff'] >= 100
            and 0 <= profiles['fixed_points_max'] < 16, 'invalid multi-seed diversity')
    if receipt['mode'] == 'profiles-only':
        require(compiler is None, 'unexpected compiler evidence')
        return 'passed_profiles'
    require(receipt['mode'] == 'profiles-and-compiler' and compiler['failures'] == []
            and digest(compiler['canonical_sha256'])
            and all(compiler[k] is True for k in ('same_seed_byte_identical', 'cross_profile_patch_base_refused',
                                                  'canonical_patch_base_in_profiled_refused'))
            and all(_integer(compiler[k], n) for k in ('seeds_compiled', 'unique_component_hashes', 'unique_body_hashes')),
            'incomplete multi-seed compiler evidence')
    rows = compiler['per_seed']
    require(isinstance(rows, list) and len(rows) == n, 'missing compiler rows')
    for i, row in enumerate(rows):
        require(_integer(row['seed_index'], i + 1) and row['profile_id'] == ids[i]
                and positive(row['differing_bytes_vs_canonical']), 'invalid compiler row')
    for key in ('component_sha256', 'body_sha256'):
        hashes = [r[key] for r in rows]
        require(all(digest(h) for h in hashes) and len(set(hashes)) == n
                and compiler['canonical_sha256'] not in hashes, 'invalid compiler digests')
    return 'passed_compiler'


def _benchmark(receipt, require_idle, host=None):
    if not isinstance(receipt, dict) or not _integer(receipt.get('version'), 2):
        status = benchmark.validate_benchmark(receipt, require_idle=require_idle)
        if receipt['version'] == 4 and host is not None:
            identity = receipt['identity']
            inputs = host['inputs']
            revisions = inputs.get('source_revisions')
            profiles = inputs.get('development_lineage_profiles')
            require(isinstance(profiles, dict) and profiles.get('primary_profile_id') == identity['profile_id']
                    and inputs.get('flutter_version') == identity['flutter_version']
                    and inputs.get('engine_revision') == identity['engine_revision']
                    and isinstance(revisions, dict) and revisions.get('flutter') == identity['flutter_revision']
                    and revisions.get('dart-sdk') == identity['dart_sdk_revision'],
                    'P5 host profile or release differs from the benchmark')
        return status

    _schema(receipt, 'p5-benchmark', 2)
    require(not require_idle, 'historical P5 v2 cannot satisfy --require-idle-benchmark')
    a, b = receipt['canonical'], receipt['diversified']
    require(positive(a['iterations']) and _integer(b['iterations'], a['iterations'])
            and type(a['workload_result']) is int and _integer(b['workload_result'], a['workload_result']),
            'invalid historical benchmark')
    assessment = receipt['budget_assessment']
    require(receipt['budgets'] == {'startup_cpu_max_pct': 5.0, 'rss_max_pct': 10.0}
            and type(assessment['host_contended']) is bool, 'invalid historical benchmark budget or host')
    # v2 made its decision on percentage changes between rounded medians.
    for field, delta, flag, limit in (
        ('cold_start_inproc_ms', 'cold_start_inproc_p50_pct', 'cold_start_inproc_within_budget', 5),
        ('cpu_rusage_ms', 'cpu_rusage_p50_pct', 'cpu_within_budget', 5),
        ('peak_rss_kib', 'peak_rss_p50_pct', 'rss_within_budget', 10),
    ):
        for variant in (a, b):
            low, high = variant[field]['p50'], variant[field]['p95']
            require(type(low) in (float, int) and type(high) in (float, int)
                    and 0 < low <= high and math.isfinite(high), 'invalid historical measurement')
        baseline = a[field]['p50']
        measured = round((b[field]['p50'] - baseline) / baseline * 100, 2)
        reported = receipt['deltas'][delta]
        require(type(reported) in (int, float) and reported == measured, f'inconsistent historical {delta}')
        require(assessment[flag] is True and measured <= limit, f'failed historical budget: {field}')
    return 'historical_v2'


def _surface(target, receipt, *, release=None):
    _schema(receipt, 'export-surface-verdict')
    _accepted(receipt)
    device, profile = target.split(':')
    platform, arch = device.split('-')
    # The caller checks unlabelled diversified inputs after matching lifecycles.
    default_profile = release['security_profile'] if release is not None else profile
    binaries = receipt['binaries']
    require(isinstance(binaries, list) and binaries and _integer(receipt['runtime_binary_count'], len(binaries)),
            'missing runtime binaries or inconsistent count')
    require(receipt.get('platform', platform) == platform and receipt.get('abi', TARGET_ABIS[device]) == TARGET_ABIS[device]
            and receipt.get('target', target) == target and receipt.get('arch', arch) == arch
            and receipt.get('security_profile', default_profile) == profile,
            'surface target differs from requested target')
    historical = not any('exports_by_category' in binary for binary in binaries)
    arches = {binary['arch'] for binary in binaries}
    if platform == 'macos' and len(binaries) > 1 and not historical:
        # The Mach-O inventory reports the enclosing file's digest and size on each slice.
        require(len(binaries) == 2 and arches == {'arm64', 'x64'} and arch in arches
                and len({(b['sha256'], b['size']) for b in binaries}) == 1,
                'expected one universal macOS runtime with distinct ARM64 and x64 slices')
        if release is not None:
            # _release requires an explicit matching ABI for multi-architecture releases.
            require({m['arch'] for m in release['modules']} == {MODULE_ARCH[a] for a in arches},
                    'universal macOS surface requires both signed module measurements')
    else:
        require(arches == {arch}, 'surface architecture differs from requested target')
    budget = surface_gate.PLATFORM_BUDGETS[platform]
    records = []
    for binary in binaries:
        counts = binary['export_counts']
        require(binary['passed'] is True and binary['failures'] == [] and binary['debug_info'] is False
                and binary['os'] == platform and binary['basename'] == RUNTIME_NAMES[platform]
                and digest(binary['sha256']) and positive(binary['size']), 'invalid runtime identity or verdict')
        require(isinstance(counts, dict) and all(type(v) is int and v >= 0 for v in counts.values())
                and positive(binary['export_count']) and sum(counts.values()) == binary['export_count']
                and counts['dart_api'] == counts['boringssl'] == 0
                and counts['rust_internal'] <= budget.max_rust_internal
                and counts['shorebird'] >= budget.min_shorebird_exports
                and binary['export_count'] <= budget.max_total_exports, 'invalid runtime export counts')
        records.append({**binary, 'role': 'runtime'})
    if historical:
        return 'historical_counts_only'
    verdict = surface_gate.evaluate_inventory({'errors': [], 'records': records}, require_v3_provider_exports=True)
    require(verdict['accepted'] is True, 'ABI export checks failed')
    return 'passed' if release is not None else 'profile_unverified'


def _release(target, receipt):
    device, profile = target.split(':')
    platform, arch = device.split('-')
    release = receipt['release']
    require(receipt['platform'] == platform and _text(receipt['subject'])
            and receipt.get('abi', TARGET_ABIS[device]) == TARGET_ABIS[device]
            and receipt.get('arch', arch) == arch and receipt.get('target', target) == target
            and release['security_profile'] == profile, 'lifecycle target mismatch')
    require(release['security_development_exceptions'] in ('true', 'false')
            and _id(release['toolchain_id']), 'invalid toolchain or security_development_exceptions')
    diversified = profile == 'hardened-diversified'
    lineage = release.get('diversification_profile_id')
    require(_integer(release['manifest_contract_version'], 3 if diversified else 2)
            and (_id(lineage) if diversified else lineage is None), 'wrong lineage or manifest version')
    modules = release['modules']
    require(isinstance(modules, list) and modules, 'no signed module measurements')
    arches = set()
    for module in modules:
        require(module['platform'] == platform and module['arch'] in MODULE_ARCH.values()
                and module['arch'] not in arches and _id(module['measurement']), 'invalid module measurement')
        arches.add(module['arch'])
    require(MODULE_ARCH[arch] in arches and (len(arches) == 1 or 'abi' in receipt),
            'missing or ambiguous module architecture')
    if 'manifest_sha256' in release:
        require(digest(release['manifest_sha256']), 'invalid manifest digest')
    for key in ('artifact_sha256', 'engine_sha256', 'signer_certificate_sha256'):
        if key in receipt:
            require(digest(receipt[key]), f'invalid {key}')
    if 'artifact_verification' in receipt:
        artifact = receipt['artifact_verification']
        verified = lifecycle.verify_artifact_report(
            json.dumps(artifact), stage=artifact['stage'], platform=platform, release=release,
            record_manifest=release['manifest_sha256'],
        )
        require(artifact == verified, 'inconsistent artifact verification')
    if 'environment' in receipt:
        allowed = ('emulator',) if platform == 'android' else ('host', 'vm', 'simulator')
        require(receipt['environment'] in allowed, 'unsupported environment for unsigned evidence')
    for fields in (receipt, release):
        require(fields.get('physical_device', False) is False and fields.get('production_keys', False) is False
                and fields.get('production_certified', False) is False and 'tier' not in fields,
                'unsigned lifecycle cannot establish physical or production claims')


def _launches(receipt, require_repair):
    platform = receipt['platform']
    launches = receipt['launches']
    require(isinstance(launches, list) and len(launches) >= 4 and len(launches) % 2 == 0,
            'expected baseline, both refusals, and reinstall')
    runs = (len(launches) - 2) // 2
    repair = receipt.get('data_preserved') is True
    require(type(receipt.get('in_place_repair', False)) is bool
            and ('data_preserved' not in receipt or repair) and (not require_repair or repair),
            'data_preserved must be verified true for in-place repair')
    marker = receipt.get('expected_data_sentinel_sha256')
    if repair:
        source = lifecycle.MOBILE_SOURCES.get(platform, 'desktop-file')
        require(receipt['in_place_repair'] is True and receipt['data_sentinel_source'] == source
                and digest(marker), 'missing app-data sentinel or wrong source')
        if platform in lifecycle.MOBILE_SOURCES:
            require(digest(receipt['artifact_sha256']) and 'abi' in receipt and 'environment' in receipt,
                    'missing mobile repair artifact or host identity')
    else:
        require(marker is None and 'data_sentinel_source' not in receipt, 'unverified app-data sentinel')
    replay = lifecycle.Evidence(platform, receipt['subject'])
    historical = 'metric' not in receipt['startup_cost']
    require(not (repair and historical), 'repair requires measured launch evidence')
    expected = [(variant, run) for variant in lifecycle.EXPECTED
                for run in range(1, 1 + (runs if variant in ('baseline', 'reinstalled') else 1))]
    has_app_outcomes = repair or any(row.get('app_outcome') is not None for row in launches)
    for (variant, run), launch in zip(expected, launches):
        require(launch['variant'] == variant and _integer(launch['run'], run), 'unexpected launch order or run')
        lines = launch['lines']
        require(isinstance(lines, list) and lines and all(_text(line) for line in lines), 'missing integrity log')
        observed = replay.add(variant, run, '\n'.join(lines))
        require((observed.outcome, observed.code) == lifecycle.EXPECTED[variant]
                and (launch['outcome'], launch['code']) == lifecycle.EXPECTED[variant],
                f'{variant} outcome disagrees with expected admission')
        # Older evidence reported the last gate call in a process. Current receipts
        # retain all calls and measure the first one.
        if historical:
            require('admission_samples_us' not in launch, 'mixed historical and current samples')
            if observed.admission_samples_us:
                observed.micros = observed.admission_samples_us[-1]
        else:
            require(launch['admission_samples_us'] == observed.admission_samples_us
                    and all(type(v) is int for v in launch['admission_samples_us']), 'admission samples differ')
        require(type(launch['micros']) is type(observed.micros) and launch['micros'] == observed.micros,
                'admission timing differs from logs')
        if observed.outcome == 'passed':
            require(positive(observed.micros), 'missing positive admission timing')
        require(launch.get('data_sentinel_sha256') == marker, 'app data changed between launches')
        if has_app_outcomes:
            require(_text(launch.get('app_outcome')), 'missing app outcome')
    cost = replay.verdict()['startup_cost']
    if historical:
        cost.pop('metric')
        if 'p95_us' not in receipt['startup_cost']:
            cost.pop('p95_us')
    require(receipt['startup_cost'] == cost
            and all(type(value) is int for value in receipt['startup_cost']['samples_us'])
            and all(type(value) is int for key, value in receipt['startup_cost'].items()
                    if key not in ('metric', 'samples_us')), 'startup cost differs from launch samples')


def _android_grant(receipt):
    grant = receipt['installed_grant']
    source, surface = receipt['source'], receipt['surface']
    require(set(source) == {'head', 'dirty'} and re.fullmatch('[0-9a-f]{40}', source['head'])
            and type(source['dirty']) is bool, 'invalid repair source revision')
    require(len(receipt['release']['modules']) == 1 and len(surface['records']) == 1
            and surface['inputs'] == surface['records'][0]['container'] == ['lib/arm64-v8a/libflutter.so'],
            'expected only the signed Android ARM64 runtime and its APK member')
    require(receipt['platform'] == 'android' and receipt['environment'] == 'emulator'
            and receipt['abi'] == 'arm64-v8a' and receipt['cleanup'] == 'complete'
            and receipt['data_preserved'] is True and _integer(receipt['api_level'], 34)
            and digest(receipt['engine_sha256']) and digest(receipt['signer_certificate_sha256'])
            and receipt['artifact_verification']['stage'] == 'final-host'
            and receipt['release']['security_development_exceptions'] == 'false'
            and len(receipt['launches']) == 4
            and set(grant) == {'generation', 'epoch', 'grant_sha256', 'patch_number'}
            and digest(grant['grant_sha256'])
            and re.fullmatch(selection_schema.PATCH_NUM['pattern'], grant['patch_number'])
            and all(re.fullmatch(selection_schema.COUNTER['pattern'], grant[k]) for k in ('generation', 'epoch')),
            'invalid Android repair identity or installed grant')
    provider = receipt['launches'][0]['provider']
    storage_classes = {'software', 'secure_hardware_reported', 'trusted_environment_reported',
                       'strongbox_reported', 'unknown_secure_reported', 'unknown'}
    require(provider['store'] == 'AndroidKeyStore' and positive(provider['wrapped_entries'])
            and all(isinstance(provider[k], list) and 1 <= len(provider[k]) <= 8
                    and set(provider[k]) <= storage_classes for k in ('signing', 'wrapping')),
            'missing or invalid Android installation keys')
    probe = receipt['unsigned_statement_probe']
    require(probe['rendered_content'] == 'paid-first' and probe['grant_sha256'] == grant['grant_sha256']
            and digest(probe['statement_sha256']) and _integer(probe['statement_signatures_sent'], 0)
            and _integer(probe['result'], -1) and probe['provider_callbacks'] == 'unobserved'
            and probe['provider_metadata_unchanged'] is True and probe['original_selection_verified'] is True
            and probe['service_attempts'] == ['authority', 'check']
            and probe['service_operations'] == [[name, 200] for name in probe['service_attempts']]
            and all(_integer(status, 200) for _, status in probe['service_operations']),
            'unexpected unsigned-statement result or service traffic')
    observed_nonces, pids, apks = set(), set(), set()
    for event in [probe, *receipt['launches']]:
        require(positive(event['process_id']) and event['process_id'] not in pids
                and re.fullmatch('[0-9a-f]{32}', event['nonce']) and event['nonce'] not in observed_nonces,
                'invalid or reused Android observation')
        observed_nonces.add(event['nonce'])
        pids.add(event['process_id'])
    for launch in receipt['launches']:
        clean = launch['outcome'] == 'passed'
        patch = int(grant['patch_number']) if clean else 0
        content = 'paid-first' if clean else 'base'
        selection = {**grant, 'version': 3, 'next_reason': 'ready'} if clean else None
        require(launch['content'] == launch['rendered_content'] == launch['app_outcome'] == content
                and _integer(launch['running'], patch) and _integer(launch['next'], patch)
                and launch['provider'] == (provider if clean else None) and launch['selection'] == selection
                and (not clean or (_integer(launch['selection']['version'], 3)
                                   and positive(launch['provider']['wrapped_entries'])))
                and (launch['result'] is None if clean else _integer(launch['result'], -1))
                and launch['offline'] is clean
                and launch['service_attempts'] == launch['service_operations'] == [],
                'Android app state disagrees with the grant or refusal')
        require(launch['signer_certificate_sha256'] == receipt['signer_certificate_sha256']
                and digest(launch['apk_sha256']) and (launch['apk_sha256'] == receipt['artifact_sha256']) is clean,
                'inconsistent Android package identity')
        apks.add(launch['apk_sha256'])
    require(len(apks) == 3, 'expected distinct original, tampered configuration and replaced engine APKs')


def _windows_repair(receipt, surface_status):
    # _launches checked equal clean run counts and one of each refusal.
    require(len(receipt['launches']) >= 12, 'Windows repair requires at least five baseline and five reinstalled launches')
    # _release replayed the original verifier report against the loader and
    # the signed module. A repair must reproduce that same final-host result.
    artifact = receipt['artifact_verification']
    signer = receipt['signer_certificate_sha256']
    repaired = receipt['reinstall_artifact_verification']
    verified = lifecycle.verify_artifact_report(
        json.dumps(repaired), stage='final-host', platform='windows', release=receipt['release'],
        record_manifest=receipt['release']['manifest_sha256'],
    )
    require(receipt['environment'] == 'vm' and 'abi' in receipt and receipt['standard_user'] is True
            and receipt['data_preserved'] is True and receipt['cleanup'] == 'complete'
            and len(receipt['release']['modules']) == 1 and artifact['stage'] == 'final-host'
            and verified == repaired == artifact
            and digest(signer) and receipt['distribution'] == {
                'status': 'verified', 'evidence': 'windows-engine-authenticode', 'signer_sha256': signer,
            }, 'invalid Windows final-host verification, signer, VM, user or cleanup')
    inventory = receipt['surface']
    engine, config = receipt['engine_sha256'], receipt['config_sha256']
    record, = inventory['records']
    binary, = inventory['unique_binaries']
    require(surface_status == 'passed' and 'surface_verdict' in receipt
            and _integer(inventory['unique_binary_count'], 1) and _integer(binary['occurrences'], 1)
            and record['format'] == 'pe' and record['pe_is_dll'] is True
            and inventory['inputs'] == record['container'] == ['flutter_windows.dll']
            and binary['roles'] == ['runtime'] and binary['debug_info'] is False
            and all(binary[k] == record[k] for k in (
                'sha256', 'basename', 'role', 'os', 'arch', 'format', 'size', 'export_count', 'export_counts'))
            and digest(engine) and digest(config) and engine != config,
            'expected one measured Windows engine with a current embedded export verdict')

    grant = receipt['installed_grant']
    require(set(grant) == {'generation', 'epoch', 'grant_sha256', 'patch_number'}
            and digest(grant['grant_sha256'])
            and re.fullmatch(selection_schema.PATCH_NUM['pattern'], grant['patch_number'])
            and all(re.fullmatch(selection_schema.COUNTER['pattern'], number)
                    for number in (grant['generation'], grant['epoch'], receipt['prior_generation']))
            and receipt['authority_generation'] == grant['generation']
            and int(grant['generation']) == int(receipt['prior_generation']) + 1
            and receipt['pro_patch_number'] == grant['patch_number'],
            'invalid Windows installed grant')
    selection = {**grant, 'version': 3, 'next_reason': 'ready'}
    require(receipt['post_rotation_selection'] == selection
            and _integer(receipt['post_rotation_selection']['version'], 3),
            'Windows installed grant differs from post-rotation selection')
    nonces = set()
    digests = {engine, config}
    for launch in receipt['launches']:
        require(re.fullmatch('[0-9a-f]{32}', launch['nonce']) and launch['nonce'] not in nonces
                and launch['standard_user'] is True and launch['offline'] is True
                and launch['services_stopped'] is True
                and 'service_attempts' not in launch and 'service_operations' not in launch
                and launch['signer_certificate_sha256'] == signer,
                'invalid Windows launch identity, privilege or offline evidence')
        nonces.add(launch['nonce'])
        variant = launch['variant']
        for field, original, mutation in (('engine_sha256', engine, 'replaced-engine'),
                                          ('config_sha256', config, 'tampered-config')):
            observed = launch[field]
            require(digest(observed) and (observed not in digests if variant == mutation else observed == original),
                    'Windows mutation or restored release digest mismatch')
            digests.add(observed)
        if launch['outcome'] == 'passed':
            patch = int(grant['patch_number'])
            require(launch['dart_started'] is True and launch['app_outcome'] == launch['content'] == 'pro'
                    and _integer(launch['running'], patch) and _integer(launch['next'], patch)
                    and launch['selection'] == selection and _integer(launch['selection']['version'], 3)
                    and all(lifecycle.PASSED.fullmatch(line) for line in launch['lines'])
                    and all(positive(sample) for sample in launch['admission_samples_us']),
                    'Windows clean launch did not select the same paid grant')
        else:
            require(launch['dart_started'] is False and launch['app_outcome'] == 'refused-before-dart'
                    and all(launch[key] is None for key in ('content', 'running', 'next', 'selection'))
                    and all(lifecycle.MOBILE_GATE_SIGNAL.fullmatch(line) for line in launch['lines']),
                    'Windows mutation did not refuse before Dart')


def _lifecycle(target, receipt, require_repair, supplied_surface):
    _schema(receipt, 'hardened-lifecycle-evidence')
    _accepted(receipt)
    _release(target, receipt)
    _launches(receipt, require_repair)
    embedded = receipt.get('surface_verdict')
    engine_verdict = embedded
    release = receipt['release']
    status = 'missing'
    if 'surface' in receipt:
        inventory = receipt['surface']
        require(inventory['errors'] == [] and _integer(inventory['record_count'], len(inventory['records'])),
                'incomplete surface inventory')
        measured = surface_gate.evaluate_inventory(inventory, require_v3_provider_exports=True)
        require(_surface(target, measured, release=release) == 'passed', 'packaged engine failed ABI verification')
        if embedded is not None:
            if all('exports_by_category' not in binary for binary in embedded['binaries']):
                for binary in measured['binaries']:
                    binary.pop('exports_by_category')
            require(measured == embedded, 'packaged engine and surface evidence differ')
        elif supplied_surface is not None:
            require(measured == supplied_surface, 'conflicting surface verdicts')
            engine_verdict = measured
            status = 'passed'
    if 'surface_verdict' in receipt:
        status = _surface(target, embedded, release=release)
        require(supplied_surface is None or supplied_surface == embedded, 'conflicting surface verdicts')
    if 'engine_sha256' in receipt:
        require(engine_verdict and {b['sha256'] for b in engine_verdict['binaries']} == {receipt['engine_sha256']},
                'engine digest differs from surface verdict')
    grant_evidence = ('installed_grant' in receipt or 'unsigned_statement_probe' in receipt
                      or any('selection' in launch for launch in receipt['launches']))
    if receipt['platform'] == 'linux':
        import p6_linux_acceptance
        if grant_evidence or p6_linux_acceptance.claims_repair(receipt):
            p6_linux_acceptance.verify_repair(receipt, status)
    elif receipt['platform'] == 'windows' and (
            receipt.get('in_place_repair') or grant_evidence or 'post_rotation_selection' in receipt):
        _windows_repair(receipt, status)
    elif (receipt['platform'] in lifecycle.MOBILE_SOURCES and receipt.get('data_preserved') is True) or grant_evidence:
        _android_grant(receipt)
    return status


def evaluate_acceptance(
    *,
    p5_receipt: dict | None = None,
    p5_benchmark: dict | None = None,
    p5_transport: dict | None = None,
    p5_extraction: dict | None = None,
    p5_multiseed: dict | None = None,
    lifecycles: list[tuple[str, dict, bool, bool]] | None = None,
    surfaces: list[tuple[str, dict]] | None = None,
    p4_matrix: dict | None = None,
    require_in_place_repair: bool = False,
    require_idle_benchmark: bool = False,
) -> dict:
    """Report the supplied evidence independently and reject any invalid input."""
    errors = []
    targets = {
        key: {'tier': 'unadvertised', 'lifecycle_passed': False, 'in_place_repair_data_preserved': None,
              'export_surface_passed': False, 'export_surface_status': 'missing', 'toolchain_id': None, 'notes': []}
        for key in ADVERTISABLE_TARGETS
    }

    def check(label, receipt, validator, failed='invalid'):
        if receipt is None:
            return 'missing'
        try:
            return validator(receipt)
        except (ValueError, lifecycle.LifecycleError) as exc:
            errors.append(f'{label}: {exc}')
            if str(exc).startswith('P5 benchmark exceeded performance budgets'):
                return 'over_budget'
            if str(exc).startswith('P5 benchmark requires an idle host'):
                return 'noisy_host'
        except (AttributeError, KeyError, IndexError, TypeError, OverflowError, RecursionError):
            errors.append(f'{label}: malformed or incomplete evidence')
        return failed

    if not (lifecycles or surfaces) and all(r is None for r in (
            p4_matrix, p5_receipt, p5_benchmark, p5_transport, p5_extraction, p5_multiseed)):
        errors.append('supply at least one receipt')
    if require_idle_benchmark and p5_benchmark is None:
        errors.append('--require-idle-benchmark requires --p5-benchmark')
    if require_in_place_repair and not lifecycles:
        errors.append('--require-in-place-repair requires --lifecycle')

    statuses = {
        'p4_matrix_status': check('P4 matrix', p4_matrix, _p4, 'incomplete'),
        'p5_gate_status': check('P5 host gate', p5_receipt, _p5),
        'p5_benchmark_status': check('P5 benchmark', p5_benchmark,
                                     lambda r: _benchmark(r, require_idle_benchmark, p5_receipt)),
        'p5_transport_status': check('P5 transport', p5_transport, _transport, 'incomplete'),
        'p5_extraction_status': check('P5 extraction', p5_extraction, _extraction, 'failed'),
        'p5_multiseed_status': check('P5 multi-seed', p5_multiseed, _multiseed, 'failed'),
    }
    if statuses['p5_gate_status'] == 'passed_host_and_unit_gate':
        host = targets['macos-arm64:hardened-diversified']
        host['tier'] = 'host-or-unit-only'
        if 'development_lineage_profiles' in p5_receipt['inputs']:
            host['notes'].append('Development profiles, host-only tests. No production key custody verified.')
        else:
            host['notes'].append('Historical host and unit tests only.')

    def unique_specs(specs, label, length):
        indexed = {}
        duplicates = set()
        if specs is not None and not isinstance(specs, (list, tuple)):
            errors.append(f'invalid {label} inputs')
            return indexed
        for spec in specs or []:
            if (not isinstance(spec, (list, tuple)) or len(spec) != length or spec[0] not in ADVERTISABLE_TARGETS
                    or not isinstance(spec[1], dict)):
                errors.append(f'invalid {label} target or receipt')
                continue
            if spec[0] in indexed:
                errors.append(f'{spec[0]}: duplicate {label}')
                duplicates.add(spec[0])
            indexed[spec[0]] = spec
        for key in duplicates:
            del indexed[key]
        return indexed

    supplied = unique_specs(surfaces, 'surface', 2)
    pending_lineage = set()
    for key, surface in supplied.values():
        status = check(f'{key} export surface failed', surface, lambda r: _surface(key, r))
        targets[key].update(export_surface_status=status, export_surface_passed=status == 'passed')
        if status != 'invalid' and key.endswith(':hardened-diversified') and 'security_profile' not in surface:
            pending_lineage.add(key)
    for key, receipt, physical, production in unique_specs(lifecycles, 'lifecycle', 4).values():
        if physical is not False or production is not False:
            errors.append(f'{key}: unsigned evidence cannot establish physical-device or production-key status')
            continue
        entry = targets[key]
        surface = supplied[key][1] if key in supplied else None
        embedded_status = check(f'{key} lifecycle', receipt, lambda r: _lifecycle(key, r, require_in_place_repair, surface))
        if embedded_status == 'invalid':
            continue
        if embedded_status in ('passed', 'historical_counts_only'):
            pending_lineage.discard(key)
        if surface is None or (entry['export_surface_status'] == 'profile_unverified' and embedded_status == 'passed'):
            entry.update(export_surface_status=embedded_status, export_surface_passed=embedded_status == 'passed')
        entry.update(lifecycle_passed=True, toolchain_id=receipt['release']['toolchain_id'],
                     in_place_repair_data_preserved=receipt.get('data_preserved'))
        if receipt.get('environment') in ('emulator', 'vm', 'simulator'):
            entry['tier'] = 'emulator-or-vm-dev-keys'
        else:
            entry['tier'] = 'host-or-unit-only'
            if 'environment' not in receipt:
                entry['notes'].append('Execution environment was not recorded.')
        if receipt.get('in_place_repair') and 'data_preserved' not in receipt:
            entry['notes'].append('In-place install recorded without app-data preservation evidence.')

    for key in sorted(pending_lineage):
        errors.append(f'{key} export surface failed: missing diversified profile or matching lifecycle evidence')
        targets[key].update(export_surface_status='invalid', export_surface_passed=False)

    return {
        'schema': 'open-shorebird.p6-acceptance-report',
        'version': 1,
        'valid': not errors,
        'errors': errors,
        **statuses,
        'production_ready_targets': [],
        'unadvertised_targets': sorted(k for k, v in targets.items() if v['tier'] == 'unadvertised'),
        'targets': targets,
    }


def _load(path):
    return matrix.decode(Path(path).read_bytes())


def _spec(raw):
    target, separator, path = raw.partition('=')
    require(separator and target in ADVERTISABLE_TARGETS and path.strip(), 'expected a supported TARGET=PATH')
    return target, _load(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    inputs = ('p5_receipt', 'p5_benchmark', 'p5_transport', 'p5_extraction', 'p5_multiseed', 'p4_matrix')
    for name in inputs:
        parser.add_argument('--' + name.replace('_', '-'), action='append', default=[], type=Path)
    parser.add_argument('--surface', action='append', default=[], help='TARGET=SURFACE_VERDICT_JSON')
    parser.add_argument('--lifecycle', action='append', default=[], help='TARGET=LIFECYCLE_JSON')
    parser.add_argument('--device-lifecycle', action='append', default=[], help='unsupported for unsigned receipts')
    parser.add_argument('--production-lifecycle', action='append', default=[], help='unsupported for unsigned receipts')
    parser.add_argument('--require-in-place-repair', action='store_true')
    parser.add_argument('--require-idle-benchmark', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        receipts = {}
        for name in inputs:
            paths = getattr(args, name)
            require(len(paths) <= 1, f'duplicate {name} input')
            if paths:
                receipts[name] = _load(paths[0])
        report = evaluate_acceptance(
            **receipts,
            surfaces=[_spec(raw) for raw in args.surface],
            lifecycles=[(*_spec(raw), physical, production)
                        for specs, physical, production in ((args.lifecycle, False, False),
                                                            (args.device_lifecycle, True, False),
                                                            (args.production_lifecycle, True, True))
                        for raw in specs],
            require_in_place_repair=args.require_in_place_repair,
            require_idle_benchmark=args.require_idle_benchmark,
        )
        rendered = json.dumps(report, indent=2, sort_keys=True) + '\n'
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding='utf-8')
    except (ValueError, OSError, RecursionError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    print(rendered, end='')
    return 0 if report['valid'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
