"""Replay the Linux paid repair checks on a saved P6 lifecycle receipt."""

from __future__ import annotations

from dataclasses import fields
import json
import re

import hardened_lifecycle as lifecycle
import inventory_release_binaries as inventory
from p4_matrix import digest, positive, require
from p6_linux_launcher import validate_linux_proof
import selection_v3_schema as selection_schema

RUNNER = 'license_flavor_patch_test'
ENGINE = 'lib/libflutter_linux_gtk.so'
CONFIG = lifecycle.LOADER_PATHS['linux']
NATIVE_ARCH = {'linux-x64': 'x86_64', 'linux-arm64': 'aarch64'}
REPAIR_FIELDS = {
    'native_arch', 'distribution', 'reinstall_distribution', 'reinstall_release',
    'reinstall_artifact_verification', 'reinstall_surface', 'reinstall_surface_verdict',
    'config_sha256', 'standard_user', 'installed_grant', 'prior_generation', 'authority_generation',
    'pro_patch_number', 'post_rotation_selection', 'post_rotation_nonce', 'post_rotation_linux_process_proof',
}
OBSERVATION_FIELDS = {
    'nonce', 'standard_user', 'linux_process_proof', 'offline', 'services_stopped', 'dart_started',
    'content', 'running', 'next', 'selection', 'result', 'engine_sha256', 'config_sha256',
}


def claims_repair(receipt):
    """Stripping the grant or the repair flags must not downgrade a paid receipt."""
    return (receipt.get('in_place_repair') or 'data_preserved' in receipt
            or not REPAIR_FIELDS.isdisjoint(receipt)
            or any(not OBSERVATION_FIELDS.isdisjoint(row) for row in receipt['launches']))


def _same(left, right):
    # JSON numbers, booleans and nulls must retain their types across observations.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def _protected_release(receipt):
    release = receipt['release']
    native = NATIVE_ARCH[receipt['abi']]
    require(set(release) - {'spki_pins_count'} == {
                'security_profile', 'security_development_exceptions', 'toolchain_id',
                'manifest_sha256', 'manifest_contract_version', 'modules',
            } and receipt['native_arch'] == native and len(release['modules']) == 1
            and release['modules'][0]['arch'] == native and release['security_profile'] == 'hardened'
            and release['security_development_exceptions'] == 'false'
            and ('spki_pins_count' not in release or positive(release['spki_pins_count'])),
            'Linux native architecture, signed module or hardened profile mismatch')
    artifact = receipt['artifact_verification']
    # The gate already verified this report against the loader path and signed release.
    require(artifact['stage'] == 'final-host' and release['modules'] == artifact['modules'],
            'Linux repair requires final-host verification of the installed release')

    distribution = receipt['distribution']
    files = distribution['files']
    expected = {
        RUNNER, ENGINE, CONFIG, 'lib/libapp.so', 'data/flutter_assets/version.json',
        f'data/flutter_assets/shorebird_release_scope_linux_{native}.json',
    }
    require(set(files) == expected and all(digest(value) for value in files.values())
            and files[ENGINE] == receipt['engine_sha256'] and files[CONFIG] == receipt['config_sha256']
            and digest(distribution['install_root_sha256']) and digest(distribution['receipt_sha256'])
            and len({*files.values(), distribution['install_root_sha256'], distribution['receipt_sha256']}) == len(files) + 2
            and distribution == {
                'status': 'verified', 'evidence': 'linux-protected-installation', 'runner': RUNNER,
                'manifest_sha256': release['manifest_sha256'], 'files': files,
                'elf_loader': 'standard-flutter-needed-and-origin-lib', 'runtime_admission': 'unmeasured',
                'install_root_sha256': distribution['install_root_sha256'],
                'receipt_sha256': distribution['receipt_sha256'],
            }, 'Linux protected installation does not match the release')
    for key in ('release', 'artifact_verification', 'distribution', 'surface', 'surface_verdict'):
        require(_same(receipt[key], receipt['reinstall_' + key]), f'Linux reinstalled {key} differs from original')


def _engine_inventory(receipt):
    surface = receipt['surface']
    record, = surface['records']
    summary, = surface['unique_binaries']
    require(set(surface) == {'tool', 'format_version', 'inputs', 'record_count', 'records',
                             'unique_binary_count', 'unique_binaries', 'errors'}
            and surface['tool'] == 'scripts/inventory_release_binaries.py'
            and _same(surface['format_version'], inventory.FORMAT_VERSION)
            and _same(surface['unique_binary_count'], 1)
            and surface['inputs'] == record['container'] == [ENGINE]
            and record['role'] == 'runtime' and record['format'] == 'elf'
            and record['fat'] is False and record['elf_debug_info'] is record['debug_info'] is False
            and positive(record['slice_size']) and record['slice_size'] == record['size']
            and record['sha256'] == receipt['engine_sha256'] and digest(record['export_list_sha256'])
            and all(_same(record[k], v) for k, v in inventory.classify_route(None).items()),
            'expected a single native Linux ELF engine in the protected installation')
    common = {k: record[k] for k in (
        'sha256', 'basename', 'role', 'os', 'arch', 'format', 'size', 'slice_size', 'origin',
        'debug_info', 'export_count', 'export_counts',
    )}
    require(set(record) == set(common) | {
                'fat', 'elf_debug_info', 'container', 'route', 'published_override',
                'official_substitution', 'export_list_sha256', 'exports_by_category',
            } and _same(summary, dict(common, occurrences=1, roles=['runtime'], routes=[],
                                      official_substitution=['not-routed'])),
            'Linux engine summary differs from the measured binary')
    counts = record['export_counts']
    lists = record['exports_by_category']
    require(set(counts) == {name for name, _ in inventory.SYMBOL_CATEGORIES} | {'other'}
            and set(lists) == {name for name in inventory.LISTED_CATEGORIES if counts[name]}
            and all(isinstance(names, list) and len(names) == counts[name] and all(isinstance(n, str) for n in names)
                    for name, names in lists.items()), 'inconsistent Linux export symbol inventory')
    listed = inventory.summarize_exports((n for names in lists.values() for n in names), strip_underscore=False)
    require(listed['exports_by_category'] == lists
            and (listed['export_count'] != record['export_count']
                 or listed['export_list_sha256'] == record['export_list_sha256']),
            'misclassified or inconsistent Linux export names')


def _paid_selection(receipt):
    grant = receipt['installed_grant']
    require(set(grant) == {'generation', 'epoch', 'grant_sha256', 'patch_number'}
            and digest(grant['grant_sha256'])
            and re.fullmatch(selection_schema.PATCH_NUM['pattern'], grant['patch_number'])
            and all(re.fullmatch(selection_schema.COUNTER['pattern'], number)
                    for number in (grant['generation'], grant['epoch'], receipt['prior_generation']))
            and receipt['authority_generation'] == grant['generation']
            and int(grant['generation']) == int(receipt['prior_generation']) + 1
            and receipt['pro_patch_number'] == grant['patch_number'],
            'invalid Linux post-rotation paid grant')
    selection = dict(grant, version=3, next_reason='ready')
    require(_same(receipt['post_rotation_selection'], selection),
            'Linux installed grant differs from the post-rotation selection')
    return selection


def verify_repair(receipt, surface_status):
    """Run after the gate has checked order, signals, samples, marker, ABI and V3 exports."""
    require(receipt['platform'] == 'linux' and receipt['subject'] == RUNNER
            and receipt['environment'] == 'vm' and receipt['standard_user'] is True
            and receipt['data_preserved'] is True and receipt['cleanup'] == 'complete'
            and surface_status == 'passed' and len(receipt['launches']) >= 12,
            'expected Linux VM repair with five paid launches before and after both refusals')
    require(set(receipt) == REPAIR_FIELDS | {
        'schema', 'version', 'platform', 'subject', 'abi', 'environment', 'release', 'artifact_verification',
        'surface', 'surface_verdict', 'engine_sha256', 'cleanup', 'accepted', 'failures', 'startup_cost',
        'in_place_repair', 'data_preserved', 'expected_data_sentinel_sha256', 'data_sentinel_source', 'launches',
    }, 'unexpected or missing Linux repair evidence')
    _protected_release(receipt)
    _engine_inventory(receipt)
    selection = _paid_selection(receipt)
    nonce = receipt['post_rotation_nonce']
    user = validate_linux_proof(receipt['post_rotation_linux_process_proof'], nonce)['uids']
    nonces = {nonce}
    digests = set(receipt['distribution']['files'].values())
    launch_fields = OBSERVATION_FIELDS | {field.name for field in fields(lifecycle.Launch)}
    for row in receipt['launches']:
        nonce = row['nonce']
        require(set(row) == launch_fields and nonce not in nonces
                and validate_linux_proof(row['linux_process_proof'], nonce)['uids'] == user
                and row['standard_user'] is True and row['offline'] is True and row['services_stopped'] is True,
                'invalid Linux launch identity, user, process proof or offline evidence')
        nonces.add(nonce)
        for key, mutation in (('engine_sha256', 'replaced-engine'), ('config_sha256', 'tampered-config')):
            observed = row[key]
            require(digest(observed) and (observed not in digests if row['variant'] == mutation
                                          else observed == receipt[key]),
                    'Linux launch differs from the required mutation or restored installation')
            digests.add(observed)
        paid = row['outcome'] == 'passed'
        patch = int(selection['patch_number']) if paid else 0
        require(row['dart_started'] is True and row['result'] is None
                and row['app_outcome'] == row['content'] == ('pro' if paid else 'base')
                and _same(row['running'], patch) and _same(row['next'], patch)
                and _same(row['selection'], selection if paid else None)
                and all(lifecycle.MOBILE_GATE_SIGNAL.fullmatch(line) for line in row['lines'])
                and all(positive(sample) for sample in row['admission_samples_us']),
                'Linux Dart launch disagrees with the paid grant or base fallback')
