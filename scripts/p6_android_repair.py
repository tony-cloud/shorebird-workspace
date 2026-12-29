"""Exercise the signed P4 installation before its private emulator and signer are removed."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import tempfile
import zipfile

import hardened_lifecycle as lifecycle
from hardened_lifecycle import LifecycleError
from inventory_release_binaries import inventory
from verify_export_surface import evaluate_inventory

ABI = 'arm64-v8a'
ENGINE = f'lib/{ABI}/libflutter.so'


def require(condition, reason):
    if not condition:
        raise LifecycleError(reason)


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def verify_release(run, recovered):
    host = run.receipt['host']
    android = run.android
    require(host['platform'] == 'android' and host['environment'] == 'emulator' and
            host['api_level'] == 34 and host['abi'] == ABI and host['avd'] == android.avd and
            android.process.poll() is None and android.owns_listener() and
            android.command('confirm-repair-avd', 'shell', 'getprop', 'ro.boot.qemu.avd_name',
                            capture=True).strip() == android.avd.encode(),
            'Repair requires the owned API 34 ARM64 emulator')
    apk = run.distribution
    original = digest(apk)
    require(original == run.receipt['apk']['sha256'] and
            android.apk_signer(apk) == run.signer_cert == run.receipt['inputs']['apk_signer_certificate_sha256'],
            'Repair APK differs from the published distribution')
    config = run.verify_android_yaml(apk, expected=run.installed_yaml)
    release = lifecycle.release_facts(config)
    selected = run.selected
    require(release.get('security_profile') == selected['security_profile'] == 'hardened' and
            release.get('security_development_exceptions') == 'false' and
            release.get('toolchain_id') == selected['toolchain_id'] and
            run.target['platform'] == 'android' and run.target['arch'] == 'aarch64' and
            run.target['runtime_profile'] == 'native-aot', 'Repair APK policy differs from the approved release')
    record = run.target['manifest_sha256']
    report = run.command('verify-p6-android-final-host', [
        run.flutter, '--no-version-check', 'shorebird-verify-artifact', '--platform=android',
        '--stage=final-host', '--target-arch=aarch64', f'--record-manifest={record}', f'--artifact={apk}',
    ], cwd=run.project, capture=True, env={
        **run.verifier_env,
        'SHOREBIRD_SECURITY_PROFILE': selected['security_profile'],
        'SHOREBIRD_TOOLCHAIN_ID': selected['toolchain_id'],
        'SHOREBIRD_RELEASE_ROOT': selected['release_root'],
        'SHOREBIRD_RELEASE_MIN_DELEGATIONS_VERSION': str(selected['min_delegations_version']),
    })
    verified = lifecycle.verify_artifact_report(
        report.decode(), stage='final-host', platform='android', release=release,
        record_manifest=record, target_arches=['aarch64'],
    )
    with tempfile.TemporaryDirectory(dir=run.work) as temp, zipfile.ZipFile(apk) as package:
        root = Path(temp) / 'engine'
        root.mkdir()
        engine = root / 'libflutter.so'
        engine.write_bytes(package.read(ENGINE))
        surface = inventory([root], Path(temp))
        verdict = evaluate_inventory(surface, platform='android', require_v3_provider_exports=True)
        require(verdict['accepted'] and len(surface['records']) == 1 and
                surface['records'][0]['arch'] == 'arm64' and surface['records'][0]['os'] == 'android' and
                surface['records'][0]['sha256'] == digest(engine) and
                surface['records'][0]['exports_by_category'].get('shorebird'),
                'Packaged Android ARM64 engine failed export verification')
        # The public inventory identifies the APK member.
        surface['inputs'] = [ENGINE]
        surface['records'][0]['container'] = [ENGINE]
    return lifecycle.Evidence(
        'android', apk.name, release=release, in_place_repair=True,
        data_sentinel_source='android-app-private', environment='emulator', abi=ABI,
        expected_data_sentinel_sha256=recovered['app_data_sha256'], artifact_sha256=original,
        artifact_verification=verified, surface=surface, surface_verdict=verdict,
    )


def check_paid(run, observed, recovered):
    run.check_installed_grant(observed, run.current_grant)
    provider = observed['provider']
    number = run.patches['paid-first']['patch_number']
    require(observed['content'] == observed['rendered_content'] == 'paid-first' and
            observed['running'] == observed['next'] == number and
            observed['selection']['next_reason'] == 'ready' and
            observed['selection'] == recovered['selection'] and
            observed['app_data_sha256'] == recovered['app_data_sha256'] and
            provider and provider['store'] == 'AndroidKeyStore' and provider['signing'] and
            provider['wrapping'] and provider['wrapped_entries'] > 0 and provider == recovered['provider'],
            'Paid content, installed grant, app data or AndroidKeyStore metadata changed')


def unsigned_statement_probe(run, recovered):
    observed, _, traffic = run.android_repair_launch('update', 'paid-first', fault='unsigned-statement')
    grant, grant_hash, query = run.check(traffic, 'patch')
    require(traffic.unsigned_statement_served and (grant, grant_hash) == run.current_grant and
            query['client_id_hash'] == run.installation and traffic.attempts == ['authority', 'check'] and
            traffic.operations == [('authority', 200), ('check', 200)] and
            observed['integrity']['outcome'] == 'passed' and observed['result'] == -1,
            'Unsigned statement did not fail before download and key provisioning')
    check_paid(run, observed, recovered)
    return {
        'nonce': observed['nonce'], 'process_id': observed['process_id'], 'result': observed['result'],
        'rendered_content': observed['rendered_content'], 'grant_sha256': grant_hash,
        'statement_sha256': grant['statement_sha256'], 'statement_signatures_sent': 0,
        'original_selection_verified': True, 'provider_metadata_unchanged': True,
        'provider_callbacks': 'unobserved', 'service_attempts': traffic.attempts,
        'service_operations': [list(operation) for operation in traffic.operations],
    }


def exercise(run, recovered, config_mutator):
    """Run the repair after P4's restored paid launch. Publish only after P4 cleanup."""
    evidence = verify_release(run, recovered)
    check_paid(run, recovered, recovered)
    probe = unsigned_statement_probe(run, recovered)
    android = run.android
    original = run.distribution
    observations = []
    seen_nonces = {recovered['nonce'], probe['nonce']}
    seen_pids = {recovered['process_id'], probe['process_id']}
    require(len(seen_nonces) == len(seen_pids) == 2, 'Unsigned probe reused a previous launch')
    changed_hashes = set()
    restore = False
    try:
        for variant, expected in lifecycle.EXPECTED.items():
            clean = expected[0] == 'passed'
            apk = original
            if not clean:
                unsigned = run.work / f'p6-{variant}-unsigned.apk'
                lifecycle.mutate_apk(original, unsigned, variant, ABI, config_mutator=config_mutator)
                apk = android.sign_replacement(unsigned, f'p6-{variant}')
            apk_hash = digest(apk)
            if clean:
                require(apk_hash == evidence.artifact_sha256, 'Published APK changed during repair')
            else:
                require(apk_hash != evidence.artifact_sha256 and apk_hash not in changed_hashes,
                        'Expected a distinct modified APK')
                changed_hashes.add(apk_hash)
            if variant != 'baseline':
                restore = True
                android.install(apk)
                restore = not clean
            if clean:
                android.offline()
            try:
                require(android.reversed == (None if clean else run.port), 'Unexpected fixture service route')
                event, text, traffic = run.android_repair_launch(
                    'probe' if clean else 'refused-update', 'paid-first' if clean else 'base')
            finally:
                if clean:
                    android.reverse(run.port)
            launch = evidence.add(variant, 1, text, data_sentinel_sha256=event['app_data_sha256'])
            launch.app_outcome = event['rendered_content']
            require((launch.outcome, launch.code) == expected and launch.lines and
                    event['app_data_sha256'] == evidence.expected_data_sentinel_sha256 and
                    not traffic.attempts and not traffic.operations, f'{variant}: admission, app data or service mismatch')
            require(re.fullmatch('[0-9a-f]{32}', event['nonce']) and event['nonce'] not in seen_nonces and
                    event['process_id'] > 0 and event['process_id'] not in seen_pids, 'Stale Android observation')
            seen_nonces.add(event['nonce'])
            seen_pids.add(event['process_id'])
            if clean:
                check_paid(run, event, recovered)
                require(event['result'] is None and launch.micros is not None and launch.micros > 0,
                        'Paid probe lacks a successful startup measurement')
            else:
                require(event['content'] == launch.app_outcome == 'base' and
                        event['running'] == event['next'] == 0 and event['result'] == -1 and
                        event['selection'] is None and event['provider'] is None,
                        'Refused installation did not display the bundled app and reject updates')
            observations.append({
                **{field: event[field] for field in ('content', 'rendered_content', 'running', 'next', 'result',
                                                     'selection', 'provider', 'nonce', 'process_id')},
                'service_attempts': traffic.attempts, 'service_operations': traffic.operations,
                'offline': clean, 'apk_sha256': apk_hash, 'signer_certificate_sha256': run.signer_cert,
            })
    finally:
        if restore:
            require(digest(original) == evidence.artifact_sha256, 'Cannot restore a changed distribution')
            android.install(original)

    result = evidence.to_json()
    require(result['accepted'] and result['data_preserved'], 'Android repair lifecycle was not accepted')
    for launch, observed in zip(result['launches'], observations, strict=True):
        launch.update(observed)
    return {
        **result, 'api_level': 34, 'signer_certificate_sha256': run.signer_cert,
        'engine_sha256': evidence.surface['records'][0]['sha256'],
        'installed_grant': {field: recovered['selection'][field]
                            for field in ('generation', 'epoch', 'grant_sha256', 'patch_number')},
        'unsigned_statement_probe': probe, 'source': run.receipt['workspace_source']['workspace'],
    }
