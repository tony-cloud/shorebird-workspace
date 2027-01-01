"""Check offline repair of the paid Windows installation before P4 removes its trust."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import tempfile

import hardened_lifecycle as lifecycle
from inventory_release_binaries import inventory
from verify_export_surface import evaluate_inventory

ENGINE = 'flutter_windows.dll'
CONFIG = lifecycle.LOADER_PATHS['windows']


class RepairError(lifecycle.LifecycleError):
    """Only authored diagnostics can be published in the driver log."""


def require(condition, reason):
    if not condition:
        raise RepairError(reason)


def check_paid(run, observed):
    grant, digest = run.current_grant
    descriptor = grant['descriptor']
    patch = run.patches['pro']['patch_number']
    installed = {
        'generation': grant['generation'], 'epoch': descriptor['epoch'], 'grant_sha256': digest,
        'patch_number': descriptor['target']['patch_number'],
    }
    require(observed['selection'] == {**installed, 'version': 3, 'next_reason': 'ready'} and
            installed['generation'] == run.authority.generation and installed['patch_number'] == str(patch) and
            observed['content'] == 'pro' and observed['running'] == observed['next'] == patch and
            observed['data_marker'] == run.data_marker,
            'Paid launch differs from the authenticated post-rotation grant or app data')
    return installed


def read_marker(run):
    marker = run.data_dir / 'data_marker.txt'
    require(marker.is_file() and marker.resolve() == marker, 'Missing app-created desktop marker')
    data = marker.read_bytes()
    require(data == (run.data_marker + '\n').encode(), 'App-created desktop marker changed')
    return hashlib.sha256(data).hexdigest()


def verify_release(run):
    target = run.target
    record = target['manifest_sha256']
    release = lifecycle.release_facts((run.distribution / CONFIG).read_bytes())
    require(target['platform'] == 'windows' and target['arch'] == run.wire_arch and
            target['runtime_profile'] == 'native-aot' and record == release.get('manifest_sha256') and
            release.get('security_profile') == run.toolchain_security['security_profile'] == 'hardened' and
            release.get('toolchain_id') == run.toolchain_security['toolchain_id'] and
            release.get('security_development_exceptions') == 'false' and
            release.get('manifest_contract_version') == 2 and len(release['modules']) == 1,
            'Signed Windows release differs from the authorized target or toolchain')
    report = run._verify_final_host(record, capture=True)
    verified = lifecycle.verify_artifact_report(
        report, stage='final-host', platform='windows', release=release,
        record_manifest=record, target_arches=[run.wire_arch],
    )
    # The portable verifier intentionally retains only distribution.status.
    raw = json.loads(report.strip().splitlines()[-1])['distribution']
    require(raw.get('evidence') == 'windows-engine-authenticode' and
            lifecycle.SHA256.fullmatch(run.win_cert_sha256 or '') and
            raw.get('signer_sha256') == run.win_cert_sha256,
            'Final-host verifier did not confirm the fixture Authenticode signer')
    return release, verified, {key: raw[key] for key in ('status', 'evidence', 'signer_sha256')}


def engine_surface(run):
    with tempfile.TemporaryDirectory(dir=run.work) as temp:
        root = Path(temp) / 'engine'
        root.mkdir()
        shutil.copyfile(run.distribution / ENGINE, root / ENGINE)
        surface = inventory([root], Path(temp))
    verdict = evaluate_inventory(surface, platform='windows', require_v3_provider_exports=True)
    require(verdict['accepted'] and len(surface['records']) == 1, 'Windows engine failed V3 export verification')
    record = surface['records'][0]
    require(record['arch'] == run.arch and record['os'] == 'windows' and record['format'] == 'pe' and
            record['pe_is_dll'] is True and record['basename'] == ENGINE and
            record['sha256'] == run.bundle_hashes[ENGINE], 'Wrong installed Windows engine or architecture')
    surface['inputs'] = record['container'] = [ENGINE]
    return surface, verdict


def exercise(run, recovered, prior_generation, tree_hashes):
    """Replace only the signed bundle. Leave app data and the updater cache in place."""
    def services_stopped():
        return run.server is None and run.proxy is None and run.proxy_thread is None

    root = run.distribution
    original = run.bundle_hashes
    require(root == run.work / 'released' and run.runner.parent == root and root.resolve() == root and services_stopped() and
            int(run.authority.generation) == int(prior_generation) + 1 and tree_hashes(root) == original,
            'Windows repair requires the intact offline P4 installation after signer rotation')
    installed = check_paid(run, recovered)
    marker = read_marker(run)
    release, verified, distribution = verify_release(run)
    surface, verdict = engine_surface(run)
    evidence = lifecycle.Evidence(
        'windows', root.name, release=release, in_place_repair=True,
        data_sentinel_source='desktop-file', environment='vm', abi=f'windows-{run.arch}',
        expected_data_sentinel_sha256=marker, artifact_verification=verified,
        surface=surface, surface_verdict=verdict,
    )
    observations = []
    seen_nonces = {recovered['nonce']}
    pristine = run.work / 'p6-pristine'
    shutil.copytree(root, pristine)
    require(tree_hashes(pristine) == original, 'Failed to snapshot the signed Windows installation')

    def restore():
        require(tree_hashes(pristine) == original, 'Pristine Windows snapshot changed')
        if root.exists():
            shutil.rmtree(root)
        run._copy_launch_bundle(pristine, root)
        require(tree_hashes(root) == original, 'Reinstalled Windows tree differs from the signed release')

    try:
        for variant, expected in lifecycle.EXPECTED.items():
            clean = expected[0] == 'passed'
            if variant == 'tampered-config':
                path = root / CONFIG
                path.write_bytes(lifecycle.tamper_config(path.read_bytes()))
            elif variant == 'replaced-engine':
                restore()
                path = root / ENGINE
                path.write_bytes(lifecycle.flip_measured_byte(path.read_bytes()))
                run._resign_windows_engine(path)
            elif variant == 'reinstalled':
                restore()
                repaired = verify_release(run)
                require(repaired == (release, verified, distribution), 'Reinstalled release failed final-host verification')

            hashes = tree_hashes(root)
            changed = {name for name in original if hashes.get(name) != original[name]}
            expected_changes = set() if clean else {CONFIG if variant == 'tampered-config' else ENGINE}
            require(hashes.keys() == original.keys() and changed == expected_changes,
                    f'{variant}: unexpected changes in the installed tree')
            for index in range(1, 6 if clean else 2):
                require(services_stopped(), 'Windows repair requires stopped fixture services')
                event, gate, _ = run._launch_app(
                    f'p6-{variant}-{index}', 'probe', offline=True, expect_tampered=not clean,
                    expected_content='pro' if clean else None,
                )
                stopped = services_stopped()
                require(stopped, 'Fixture services restarted during Windows repair')
                launch = evidence.add(variant, index, '\n'.join(gate['lines']), data_sentinel_sha256=read_marker(run))
                require((gate['outcome'], gate['code']) == (launch.outcome, launch.code) == expected and
                        launch.lines and launch.data_sentinel_sha256 == marker and gate['dart_started'] is clean and
                        gate['nonce'] not in seen_nonces and tree_hashes(root) == hashes,
                        f'{variant}: gate, Dart entry, nonce, data or installation mismatch')
                seen_nonces.add(gate['nonce'])
                if clean:
                    require(event and event['nonce'] == gate['nonce'] and event['result'] is None and
                            check_paid(run, event) == installed and launch.admission_samples_us and
                            all(sample > 0 for sample in launch.admission_samples_us),
                            f'{variant}: missing paid app observation or gate timing')
                    launch.app_outcome = event['content']
                else:
                    require(event is None, f'{variant}: Dart ran after refusal')
                    launch.app_outcome = 'refused-before-dart'
                observations.append({
                    **{key: event[key] if event else None for key in ('content', 'running', 'next', 'selection')},
                    'nonce': gate['nonce'], 'offline': True, 'standard_user': True, 'dart_started': gate['dart_started'],
                    'services_stopped': stopped,
                    'engine_sha256': hashes[ENGINE], 'config_sha256': hashes[CONFIG],
                    'signer_certificate_sha256': run.win_cert_sha256,
                })
                print(f'[windows-p6] {variant} #{index}: {launch.code or launch.outcome}', flush=True)
        require(tree_hashes(root) == original, 'Repaired Windows installation changed')
    except BaseException:
        restore()
        raise
    result = evidence.to_json()
    require(result['accepted'] and result['data_preserved'], 'Windows repair lifecycle was not accepted')
    for launch, observation in zip(result['launches'], observations, strict=True):
        launch.update(observation)
    return {
        **result, 'signer_certificate_sha256': run.win_cert_sha256, 'distribution': distribution,
        'reinstall_artifact_verification': repaired[1], 'standard_user': True,
        'engine_sha256': original[ENGINE], 'config_sha256': original[CONFIG],
        'installed_grant': installed, 'post_rotation_selection': recovered['selection'],
        'prior_generation': prior_generation, 'authority_generation': run.authority.generation,
        'pro_patch_number': str(run.patches['pro']['patch_number']),
    }
