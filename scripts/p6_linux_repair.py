"""Offline repair of the enrolled Linux P4 installation on disposable hosted VMs."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import tempfile

import hardened_lifecycle as lifecycle
from inventory_release_binaries import inventory
from validate_hardening_contracts import canonical_json
from verify_export_surface import evaluate_inventory
import verify_native_desktop_arch as architecture

ENGINE = 'lib/libflutter_linux_gtk.so'
CONFIG = lifecycle.LOADER_PATHS['linux']
RUNNER = 'license_flavor_patch_test'
PARENTS = (Path('/opt'), Path('/usr/local/share'), Path('/usr/local/lib'))
RECEIPTS = Path('/etc/shorebird/deployments.d')


class RepairError(lifecycle.LifecycleError):
    pass


def require(condition, reason):
    if not condition:
        raise RepairError(reason)


def require_hosted(arch):
    architecture.require_native_host('linux', arch)
    require(os.geteuid() != 0 and platform.machine() == architecture.RUNTIME_ARCH[arch] and
            os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and
            os.environ.get('RUNNER_OS') == 'Linux' and os.environ.get('RUNNER_ARCH') == arch.upper(),
            'Linux P6 requires a native non-root GitHub-hosted Linux runner')


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve(strict=True) == path,
            'Expected a regular, unlinked fixture file')
    return info


def _protected(path, info):
    require(info.st_uid == 0 and not info.st_mode & 0o022 and not os.access(path, os.W_OK),
            'Linux deployment is not protected from the app user')


def _parents(path, *, creating=False):
    for parent in reversed(path.parents):
        if creating and parent in (RECEIPTS, RECEIPTS.parent) and not os.path.lexists(parent):
            continue
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode), 'Expected protected directory ancestry')
        _protected(parent, info)


def tree(root, *, protected=False):
    """Record empty directories too. Never recurse through links or skip unreadable entries."""
    require(root.is_absolute() and root.resolve(strict=True) == root, 'Invalid Linux bundle root')
    files, dirs = {}, set()
    device = root.lstat().st_dev

    def visit(path):
        info = path.lstat()
        require(info.st_dev == device, 'Unexpected device inside the Linux bundle')
        name = path.relative_to(root).as_posix()
        directory = stat.S_ISDIR(info.st_mode)
        if protected:
            _protected(path, info)
            require(stat.S_IMODE(info.st_mode) == (0o755 if directory or name == RUNNER else 0o644),
                    'Unexpected protected bundle permissions')
        if directory:
            dirs.add(name)
            for child in path.iterdir():
                visit(child)
        else:
            _regular(path)
            with path.open('rb') as stream:
                files[name] = hashlib.file_digest(stream, 'sha256').hexdigest()

    visit(root)
    require({RUNNER, ENGINE, CONFIG}.issubset(files), 'Incomplete Linux bundle')
    return files, dirs


# The installer receives only a fresh protected destination, validated source,
# and the one enrollment record. Never replace an existing record or chmod its parents.
_ROLLBACK_BUNDLE = r'''
# An EXIT trap can inherit the positional arguments of a failing shell function.
readonly bundle_root="$1" receipt="$3" stage="$5"
trap 'rm -r -- "$bundle_root"' EXIT
'''
_COPY_BUNDLE = r'''
for dir in /etc/shorebird /etc/shorebird/deployments.d; do
    if [[ ! -e "$dir" ]]; then mkdir -m 0755 -- "$dir"; fi
done
mkdir -m 0755 -- "$1"
''' + _ROLLBACK_BUNDLE + r'''
cp -RP --no-preserve=ownership -- "$2/." "$1/"
special=$(find "$1" ! -type d ! -type f -print -quit)
[[ -z "$special" ]]
find "$1" -type d -exec chmod 0755 {} +
find "$1" -type f -exec chmod 0644 {} +
chmod 0755 -- "$1/license_flavor_patch_test"
'''
_PUBLISH_ENROLLMENT = r'''
umask 0077
set -C
exec 3>"$stage"
rollback() {
    local status=$?
    if [[ ! -L "$receipt" && "$stage" -ef "$receipt" ]]; then
        rm -- "$receipt" || status=1
    fi
    rm -- "$stage" || status=1
    rm -r -- "$bundle_root" || status=1
    exit "$status"
}
trap rollback EXIT
printf '%s' "$4" >&3
exec 3>&-
chmod 0644 "$stage"
ln -T -- "$stage" "$receipt"
stat -c '%d:%i' -- "$bundle_root" "$receipt"
rm -- "$stage"
trap - EXIT
'''
_INSTALL = _COPY_BUNDLE + _PUBLISH_ENROLLMENT
_REINSTALL = r'''
cp -RP --remove-destination --no-preserve=ownership -- "$2/." "$1/"
'''


class ProtectedInstall:
    """Constrain every installer operation to this run's original deployment."""

    def __init__(self, run, root, manifest):
        self.run, self.root, self.manifest = run, root, manifest
        self.receipt = RECEIPTS / f'{manifest}.json'
        self.stage = RECEIPTS / f'.{root.name}.tmp'
        self.enrollment = canonical_json({'install_root': str(root), 'manifest_sha256': manifest})
        self.pristine = run.work / 'p6-pristine'
        self.identity = None
        self.attempted = False

    def _paths(self, *, creating=False):
        require_hosted(self.run.arch)
        require(self.root.parent in PARENTS and re.fullmatch('shorebird-p4-e2e-[0-9a-f]{32}', self.root.name) and
                lifecycle.SHA256.fullmatch(self.manifest) and self.receipt == RECEIPTS / f'{self.manifest}.json' and
                self.stage == RECEIPTS / f'.{self.root.name}.tmp',
                'Unexpected Linux installation or enrollment path')
        _parents(self.root)
        _parents(self.receipt, creating=creating)

    def _installer(self, name, script, *args, capture=False):
        return self.run.run_cmd(name, [
            '/usr/bin/sudo', '-n', '--', '/bin/bash', '-c',
            'set -euo pipefail\nPATH=/usr/bin:/bin\numask 0022\n' + script,
            '_', str(self.root), *map(str, args),
        ], capture=capture)

    def _removed(self):
        return not any(os.path.lexists(path) for path in (self.root, self.receipt, self.stage))

    def install(self, source):
        self._paths(creating=True)
        require(not self.attempted and self._removed(),
                'Refusing to overwrite a Linux installation or enrollment')
        self.original = tree(source)
        self.attempted = True
        proof = self._installer('install-linux-protected', _INSTALL, source, self.receipt,
                                self.enrollment.decode(), self.stage, capture=True)
        require(re.fullmatch(r'[0-9]+:[0-9]+\n[0-9]+:[0-9]+\n', proof), 'Missing Linux installer identity')
        self.identity = proof.splitlines()
        self.check(self.original[0])

    def _identity(self):
        root = self.root.lstat()
        require(stat.S_ISDIR(root.st_mode), 'Protected Linux root was replaced')
        _protected(self.root, root)
        receipt = _regular(self.receipt)
        _protected(self.receipt, receipt)
        require(not os.path.lexists(self.stage) and stat.S_IMODE(receipt.st_mode) == 0o644 and
                self.receipt.read_bytes() == self.enrollment,
                'Protected Linux enrollment changed')
        return [f'{entry.st_dev}:{entry.st_ino}' for entry in (root, receipt)]

    def _owned(self):
        self._paths()
        require(self.identity == self._identity(), 'Linux installation or enrollment identity changed')

    def check(self, files):
        self._owned()
        require(tree(self.root, protected=True) == (files, self.original[1]),
                'Unexpected Linux installation changes')

    def snapshot(self):
        self.check(self.original[0])
        shutil.copytree(self.root, self.pristine, symlinks=True)
        require(tree(self.pristine) == self.original, 'Invalid pristine Linux snapshot')

    def replace(self, name, expected, *, restore=False):
        require(name in (CONFIG, ENGINE) and (not restore or name == CONFIG), 'Unexpected Linux mutation')
        self.check(expected)
        require(tree(self.pristine) == self.original, 'Pristine Linux snapshot changed')
        source = self.pristine / name
        if not restore:
            content = source.read_bytes()
            mutation = lifecycle.tamper_config if name == CONFIG else lifecycle.flip_measured_byte
            changed_bytes = mutation(content)
            source = self.run.work / ('p6-changed-' + source.name)
            with source.open('xb') as stream:
                stream.write(changed_bytes)
        _regular(source)
        digest = self.original[0][name] if restore else _hash(changed_bytes)
        require(digest != expected[name] and _hash(source.read_bytes()) == digest,
                'Unexpected Linux replacement content')
        self._installer('replace-linux-' + Path(name).name,
                        'install -o root -g root -m 0644 -- "$2" "$1/' + name + '"', source)
        changed = {**expected, name: digest}
        self.check(changed)
        return changed

    def reinstall(self):
        self._owned()
        files, dirs = tree(self.root, protected=True)
        original = self.original[0]
        require(dirs == self.original[1] and files.keys() == original.keys() and
                all(files[k] == original[k] for k in original.keys() - {CONFIG, ENGINE}) and
                tree(self.pristine) == self.original, 'Unsafe Linux reinstall or changed pristine bundle')
        self._installer('reinstall-linux-protected', _REINSTALL, self.pristine)
        self.check(original)

    def cleanup(self):
        if self.identity is None:
            require(not self.attempted or self._removed(), 'Linux installation cleanup cannot confirm ownership')
            return
        self._owned()
        tree(self.root, protected=True)
        self._installer('cleanup-linux-protected', 'rm -- "$2"\nrm -r -- "$1"', self.receipt)
        require(self._removed(), 'Protected Linux deployment cleanup failed')
        self.identity = None


def check_paid(run, observed):
    grant, digest = run.current_grant
    descriptor = grant['descriptor']
    patch = run.patches['pro']['patch_number']
    installed = {
        'generation': grant['generation'], 'epoch': descriptor['epoch'], 'grant_sha256': digest,
        'patch_number': descriptor['target']['patch_number'],
    }
    require(grant['target_id'] == run.target_id and descriptor['scope']['client_id_hash'] == run.installation and
            grant['installation_key_id'] == run.binding['installation_key_id'] and
            descriptor['variant_id'] == 'pro' and descriptor['license_type'] == 'paid' and
            installed['generation'] == run.authority.generation and installed['patch_number'] == str(patch) and
            observed['selection'] == {**installed, 'version': 3, 'next_reason': 'ready'} and
            observed['content'] == 'pro' and observed['running'] == observed['next'] == patch and
            observed['data_marker'] == run.data_marker,
            'Paid Linux launch differs from the post-rotation grant or app data')
    return installed


def _marker(run):
    marker = run.data_dir / 'data_marker.txt'
    info = _regular(marker)
    data = marker.read_bytes()
    require(data == (run.data_marker + '\n').encode(), 'The persisted Linux app marker changed')
    return _hash(data), info.st_dev, info.st_ino, info.st_ctime_ns


def verify_release(run, install):
    manifest = install.manifest
    target = run.target
    release = lifecycle.release_facts((install.root / CONFIG).read_bytes())
    require(target['platform'] == 'linux' and target['arch'] == run.wire_arch and
            target['runtime_profile'] == 'native-aot' and target['manifest_sha256'] == manifest ==
            release.get('manifest_sha256') and
            release.get('security_profile') == run.toolchain_security['security_profile'] == 'hardened' and
            release.get('toolchain_id') == run.toolchain_security['toolchain_id'] and
            release.get('security_development_exceptions') == 'false' and
            release.get('manifest_contract_version') == 2 and len(release['modules']) == 1,
            'Signed Linux release differs from the authorized target or toolchain')
    report = run._verify_final_host(manifest, capture=True)
    verified = lifecycle.verify_artifact_report(
        report, stage='final-host', platform='linux', release=release, record_manifest=manifest,
        target_arches=[run.wire_arch],
    )
    raw = json.loads(report.strip().splitlines()[-1])['distribution']
    names = (RUNNER, ENGINE, CONFIG, 'lib/libapp.so', 'data/flutter_assets/version.json',
             f'data/flutter_assets/shorebird_release_scope_linux_{run.wire_arch}.json')
    distribution = {
        'status': 'verified', 'evidence': 'linux-protected-installation', 'runner': RUNNER,
        'manifest_sha256': manifest, 'files': {name: run.bundle_hashes[name] for name in names},
        'elf_loader': 'standard-flutter-needed-and-origin-lib', 'runtime_admission': 'unmeasured',
    }
    require(raw.get('install_root') == str(install.root) and raw.get('receipt') == str(install.receipt) and
            all(raw.get(key) == value for key, value in distribution.items()),
            'Final-host verification differs from the protected Linux deployment')
    distribution.update(install_root_sha256=_hash(str(install.root).encode()), receipt_sha256=_hash(install.enrollment))
    # Include only signed module identity fields, never arbitrary manifest extensions.
    release['modules'] = verified['modules']
    with tempfile.TemporaryDirectory(dir=run.work) as temp:
        lib = Path(temp) / 'lib'
        lib.mkdir()
        shutil.copyfile(install.root / ENGINE, Path(temp) / ENGINE)
        surface = inventory([lib], Path(temp))
    verdict = evaluate_inventory(surface, platform='linux', require_v3_provider_exports=True)
    require(verdict['accepted'] and len(surface['records']) == 1, 'Linux engine failed V3 export verification')
    record = surface['records'][0]
    require(record['arch'] == run.arch and record['os'] == 'linux' and record['format'] == 'elf' and
            record['container'] == [ENGINE] and record['basename'] == Path(ENGINE).name and
            record['sha256'] == run.bundle_hashes[ENGINE], 'Wrong installed Linux engine or architecture')
    surface['inputs'] = [ENGINE]
    install.check(run.bundle_hashes)
    return dict(release=release, artifact_verification=verified, distribution=distribution,
                surface=surface, surface_verdict=verdict)


def exercise(run, recovered, rotation_gate, prior_generation):
    from p6_linux_launcher import validate_linux_proof

    def offline():
        require(run.server is None and run.proxy is None and run.proxy_thread is None,
                'Linux repair requires stopped fixture services')

    offline()
    install = run.linux_deployment
    original = run.bundle_hashes
    require(run.distribution == run.linux_install_root == install.root and run.runner == install.root / RUNNER and
            run.linux_receipts == [install.receipt] and original == install.original[0] and
            int(run.authority.generation) == int(prior_generation) + 1 and
            rotation_gate['dart_started'] is True and rotation_gate['nonce'] == recovered['nonce'],
            'Linux repair requires the original enrolled P4 installation after signer rotation')
    rotation_proof = validate_linux_proof(rotation_gate['linux_process_proof'], recovered['nonce'])
    installed = check_paid(run, recovered)
    marker = _marker(run)
    install.check(original)
    before = verify_release(run, install)
    install.snapshot()
    evidence = lifecycle.Evidence(
        'linux', RUNNER, release=before['release'], in_place_repair=True,
        data_sentinel_source='desktop-file', environment='vm', abi=f'linux-{run.arch}',
        expected_data_sentinel_sha256=marker[0], artifact_verification=before['artifact_verification'],
        surface=before['surface'], surface_verdict=before['surface_verdict'],
    )
    observations = []
    seen = {recovered['nonce']}
    expected_files = original
    changed = False
    try:
        for variant, expected in lifecycle.EXPECTED.items():
            offline()
            clean = expected[0] == 'passed'
            if variant == 'tampered-config':
                changed = True
                expected_files = install.replace(CONFIG, original)
            elif variant == 'replaced-engine':
                require(install.replace(CONFIG, expected_files, restore=True) == original,
                        'Linux configuration was not restored')
                expected_files = install.replace(ENGINE, original)
            elif variant == 'reinstalled':
                install.reinstall()
                changed = False
                expected_files = original
                after = verify_release(run, install)
                require(before == after, 'Reinstalled Linux release differs from the original')
            for index in range(1, 6 if clean else 2):
                offline()
                install.check(expected_files)
                content = 'pro' if clean else 'base'
                event, gate, _ = run._launch_app(f'p6-{variant}-{index}', 'probe', offline=True,
                                                 expected_content=content)
                offline()
                install.check(expected_files)
                require(_marker(run) == marker and event['data_marker'] == run.data_marker,
                        'Linux app data changed during repair')
                launch = evidence.add(variant, index, '\n'.join(gate['lines']), data_sentinel_sha256=marker[0])
                proof = validate_linux_proof(gate['linux_process_proof'], gate['nonce'])
                require((gate['outcome'], gate['code']) == (launch.outcome, launch.code) == expected and
                        gate['dart_started'] is True and proof['uids'] == rotation_proof['uids'] and
                        event['nonce'] == gate['nonce'] and gate['nonce'] not in seen and
                        event['result'] is None and event['content'] == content,
                        f'{variant}: Linux gate, nonce, identity or app observation mismatch')
                seen.add(gate['nonce'])
                if clean:
                    require(check_paid(run, event) == installed and launch.admission_samples_us and
                            all(sample > 0 for sample in launch.admission_samples_us),
                            f'{variant}: missing paid Linux app observation or gate timing')
                else:
                    require(event['running'] == event['next'] == 0 and event['selection'] is None,
                            f'{variant}: expected bundled Dart base with no selected update')
                launch.app_outcome = content
                observations.append({
                    **{key: event[key] for key in ('content', 'running', 'next', 'selection', 'result', 'nonce')},
                    'offline': True, 'standard_user': True, 'dart_started': True, 'services_stopped': True,
                    'linux_process_proof': proof, 'engine_sha256': expected_files[ENGINE],
                    'config_sha256': expected_files[CONFIG],
                })
                print(f'[linux-p6] {variant} #{index}: {launch.code or launch.outcome}', flush=True)
    finally:
        if changed:
            install.reinstall()
    result = evidence.to_json()
    require(result['accepted'] and result['data_preserved'], 'Linux repair lifecycle was not accepted')
    for launch, observation in zip(result['launches'], observations, strict=True):
        launch.update(observation)
    return {
        **result, 'distribution': before['distribution'], **{f'reinstall_{key}': value for key, value in after.items()},
        'native_arch': platform.machine(), 'standard_user': True,
        'engine_sha256': original[ENGINE], 'config_sha256': original[CONFIG],
        'installed_grant': installed, 'post_rotation_selection': recovered['selection'],
        'post_rotation_nonce': recovered['nonce'], 'post_rotation_linux_process_proof': rotation_proof,
        'prior_generation': prior_generation, 'authority_generation': run.authority.generation,
        'pro_patch_number': str(run.patches['pro']['patch_number']),
    }
