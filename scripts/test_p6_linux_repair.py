#!/usr/bin/env python3
"""Exercise the Linux protected-install driver with temporary files and fake processes."""

from contextlib import redirect_stdout
import base64
import copy
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import hardened_lifecycle
import p6_linux_launcher as launcher
import p6_linux_repair as repair
from test_inventory_release_binaries import build_elf
import verify_export_surface as exports
import verify_p6_acceptance_gate as gate

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'testapps/license_flavor_patch_test/tool'))
import desktop_p4_e2e as desktop  # noqa: E402


def engine(arch, provider=True):
    names = set(exports.PLATFORM_BUDGETS['linux'].required_shorebird_substrings)
    if provider:
        names.update(exports.V3_PROVIDER_REQUIRED_EXPORTS)
    names.update(f'shorebird_public_{i}' for i in range(16))
    data = bytearray(build_elf(sorted(names), machine=62 if arch == 'x64' else 183, extra_sections=('.rodata',)))
    # Give the last ELF section a measured, read-only payload.
    struct.pack_into('<QQ', data, len(data) - 64 + 24, len(data), 128)
    return bytes(data) + bytes(128)


def proof(nonce):
    return dict(nonce=nonce, uids=[1001] * 4, user_namespace=launcher.INITIAL_USER_NAMESPACE,
                no_new_privs=1, cap_inheritable=0, cap_permitted=0, cap_effective=0, cap_ambient=0)


@unittest.skipUnless(os.name == 'posix', 'Linux installer uses bash')
class EnrollmentTest(unittest.TestCase):
    def test_partial_or_conflicting_publication_rolls_back_only_owned_paths(self):
        # Exercise the installer trap as the ordinary test user in a private directory.
        # These functions also exercise errexit with different positional arguments.
        for failure in ('stage', 'partial', 'conflict', 'symlink', 'stat', None):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                base = Path(temp).resolve()
                root, receipt, stage = base / 'bundle', base / 'record', base / 'stage'
                root.mkdir()
                if failure == 'stage':
                    stage.write_bytes(b'other stage')
                elif failure == 'conflict':
                    receipt.write_bytes(b'other enrollment')
                elif failure == 'symlink':
                    receipt.symlink_to(stage)
                script = '''
set -euo pipefail
ln() { command ln "$3" "$4"; }
stat() { [[ "$FAIL" != stat ]]; }
if [[ "$FAIL" == partial ]]; then
    printf() { command printf 'part'; return 1; }
fi
''' + repair._ROLLBACK_BUNDLE + repair._PUBLISH_ENROLLMENT
                result = subprocess.run(
                    ['/bin/bash', '-c', script, '_', root, 'unused', receipt, 'complete', stage],
                    env={'PATH': '/usr/bin:/bin', 'FAIL': str(failure), 'HOME': str(base), 'TMPDIR': str(base)},
                    cwd=base,
                    capture_output=True, timeout=10,
                )
                self.assertEqual(result.returncode == 0, failure is None, result.stderr)
                self.assertEqual(root.exists(), failure is None, result.stderr)
                if failure == 'stage':
                    self.assertEqual(stage.read_bytes(), b'other stage')
                else:
                    self.assertFalse(os.path.lexists(stage), result.stderr)
                if failure == 'symlink':
                    self.assertEqual(receipt.readlink(), stage)
                elif failure in ('stage', 'partial', 'stat'):
                    self.assertFalse(os.path.lexists(receipt), result.stderr)
                else:
                    self.assertEqual(receipt.read_bytes(), b'other enrollment' if failure else b'complete')


class LinuxFixture(unittest.TestCase):
    arch = 'x64'

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        tmp = self.tmp = Path(temp.name).resolve()
        work, parent, receipts = tmp / 'work', tmp / 'opt', tmp / 'deployments.d'
        for path in (work, parent, receipts):
            path.mkdir(mode=0o700)
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.dict(os.environ, {
            'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted', 'RUNNER_OS': 'Linux',
            'RUNNER_ARCH': self.arch.upper(), 'DISPLAY': ':99', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/isolated',
            'SECRET_TOKEN': 'private-token', 'LD_PRELOAD': 'do-not-inherit',
        }))
        self.enterContext(patch.object(repair, 'RECEIPTS', receipts))
        self.enterContext(patch.object(repair, 'PARENTS', (parent,)))
        self.enterContext(patch.object(repair, '_protected'))
        self.enterContext(patch.object(repair.architecture, 'require_native_host'))
        self.enterContext(patch.object(os, 'geteuid', return_value=1001, create=True))
        args = desktop.build_parser().parse_args([
            'run', '--execute', '--platform', 'linux', '--arch', self.arch, '--work', str(work), '--linux-p6-repair',
        ])
        run = self.fixture = desktop.DesktopP4Lifecycle(args)
        self.enterContext(patch.object(repair.platform, 'machine', return_value=run.wire_arch))
        self.enterContext(patch.object(run, '_pick_linux_protected_parent', return_value=parent))
        self.enterContext(patch.object(run, 'run_cmd', side_effect=self.command))
        self.enterContext(patch.object(launcher, 'start_linux_runner', side_effect=self.launch))
        self.enterContext(patch.object(subprocess, 'run', side_effect=AssertionError('unexpected direct launch')))
        run.work_owned = True
        run.project = run.flutter_root = work
        run.data_dir = work / 'app-data'
        run.data_dir.mkdir()
        run.linux_xdg_root = tmp / 'xdg'
        run.linux_xdg_root.mkdir()
        run.xdg_env = {key: str(run.linux_xdg_root / key)
                       for key in ('XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_RUNTIME_DIR')}
        for path in run.xdg_env.values():
            Path(path).mkdir()
        run.data_marker = '9' * 32
        self.marker = run.data_dir / 'data_marker.txt'
        self.marker.write_bytes((run.data_marker + '\n').encode())
        run.verifier_env = {}
        run.toolchain_security = dict(security_profile='hardened', toolchain_id='sha256:' + '1' * 64,
                                      release_root='private-root')
        run.authority = SimpleNamespace(generation='2')
        run.patches = {'pro': {'patch_number': 7}}
        run.target_id = 'target-id'
        run.installation = 'installation-id'
        run.binding = dict(installation_key_id='private-installation-key')
        run.current_grant = (dict(
            generation='2', target_id=run.target_id, installation_key_id=run.binding['installation_key_id'],
            descriptor=dict(epoch='33', target=dict(patch_number='7'), variant_id='pro', license_type='paid',
                            scope=dict(client_id_hash=run.installation)),
        ), 'd' * 64)
        self.recovered = dict(nonce='0' * 32, content='pro', running=7, next=7, result=None,
                              selection=dict(version=3, generation='2', epoch='33', grant_sha256='d' * 64,
                                             patch_number='7', next_reason='ready'), data_marker=run.data_marker)
        self.rotation = dict(linux_process_proof=proof('0' * 32), nonce='0' * 32, dart_started=True)
        modules = [dict(platform='linux', arch=run.wire_arch, measurement='sha256:' + 'b' * 64)]
        raw = json.dumps(dict(modules=modules, contract_version=2, development_exceptions=False)).encode()
        encoded = base64.urlsafe_b64encode(raw).decode().rstrip('=')
        run.target = dict(platform='linux', arch=run.wire_arch, runtime_profile='native-aot',
                          manifest_sha256=desktop.sha256_bytes(raw))
        source = desktop.bundle_dir(work, 'linux', self.arch)
        self.original_engine = engine(self.arch)
        self.config = (
            'base_url: https://127.0.0.1:1234\nsecurity_profile: hardened\n'
            f'toolchain_id: {run.toolchain_security["toolchain_id"]}\n'
            f'shorebird_build_manifest: v2.{encoded}.sig.trust\n').encode()
        files = {
            repair.CONFIG: self.config, repair.ENGINE: self.original_engine, repair.RUNNER: b'runner',
            'lib/libapp.so': b'app', 'data/flutter_assets/version.json': b'version',
            f'data/flutter_assets/shorebird_release_scope_linux_{run.wire_arch}.json': b'scope',
        }
        for name, data in files.items():
            path = source / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(data)
        (source / 'extra').write_bytes(b'unchanged')
        self.starts = self.verifications = 0
        self.operations = []
        self.cleanup_noop = False
        self.inject = lambda event, process: None
        run.distribution = run._install_linux_protected_bundle(source)
        run.runner = run.distribution / repair.RUNNER
        run.bundle_hashes = desktop.tree_hashes(run.distribution)
        self.receipt = run.linux_receipts[0]
        distribution = dict(status='verified', evidence='linux-protected-installation',
                            install_root=str(run.distribution), runner=repair.RUNNER, receipt=str(self.receipt),
                            manifest_sha256=run.target['manifest_sha256'], runtime_admission='unmeasured',
                            elf_loader='standard-flutter-needed-and-origin-lib',
                            files={name: run.bundle_hashes[name] for name in files}, private='private-detail')
        self.report = dict(verified=True, content_verified=True, stage='final-host', distribution_verified=True,
                           distribution=distribution, modules=modules,
                           manifests=[dict(path=repair.CONFIG, manifest_sha256=run.target['manifest_sha256'])])

    def command(self, name, argv, **kwargs):
        run = self.fixture
        if name == 'verify-final-host':
            self.verifications += 1
            self.assertTrue(kwargs['capture'])
            self.assertIn('--record-manifest=' + run.target['manifest_sha256'], argv)
            self.assertIn('--platform=linux', argv)
            self.assertIn(f'--target-arch={run.wire_arch}', argv)
            self.assertIn('--stage=final-host', argv)
            self.assertIn('--artifact=' + str(run.distribution), argv)
            self.assertEqual(desktop.tree_hashes(run.distribution), run.bundle_hashes)
            return 'verifying\n' + json.dumps(self.report)
        self.assertEqual(argv[:5], ['/usr/bin/sudo', '-n', '--', '/bin/bash', '-c'])
        self.operations.append(name)
        root = Path(argv[7])
        self.assertEqual(root, run.linux_deployment.root)
        if name == 'install-linux-protected':
            self.assertFalse(root.exists())
            self.assertTrue(kwargs['capture'])
            self.assertEqual(Path(argv[11]), run.linux_deployment.stage)
            shutil.copytree(argv[8], root)
            stage, receipt = Path(argv[11]), Path(argv[9])
            stage.write_bytes(argv[10].encode())
            stage.chmod(0o644)
            os.link(stage, receipt)
            stage.unlink()
            for path in [root, *root.rglob('*')]:
                path.chmod(0o755 if path.is_dir() or path.name == repair.RUNNER else 0o644)
            return ''.join(f'{path.stat().st_dev}:{path.stat().st_ino}\n' for path in (root, receipt))
        elif name.startswith('replace-linux-'):
            path = repair.CONFIG if name.endswith('yaml') else repair.ENGINE
            self.assertIn('"$1/' + path + '"', argv[5])
            shutil.copyfile(argv[8], root / path)
        elif name == 'reinstall-linux-protected':
            self.assertEqual(Path(argv[8]), run.work / 'p6-pristine')
            shutil.copytree(argv[8], root, dirs_exist_ok=True)
        else:
            self.assertEqual(name, 'cleanup-linux-protected')
            self.assertEqual(Path(argv[8]), self.receipt)
            if not self.cleanup_noop:
                self.receipt.unlink()
                shutil.rmtree(root)

    def launch(self, argv, *, cwd, env):
        run = self.fixture
        self.starts += 1
        self.assertEqual(argv, [str(run.runner)])
        self.assertEqual(cwd, str(run.distribution))
        self.assertEqual(env['HOME'], str(run.linux_xdg_root / 'home'))
        self.assertEqual(env['DBUS_SESSION_BUS_ADDRESS'], 'unix:path=/isolated')
        self.assertEqual(env['SHOREBIRD_P4_ACTION'], 'probe')
        self.assertEqual(env['SHOREBIRD_P4_DATA_DIR'], str(run.data_dir))
        for key, value in run.xdg_env.items():
            self.assertEqual(env[key], value)
        self.assertNotIn('SECRET_TOKEN', env)
        self.assertNotIn('LD_PRELOAD', env)
        self.assertIsNone(run.server)
        self.assertIsNone(run.proxy)
        self.assertIsNone(run.proxy_thread)
        self.assertEqual((run.distribution / repair.ENGINE).read_bytes(),
                         hardened_lifecycle.flip_measured_byte(self.original_engine) if self.starts == 7
                         else self.original_engine)
        self.assertEqual((run.distribution / repair.CONFIG).read_bytes(),
                         hardened_lifecycle.tamper_config(self.config) if self.starts == 6 else self.config)
        nonce = env['SHOREBIRD_P4_NONCE']
        self.entry = Path(env['SHOREBIRD_P4_DART_ENTRY'])
        self.entry.write_bytes(nonce.encode())
        event = copy.deepcopy(self.recovered)
        event['nonce'] = nonce
        if self.starts in (6, 7):
            event.update(content='base', selection=None, running=0, next=0)
        signal = {
            6: 'integrity check failed: config_digest_mismatch (10 us)',
            7: 'Shorebird installed policy refused (module_mismatch)',
        }.get(self.starts, 'Integrity check passed (20 us)\nIntegrity check passed (12 us)')
        proc = Mock(returncode=0, prefix=launcher.format_linux_proof(proof(nonce)), signal=signal, live=True)
        self.inject(event, proc)
        live = ('P4_LIVE ' + json.dumps(event)) if proc.live else ''
        proc.communicate.return_value = ((proc.prefix + live).encode(), ('private-path ' + proc.signal).encode())
        return proc, nonce

    def exercise(self):
        return repair.exercise(self.fixture, self.recovered, self.rotation, '1')

    def replay(self):
        receipt = self.exercise()
        self.assertEqual(self.operations, ['install-linux-protected', 'replace-linux-shorebird.yaml',
                                           'replace-linux-shorebird.yaml', 'replace-linux-libflutter_linux_gtk.so',
                                           'reinstall-linux-protected'])
        self.assertEqual(self.verifications, 2)
        self.assertEqual(self.starts, 12)
        self.assertNotIn('cleanup', receipt)
        self.assertEqual(receipt['startup_cost']['samples_us'], [20] * 10)
        self.assertEqual([row['content'] for row in receipt['launches']], ['pro'] * 5 + ['base'] * 2 + ['pro'] * 5)
        self.assertEqual(receipt['expected_data_sentinel_sha256'], desktop.file_hash(self.marker))
        self.assertEqual(desktop.tree_hashes(self.fixture.distribution), self.fixture.bundle_hashes)
        for private in ('private-root', 'private-detail', 'private-path', 'private-installation-key',
                        self.fixture.data_marker, str(self.tmp), 'installation-id'):
            self.assertNotIn(private, json.dumps(receipt))
        self.fixture.cleanup()
        for path in (self.fixture.distribution, self.receipt, self.fixture.work, self.fixture.linux_xdg_root):
            self.assertFalse(path.exists())
        target = f'linux-{self.arch}:hardened'
        report = gate.evaluate_acceptance(lifecycles=[(target, dict(receipt, cleanup='complete'), False, False)],
                                          require_in_place_repair=True)
        self.assertTrue(report['valid'], report['errors'])
        self.assertTrue(report['targets'][target]['in_place_repair_data_preserved'])
        self.assertEqual(report['production_ready_targets'], [])


class Arm64RepairTest(LinuxFixture):
    arch = 'arm64'

    def test_arm64_producer_and_replay(self):
        self.replay()


class LinuxRepairTest(LinuxFixture):
    def test_x64_producer_and_replay(self):
        self.replay()

    def test_final_host_must_match_enrollment_and_all_six_files(self):
        for key, value in [
            ('evidence', 'other'), ('runner', 'other'), ('install_root', '/other'), ('receipt', '/wrong'),
            ('elf_loader', 'other'), ('manifest_sha256', '0' * 64), ('files', {}),
            ('files', {**self.report['distribution']['files'], 'extra': '0' * 64}),
            ('files', {**self.report['distribution']['files'], repair.ENGINE: '1' * 64}),
        ]:
            with self.subTest(key=key), patch.dict(self.report['distribution'], {key: value}), \
                    self.assertRaises(repair.RepairError):
                self.exercise()
        self.assertEqual(self.starts, 0)

    def test_must_reverify_reinstallation(self):
        def stale(event, proc):
            if self.starts == 7:
                self.report['distribution']['elf_loader'] = 'wrong'
        self.inject = stale
        with self.assertRaises(repair.RepairError):
            self.exercise()
        self.assertEqual(self.starts, 7)
        self.assertEqual(self.verifications, 2)

    def test_reject_unbound_grant_or_unchanged_generation(self):
        run = self.fixture
        for target, fields in [
            (run.current_grant[0], dict(installation_key_id='other')), (run.current_grant[0], dict(target_id='other')),
            (run.current_grant[0]['descriptor'], dict(variant_id='enterprise')),
            (run.current_grant[0]['descriptor']['scope'], dict(client_id_hash='other')),
            (self.recovered['selection'], dict(grant_sha256='1' * 64)),
            (self.recovered['selection'], dict(epoch='32')), (self.rotation, dict(nonce='1' * 32)),
        ]:
            with self.subTest(fields=fields), patch.dict(target, fields), self.assertRaises(repair.RepairError):
                self.exercise()
        with self.assertRaises(repair.RepairError):
            repair.exercise(run, self.recovered, self.rotation, '2')
        self.assertEqual(self.starts, 0)

    def test_wrong_elf_arch_or_missing_provider(self):
        run = self.fixture
        for image in (engine('arm64'), engine('x64', provider=False)):
            (run.distribution / repair.ENGINE).write_bytes(image)
            run.bundle_hashes[repair.ENGINE] = desktop.sha256_bytes(image)
            run.linux_deployment.original[0][repair.ENGINE] = run.bundle_hashes[repair.ENGINE]
            self.report['distribution']['files'][repair.ENGINE] = run.bundle_hashes[repair.ENGINE]
            with self.assertRaises(repair.RepairError):
                self.exercise()
        self.assertEqual(self.starts, 0)

    def test_reject_symlink_hardlink_special_file_and_extra_directory(self):
        run = self.fixture
        extra = run.distribution / 'other'
        for make in (lambda: extra.symlink_to(run.runner), lambda: os.link(run.runner, extra),
                     lambda: os.mkfifo(extra), lambda: extra.mkdir()):
            make()
            with self.assertRaises(repair.RepairError):
                self.exercise()
            extra.rmdir() if extra.is_dir() else extra.unlink()
        self.assertEqual(self.starts, 0)

    def test_swapped_enrollment_blocks_changes_and_cleanup(self):
        self.receipt.unlink()
        self.receipt.write_bytes(b'{}')
        with self.assertRaises(repair.RepairError):
            self.exercise()
        with self.assertRaises(repair.RepairError):
            self.fixture.cleanup()
        self.assertEqual(self.operations, ['install-linux-protected'])
        self.assertTrue(self.receipt.exists())
        self.assertFalse(self.fixture.work.exists())

    def test_cleanup_failure_still_attempts_all_resources(self):
        self.cleanup_noop = True
        with self.assertRaises(repair.RepairError):
            self.fixture.cleanup()
        self.assertTrue(self.receipt.exists())
        self.assertFalse(self.fixture.work.exists())
        self.assertFalse(self.fixture.linux_xdg_root.exists())

    def test_initial_identity_failure_can_clean_the_installer_proven_paths(self):
        run = self.fixture
        install = run.linux_deployment
        install.cleanup()
        run.linux_deployment = None
        run.linux_receipts.clear()
        with patch.object(repair.ProtectedInstall, '_identity', side_effect=OSError('interrupted')), \
                self.assertRaises(OSError):
            run._install_linux_protected_bundle(desktop.bundle_dir(run.work, 'linux', run.arch))
        second = run.linux_deployment
        self.assertTrue(second.receipt.exists())
        self.assertTrue(second.root.exists())
        run.cleanup()
        self.assertFalse(second.receipt.exists())
        self.assertFalse(second.root.exists())

    def test_uncertain_installer_result_never_claims_cleanup_or_deletes_unverified_files(self):
        install = self.fixture.linux_deployment
        install.identity = None
        with self.assertRaises(repair.RepairError):
            self.fixture.cleanup()
        self.assertEqual(self.operations, ['install-linux-protected'])
        self.assertTrue(self.receipt.exists())
        self.assertTrue(install.root.exists())

    def test_no_privileged_operation_for_unexpected_paths(self):
        install = self.fixture.linux_deployment
        with self.assertRaises(repair.RepairError):
            install.replace('../data', self.fixture.bundle_hashes)
        with patch.object(install, 'root', self.fixture.work), self.assertRaises(repair.RepairError):
            install.cleanup()
        with patch.object(install, 'receipt', self.marker), self.assertRaises(repair.RepairError):
            install.cleanup()
        with patch.dict(os.environ, RUNNER_ENVIRONMENT='self-hosted'), self.assertRaises(repair.RepairError):
            install.cleanup()
        self.assertEqual(self.operations, ['install-linux-protected'])

    def test_copy_refusal_requires_proof_even_on_timeout_and_rejects_exec_failure(self):
        run = self.fixture
        exe = run.work / 'tampered-copy' / repair.RUNNER
        exe.parent.mkdir()
        exe.write_bytes(b'copy')
        for failure in ('missing', 'duplicate', 'exec', 'dart', 'observation', None):
            def start(argv, *, cwd, env):
                self.assertEqual(argv, [str(exe)])
                nonce = env['SHOREBIRD_P4_NONCE']
                prefix = launcher.format_linux_proof(proof(nonce)).encode()
                out = b'' if failure == 'missing' else prefix * (2 if failure == 'duplicate' else 1)
                if failure == 'dart':
                    Path(env['SHOREBIRD_P4_DART_ENTRY']).write_bytes(nonce.encode())
                if failure == 'observation':
                    out += b'P4_LIVE {}'
                proc = Mock(returncode=125 if failure == 'exec' else -9)
                data = (out, b'integrity check failed: config_digest_mismatch')
                proc.communicate.side_effect = [data] if failure == 'exec' else [subprocess.TimeoutExpired(argv, 15), data]
                return proc, nonce
            with self.subTest(failure=failure), patch.object(launcher, 'start_linux_runner', side_effect=start):
                if failure:
                    with self.assertRaises((desktop.FixtureError, ValueError)):
                        run._launch_app('tampered-config', 'probe', app_exe=exe, expect_tampered=True)
                else:
                    event, gate_result, _ = run._launch_app('tampered-config', 'probe', app_exe=exe, expect_tampered=True)
                    self.assertIsNone(event)
                    self.assertEqual(gate_result['code'], 'config_digest_mismatch')

    def test_cannot_reuse_nonce_from_p4(self):
        self.fixture.launch_nonces.add('0' * 32)
        with patch.object(desktop.secrets, 'token_hex', return_value='0' * 32), self.assertRaises(desktop.FixtureError):
            self.exercise()
        self.assertEqual(self.starts, 0)


def rejection(index, change):
    def test(self):
        def inject(event, proc):
            if self.starts == index:
                change(self, event, proc)
        self.inject = inject
        with self.assertRaises((desktop.FixtureError, repair.RepairError, ValueError)):
            self.exercise()
        self.assertEqual(self.starts, index)
        self.assertEqual(desktop.tree_hashes(self.fixture.distribution), self.fixture.bundle_hashes)
    return test


for name, index, change in (
    ('missing_proof', 1, lambda s, e, p: setattr(p, 'prefix', '')),
    ('exec_failed', 1, lambda s, e, p: setattr(p, 'returncode', 125)),
    ('wrong_user', 1, lambda s, e, p: setattr(p, 'prefix', launcher.format_linux_proof(
        dict(proof(e['nonce']), uids=[1002] * 4)))),
    ('invalid_gate', 6, lambda s, e, p: setattr(p, 'signal', 'integrity check failed: config_digest_mismatch1')),
    ('mixed_gate', 7, lambda s, e, p: setattr(p, 'signal', p.signal + '\nIntegrity check passed (10 us)')),
    ('no_live_fallback', 6, lambda s, e, p: setattr(p, 'live', False)),
    ('missing_dart_entry', 7, lambda s, e, p: s.entry.unlink()),
    ('unexpected_fallback_patch', 6, lambda s, e, p: e.update(next=7)),
    ('unexpected_selection', 7, lambda s, e, p: e.update(selection=s.recovered['selection'])),
    ('missing_result', 6, lambda s, e, p: e.update(result=1)),
    ('changed_marker', 7, lambda s, e, p: s.marker.write_bytes(b'other')),
    ('changed_grant', 12, lambda s, e, p: e['selection'].update(epoch='30')),
    ('services_restarted', 12, lambda s, e, p: setattr(s.fixture, 'proxy_thread', object())),
    ('missing_timing', 1, lambda s, e, p: setattr(p, 'signal', 'Integrity check passed (0 us)')),
):
    setattr(LinuxRepairTest, 'test_reject_' + name, rejection(index, change))


if __name__ == '__main__':
    unittest.main()
