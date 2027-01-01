#!/usr/bin/env python3
"""Run the Windows repair driver with a synthetic PE and simulated child processes."""

import base64
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import hardened_lifecycle
import p6_windows_repair as repair
import verify_export_surface as exports
import verify_p6_acceptance_gate as gate

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'testapps/license_flavor_patch_test/tool'))
import desktop_p4_e2e as desktop  # noqa: E402


def engine_pe(machine=0x8664, provider=True):
    """One read-only .rdata section with named exports for the stock inventory parser."""
    symbols = set(exports.PLATFORM_BUDGETS['windows'].required_shorebird_substrings)
    if provider:
        symbols.update(exports.V3_PROVIDER_REQUIRED_EXPORTS)
    symbols.update(f'shorebird_public_{i}' for i in range(16))
    data = bytearray(0x1200)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x40)
    struct.pack_into('<4sHHIIIHH', data, 0x40, b'PE\0\0', machine, 1, 0, 0, 0, 240, 0x2000)
    struct.pack_into('<H', data, 0x58, 0x20b)
    struct.pack_into('<III', data, 0x58 + 108, 16, 0x1000, 40)
    struct.pack_into('<8sIIII', data, 0x58 + 240, b'.rdata', 4096, 0x1000, 4096, 0x200)
    struct.pack_into('<IIII', data, 0x200 + 20, len(symbols), len(symbols), 0, 0x1040)
    start = 0x300
    for index, symbol in enumerate(sorted(symbols)):
        struct.pack_into('<I', data, 0x240 + 4 * index, start + 0xe00)
        data[start:start + len(symbol)] = symbol.encode()
        start += len(symbol) + 1
    return bytes(data)


class WindowsRepairFixture(unittest.TestCase):
    arch = 'x64'

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        work = Path(temp.name).resolve()
        system = work / 'Windows' / 'System32'
        system.mkdir(parents=True)
        self.enterContext(patch.object(desktop, '_windows_system_directory', return_value=system))
        self.dirs = SimpleNamespace(copy_bundle=Mock(side_effect=shutil.copytree),
                                    create_writable=Mock(side_effect=lambda path: path.mkdir()))
        self.enterContext(patch.dict(sys.modules, {'windows_fixture_dirs': self.dirs}))
        args = desktop.build_parser().parse_args([
            'run', '--platform', 'windows', '--arch', self.arch, '--work', str(work), '--windows-p6-repair',
            '--standard-user-launcher', str(work / 'launcher.exe'),
        ])
        run = self.fixture = desktop.DesktopP4Lifecycle(args)
        run.project = run.flutter_root = work
        run.distribution = work / 'released'
        run.data_dir = work / 'app-data'
        run.data_dir.mkdir()
        run.data_marker = '9' * 32
        self.marker = run.data_dir / 'data_marker.txt'
        self.marker.write_bytes((run.data_marker + '\n').encode())
        run.cli_env = {'SHOREBIRD_TOKEN': 'private-token'}
        run.verifier_env = {}
        run.win_cert_thumbprint = 'A' * 40
        run.win_cert_sha256 = 'f' * 64
        run.authority = SimpleNamespace(generation='2')
        run.patches = {'pro': {'patch_number': 7}}
        run.toolchain_security = dict(security_profile='hardened', toolchain_id='sha256:' + '1' * 64,
                                      release_root='private-root', min_delegations_version=3)
        modules = [dict(platform='windows', arch=run.wire_arch, measurement='sha256:' + 'b' * 64)]
        raw = json.dumps(dict(modules=modules, contract_version=2, development_exceptions=False)).encode()
        encoded = base64.urlsafe_b64encode(raw).decode().rstrip('=')
        run.target = dict(platform='windows', arch=run.wire_arch, runtime_profile='native-aot',
                          manifest_sha256=desktop.sha256_bytes(raw))
        self.report = dict(verified=True, content_verified=True, stage='final-host', distribution_verified=True,
                           distribution=dict(status='verified', evidence='windows-engine-authenticode',
                                             signer_sha256=run.win_cert_sha256, private='private-detail'),
                           manifests=[dict(path=repair.CONFIG, manifest_sha256=run.target['manifest_sha256'])],
                           modules=modules)
        config = run.distribution / repair.CONFIG
        config.parent.mkdir(parents=True)
        config.write_bytes((
            'base_url: https://127.0.0.1:1234\nsecurity_profile: hardened\n'
            f'toolchain_id: {run.toolchain_security["toolchain_id"]}\n'
            f'shorebird_build_manifest: v2.{encoded}.sig.trust\n').encode())
        self.engine = run.distribution / repair.ENGINE
        self.original_engine = engine_pe(machine=0xaa64 if self.arch == 'arm64' else 0x8664)
        self.engine.write_bytes(self.original_engine)
        run.runner = run.distribution / 'app.exe'
        run.runner.write_bytes(b'unchanged runner')
        run.bundle_hashes = desktop.tree_hashes(run.distribution)
        run.app_id = '4fbe04b1-773d-42e5-97f0-99b328bc5eb0'
        (work / 'owned').mkdir()
        with patch.object(desktop, '_windows_local_app_data', return_value=work / 'owned'):
            run._claim_windows_cache()
        run.current_grant = (dict(generation='2', descriptor=dict(epoch='33', target=dict(patch_number='7'))), 'd' * 64)
        self.recovered = dict(nonce='0' * 32, content='pro', running=7, next=7, result=None,
                              selection=dict(version=3, generation='2', epoch='33', grant_sha256='d' * 64,
                                             patch_number='7', next_reason='ready'), data_marker=run.data_marker)
        self.starts = self.verifications = 0
        self.signer = run.win_cert_sha256
        self.inject = lambda event, process: None
        self.enterContext(patch.object(desktop, 'find_windows_signtool', return_value=work / 'signtool.exe'))
        self.enterContext(patch.object(run, 'run_cmd', side_effect=self.command))
        self.enterContext(patch.object(subprocess, 'run', side_effect=self.launch))
        self.enterContext(redirect_stdout(io.StringIO()))

    def command(self, name, argv, **kwargs):
        run = self.fixture
        if name == 'verify-final-host':
            self.verifications += 1
            self.assertTrue(kwargs['capture'])
            self.assertNotIn('SHOREBIRD_TOKEN', kwargs['env'])
            self.assertEqual(kwargs['env']['SHOREBIRD_RELEASE_ROOT'], 'private-root')
            self.assertEqual(kwargs['env']['SHOREBIRD_SECURITY_DEVELOPMENT_EXCEPTIONS'], 'false')
            self.assertIn('--record-manifest=' + run.target['manifest_sha256'], argv)
            self.assertIn('--platform=windows', argv)
            self.assertIn(f'--target-arch={run.wire_arch}', argv)
            self.assertIn('--stage=final-host', argv)
            self.assertEqual(desktop.tree_hashes(run.distribution), run.bundle_hashes)
            return 'verifying\n' + json.dumps(self.report)
        if name == 'signtool-flutter_windows.dll':
            self.assertEqual(argv[-2:], [run.win_cert_thumbprint, str(self.engine)])
            self.assertEqual(self.engine.read_bytes(), hardened_lifecycle.flip_measured_byte(self.original_engine))
            self.engine.write_bytes(self.engine.read_bytes() + b'signature')
            return ''
        self.assertEqual(name, 'verify-replaced-engine')
        self.assertEqual(kwargs['env']['SB_ENGINE_DLL'], str(self.engine))
        return self.signer

    def launch(self, argv, **kwargs):
        run = self.fixture
        self.starts += 1
        refused = self.starts in (6, 7)
        self.assertEqual(argv, [str(run.args.standard_user_launcher), '--timeout-ms', '15000' if refused else '120000',
                                '--', str(run.runner)])
        self.assertGreaterEqual(kwargs['timeout'], int(argv[2]) / 1000 + 10)
        self.assertEqual(kwargs['cwd'], str(run.distribution))
        self.assertEqual(kwargs['env']['SHOREBIRD_P4_ACTION'], 'probe')
        self.assertEqual(kwargs['env']['SHOREBIRD_P4_DATA_DIR'], str(run.data_dir))
        self.assertEqual(run.runner.read_bytes(), b'unchanged runner')
        self.assertEqual(self.engine.read_bytes() != self.original_engine, self.starts == 7)
        event = json.loads(json.dumps(self.recovered))
        event['nonce'] = kwargs['env']['SHOREBIRD_P4_NONCE']
        self.entry = Path(kwargs['env']['SHOREBIRD_P4_DART_ENTRY'])
        self.assertEqual(self.entry, run.data_dir / ('dart-entry-' + event['nonce']))
        self.assertFalse(self.entry.exists())
        if not refused:
            self.entry.write_bytes(event['nonce'].encode())
        text = {
            6: 'integrity check failed: config_digest_mismatch (10 us)',
            7: 'Shorebird installed policy refused (module_mismatch)',
        }.get(self.starts, 'Integrity check passed (20 us)\nIntegrity check passed (12 us)')
        proc = subprocess.CompletedProcess(argv, int(refused), b'',
                                           desktop.STANDARD_USER_PROOF + b'\r\nprivate-path ' + text.encode() + b'\n')
        self.inject(event, proc)
        if not refused:
            proc.stdout += b'P4_LIVE ' + json.dumps(event).encode()
        return proc

    def exercise(self):
        return repair.exercise(self.fixture, self.recovered, '1', desktop.tree_hashes)


class Arm64RepairTest(WindowsRepairFixture):
    arch = 'arm64'

    def test_arm64_restores_recreate_only_the_released_tree(self):
        run = self.fixture
        receipt = self.exercise()
        self.assertTrue(receipt['accepted'])
        self.assertEqual(receipt['abi'], 'windows-arm64')
        self.dirs.create_writable.assert_called_once_with(run.app_cache)
        self.assertEqual(self.dirs.copy_bundle.call_args_list,
                         [call(run.work / 'p6-pristine', run.work / 'released')] * 2)
        self.assertEqual(desktop.tree_hashes(run.distribution), run.bundle_hashes)

    def test_arm64_failed_mutation_also_restores_using_the_owned_copy(self):
        self.signer = 'a' * 64
        with self.assertRaises(desktop.FixtureError):
            self.exercise()
        run = self.fixture
        self.assertEqual(self.starts, 6)
        self.assertEqual(self.dirs.copy_bundle.call_args_list,
                         [call(run.work / 'p6-pristine', run.work / 'released')] * 2)
        self.assertEqual(desktop.tree_hashes(run.distribution), run.bundle_hashes)


class WindowsRepairTest(WindowsRepairFixture):
    def test_offline_receipt_replays_after_cleanup(self):
        receipt = self.exercise()
        self.dirs.copy_bundle.assert_not_called()
        self.dirs.create_writable.assert_not_called()
        self.assertNotIn('cleanup', receipt)
        self.assertEqual(self.verifications, 2)
        self.assertEqual(self.starts, 12)
        self.assertEqual(len(set(row['nonce'] for row in receipt['launches'])), 12)
        for row in receipt['launches']:
            self.assertIs(row['services_stopped'], True)
            self.assertNotIn('service_attempts', row)
            self.assertNotIn('service_operations', row)
            self.assertIs(row['dart_started'], row['outcome'] == 'passed')
        self.assertEqual(receipt['startup_cost']['samples_us'], [20] * 10)
        self.assertEqual(receipt['expected_data_sentinel_sha256'], desktop.file_hash(self.marker))
        self.assertEqual(desktop.tree_hashes(self.fixture.distribution), self.fixture.bundle_hashes)
        for private in ('private-root', 'private-detail', 'private-path', self.fixture.data_marker, str(self.fixture.work)):
            self.assertNotIn(private, json.dumps(receipt))
        target = 'windows-x64:hardened'
        report = gate.evaluate_acceptance(lifecycles=[(target, dict(receipt, cleanup='complete'), False, False)],
                                          require_in_place_repair=True)
        self.assertTrue(report['valid'], report['errors'])
        self.assertTrue(report['targets'][target]['in_place_repair_data_preserved'])
        self.assertEqual(report['production_ready_targets'], [])

    def test_bad_release_or_post_rotation_grant_prevents_launch(self):
        for record, fields in [
            (self.fixture.target, {'manifest_sha256': 'c' * 64}), (self.fixture.target, {'arch': 'aarch64'}),
            (self.fixture.toolchain_security, {'toolchain_id': 'sha256:' + 'e' * 64}),
            (self.report['distribution'], {'signer_sha256': '0' * 64}),
            (self.report['distribution'], {'evidence': 'other'}),
            (self.recovered['selection'], {'epoch': '32'}), (self.recovered['selection'], {'grant_sha256': 'e' * 64}),
        ]:
            with self.subTest(fields=fields), patch.dict(record, fields), self.assertRaises(repair.RepairError):
                self.exercise()
        self.assertEqual(self.starts, 0)

    def test_reject_wrong_machine_and_missing_provider_exports(self):
        for binary in (engine_pe(machine=0xaa64), engine_pe(provider=False)):
            self.engine.write_bytes(binary)
            self.fixture.bundle_hashes = desktop.tree_hashes(self.fixture.distribution)
            with self.assertRaises(repair.RepairError):
                self.exercise()

    def assert_rejected(self):
        with self.assertRaises((repair.RepairError, desktop.FixtureError)):
            self.exercise()
        self.assertEqual(desktop.tree_hashes(self.fixture.distribution), self.fixture.bundle_hashes)

    def test_refuse_other_signer_and_restore_after_mutation(self):
        self.signer = 'a' * 64
        self.assert_rejected()
        self.assertEqual(self.starts, 6)

    def test_reject_dart_fallback_after_refusal(self):
        def fallback(event, proc):
            if self.starts == 7:
                proc.stdout = b'P4_LIVE {"content":"base"}'
        self.inject = fallback
        self.assert_rejected()
        self.assertEqual(self.starts, 7)

    def test_reject_dart_entry_even_without_live_observation(self):
        def entered(event, proc):
            if self.starts == 6:
                self.entry.write_bytes(event['nonce'].encode())
        self.inject = entered
        self.assert_rejected()
        self.assertEqual(self.starts, 6)

    def test_require_entry_marker_even_with_live_observation(self):
        def missing(event, proc):
            self.entry.unlink()
        self.inject = missing
        self.assert_rejected()
        self.assertEqual(self.starts, 1)

    def test_reject_stale_entry_nonce(self):
        def stale(event, proc):
            self.entry.write_bytes(b'0' * 32)
        self.inject = stale
        self.assert_rejected()
        self.assertEqual(self.starts, 1)

    def test_reject_restarted_fixture_services(self):
        def restart(event, proc):
            if self.starts == 12:
                self.fixture.proxy_thread = object()
        self.inject = restart
        self.assert_rejected()
        self.assertEqual(self.starts, 12)

    def test_reject_truncated_refusal_code(self):
        def malformed(event, proc):
            if self.starts == 7:
                proc.stderr = desktop.STANDARD_USER_PROOF + b'\nintegrity check failed: module_mismatch123 (10 us)'
        self.inject = malformed
        self.assert_rejected()
        self.assertEqual(self.starts, 7)

    def test_reject_mixed_gate_and_restore_config(self):
        def mixed(event, proc):
            if self.starts == 6:
                proc.stdout = b'Integrity check passed (12 us)'
        self.inject = mixed
        self.assert_rejected()
        self.assertEqual(self.starts, 6)

    def test_reject_wrong_gate_code(self):
        def wrong(event, proc):
            if self.starts == 7:
                proc.stderr = proc.stderr.replace(b'module_mismatch', b'signer_mismatch')
        self.inject = wrong
        self.assert_rejected()
        self.assertEqual(self.starts, 7)

    def test_marker_checked_even_on_refusal(self):
        def replace_marker(event, proc):
            if self.starts == 6:
                self.marker.write_bytes(b'new marker')
        self.inject = replace_marker
        self.assert_rejected()
        self.assertEqual(self.starts, 6)

    def test_reject_stale_reinstalled_grant(self):
        def stale(event, proc):
            if self.starts == 12:
                event['selection']['epoch'] = '32'
        self.inject = stale
        self.assert_rejected()
        self.assertEqual(self.starts, 12)

    def test_reject_reinstalled_tree_drift(self):
        def unexpected_file(event, proc):
            if self.starts == 9:
                (self.fixture.distribution / 'unexpected').write_bytes(b'new')
        self.inject = unexpected_file
        self.assert_rejected()
        self.assertEqual(self.starts, 9)


if __name__ == '__main__':
    unittest.main()
