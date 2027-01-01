#!/usr/bin/env python3
"""Pure unit and protocol tests for desktop_p4_e2e.py (no engine build or GUI required)."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.request

TOOL = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('desktop_p4_e2e', TOOL / 'desktop_p4_e2e.py')
e2e = importlib.util.module_from_spec(SPEC)
sys.modules['desktop_p4_e2e'] = e2e
SPEC.loader.exec_module(e2e)


class DesktopP4PureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='desktop-p4-test-')
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.system_dir = self.work.resolve() / 'Windows' / 'System32'
        self.system_dir.mkdir(parents=True)
        self.enterContext(mock.patch.object(e2e, '_windows_system_directory', return_value=self.system_dir))

    def test_plan_phase_is_read_only_and_covers_both_desktop_platforms(self):
        for plat, arch, expected_wire, expected_trust in (
            ('linux', 'x64', 'x86_64', 'linux-protected-deployment'),
            ('linux', 'arm64', 'aarch64', 'linux-protected-deployment'),
            ('windows', 'x64', 'x86_64', 'windows-authenticode-engine'),
            ('windows', 'arm64', 'aarch64', 'windows-authenticode-engine'),
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = e2e.main(['plan', '--platform', plat, '--arch', arch])
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            self.assertEqual(doc['schema'], 'desktop-p4-e2e-v3')
            self.assertTrue(doc['read_only'])
            self.assertEqual(doc['protocol'], 3)
            self.assertEqual(doc['platform'], plat)
            self.assertEqual(doc['target_arch'], arch)
            self.assertEqual(doc['runtime_arch'], expected_wire)
            self.assertEqual(doc['deployment_trust'], expected_trust)
            self.assertEqual(doc['required_stages'], list(e2e.REQUIRED_STAGES))

    def test_run_without_execute_refuses(self):
        with self.assertRaises(SystemExit):
            e2e.main(['run', '--platform', 'linux', '--arch', 'x64'])

    def test_windows_repair_flags_are_paired_and_windows_only(self):
        launcher = ['--standard-user-launcher', 'launcher.exe']
        repair = ['--windows-p6-repair']
        for platform, flags in [('linux', repair + launcher), ('windows', launcher), ('windows', repair)]:
            with self.subTest(platform=platform, flags=flags), self.assertRaises(SystemExit):
                e2e.main(['plan', '--platform', platform, *flags])
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(e2e.main(['plan', '--platform', 'windows', *repair, *launcher]), 0)
        self.assertEqual(json.loads(output.getvalue())['required_stages'], list(e2e.REQUIRED_STAGES))

    def test_linux_repair_plan_is_read_only_and_windows_options_are_incompatible(self):
        for platform, flags in [('windows', []), ('linux', ['--windows-p6-repair']),
                                ('linux', ['--standard-user-launcher', 'launcher.exe'])]:
            with self.subTest(platform=platform, flags=flags), self.assertRaises(SystemExit):
                e2e.main(['plan', '--platform', platform, '--linux-p6-repair', *flags])
        with mock.patch.object(e2e.p6_linux_repair, 'require_hosted') as hosted, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(e2e.main(['plan', '--platform', 'linux', '--linux-p6-repair']), 0)
        hosted.assert_not_called()
        plan = json.loads(output.getvalue())
        self.assertTrue(plan['read_only'])
        self.assertTrue(plan['linux_p6_repair'])
        self.assertEqual(plan['required_stages'], list(e2e.REQUIRED_STAGES))

    def test_linux_run_rejects_nonhosted_runner_before_writes_and_requires_cleanup_before_publication(self):
        root = self.work.resolve()
        for failure in ('not-hosted', 'execute', 'cleanup', None):
            results = root / f'linux-results-{failure}'
            sidecar = results / 'p6-lifecycle.json'
            argv = [
                'run', '--execute', '--platform', 'linux', '--linux-p6-repair', '--host-engine', 'host',
                '--work', str(root / 'w'), '--results', str(results), '--engine-src', str(root),
                '--tooling-dart', str(root / 'dart'), '--patch-tool', str(root / 'patch'),
                '--pub-cache', str(root / 'pub'), '--trust-dir', str(root / 'trust'),
                '--toolchain-security', str(root / 'security'),
            ]

            def execute(driver):
                driver.p6_receipt = {'accepted': True}
                if failure == 'execute':
                    raise e2e.FixtureError('Linux repair failed')
                driver.manifest.update(result='passed', runtime_acceptance=True)

            def cleanup(driver):
                self.assertFalse(sidecar.exists())
                if failure == 'cleanup':
                    raise e2e.FixtureError('Linux cleanup failed')

            refusal = e2e.p6_linux_repair.RepairError('hosted only') if failure == 'not-hosted' else None
            with self.subTest(failure=failure), mock.patch.object(e2e.DesktopP4Lifecycle, 'preflight', return_value={}), \
                    mock.patch.object(e2e.p6_linux_repair, 'require_hosted', side_effect=refusal), \
                    mock.patch.object(e2e.DesktopP4Lifecycle, 'execute', execute), \
                    mock.patch.object(e2e.DesktopP4Lifecycle, 'cleanup', cleanup), contextlib.redirect_stdout(io.StringIO()):
                if refusal:
                    with self.assertRaises(SystemExit):
                        e2e.main(argv)
                    self.assertFalse(results.exists())
                    continue
                self.assertEqual(e2e.main(argv), int(failure is not None))
                report = json.loads((results / 'results.json').read_bytes())
                self.assertIs(report['runtime_acceptance'], failure is None)
                self.assertEqual(sidecar.exists(), failure is None)
                if not failure:
                    self.assertEqual(json.loads(sidecar.read_bytes())['cleanup'], 'complete')

    def repair_driver(self, arch='x64'):
        args = e2e.build_parser().parse_args([
            'run', '--execute', '--platform', 'windows', '--arch', arch, '--work', str(self.work.resolve() / 'w'),
            '--windows-p6-repair', '--standard-user-launcher', str(self.work / 'launcher.exe'),
        ])
        driver = e2e.DesktopP4Lifecycle(args)
        driver.app_id = '2b796ee6-5d30-4c00-8ff7-6f5f7b7f2918'
        return driver

    def test_arm64_runtime_is_staged_only_on_opted_in_windows_copy_before_signing(self):
        for platform, arch, repair, fail in (
            ('windows', 'arm64', True, False), ('windows', 'arm64', True, True),
            ('windows', 'arm64', False, False), ('windows', 'x64', True, False),
            ('windows', 'x64', False, False), ('linux', 'arm64', False, False),
        ):
            with self.subTest(platform=platform, arch=arch, repair=repair, fail=fail):
                work = self.work / f'{platform}-{arch}-{repair}-{fail}'
                args = e2e.build_parser().parse_args([
                    'run', '--platform', platform, '--arch', arch, '--work', str(work),
                    *(['--windows-p6-repair', '--standard-user-launcher', 'launcher.exe'] if repair else []),
                ])
                driver = e2e.DesktopP4Lifecycle(args)
                driver.project, driver.cli_bin, driver.cli_env = work / 'app', work / 'cli', {}
                driver.app_route, driver.target_id = '/app', 'target'
                driver.api = mock.Mock()
                driver.api.send.return_value = {'releases': [{'id': 'release', 'selection_protocol': 3}]}
                driver.authority = mock.Mock(generation='2')
                driver.run_cmd = mock.Mock()
                driver._authority_sign = mock.Mock()
                driver._read_authority = mock.Mock()
                driver.stage = mock.Mock()
                built = e2e.bundle_dir(work, platform, arch)
                driver._install_linux_protected_bundle = mock.Mock(return_value=built)
                config = built / 'data/flutter_assets/shorebird.yaml'
                config.parent.mkdir(parents=True)
                config.write_bytes(b'shorebird_build_manifest: v2.e30.sig.trust\n')
                exe, engine, crt = f'{e2e.PROJECT_NAME}.exe', 'flutter_windows.dll', 'msvcp140.dll'
                (built / exe).write_bytes(b'runner')
                (built / engine).write_bytes(b'engine')
                before = e2e.tree_hashes(built)
                expected = platform == 'windows' and arch == 'arm64' and repair
                events = []
                report = {'staged': [crt], 'imports': [
                    {'name': crt, 'bundle': False, 'system32': False, 'staged': True},
                ]}

                def stage(runner):
                    events.append('runtime')
                    self.assertEqual(runner, work / 'released' / exe)
                    self.assertEqual(e2e.tree_hashes(runner.parent), before)
                    if fail:
                        raise RuntimeError('private build path')
                    (runner.parent / crt).write_bytes(b'Microsoft-signed CRT')
                    return report

                def sign(path):
                    events.append(path.name)
                    path.write_bytes(path.read_bytes() + b'-signed')

                def verify(_manifest_sha):
                    events.append('verify')
                    self.assertEqual(driver.bundle_hashes, e2e.tree_hashes(driver.distribution))
                    self.assertEqual(crt in driver.bundle_hashes, expected)
                    if expected:
                        self.assertEqual((driver.distribution / crt).read_bytes(), b'Microsoft-signed CRT')

                driver._sign_windows_binary = sign
                driver._verify_final_host = verify
                helper = mock.Mock(stage_arm64_runtime=stage)
                dirs = mock.Mock()
                dirs.copy_bundle.side_effect = shutil.copytree
                helpers = {'windows_arm64_runtime': helper, 'windows_fixture_dirs': dirs}
                with mock.patch.dict(sys.modules, helpers), mock.patch.object(e2e, 'verify_binary'):
                    if fail:
                        with self.assertRaisesRegex(e2e.FixtureError, '^Windows ARM64 runtime staging failed$'):
                            driver.release_and_finalize()
                        self.assertEqual(events, ['runtime'])
                        self.assertNotIn('windows_arm64_runtime', driver.manifest)
                        self.assertFalse(hasattr(driver, 'bundle_hashes'))
                        continue
                    driver.release_and_finalize()
                    driver._copy_launch_bundle(driver.distribution, work / 'tampered-copy')
                if expected:
                    self.assertEqual(dirs.copy_bundle.call_args_list, [
                        mock.call(built, work / 'released'),
                        mock.call(work / 'released', work / 'tampered-copy'),
                    ])
                else:
                    dirs.copy_bundle.assert_not_called()
                signatures = [engine, exe] if platform == 'windows' else []
                self.assertEqual(events, (['runtime'] if expected else []) + signatures + ['verify'])
                self.assertEqual(driver.manifest.get('windows_arm64_runtime'), report if expected else None)
                self.assertEqual(e2e.tree_hashes(built), before)

    def test_windows_arm64_writable_leaves_are_exclusive_and_cache_is_owned(self):
        driver = self.repair_driver('arm64')
        driver.work.mkdir()
        dirs = mock.Mock()
        dirs.create_writable.side_effect = lambda path: path.mkdir()
        base = self.work.resolve()
        cache = base / 'shorebird_updater' / driver.app_id
        fixture = base / 'fixture'
        (fixture / 'lib').mkdir(parents=True)
        (fixture / 'pubspec.yaml').write_text('name: fixture\n')
        driver.tls = {'update-ca.pem': fixture / 'pubspec.yaml'}
        driver.origin, driver.flutter_root, driver.cli_env = 'https://127.0.0.1', base, {}
        driver.run_cmd = mock.Mock()
        driver._write_app_yaml = mock.Mock()
        with mock.patch.dict(sys.modules, {'windows_fixture_dirs': dirs}), \
                mock.patch.object(e2e, '_windows_local_app_data', return_value=base), \
                mock.patch.object(e2e, 'FIXTURE', fixture):
            driver._claim_windows_cache()
            driver.prepare_app()
            self.assertEqual(dirs.create_writable.call_args_list, [
                mock.call(cache), mock.call(driver.work / 'app-data'),
            ])
            dirs.copy_bundle.assert_not_called()
            other = self.repair_driver('arm64')
            with self.assertRaises(e2e.FixtureError):
                other._claim_windows_cache()
            other.cleanup()
            self.assertTrue(cache.is_dir())
            with self.assertRaises(e2e.FixtureError):
                driver._copy_launch_bundle(fixture, driver.work / 'p6-pristine')
        driver.cleanup()
        self.assertFalse(cache.exists())
        self.assertTrue(cache.parent.is_dir())

    def test_windows_cache_exclusive_ownership_and_replacement(self):
        driver = self.repair_driver()
        with mock.patch.object(e2e, '_windows_local_app_data', return_value=self.work.resolve()):
            driver._claim_windows_cache()
            other = self.repair_driver()
            with self.assertRaises(e2e.FixtureError):
                other._claim_windows_cache()
            other.cleanup()
        self.assertTrue(driver.app_cache.is_dir())
        driver.app_cache.rename(self.work / 'original')
        driver.app_cache.mkdir()
        with self.assertRaises(e2e.FixtureError):
            driver.cleanup()
        self.assertTrue(driver.app_cache.is_dir())

    def test_windows_installation_is_scoped_to_fresh_cache_and_enrolled_public_point(self):
        driver = self.repair_driver()
        base = self.work.resolve()
        cache = base / 'shorebird_updater' / driver.app_id
        namespace = f'{cache}/installation-v3/{driver.app_id}'
        installation = base / 'shorebird-installation-v3' / hashlib.sha256(namespace.encode()).hexdigest()
        installation.mkdir(parents=True)
        with mock.patch.object(e2e, '_windows_local_app_data', return_value=base):
            with self.assertRaises(e2e.FixtureError):
                driver._claim_windows_cache()
            self.assertFalse(cache.exists())
            installation.rmdir()
            driver._claim_windows_cache()
        driver.launch_nonces.add('a' * 32)
        driver.binding_context = {'public_key': 'fixture-point'}
        installation.mkdir()
        marker = installation / 'identity.dpapi'
        marker.write_bytes(b'fixture identity')
        unexpected = installation / 'other'
        unexpected.touch()
        with mock.patch.object(subprocess, 'run') as remove:
            with self.assertRaises(e2e.FixtureError):
                driver._cleanup_windows_installation()
            remove.assert_not_called()
            unexpected.unlink()
            remove.side_effect = subprocess.CalledProcessError(1, [])
            with self.assertRaises(subprocess.CalledProcessError):
                driver._cleanup_windows_installation()
            self.assertTrue(marker.exists())
            remove.side_effect = None
            driver.cleanup()
        self.assertTrue(remove.call_args.kwargs['check'])
        env = remove.call_args.kwargs['env']
        self.assertEqual(env['SB_POINT'], 'fixture-point')
        self.assertEqual(env['SB_SCOPE'], installation.name)
        self.assertEqual(env['SB_IDENTITY'], str(marker))
        self.assertFalse(installation.exists())
        self.assertFalse(cache.exists())

    def test_windows_repair_requires_restricted_proof_and_expected_exit(self):
        driver = self.repair_driver()
        with mock.patch.object(e2e, '_windows_local_app_data', return_value=self.work.resolve()):
            driver._claim_windows_cache()
        driver.data_dir = self.work
        driver.runner = self.work / 'app.exe'
        refusal = b'integrity check failed: config_digest_mismatch'
        proof = e2e.STANDARD_USER_PROOF + b'\r\n'
        for code, stderr in [(1, b''), (1, b'other\n' + proof), (1, proof.replace(b'admin=0', b'admin=1')),
                             (0, proof), (124, proof), (125, proof), (0xc0000005, proof)]:
            process = subprocess.CompletedProcess([], code, refusal, stderr)
            with self.subTest(code=code, stderr=stderr), mock.patch.object(e2e.subprocess, 'run', return_value=process):
                with self.assertRaises(e2e.FixtureError):
                    driver._launch_app('refused', 'probe', expect_tampered=True)
        timeout = subprocess.TimeoutExpired([], 30, output=refusal, stderr=proof)
        with mock.patch.object(e2e.subprocess, 'run', side_effect=timeout), self.assertRaises(subprocess.TimeoutExpired):
            driver._launch_app('refused', 'probe', expect_tampered=True)
        driver.cleanup()
        self.assertFalse(driver.app_cache.exists())

    def test_only_opted_in_windows_launches_receive_an_isolated_environment(self):
        driver = self.repair_driver()
        with mock.patch.object(e2e, '_windows_local_app_data', return_value=self.work.resolve()):
            driver._claim_windows_cache()
        driver.data_dir = self.work
        driver.runner = self.work / 'app.exe'
        inherited = {
            'PATH': 'job-tools', 'WINDIR': 'untrusted', 'SYSTEMROOT': 'untrusted',
            'USERPROFILE': 'fixture-user', 'LOCALAPPDATA': 'local', 'APPDATA': 'roaming', 'TEMP': 'temp',
            'UNRELATED_JOB_SECRET': 'unrelated-private-value', 'GITHUB_TOKEN': 'job-private-value',
            'HTTPS_PROXY': 'job-proxy', 'SHOREBIRD_TOKEN': 'private-token',
        }
        process = subprocess.CompletedProcess([], 1, b'integrity check failed: config_digest_mismatch',
                                              e2e.STANDARD_USER_PROOF + b'\r\n')
        with mock.patch.dict(e2e.os.environ, inherited, clear=True), mock.patch.object(
                subprocess, 'run', return_value=process) as invoke:
            driver._launch_app('refused', 'probe', expect_tampered=True)
            env = invoke.call_args.kwargs['env']
            self.assertEqual(set(env), {
                'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'PATH', 'SYSTEMROOT', 'WINDIR',
                'NO_PROXY', 'no_proxy', 'SHOREBIRD_P4_NONCE', 'SHOREBIRD_P4_ACTION', 'SHOREBIRD_P4_DATA_DIR',
                'SHOREBIRD_P4_DART_ENTRY',
            })
            self.assertEqual(env['PATH'], str(self.system_dir))
            self.assertEqual(env['SYSTEMROOT'], str(self.system_dir.parent))
            self.assertEqual(env['WINDIR'], str(self.system_dir.parent))
            self.assertEqual(env['USERPROFILE'], 'fixture-user')
            self.assertEqual(dict(e2e.os.environ), inherited)
            with mock.patch.object(driver.args, 'windows_p6_repair', False):
                driver._launch_app('unflagged', 'probe', expect_tampered=True)
            original = invoke.call_args.kwargs['env']
            self.assertEqual(original['PATH'], inherited['PATH'])
            self.assertEqual(original['UNRELATED_JOB_SECRET'], inherited['UNRELATED_JOB_SECRET'])
            self.assertNotIn('SHOREBIRD_TOKEN', original)
        driver.cleanup()

    def test_windows_repair_rejects_invalid_system_path(self):
        for path in (self.work, Path('System32'), self.work / 'injected;path' / 'System32'):
            with self.subTest(path=path), mock.patch.object(e2e, '_windows_system_directory', return_value=path):
                with self.assertRaises(e2e.FixtureError):
                    e2e._windows_app_env()

    def test_windows_certificate_failure_still_cleans_owned_work_and_cache(self):
        driver = self.repair_driver()
        driver.work.mkdir()
        driver.work_owned = True
        driver.win_cert_subject = 'CN=Owned'
        driver.win_cert_thumbprint = 'A' * 40
        with mock.patch.object(e2e, '_windows_local_app_data', return_value=self.work.resolve()):
            driver._claim_windows_cache()
        with mock.patch.object(subprocess, 'run', side_effect=subprocess.CalledProcessError(1, [])) as remove:
            with self.assertRaises(subprocess.CalledProcessError):
                driver.cleanup()
        self.assertTrue(remove.call_args.kwargs['check'])
        self.assertIn('-DeleteKey', remove.call_args.args[0][-1])
        self.assertFalse(driver.work.exists())
        self.assertFalse(driver.app_cache.exists())

    def test_windows_launcher_failure_receipt_and_stdout_only_include_safe_diagnostics(self):
        proof = e2e.STANDARD_USER_PROOF + b'\r\n'
        private = b'child-private-output'
        fallback = 'STANDARD_USER_ERROR unexpected launcher failure'
        for index, (code, last, expected) in enumerate((
            (125, b'STANDARD_USER_ERROR CreateRestrictedToken (win32=5)', 'CreateRestrictedToken (win32=5)'),
            (125, b'STANDARD_USER_ERROR candidate privileged group not deny-only (win32=0)',
             'candidate privileged group not deny-only (win32=0)'),
            (125, b'STANDARD_USER_ERROR child lookup change notify privilege (win32=1313)',
             'child lookup change notify privilege (win32=1313)'),
            (125, b'STANDARD_USER_ERROR child unexpected token privilege (win32=0)',
             'child unexpected token privilege (win32=0)'),
            (125, b'STANDARD_USER_ERROR unexpected token privilege (win32=0)', fallback),
            (125, b'STANDARD_USER_ERROR candidate privileged group enabled (win32=0)', fallback),
            (125, b'STANDARD_USER_ERROR SaferComputeTokenFromLevel (win32=5)', fallback),
            (125, b'STANDARD_USER_ERROR SaferCreateLevel (win32=5)', fallback),
            (125, b'STANDARD_USER_ERROR candidate elevated token (win32=0)', 'candidate elevated token (win32=0)'),
            (125, b'STANDARD_USER_ERROR candidate GetTokenInformation elevation (win32=87)',
             'candidate GetTokenInformation elevation (win32=87)'),
            (125, b'STANDARD_USER_ERROR child GetTokenInformation elevation (win32=5)',
             'child GetTokenInformation elevation (win32=5)'),
            (125, b'STANDARD_USER_ERROR candidate invalid elevation size (win32=0)',
             'candidate invalid elevation size (win32=0)'),
            (125, b'STANDARD_USER_ERROR child invalid elevation size (win32=0)', 'child invalid elevation size (win32=0)'),
            (125, b'STANDARD_USER_ERROR GetTokenInformation elevation (win32=87)', fallback),
            (125, b'STANDARD_USER_ERROR child invalid elevation size private-output (win32=0)', fallback),
            (125, b'STANDARD_USER_ERROR child GetTokenInformation size (win32=87)',
             'child GetTokenInformation size (win32=87)'),
            (125, b'STANDARD_USER_ERROR open suspended child token (win32=0)', 'open suspended child token (win32=0)'),
            (125, b'STANDARD_USER_ERROR child-private-output (win32=5)', fallback),
            (125, b'STANDARD_USER_ERROR CreateRestrictedToken (win32=5) child-private-output', fallback),
            (125, b'STANDARD_USER_ERROR ResumeThread (win32=9999999999)', fallback),
            (125, b'STANDARD_USER_ERROR CreateProcessAsUserW (win32=5)\nchild-private-output', fallback),
            (124, b'STANDARD_USER_TIMEOUT', 'STANDARD_USER_TIMEOUT'),
            (None, private, 'STANDARD_USER_TIMEOUT'),
        )):
            driver = self.repair_driver()
            driver.data_dir = self.work
            driver.runner = self.work / 'app.exe'
            with mock.patch.object(e2e, '_windows_local_app_data', return_value=self.work.resolve()):
                driver._claim_windows_cache()
            results = self.work / f'launcher-{index}'
            argv = [
                'run', '--execute', '--platform', 'windows', '--windows-p6-repair',
                '--standard-user-launcher', str(driver.args.standard_user_launcher), '--host-engine', 'host',
                '--work', str(driver.work), '--results', str(results), '--engine-src', str(self.work),
                '--tooling-dart', str(self.work / 'dart'), '--patch-tool', str(self.work / 'patch'),
                '--pub-cache', str(self.work / 'pub'), '--trust-dir', str(self.work / 'trust'),
                '--toolchain-security', str(self.work / 'security'),
            ]
            stderr = proof + private + b'\n' + last + b'\r\n'
            proc = subprocess.CompletedProcess([], code, private, stderr)
            timeout = subprocess.TimeoutExpired([], 30, output=private, stderr=stderr) if code is None else None
            driver.last_app_tail = ['stale-private-output']
            with self.subTest(last=last), mock.patch.object(e2e, 'DesktopP4Lifecycle', return_value=driver), \
                    mock.patch.object(driver, 'preflight', return_value={}), \
                    mock.patch.object(driver, 'execute', side_effect=lambda: driver._launch_app('test', 'probe')), \
                    mock.patch.object(subprocess, 'run', return_value=proc, side_effect=timeout), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(e2e.main(argv), 1)
                receipt = (results / 'results.json').read_text()
                for text in (receipt, output.getvalue()):
                    self.assertIn(expected, text)
                    self.assertNotIn('private-output', text)
                    self.assertNotIn(str(self.work), text)
                if code == 125:
                    self.assertIn(expected, json.loads(receipt)['failure']['reason'])
                    self.assertEqual(json.loads(receipt)['app_tail'], [e2e.STANDARD_USER_PROOF.decode()])
                self.assertFalse((results / 'p6-lifecycle.json').exists())

    def test_windows_repair_sidecar_only_published_after_verified_cleanup(self):
        for failure in ('execute', 'cleanup', None):
            results = self.work / f'results-{failure}'
            argv = [
                'run', '--execute', '--platform', 'windows', '--windows-p6-repair',
                '--standard-user-launcher', str(self.work / 'launcher.exe'), '--host-engine', 'host',
                '--work', str(self.work / 'w'), '--results', str(results),
                '--engine-src', str(self.work), '--tooling-dart', str(self.work / 'dart'),
                '--patch-tool', str(self.work / 'patch'), '--pub-cache', str(self.work / 'pub'),
                '--trust-dir', str(self.work / 'trust'), '--toolchain-security', str(self.work / 'security'),
            ]

            def execute(driver):
                driver.p6_receipt = {'accepted': True}
                if failure == 'execute':
                    raise e2e.FixtureError('Failed repair')
                driver.manifest.update(result='passed', runtime_acceptance=True)

            def cleanup(driver):
                self.assertFalse((results / 'p6-lifecycle.json').exists())
                if failure == 'cleanup':
                    raise e2e.FixtureError('Failed cleanup')

            with self.subTest(failure=failure), mock.patch.object(e2e.DesktopP4Lifecycle, 'preflight', return_value={}), \
                    mock.patch.object(e2e.DesktopP4Lifecycle, 'execute', execute), \
                    mock.patch.object(e2e.DesktopP4Lifecycle, 'cleanup', cleanup), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(e2e.main(argv), int(failure is not None))
            self.assertEqual(json.loads((results / 'results.json').read_bytes())['result'], 'failed' if failure else 'passed')
            sidecar = results / 'p6-lifecycle.json'
            self.assertEqual(sidecar.exists(), failure is None)
            if not failure:
                self.assertEqual(json.loads(sidecar.read_bytes())['cleanup'], 'complete')

    def test_tls_corpus_loads_and_verifies_pinned_hashes(self):
        tls = e2e.load_verified_tls_corpus(self.work / 'tls')
        self.assertEqual(
            set(tls),
            {'update-ca.pem', 'update-ca.der', 'ip-leaf.pem', 'ip-leaf-key.pem', 'provider-ca.pem'},
        )
        for p in tls.values():
            self.assertTrue(p.is_file() and p.stat().st_size > 100)
        # Verify CRLF line-ending resilience (Windows git core.autocrlf) without weakening SHA-256 verification.
        crlf_tls = self.work / 'crlf-corpus'
        shutil.copytree(e2e.TLS, crlf_tls)
        for rel in ('manifest.json', 'certificates/update-ca.pem', 'certificates/ip-leaf.pem',
                    'certificates/ip-leaf-key.pem', 'certificates/provider-ca.pem'):
            fp = crlf_tls / rel
            fp.write_bytes(fp.read_bytes().replace(b'\n', b'\r\n'))
        orig_tls = e2e.TLS
        try:
            e2e.TLS = crlf_tls
            out = e2e.load_verified_tls_corpus(self.work / 'tls-from-crlf')
            self.assertEqual(out['update-ca.pem'].read_bytes(), tls['update-ca.pem'].read_bytes())
            self.assertEqual(out['update-ca.der'].read_bytes(), tls['update-ca.der'].read_bytes())
        finally:
            e2e.TLS = orig_tls

    def test_signed_desktop_catalog_and_staged_artifact_origin(self):
        # Generate a real disposable 2-of-2 trust store via provision_release_keys.py.
        trust_dir = self.work / 'trust'
        res = subprocess.run([
            sys.executable, str(e2e.ROOT / 'scripts/provision_release_keys.py'),
            'init', '--private-dir', str(trust_dir), '--production',
            '--root-keys', '2', '--threshold', '2', '--skip-github',
        ], capture_output=True, text=True, check=True)
        self.assertEqual(res.returncode, 0)
        store = e2e.provision.Store.open(trust_dir, create=False, mode='production')
        cat_meta = store.key('artifact-catalog')
        cat_seed = e2e.catalog.load_private_seed(store.dir / cat_meta['file'])
        cat_pub = e2e.catalog.ed25519_public_key(cat_seed)

        # Build sample ZIP artifacts for linux-arm64.
        zips = self.work / 'zips'
        sample_file = self.work / 'sample.bin'
        sample_file.write_bytes(b'shorebird-desktop-p4-sample')
        sdk_zip = zips / 'dart-sdk-linux-arm64.zip'
        patch_zip = zips / 'patch-linux-arm64.zip'
        gtk_zip = zips / 'linux-arm64-flutter-gtk.zip'
        e2e.zip_files({'dart-sdk/version': sample_file}, sdk_zip)
        e2e.zip_files({'patch': sample_file}, patch_zip)
        e2e.zip_files({'libflutter_linux_gtk.so': sample_file}, gtk_zip)

        engine_rev = 'a' * 40
        dart_rev = 'b' * 40
        toolchain_id = 'sha256:' + 'c' * 64
        tc_sec = {
            'schema': 'open-shorebird.toolchain-security',
            'contract_version': 2,
            'security_profile': 'hardened',
            'toolchain_id': toolchain_id,
            'development_exceptions': False,
            'release_root': e2e.b64(store.pin_bytes()),
            'min_delegations_version': 1,
        }
        mirror = self.work / 'mirror'
        companion_routes = e2e.desktop_official_companion_routes('linux', 'arm64')
        self.assertEqual(
            companion_routes,
            (f'{e2e.ENGINE_PREFIX}linux-arm64-debug/linux-arm64-flutter-gtk.zip',),
        )
        self.assertEqual(
            e2e.desktop_official_companion_routes('windows', 'x64'),
            (
                f'{e2e.ENGINE_PREFIX}windows-x64-debug/windows-x64-flutter.zip',
                f'{e2e.ENGINE_PREFIX}windows-x64/flutter-cpp-client-wrapper.zip',
            ),
        )
        official_companions = [{
            'path': companion_routes[0],
            'host': 'any',
            'platform': e2e.catalog.route_platform(companion_routes[0]),
            'sha256': 'd' * 64,
            'size': 12345,
            'members': None,
            'required': True,
            'origin': 'flutter-official',
            'class': 'official-unchanged',
            'revision': engine_rev,
        }]
        doc, doc_bytes, sig_doc, pins_text = e2e.build_signed_desktop_catalog(
            mirror_root=mirror,
            toolchain_security=tc_sec,
            engine_revision=engine_rev,
            upstream_engine_revision=engine_rev,
            dart_sdk_revision=dart_rev,
            target_os='linux',
            arch='arm64',
            catalog_seed=cat_seed,
            catalog_key_id=cat_meta['key_id'],
            route_files={
                e2e.sdk_route('linux-arm64'): (sdk_zip, 'linux-arm64', 'linux-arm64'),
                'tools/patch-linux-arm64.zip': (patch_zip, 'linux-arm64', 'linux-arm64'),
                f'{e2e.ENGINE_PREFIX}linux-arm64-release/linux-arm64-flutter-gtk.zip': (
                    gtk_zip, 'linux-arm64', 'linux-arm64',
                ),
            },
            official_companions=official_companions,
        )
        self.assertEqual(doc['contract_version'], 4)
        self.assertEqual(sig_doc['key_id'], cat_meta['key_id'])
        self.assertEqual(sig_doc['catalog_sha256'], e2e.sha256_bytes(doc_bytes))
        self.assertIn('contract_version 2', pins_text)
        self.assertIn(f'catalog_sha256 {sig_doc["catalog_sha256"]}', pins_text)
        for host_name in e2e.ALL_SDK_HOSTS:
            self.assertIn(f'asset dart-sdk-{host_name}.zip ', pins_text)

        # Verify signature + full P4 release-trust chain using scripts/artifact_catalog.py!
        trust_doc = e2e.build_artifact_trust_json(cat_meta['key_id'], cat_pub)
        verified_rt = e2e.release_trust.verify_bundle(store.bundle(), store.pin_bytes(), production=True)
        parsed_cat, trust_level = e2e.catalog.verify_catalog(
            doc_bytes,
            e2e.canonical_json(sig_doc),
            trust_doc,
            profile='hardened',
            engine_revision=engine_rev,
            release_trust=verified_rt,
            toolchain_id=toolchain_id,
            upstream_engine_revision=engine_rev,
            catalog_sha256=sig_doc['catalog_sha256'],
        )
        self.assertEqual(trust_level, 'production')
        self.assertEqual(parsed_cat['toolchain_id'], toolchain_id)

        # Serve over loopback StagedArtifactOrigin and verify path-traversal refusal + download + member TSV.
        tbase = e2e.toolchain_base(toolchain_id)
        # On-disk catalog signature and write_json outputs must be strict canonical JSON (no trailing newline).
        sig_file_bytes = (mirror / tbase / (e2e.CATALOG_V4 + '.sig')).read_bytes()
        self.assertEqual(sig_file_bytes, e2e.canonical_json(sig_doc))
        self.assertFalse(sig_file_bytes.endswith(b'\n'))
        wj_probe = self.work / 'canonical-probe.json'
        e2e.write_json(wj_probe, {'b': 1, 'a': 2})
        self.assertEqual(wj_probe.read_bytes(), b'{"a":2,"b":1}')
        member_sha = parsed_cat['artifacts'][0]['members']['sha256']
        with e2e.staged_artifact_origin(mirror) as (origin, srv):
            with urllib.request.urlopen(f'{origin}/{tbase}/{e2e.CATALOG_V4}', timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertEqual(r.read(), doc_bytes)
            with urllib.request.urlopen(f'{origin}/{tbase}/members/{member_sha}.tsv', timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertTrue(len(r.read()) > 0)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f'{origin}/../trust/p4-root.json', timeout=5)
            self.assertEqual(ctx.exception.code, 404)
            self.assertEqual(srv.downloads, 2)

    def test_loopback_tls_recorder_forwards_injects_faults_and_rejects_wrong_ca(self):
        tls = e2e.load_verified_tls_corpus(self.work / 'tls')
        client_ctx = e2e.tls_client_context(tls['update-ca.pem'])
        server_ctx = e2e.tls_server_context(tls['ip-leaf.pem'], tls['ip-leaf-key.pem'])

        class DummyUpstream(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *_):
                pass

            def do_GET(self):
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                _ = self.rfile.read(n)
                resp = json.dumps({
                    'selection': {'signature': base64.b64encode(b'\x11' * 64).decode('ascii')},
                    'statement': None,
                }).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        upstream = ThreadingHTTPServer(('127.0.0.1', 0), DummyUpstream)
        upstream.socket = server_ctx.wrap_socket(upstream.socket, server_side=True)
        t_up = threading.Thread(target=upstream.serve_forever, daemon=True)
        t_up.start()
        self.addCleanup(lambda: (upstream.shutdown(), upstream.server_close(), t_up.join(timeout=5)))

        proxy = e2e.LoopbackTlsRecorder(upstream.server_port, client_ctx, server_ctx)
        proxy.bind_installation = lambda auth, body: (200, {'bound': auth == 'Bearer ok'})
        t_pr = threading.Thread(target=proxy.serve_forever, daemon=True)
        t_pr.start()
        self.addCleanup(lambda: (proxy.shutdown(), proxy.server_close(), t_pr.join(timeout=5)))

        api = e2e.HttpsApi(proxy.server_port, client_ctx)
        self.assertEqual(api.send('GET', '/health', authenticated=False), {'status': 'ok'})

        # Wrong CA must fail TLS verification.
        bad_ctx = e2e.tls_client_context(tls['provider-ca.pem'])
        with self.assertRaises((ssl.SSLError, OSError)):
            e2e.HttpsApi(proxy.server_port, bad_ctx).send('GET', '/health', authenticated=False)

        # Account bind route handled by proxy callback.
        api.token = 'ok'
        self.assertEqual(api.send('POST', e2e.BIND, {'k': 'v'}), {'bound': True})

        # Fault injection: wrong-signer flips first signature byte.
        proxy.current = e2e.DeviceTraffic(mutation='wrong-signer')
        mut = api.send('POST', e2e.CHECK, {'selection_protocol': 3}, authenticated=False)
        sig = base64.b64decode(mut['selection']['signature'])
        self.assertEqual(sig[0], 0x11 ^ 0x55)
        self.assertEqual(proxy.current.attempts, ['check'])

        # Fault injection: downgrade replaces v3 response with v1 payload.
        proxy.current = e2e.DeviceTraffic(mutation='downgrade')
        dg = api.send('POST', e2e.CHECK, {'selection_protocol': 3}, authenticated=False)
        self.assertIn('patch_available', dg)
        self.assertNotIn('selection', dg)

    def test_extract_manifest_sha256_and_observation_validation(self):
        payload = b'{"schema":"open-shorebird.build-manifest"}'
        tok = base64.urlsafe_b64encode(payload).decode('ascii').rstrip('=')
        yaml_bytes = f'app_id: abc\nshorebird_build_manifest: v2.{tok}.sig.trust\n'.encode('utf-8')
        self.assertEqual(e2e.extract_manifest_sha256(yaml_bytes), hashlib.sha256(payload).hexdigest())

        nonce = 'a' * 32
        marker = 'b' * 32
        line = 'noise\nP4_LIVE ' + json.dumps({
            'nonce': nonce, 'content': 'pro', 'running': 1, 'next': 1,
            'selection': None, 'result': 0, 'data_marker': marker,
        }) + '\n'
        obs = e2e.extract_p4_observation(line, nonce)
        self.assertIsNotNone(obs)
        e2e.validate_app_observation(obs, nonce, expected_content='pro')
        with self.assertRaises(e2e.FixtureError):
            e2e.validate_app_observation(obs, nonce, expected_content='enterprise')

    def test_sanitized_tail_redacts_credentials_urls_and_paths(self):
        log = self.work / 'secret.log'
        log.write_text(
            'Authorization: Bearer supersecretvalue12345678901234567890\n'
            'Failed fetching https://127.0.0.1:9999/secret/path from C:\\Users\\runner\\token.txt\n',
            encoding='utf-8',
        )
        lines = e2e.sanitized_tail(log)
        joined = '\n'.join(lines)
        self.assertNotIn('supersecretvalue', joined)
        self.assertNotIn('https://127.0.0.1', joined)
        self.assertNotIn('token.txt', joined)
        self.assertIn('<redacted>', joined)
        self.assertIn('<url>', joined)

    def test_dart_fixture_uses_platform_specific_ffi_libraries(self):
        src = e2e.desktop_p4_main_dart(b'ca-bytes', 'https://127.0.0.1:8443/bind', 'tok')
        self.assertIn("DynamicLibrary.open('flutter_windows.dll')", src)
        self.assertIn("DynamicLibrary.open('ucrtbase.dll')", src)
        self.assertIn('shorebird_begin_installation_enrollment_v3', src)
        self.assertIn('shorebird_complete_installation_enrollment_v3', src)
        self.assertIn('shorebird_update_with_result', src)
        self.assertIn('shorebird_selection_status_json', src)

    def test_dart_entry_is_synchronous_before_flutter_and_only_in_windows_repair(self):
        args = (b'ca-bytes', 'https://127.0.0.1:8443/bind', 'tok')
        self.assertNotIn('SHOREBIRD_P4_DART_ENTRY', e2e.desktop_p4_main_dart(*args))
        source = e2e.desktop_p4_main_dart(*args, windows_p6_repair=True)
        entry = source.split('void main() {', 1)[1].split('WidgetsFlutterBinding.ensureInitialized()', 1)[0]
        self.assertIn("Platform.environment['SHOREBIRD_P4_DART_ENTRY']", entry)
        self.assertIn("File(entry).writeAsStringSync(Platform.environment['SHOREBIRD_P4_NONCE']!, flush: true)", entry)

    def test_expect_tampered_collects_refusal_when_gui_stays_open(self):
        args = e2e.build_parser().parse_args([
            'run', '--execute', '--platform', 'linux', '--arch', 'x64',
            '--work', str(self.work / 'w'), '--results', str(self.work / 'r'),
        ])
        driver = e2e.DesktopP4Lifecycle(args)
        driver.work.mkdir()
        driver.data_dir = driver.work / 'data'
        driver.data_dir.mkdir()
        driver.runner = driver.work / 'runner'
        # A GUI can stay open after a refusal. Only captured output proves it.
        refusal = b'ERROR: integrity check failed: config_digest_mismatch (42 us)\n'
        for stdout, stderr, outcome, code in (
            (None, refusal, 'refused', 'config_digest_mismatch'),
            (refusal, None, 'refused', 'config_digest_mismatch'),
            (None, None, 'unknown', None),
        ):
            with self.subTest(stdout=stdout, stderr=stderr):
                timeout = subprocess.TimeoutExpired([str(driver.runner)], 15, output=stdout, stderr=stderr)
                with mock.patch.object(e2e.subprocess, 'run', side_effect=timeout) as run:
                    obs, integrity, _ = driver._launch_app('tampered', 'probe', expect_tampered=True)
                self.assertTrue(run.call_args.kwargs['capture_output'])
                self.assertEqual(run.call_args.kwargs['timeout'], 15)
                self.assertIsNone(obs)
                self.assertEqual(integrity['outcome'], outcome)
                self.assertEqual(integrity['code'], code)

        timeout = subprocess.TimeoutExpired([str(driver.runner)], args.runtime_timeout, stderr=refusal)
        with mock.patch.object(e2e.subprocess, 'run', side_effect=timeout):
            with self.assertRaises(subprocess.TimeoutExpired):
                driver._launch_app('baseline', 'probe')

    def test_validate_lifecycle_report_accepts_seven_distinct_preflight_binaries(self):
        for plat, arch in (('linux', 'x64'), ('linux', 'arm64'), ('windows', 'x64'), ('windows', 'arm64')):
            exe = '.exe' if plat == 'windows' else ''
            fmt = 'elf' if plat == 'linux' else 'pe'
            engine_name = 'libflutter_linux_gtk.so' if plat == 'linux' else 'flutter_windows.dll'
            entry = {'architecture': arch, 'format': fmt, 'native_target': True}
            keys = [
                f'dart{exe}', f'dartaotruntime{exe}', f'font-subset{exe}',
                engine_name, f'gen_snapshot{exe}', f'tooling-dart{exe}', f'patch{exe}',
            ]
            self.assertEqual(len(set(keys)), 7)
            report = {
                'schema': e2e.SCHEMA,
                'result': 'passed',
                'runtime_acceptance': True,
                'platform': plat,
                'target_arch': arch,
                'runtime_arch': e2e.runtime_arch(arch),
                'cleanup': e2e.CLEANUP_OK,
                'binary_architectures': {k: dict(entry) for k in keys},
                'stages': [{'name': s, 'evidence': True} for s in e2e.REQUIRED_STAGES],
            }
            e2e.architecture.validate_lifecycle_report(report, plat, arch)


if __name__ == '__main__':
    unittest.main()
