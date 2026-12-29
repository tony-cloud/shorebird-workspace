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
