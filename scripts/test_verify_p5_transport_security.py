#!/usr/bin/env python3
"""Unit tests for scripts/verify_p5_transport_security.py."""

from __future__ import annotations

from contextlib import ExitStack
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import verify_p5_transport_security as transport


def _rust_output():
    names = transport.NATIVE_TESTS['updater']
    return '\n'.join([
        f'running {len(names)} tests',
        *(f'test {name} ... ok' for name in names),
        f'test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 528 filtered out; finished in 0.41s',
    ])


def _go_output():
    package = 'github.com/shorebird-server/internal/api/handlers'
    events = [{'Action': 'start'}]
    for name in transport.NATIVE_TESTS['shorebird-server']:
        events.extend([{'Test': name, 'Action': 'run'}, {'Test': name, 'Action': 'output', 'Output': '/tmp/private'},
                       {'Test': name, 'Action': 'pass'}])
    events.append({'Action': 'pass'})
    return '\n'.join(json.dumps(dict(event, Package=package)) for event in events)


class VerifyP5TransportSecurityTest(unittest.TestCase):
    def test_native_commands_and_clean_revision_evidence(self):
        heads = {'updater': 'a' * 40, 'shorebird-server': 'b' * 40}

        def run(command, *, cwd, capture_output, text, check):
            self.assertTrue(capture_output and text and check)
            self.assertEqual(cwd, transport.ROOT / cwd.name)
            if command[0] == 'git':
                output = '' if 'status' in command else f'{cwd}\n{heads[cwd.name]}\n'
            elif command[0] == 'cargo':
                self.assertEqual(cwd.name, 'updater')
                self.assertEqual(command, ('cargo', 'test', '-p', 'updater', '--locked', '--lib', '--',
                                           '--test-threads=1', '--exact', *transport.NATIVE_TESTS['updater']))
                output = _rust_output()
            else:
                self.assertEqual(cwd.name, 'shorebird-server')
                self.assertEqual(command, ('go', 'test', '-count=1', '-json', './internal/api/handlers', '-run',
                                           '^(TestV3ServiceProviderTLSAndRedaction|TestV3ServiceConfiguredProvider)$'))
                output = _go_output()
            return subprocess.CompletedProcess(command, 0, output, 'private diagnostics')

        with mock.patch.object(transport.subprocess, 'run', side_effect=run) as commands:
            checks = transport.verify_native_transports()
        self.assertEqual(commands.call_count, 10)
        self.assertEqual(checks, {repo: {'source': {'head': head, 'dirty': False},
                                        'passed': list(transport.NATIVE_TESTS[repo])}
                                  for repo, head in heads.items()})
        self.assertNotIn('private diagnostics', json.dumps(checks))
        self.assertNotIn('/tmp/private', json.dumps(checks))

    def test_native_nonzero_dirty_or_changed_revision_fails(self):
        with mock.patch.object(transport.subprocess, 'run',
                               side_effect=subprocess.CalledProcessError(1, 'cargo', stderr='private diagnostics')):
            with self.assertRaisesRegex(RuntimeError, '^updater cargo command failed$'):
                transport._run('updater', 'cargo', 'test')
        cwd = transport.ROOT / 'updater'
        for root, head, status in ((cwd, 'a' * 40, '?? scratch'), (cwd, 'bad', ''), (cwd.parent, 'a' * 40, '')):
            with mock.patch.object(transport, '_run', side_effect=[f'{root}\n{head}\n', status]):
                with self.assertRaisesRegex(RuntimeError, 'clean checkout'):
                    transport._clean_head('updater')
        with mock.patch.object(transport, '_clean_head', side_effect=['a' * 40, 'b' * 40, 'c' * 40, 'b' * 40]), \
                mock.patch.object(transport, '_run', side_effect=[_rust_output(), _go_output()]):
            with self.assertRaisesRegex(RuntimeError, 'revisions changed'):
                transport.verify_native_transports()

    def test_native_missing_skipped_or_conflicting_test_results_fail(self):
        rust = _rust_output()
        for output in ('', rust.replace(' ... ok', ' ... ignored', 1), rust.replace(' ... ok', ' ... FAILED', 1),
                       rust.replace('::tests::', '::unrelated::', 1), rust.replace('0 failed', '1 failed'),
                       rust + '\n' + rust.splitlines()[1], '\n'.join(rust.splitlines()[:-1])):
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                transport._check_rust(output)
        go = _go_output()
        lines = go.splitlines()
        for output in ('', 'not-json', go.replace('"pass"', '"skip"', 1), go.replace('"pass"', '"fail"', 1),
                       go.replace('/handlers', '/other'), go.replace('TestV3Service', 'OtherTest', 1),
                       '\n'.join(lines[:1] + lines[4:]), '\n'.join(lines[:-1]), go + '\n' + lines[-1],
                       go.replace('"Action": "pass"', '"Action": "skip", "Action": "pass"', 1)):
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                transport._check_go(output)

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL CLI unavailable')
    def test_openssl_fallback_creates_no_serial_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cwd, pki = root / 'cwd', root / 'test.pki'
            cwd.mkdir()
            pki.mkdir()
            previous = Path.cwd()
            try:
                os.chdir(cwd)
                transport.generate_test_pki_openssl(pki)
            finally:
                os.chdir(previous)
            self.assertEqual(list(cwd.iterdir()), [])
            self.assertEqual(list(root.rglob('*.srl')), [])
            for name in ('valid', 'wrong', 'untrusted'):
                self.assertTrue((pki / f'{name}.pem').is_file())

    def test_ephemeral_pki_and_spki_pin_lifecycle_checks_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix='test-p5-transport-') as td:
            tmp = Path(td)
            transport.generate_test_pki(tmp)
            for name in ('ca.pem', 'valid.pem', 'valid.key', 'wrong.pem', 'wrong.key', 'untrusted.pem', 'untrusted.key'):
                self.assertTrue((tmp / name).is_file(), f'missing {name}')
            checks = transport.verify_spki_pin_lifecycle(
                tmp / 'valid.pem', tmp / 'wrong.pem', tmp / 'untrusted.pem',
            )
            self.assertEqual(
                checks,
                [
                    'spki_pin_valid_current_and_backup',
                    'spki_pin_zero_downtime_rotation_overlap',
                    'spki_pin_broken_rotation_rejected',
                    'spki_pin_missing_active_cert_rejected',
                ],
            )

    def test_inventory_transports_lists_core_components(self) -> None:
        inv = transport.inventory_transports()
        components = {c['component'] for c in inv['core_components']}
        self.assertIn('shorebird-updater (Rust)', components)
        self.assertIn('dart-sdk / Flutter dart:io HttpClient', components)
        self.assertIn('shorebird-server interpreter key resolver (Go)', components)
        self.assertEqual(list(inv['apps']), ['testapps/p4_live'])
        self.assertIsNone(inv['apps']['testapps/p4_live']['plugin_owned_network_transports'])
        for component in inv['core_components']:
            self.assertIsNone(component['public_deps_isolated'])
            if 'dart:io' in component['component']:
                self.assertIn('dart_https_checks', component['coverage'])
            else:
                self.assertEqual(component['coverage'], 'Not tested by this probe')

    def test_optional_app_inventory_omits_paths_and_runtime_claims(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'pubspec.yaml').write_text('dependencies:\n  http: any\n')
            inv = transport.inventory_transports(root)
            self.assertNotIn(td, json.dumps(inv))
            app = inv['apps']['dalimaster']
            self.assertEqual(app['detected_network_packages_in_pubspec'], ['http'])
            self.assertEqual(app['coverage'], 'Not tested by this probe')

    def test_http_receiver_detects_a_followed_redirect(self) -> None:
        visits = []
        with ExitStack() as stack:
            receiver = transport.start_http_receiver(stack, visits)
            transport.require_no_downgrade(visits)
            conn = http.client.HTTPConnection(*receiver.server_address, timeout=5)
            stack.callback(conn.close)
            conn.request('GET', '/plain')
            self.assertEqual(conn.getresponse().status, 204)
        self.assertEqual(visits, ['/plain'])
        with self.assertRaisesRegex(RuntimeError, 'downgrade'):
            transport.require_no_downgrade(visits)


if __name__ == '__main__':
    unittest.main()
