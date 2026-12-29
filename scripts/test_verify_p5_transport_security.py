#!/usr/bin/env python3
"""Unit tests for scripts/verify_p5_transport_security.py."""

from __future__ import annotations

from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import tempfile
import unittest

import verify_p5_transport_security as transport


class VerifyP5TransportSecurityTest(unittest.TestCase):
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
