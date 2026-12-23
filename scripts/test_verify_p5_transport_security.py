#!/usr/bin/env python3
"""Unit tests for scripts/verify_p5_transport_security.py."""

from __future__ import annotations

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
        workspace = Path(__file__).resolve().parents[1]
        inv = transport.inventory_transports(workspace, dalimaster_root=None)
        components = {c['component'] for c in inv['core_components']}
        self.assertIn('shorebird-updater (Rust)', components)
        self.assertIn('dart-sdk / Flutter dart:io HttpClient', components)
        self.assertIn('shorebird-server interpreter key resolver (Go)', components)
        self.assertIn('testapps/p4_live', inv['apps'])


if __name__ == '__main__':
    unittest.main()
