#!/usr/bin/env python3
"""Unit tests for scripts/first_party_tls.py SPKI pin policy and operator CLI."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import first_party_tls as fpt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TLS_CERTS = ROOT / 'testdata/first-party-tls/certificates'


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fpt.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class FirstPartyTlsSpkiCliTest(unittest.TestCase):
    def test_spki_pin_cli_computes_canonical_pair_and_rejects_single_without_flag(self):
        cert_a = TLS_CERTS / 'dns-leaf.der'
        cert_b = TLS_CERTS / 'ip-leaf.pem'
        self.assertTrue(cert_a.is_file() and cert_b.is_file())

        # Single cert fails by default (must provide backup pin)
        rc, _, err = run_cli('spki-pin', str(cert_a))
        self.assertEqual(rc, 1)
        self.assertIn('current + backup', err)

        # --single allows inspection of one cert
        rc, out, err = run_cli('spki-pin', '--single', '--json', str(cert_a))
        self.assertEqual(rc, 0, err)
        single = json.loads(out)
        self.assertEqual(single['pin_count'], 1)
        self.assertIsNone(single['yaml_line'])
        self.assertTrue(single['pins'][0].startswith('sha256/'))

        # Two distinct certs (DER + PEM) emit valid update_service_spki_pins line
        rc, out, err = run_cli('spki-pin', '--json', str(cert_a), str(cert_b))
        self.assertEqual(rc, 0, err)
        pair = json.loads(out)
        self.assertEqual(pair['pin_count'], 2)
        self.assertEqual(
            pair['yaml_line'],
            f"update_service_spki_pins: {pair['pins'][0]},{pair['pins'][1]}",
        )
        self.assertEqual(len(fpt.validate_spki_pins(','.join(pair['pins']))), 2)

        # Cross-check pure-stdlib ASN.1 DER SPKI pin directly against OpenSSL!
        import base64
        import hashlib
        import shutil
        import subprocess
        if shutil.which('openssl'):
            pub_pem = subprocess.check_output(
                ['openssl', 'x509', '-inform', 'DER', '-in', str(cert_a), '-pubkey', '-noout'],
            )
            spki_der = subprocess.check_output(
                ['openssl', 'pkey', '-pubin', '-outform', 'DER'],
                input=pub_pem,
            )
            expected_openssl_pin = 'sha256/' + base64.b64encode(hashlib.sha256(spki_der).digest()).decode('ascii')
            self.assertEqual(pair['pins'][0], expected_openssl_pin)

    def test_check_spki_pins_enforces_cert_match_and_rotation_overlap(self):
        pin_dns = fpt.spki_pins_from_path(TLS_CERTS / 'dns-leaf.der')[0]
        pin_ip = fpt.spki_pins_from_path(TLS_CERTS / 'ip-leaf.pem')[0]
        pin_foreign = fpt.spki_pins_from_path(TLS_CERTS / 'foreign-leaf.pem')[0]

        old_pins = f'{pin_dns},{pin_ip}'
        new_pins = f'{pin_ip},{pin_foreign}'
        disjoint_pins = f'{pin_foreign},sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='

        # Valid rotation overlap + matching active cert passes
        rc, out, err = run_cli(
            'check-spki-pins',
            '--pins', new_pins,
            '--previous-pins', old_pins,
            '--cert', str(TLS_CERTS / 'ip-leaf.pem'),
        )
        self.assertEqual(rc, 0, err)
        res = json.loads(out)
        self.assertTrue(res['valid'])
        self.assertEqual(res['rotation_overlap'], [pin_ip])
        self.assertEqual(res['certificate_checks'][0]['matched_pins'], [pin_ip])

        # Disjoint rotation fails closed
        rc, _, err = run_cli(
            'check-spki-pins',
            '--pins', disjoint_pins,
            '--previous-pins', old_pins,
        )
        self.assertEqual(rc, 1)
        self.assertIn('zero SPKI pin overlap', err)

        # Unmatched active cert fails closed
        rc, _, err = run_cli(
            'check-spki-pins',
            '--pins', old_pins,
            '--cert', str(TLS_CERTS / 'foreign-leaf.pem'),
        )
        self.assertEqual(rc, 1)
        self.assertIn('none of the supplied --cert', err)

    def test_check_yaml_validates_spki_pins_and_rejects_bad_scope(self):
        pin_a = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
        pin_b = 'sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE='
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / 'good.yaml'
            good.write_text(
                'app_id: app\n'
                'base_url: https://updates.example.com\n'
                'security_profile: hardened\n'
                'selection_protocol: 3\n'
                'security_development_exceptions: false\n'
                f'update_service_spki_pins: {pin_a},{pin_b}\n',
                encoding='utf-8',
            )
            rc, out, err = run_cli('check-yaml', str(good), '--at', '2030-01-01T00:00:00Z')
            self.assertEqual(rc, 0, err)
            res = json.loads(out)
            self.assertTrue(res['valid'])
            self.assertTrue(res['has_spki_pins'])
            self.assertEqual(res['spki_pin_count'], 2)
            self.assertEqual(res['origin'], 'https://updates.example.com')

            bad_dev = Path(td) / 'bad_dev.yaml'
            bad_dev.write_text(
                'app_id: app\n'
                'base_url: https://updates.example.com\n'
                'security_profile: hardened\n'
                'selection_protocol: 3\n'
                'security_development_exceptions: true\n'
                f'update_service_spki_pins: {pin_a},{pin_b}\n',
                encoding='utf-8',
            )
            rc, _, err = run_cli('check-yaml', str(bad_dev), '--at', '2030-01-01T00:00:00Z')
            self.assertEqual(rc, 1)
            self.assertIn('development exceptions disabled', err)

            # hardened-diversified with 8 distinct pins (upper bound) succeeds.
            eight_pins = ','.join(
                'sha256/' + __import__('base64').b64encode(bytes([i]) * 32).decode('ascii')
                for i in range(1, 9)
            )
            good_div = Path(td) / 'good_div.yaml'
            good_div.write_text(
                'app_id: app\n'
                'base_url: https://updates.example.com\n'
                'security_profile: hardened-diversified\n'
                'selection_protocol: 3\n'
                'security_development_exceptions: false\n'
                f'update_service_spki_pins: {eight_pins}\n',
                encoding='utf-8',
            )
            rc, out, err = run_cli('check-yaml', str(good_div), '--at', '2030-01-01T00:00:00Z')
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)['spki_pin_count'], 8)

            # Negative boundary matrix: 9 pins, non-canonical base64, quoted scalar, nested key,
            # duplicate key, legacy profile, protocol 2, HTTP base_url.
            nine_pins = eight_pins + ',sha256/' + __import__('base64').b64encode(bytes([9]) * 32).decode('ascii')
            noncanon_pin = 'sha256/' + 'A' * 42 + 'B='  # non-zero unused padding bits
            bad_cases = [
                ('nine_pins', f'security_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: false\nbase_url: https://updates.example.com\nupdate_service_spki_pins: {nine_pins}\n'),
                ('noncanon_b64', f'security_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: false\nbase_url: https://updates.example.com\nupdate_service_spki_pins: {noncanon_pin},{pin_b}\n'),
                ('quoted', f'security_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: false\nbase_url: https://updates.example.com\nupdate_service_spki_pins: "{pin_a},{pin_b}"\n'),
                ('nested', f'security_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: false\nbase_url: https://updates.example.com\nnested:\n  update_service_spki_pins: {pin_a},{pin_b}\n'),
                ('duplicate', f'security_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: false\nbase_url: https://updates.example.com\nupdate_service_spki_pins: {pin_a},{pin_b}\nupdate_service_spki_pins: {pin_a},{pin_b}\n'),
                ('legacy', f'security_profile: legacy\nselection_protocol: 3\nsecurity_development_exceptions: false\nbase_url: https://updates.example.com\nupdate_service_spki_pins: {pin_a},{pin_b}\n'),
                ('proto2', f'security_profile: hardened\nselection_protocol: 2\nsecurity_development_exceptions: false\nbase_url: https://updates.example.com\nupdate_service_spki_pins: {pin_a},{pin_b}\n'),
                ('http', f'security_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: false\nbase_url: http://updates.example.com\nupdate_service_spki_pins: {pin_a},{pin_b}\n'),
            ]
            for name, content in bad_cases:
                p = Path(td) / f'{name}.yaml'
                p.write_text('app_id: app\n' + content, encoding='utf-8')
                rc, _, _ = run_cli('check-yaml', str(p), '--at', '2030-01-01T00:00:00Z')
                self.assertEqual(rc, 1, f'expected {name} to fail closed')

    def test_der_parser_rejects_non_minimal_lengths_and_truncations(self):
        # Non-minimal long-form length 0x81 0x05 (value < 128)
        with self.assertRaises(fpt.TLSConfigurationError):
            fpt._der_read_tlv(b'\x30\x81\x05' + b'\x00' * 5, 0)
        # Leading zero in multi-byte length 0x82 0x00 0x80
        with self.assertRaises(fpt.TLSConfigurationError):
            fpt._der_read_tlv(b'\x30\x82\x00\x80' + b'\x00' * 128, 0)
        # Indefinite length 0x80
        with self.assertRaises(fpt.TLSConfigurationError):
            fpt._der_read_tlv(b'\x30\x80\x00\x00', 0)
        # Truncated real DER certificate fails cleanly
        real_der = (TLS_CERTS / 'dns-leaf.der').read_bytes()
        for cut in (0, 1, 2, 10, len(real_der) // 2, len(real_der) - 1):
            with self.assertRaises(fpt.TLSConfigurationError):
                fpt._extract_spki_der_stdlib(real_der[:cut])


if __name__ == '__main__':
    unittest.main()
