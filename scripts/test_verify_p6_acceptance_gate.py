#!/usr/bin/env python3
"""Tests for scripts/verify_p6_acceptance_gate.py."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import verify_p6_acceptance_gate as gate


def _lifecycle(*, accepted: bool = True, dev_exc: bool = False, in_place: bool = True, data_preserved: bool = True) -> dict:
    return {
        'schema': 'open-shorebird.hardened-lifecycle-evidence',
        'version': 1,
        'platform': 'macos',
        'subject': 'app.app',
        'accepted': accepted,
        'failures': [] if accepted else ['tampered-config run 1: passed'],
        'in_place_repair': in_place,
        'data_preserved': data_preserved,
        'release': {
            'security_profile': 'hardened',
            'toolchain_id': 'sha256:' + 'a' * 64,
            'security_development_exceptions': 'true' if dev_exc else 'false',
        },
    }


def _surface(*, accepted: bool = True) -> dict:
    return {
        'schema': 'open-shorebird.export-surface-verdict',
        'version': 1,
        'accepted': accepted,
        'runtime_binary_count': 1,
        'binaries': [],
        'failures': [] if accepted else ['exports 3 BoringSSL symbols'],
    }


def _p5() -> dict:
    return {
        'schema': 'open-shorebird.hardening-p5-validation',
        'version': 1,
        'status': 'passed_host_and_unit_gate',
    }


class AcceptanceGateTest(unittest.TestCase):
    def test_separates_tiers_and_leaves_untested_targets_unadvertised(self) -> None:
        report = gate.evaluate_acceptance(
            p5_receipt=_p5(),
            surfaces=[('macos-arm64:hardened', _surface())],
            lifecycles=[
                ('macos-arm64:hardened', _lifecycle(dev_exc=True), False, False),
                ('android-arm64:hardened', _lifecycle(dev_exc=False), True, True),
            ],
            require_in_place_repair=True,
        )
        self.assertTrue(report['valid'], report['errors'])
        self.assertEqual(report['targets']['macos-arm64:hardened']['tier'], 'emulator-or-vm-dev-keys')
        self.assertEqual(report['targets']['android-arm64:hardened']['tier'], 'production-certified')
        self.assertEqual(report['targets']['macos-arm64:hardened-diversified']['tier'], 'host-or-unit-only')
        self.assertEqual(report['production_ready_targets'], ['android-arm64:hardened'])
        self.assertIn('ios-arm64:hardened', report['unadvertised_targets'])

    def test_refuses_production_claim_with_development_exceptions(self) -> None:
        report = gate.evaluate_acceptance(
            lifecycles=[('android-arm64:hardened', _lifecycle(dev_exc=True), True, True)],
        )
        self.assertFalse(report['valid'])
        self.assertIn('security_development_exceptions', '\n'.join(report['errors']))

    def test_refuses_missing_in_place_data_preservation_or_failed_surface(self) -> None:
        report = gate.evaluate_acceptance(
            surfaces=[('macos-arm64:hardened', _surface(accepted=False))],
            lifecycles=[('macos-arm64:hardened', _lifecycle(in_place=True, data_preserved=False), False, False)],
            require_in_place_repair=True,
        )
        self.assertFalse(report['valid'])
        joined = '\n'.join(report['errors'])
        self.assertIn('export surface failed', joined)
        self.assertIn('data_preserved', joined)

    def test_cli_round_trip_with_real_p5_receipt(self) -> None:
        p5_path = Path(__file__).resolve().parent.parent / 'docs' / 'validation' / 'hardening-p5-20261221.json'
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / 'report.json'
            rc = gate.main(['--p5-receipt', str(p5_path), '--output', str(out)])
            self.assertEqual(rc, 0)
            loaded = json.loads(out.read_text(encoding='utf-8'))
            self.assertTrue(loaded['valid'])
            self.assertEqual(loaded['p5_gate_status'], 'passed_host_and_unit_gate')
            self.assertEqual(loaded['production_ready_targets'], [])

    def test_validates_p5_benchmark_transport_and_extraction_receipts(self) -> None:
        bench_ok = {
            'schema': 'open-shorebird.p5-benchmark',
            'version': 2,
            'budget_assessment': {
                'cpu_within_budget': True,
                'cold_start_inproc_within_budget': True,
                'rss_within_budget': True,
                'host_contended': False,
            },
        }
        trans_ok = {
            'schema': 'open-shorebird.p5-transport-evidence',
            'dart_https_checks': list(gate.REQUIRED_P5_TRANSPORT_CHECKS),
        }
        ext_ok = {
            'schema': 'open-shorebird.p5-extraction-resistance',
            'accepted': True,
            'secrets_leaked': 0,
            'failures': [],
        }
        report = gate.evaluate_acceptance(
            p5_receipt=_p5(),
            p5_benchmark=bench_ok,
            p5_transport=trans_ok,
            p5_extraction=ext_ok,
            require_idle_benchmark=True,
        )
        self.assertTrue(report['valid'], report['errors'])
        self.assertEqual(report['p5_benchmark_status'], 'passed_idle')
        self.assertEqual(report['p5_transport_status'], 'passed')
        self.assertEqual(report['p5_extraction_status'], 'passed')

        # Contended host refused when --require-idle-benchmark is set, and leaked secret refused.
        bench_noisy = {
            'schema': 'open-shorebird.p5-benchmark',
            'version': 2,
            'budget_assessment': {
                'cpu_within_budget': True,
                'cold_start_inproc_within_budget': True,
                'rss_within_budget': True,
                'host_contended': True,
            },
        }
        ext_bad = {
            'schema': 'open-shorebird.p5-extraction-resistance',
            'accepted': False,
            'secrets_leaked': 1,
            'failures': ['leaked seed'],
        }
        bad_report = gate.evaluate_acceptance(
            p5_benchmark=bench_noisy,
            p5_extraction=ext_bad,
            require_idle_benchmark=True,
        )
        self.assertFalse(bad_report['valid'])
        self.assertEqual(bad_report['p5_benchmark_status'], 'noisy_host')
        self.assertEqual(bad_report['p5_extraction_status'], 'failed')

    def test_validates_real_p4_matrix_schema_cells(self) -> None:
        p4_ok = {
            'schema': 'open-shorebird.p4-matrix',
            'version': 1,
            'live_gate': 'open',
            'provider_callbacks': 'unobserved',
            'cells': [
                {'runtime': 'interpreter', 'database': 'postgres'},
                {'runtime': 'interpreter', 'database': 'sqlite'},
                {'runtime': 'native-aot', 'database': 'postgres'},
                {'runtime': 'native-aot', 'database': 'sqlite'},
            ],
        }
        report = gate.evaluate_acceptance(p4_matrix=p4_ok)
        self.assertTrue(report['valid'], report['errors'])
        self.assertEqual(report['p4_matrix_status'], 'passed')

        p4_incomplete = {**p4_ok, 'cells': p4_ok['cells'][:3]}
        bad = gate.evaluate_acceptance(p4_matrix=p4_incomplete)
        self.assertFalse(bad['valid'])
        self.assertEqual(bad['p4_matrix_status'], 'incomplete')

    def test_validates_p5_multiseed_and_spki_transport_checks(self) -> None:
        multi_ok = {
            'schema': 'open-shorebird.p5-multiseed-verification',
            'version': 1,
            'accepted': True,
            'mode': 'profiles-and-compiler',
            'profiles': {
                'all_production_valid': True,
                'seed_count': 16,
                'unique_profile_ids': 16,
                'failures': [],
            },
            'compiler': {
                'seeds_compiled': 16,
                'same_seed_byte_identical': True,
                'unique_component_hashes': 16,
                'unique_body_hashes': 16,
                'cross_profile_patch_base_refused': True,
                'canonical_patch_base_in_profiled_refused': True,
                'failures': [],
            },
            'failures': [],
        }
        trans_v2 = {
            'schema': 'open-shorebird.p5-transport-evidence',
            'version': 2,
            'dart_https_checks': list(gate.REQUIRED_P5_TRANSPORT_CHECKS),
            'spki_pin_checks': list(gate.REQUIRED_P5_SPKI_CHECKS),
        }
        report = gate.evaluate_acceptance(p5_multiseed=multi_ok, p5_transport=trans_v2)
        self.assertTrue(report['valid'], report['errors'])
        self.assertEqual(report['p5_multiseed_status'], 'passed_compiler')
        self.assertEqual(report['p5_transport_status'], 'passed')

        multi_too_few = {
            **multi_ok,
            'profiles': {**multi_ok['profiles'], 'seed_count': 8, 'unique_profile_ids': 8},
            'compiler': {**multi_ok['compiler'], 'seeds_compiled': 8, 'unique_component_hashes': 8, 'unique_body_hashes': 8},
        }
        trans_missing_spki = {**trans_v2, 'spki_pin_checks': ['spki_pin_valid_current_and_backup']}
        bad = gate.evaluate_acceptance(p5_multiseed=multi_too_few, p5_transport=trans_missing_spki)
        self.assertFalse(bad['valid'])
        self.assertEqual(bad['p5_multiseed_status'], 'failed')
        self.assertEqual(bad['p5_transport_status'], 'incomplete')


if __name__ == '__main__':
    unittest.main()
