#!/usr/bin/env python3
"""Unit tests for scripts/verify_p5_extraction_resistance.py."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diversification_profile as dp  # noqa: E402
import verify_p5_extraction_resistance as vper  # noqa: E402


def _make_dbc3(body: bytes) -> bytes:
    return struct.pack('>II', vper.MAGIC_DBC3, 3) + body


def _make_dbp3(profile_id: str, body: bytes) -> bytes:
    digest = bytes.fromhex(profile_id.removeprefix('sha256:'))
    return struct.pack('>II', vper.MAGIC_DBP3, 3) + digest + body


class VerifyP5ExtractionResistanceTest(unittest.TestCase):
    def setUp(self):
        self.names = dp.opcode_names()
        self.profile = dp.derive_profile(bytes([0x11]) * 32, self.names)
        self.profile_id = dp.profile_id(self.profile)
        self.wire = self.profile['bytecode']['wire_opcodes']

    def test_accepts_valid_dbc3_dbp3_pair_clean_scan_and_surface(self):
        canon_ops = bytes([1, 2, 3, 4, 5, 10, 20, 30])
        div_ops = bytes([self.wire[b] for b in canon_ops])
        surface = {'schema': 'open-shorebird.export-surface-verdict', 'version': 1, 'accepted': True, 'failures': []}
        with tempfile.TemporaryDirectory() as td:
            clean_bin = Path(td) / 'clean.bin'
            clean_bin.write_bytes(b'\x00\x01clean-engine-payload')
            res = vper.evaluate_extraction_resistance(
                profile=self.profile,
                opcode_names=self.names,
                production=True,
                canonical_component=_make_dbc3(canon_ops),
                diversified_component=_make_dbp3(self.profile_id, div_ops),
                scan_paths=[Path(td)],
                export_surface_verdict=surface,
            )
        self.assertTrue(res['accepted'], res['failures'])
        self.assertTrue(res['production_profile'])
        self.assertTrue(res['opcode_permutation']['trap_fixed_at_zero'])
        self.assertGreater(res['opcode_permutation']['opcode_remap_ratio'], 0.9)
        self.assertEqual(res['component_divergence']['header_overhead_bytes'], 32)
        self.assertGreater(res['component_divergence']['differing_bytes'], 0)
        self.assertEqual(res['secrets_leaked'], 0)
        self.assertTrue(res['export_surface_passed'])

    def test_rejects_wrong_dbp3_digest_and_identical_body(self):
        canon_ops = bytes([1, 2, 3, 4])
        wrong_id = 'sha256:' + 'aa' * 32
        res_wrong = vper.evaluate_extraction_resistance(
            profile=self.profile,
            opcode_names=self.names,
            canonical_component=_make_dbc3(canon_ops),
            diversified_component=_make_dbp3(wrong_id, bytes([self.wire[b] for b in canon_ops])),
        )
        self.assertFalse(res_wrong['accepted'])
        self.assertTrue(any('does not match expected' in f for f in res_wrong['failures']))

        res_same = vper.evaluate_extraction_resistance(
            profile=self.profile,
            opcode_names=self.names,
            canonical_component=_make_dbc3(canon_ops),
            diversified_component=_make_dbp3(self.profile_id, canon_ops),
        )
        self.assertFalse(res_same['accepted'])
        self.assertTrue(any('byte-identical' in f for f in res_same['failures']))

    def test_rejects_leaked_secret_and_dev_profile_under_production(self):
        with tempfile.TemporaryDirectory() as td:
            leaked = Path(td) / 'leaked.json'
            leaked.write_text('{"schema":"open-shorebird.diversification-seed"}', encoding='utf-8')
            res = vper.evaluate_extraction_resistance(
                profile=self.profile,
                opcode_names=self.names,
                scan_paths=[Path(td)],
            )
        self.assertFalse(res['accepted'])
        self.assertEqual(res['secrets_leaked'], 1)

        dev_profile = dp.load_json(dp.DEVELOPMENT_PROFILE)
        res_dev = vper.evaluate_extraction_resistance(
            profile=dev_profile,
            opcode_names=self.names,
            production=True,
        )
        self.assertFalse(res_dev['accepted'])
        self.assertTrue(any('DEVELOPMENT-ONLY' in f for f in res_dev['failures']))


if __name__ == '__main__':
    unittest.main()
