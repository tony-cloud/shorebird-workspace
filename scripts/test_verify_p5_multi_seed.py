#!/usr/bin/env python3
"""Unit tests for scripts/verify_p5_multi_seed.py."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_p5_multi_seed as vpms  # noqa: E402


class VerifyP5MultiSeedTest(unittest.TestCase):
    def test_sixteen_deterministic_seeds_valid_unique_and_diverse(self):
        profiles, summary = vpms.verify_profiles(16)
        self.assertEqual(len(profiles), 16)
        self.assertEqual(summary['seed_count'], 16)
        self.assertEqual(summary['unique_profile_ids'], 16)
        self.assertTrue(summary['all_production_valid'], summary['failures'])
        self.assertEqual(summary['failures'], [])
        self.assertEqual(summary['pairwise_hamming']['pairs'], 120)
        self.assertGreater(summary['pairwise_hamming']['min_diff'], 140)

    def test_deterministic_seed_stability_and_bounds(self):
        self.assertEqual(vpms.deterministic_seed(1), vpms.deterministic_seed(1))
        self.assertNotEqual(vpms.deterministic_seed(1), vpms.deterministic_seed(2))
        with self.assertRaises(ValueError):
            vpms.deterministic_seed(0)

    def test_cli_profiles_only_writes_valid_report(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / 'multiseed.json'
            rc = vpms.main(['--seeds', '16', '--output', str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding='utf-8'))
        self.assertEqual(data['schema'], 'open-shorebird.p5-multiseed-verification')
        self.assertTrue(data['accepted'])
        self.assertEqual(data['mode'], 'profiles-only')
        self.assertEqual(data['profiles']['unique_profile_ids'], 16)


if __name__ == '__main__':
    unittest.main()
