#!/usr/bin/env python3
"""Tests for scripts/benchmark_p5_diversification.py."""

from __future__ import annotations

import unittest

import benchmark_p5_diversification as bench


def _samples(base_cpu: float, base_inproc: float, base_rss: float, result: int = 42) -> list[dict]:
    return [
        {
            'result': result,
            'inproc_ms': base_inproc + i * 0.1,
            'wall_ms': base_inproc * 2.0 + i * 0.2,
            'install_ms': 0.12,
            'work_ms': base_cpu * 0.4,
            'cpu_ms': base_cpu + i * 0.05,
            'rss_kb': base_rss + i * 1.0,
        }
        for i in range(15)
    ]


class BenchmarkP5Test(unittest.TestCase):
    def test_percentile_and_summary(self) -> None:
        self.assertAlmostEqual(bench.percentile([10.0, 20.0, 30.0, 40.0, 50.0], 50), 30.0)
        self.assertAlmostEqual(bench.percentile([10.0, 20.0, 30.0, 40.0, 50.0], 95), 48.0)
        sizes = {'runtime_dylib_bytes': 1000, 'snapshot_bytes': 2000, 'base_sbr_bytes': 100, 'update_sbr_bytes': 120}
        summary = bench.summarize_samples(sizes, _samples(30.0, 40.0, 20000.0))
        self.assertEqual(summary['iterations'], 15)
        self.assertEqual(summary['workload_result'], 42)

    def test_evaluate_report_budgets_and_contention_flag(self) -> None:
        c_sizes = {'runtime_dylib_bytes': 6_000_000, 'snapshot_bytes': 8_000_000, 'base_sbr_bytes': 1150, 'update_sbr_bytes': 1387}
        d_sizes = {'runtime_dylib_bytes': 6_000_064, 'snapshot_bytes': 8_000_000, 'base_sbr_bytes': 1196, 'update_sbr_bytes': 1433}
        c_sum = bench.summarize_samples(c_sizes, _samples(34.0, 37.0, 20448.0))
        d_sum = bench.summarize_samples(d_sizes, _samples(34.5, 37.5, 20464.0))

        idle = bench.evaluate_report(c_sum, d_sum, load_avg_1m=1.2, cpu_count=10)
        self.assertTrue(idle['budget_assessment']['cpu_within_budget'])
        self.assertTrue(idle['budget_assessment']['cold_start_inproc_within_budget'])
        self.assertTrue(idle['budget_assessment']['rss_within_budget'])
        self.assertFalse(idle['budget_assessment']['host_contended'])
        self.assertEqual(idle['deltas']['runtime_dylib_size_delta_bytes'], 64)
        self.assertEqual(idle['deltas']['update_sbr_size_delta_bytes'], 46)

        busy = bench.evaluate_report(c_sum, d_sum, load_avg_1m=9.5, cpu_count=10)
        self.assertTrue(busy['budget_assessment']['host_contended'])

    def test_rejects_mismatched_workload_results(self) -> None:
        sizes = {'runtime_dylib_bytes': 100, 'snapshot_bytes': 100, 'base_sbr_bytes': 10, 'update_sbr_bytes': 10}
        c_sum = bench.summarize_samples(sizes, _samples(10.0, 20.0, 1000.0, result=1))
        d_sum = bench.summarize_samples(sizes, _samples(10.0, 20.0, 1000.0, result=2))
        with self.assertRaisesRegex(ValueError, 'canonical result 1 != diversified result 2'):
            bench.evaluate_report(c_sum, d_sum)


if __name__ == '__main__':
    unittest.main()
