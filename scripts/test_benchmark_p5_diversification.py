#!/usr/bin/env python3
"""Tests for scripts/benchmark_p5_diversification.py."""

from __future__ import annotations

import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import benchmark_p5_diversification as bench


ARCHIVE = Path(__file__).resolve().parents[1] / 'docs/validation/hardening-p5-profile-b-3504-20270101'


def _measurement(**changes) -> dict:
    return {
        'result': 42,
        'cold_start_inproc_ms': 10.0,
        'install_verify_ms': 0.12,
        'workload_exec_ms': 5.0,
        'workload_cpu_ms': 5.0,
        'process_wall_ms': 20.0,
        'peak_rss_kib': 20000.0,
        **changes,
    }


def _inputs(diversified: bool) -> dict:
    return {
        'sizes': {f'{k}_bytes': 1000 + int(diversified) for k in bench.ARTIFACT_KEYS},
        'sha256': {k: ('a' if diversified else 'b') * 64 for k in bench.HASH_KEYS},
    }


def _summary(diversified: bool, count: int = 25, tail: dict | None = None, **changes) -> dict:
    samples = [
        _measurement(run_index=bench.run_index(i, diversified=diversified), **changes)
        for i in range(count)
    ]
    if tail:
        for sample in samples[-3:]:
            sample.update(tail)
    return bench.summarize_samples(samples=samples, **_inputs(diversified))


def _report(*, count=25, tail=None, before=1.0, after=2.0, cpus=8, **changes) -> dict:
    return bench.evaluate_report(
        _summary(False, count), _summary(True, count, tail, **changes),
        cpu_count=cpus, load_avg_1m_before=before, load_avg_1m_after=after, host='darwin-arm64',
    )


def _profile_b_report(*, after=2.0, count=25, last_startup=None, **changes):
    canonical = _summary(False, count)
    diversified = _summary(True, count, **changes)
    if last_startup is not None:
        diversified['samples'][-1]['cold_start_inproc_ms'] = last_startup
        diversified = bench.summarize_samples(samples=diversified['samples'], **_inputs(True))
    canonical['sha256'].update(bench.PROFILE_B_BUILDS['canonical'])
    diversified['sha256'].update(bench.PROFILE_B_BUILDS['diversified'])
    return bench.evaluate_report(canonical, diversified, host='darwin-arm64', cpu_count=8,
                                 load_avg_1m_before=1.0, load_avg_1m_after=after,
                                 budget_policy=bench.PROFILE_B_POLICY)


class ProfileBBenchmarkTest(unittest.TestCase):
    def test_p96_startup_only_and_exact_limits(self):
        # At 25 samples only p96 takes 4% of the last value. p95 stays at 10.5.
        exact = _profile_b_report(cold_start_inproc_ms=10.5, last_startup=13.0,
                                  workload_cpu_ms=5.25, peak_rss_kib=22000)
        self.assertEqual(exact['version'], 4)
        self.assertEqual(exact['provenance'], {'kind': 'measurement'})
        self.assertEqual(exact['diversified']['cold_start_inproc_ms'], {'p50': 10.5, 'p95': 10.5, 'p96': 10.6})
        self.assertEqual(exact['deltas']['cold_start_inproc_p96_pct'], 6.0)
        self.assertEqual(bench.validate_benchmark(exact, require_idle=True), 'passed_idle')
        for changes, flag in (
            ({'cold_start_inproc_ms': 10.5, 'last_startup': 13.001}, 'cold_start_inproc_within_budget'),
            ({'workload_cpu_ms': 5.25001}, 'cpu_within_budget'),
            ({'peak_rss_kib': 22001}, 'rss_within_budget'),
        ):
            with self.subTest(flag=flag):
                report = _profile_b_report(**changes)
                self.assertLessEqual(report['deltas']['cold_start_inproc_p95_pct'], 5.0)
                with self.assertRaisesRegex(ValueError, flag):
                    bench.validate_benchmark(report)
        for load in (None, 4.01):
            report = _profile_b_report(after=load)
            self.assertEqual(bench.validate_benchmark(report), 'passed_noisy_host')
            with self.assertRaisesRegex(ValueError, 'requires an idle host'):
                bench.validate_benchmark(report, require_idle=True)
        with self.assertRaisesRegex(ValueError, 'at least 25'):
            bench.validate_benchmark(_profile_b_report(count=24))

    def test_reject_wrong_version_scope_and_tampering(self):
        original = _profile_b_report()
        mutations = [
            ((), 'version', 4.0), ((), 'version', 3), ((), 'budget_policy', 'other'),
            ((), 'host', 'darwin-x86_64'), ((), 'unexpected', True),
            (('provenance',), 'kind', 'reevaluation'),
            (('budgets',), 'startup_p96_max_pct', 6), (('budgets',), 'cpu_p95_max_pct', 6.0),
            (('budgets',), 'rss_p95_max_pct', 11.0),
            (('canonical', 'cold_start_inproc_ms'), 'p96', 12.0),
            (('diversified', 'cold_start_inproc_ms'), 'p95', 11.0),
            (('deltas',), 'cold_start_inproc_p96_pct', 0.01),
            (('budget_assessment',), 'cold_start_inproc_within_budget', 1),
            (('canonical', 'samples', 0), 'run_index', 1),
            (('diversified', 'samples', 0), 'workload_cpu_ms', True),
        ]
        mutations.extend((('identity',), key, 'other') for key in original['identity'])
        for name, hashes in bench.PROFILE_B_BUILDS.items():
            mutations.extend(((name, 'sha256'), key, 'e' * 64) for key in hashes)
        for path, key, value in mutations:
            with self.subTest(path=path, key=key, value=value):
                report = copy.deepcopy(original)
                parent = report
                for part in path:
                    parent = parent[part]
                parent[key] = value
                with self.assertRaises(ValueError):
                    bench.validate_benchmark(report)
        with self.assertRaisesRegex(ValueError, 'unsupported'):
            bench.evaluate_report(_summary(False), _summary(True), budget_policy='other')
        with self.assertRaisesRegex(ValueError, 'pinned canonical'):
            bench.evaluate_report(_summary(False), _summary(True), host='darwin-arm64',
                                  budget_policy=bench.PROFILE_B_POLICY)

    def test_reevaluate_original_without_changing_v3(self):
        path = ARCHIVE / 'idle.json'
        raw = path.read_bytes()
        old = json.loads(raw)
        with self.assertRaisesRegex(ValueError, 'exceeded performance budgets'):
            bench.validate_benchmark(old, require_idle=True)
        report = bench.reevaluate_v3(path)
        self.assertEqual(report['provenance'], {
            'kind': 'reevaluation', 'source_version': 3,
            'source_receipt_sha256': hashlib.sha256(raw).hexdigest(),
            'source_budget_assessment': old['budget_assessment'],
        })
        for name in ('canonical', 'diversified'):
            self.assertEqual(report[name]['iterations'], 100)
            self.assertEqual(report[name]['samples'], old[name]['samples'])
        self.assertAlmostEqual(report['deltas']['cold_start_inproc_p95_pct'], 5.4363, places=4)
        self.assertAlmostEqual(report['deltas']['cold_start_inproc_p96_pct'], 4.1440, places=4)
        self.assertEqual(bench.validate_benchmark(report, require_idle=True), 'passed_idle')
        for mutation in (
            lambda r: r.update(provenance={'kind': 'measurement'}),
            lambda r: r['provenance'].update(source_receipt_sha256='a' * 64),
            lambda r: r['provenance']['source_budget_assessment'].update(cold_start_inproc_within_budget=True),
            lambda r: r['canonical']['samples'][0].update(result=1),
            lambda r: r['environment'].update(load_avg_1m_after=0.0),
        ):
            with self.subTest(line=mutation.__code__.co_firstlineno):
                changed = copy.deepcopy(report)
                mutation(changed)
                with self.assertRaises(ValueError):
                    bench.validate_benchmark(changed)
        for name in ('precision-idle.json.gz', 'quality-idle.json.gz'):
            with self.subTest(name=name):
                noisy = bench.reevaluate_v3(ARCHIVE / name)
                self.assertEqual(noisy['provenance']['kind'], 'reevaluation')
                self.assertFalse(noisy['budget_assessment']['host_idle'])
                with self.assertRaisesRegex(ValueError, 'requires an idle host|exceeded performance budgets'):
                    bench.validate_benchmark(noisy, require_idle=True)

    def test_known_samples_cannot_be_relabelled_with_another_idle_environment(self):
        for name in ('idle.json', 'precision-idle.json.gz', 'quality-idle.json.gz'):
            with self.subTest(name=name):
                report = bench.reevaluate_v3(ARCHIVE / name)
                report['provenance'] = {'kind': 'measurement'}
                report['environment']['load_avg_1m_after'] = 0.0
                report['budget_assessment'].update(host_idle=True, host_contended=False)
                with self.assertRaisesRegex(ValueError, 'original v3 receipt metadata'):
                    bench.validate_benchmark(report, require_idle=True)

    def test_reevaluation_cli_requires_exact_source_explicit_policy_and_new_output(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(bench, 'build_variant') as build, \
                mock.patch.object(bench.sys, 'stderr', new_callable=io.StringIO), \
                mock.patch.object(bench.sys, 'stdout', new_callable=io.StringIO) as stdout:
            source = Path(tmp) / 'source.json'
            raw = (ARCHIVE / 'idle.json').read_bytes()
            source.write_bytes(raw)
            output = Path(tmp) / 'new.json'
            policy = ['--budget-policy', bench.PROFILE_B_POLICY]
            replay = ['--reevaluate-v3', str(source)]
            out = ['--output', str(output)]
            for args in (replay + out, policy + replay + ['--output', str(source)],
                         policy + replay + out + ['--iterations', '25']):
                with self.assertRaises(SystemExit):
                    bench.main(args)
            self.assertEqual(source.read_bytes(), raw)
            for invalid in (raw + b' ', b'{}', json.dumps(_report()).encode()):
                source.write_bytes(invalid)
                with self.assertRaises(SystemExit):
                    bench.main(policy + replay + out)
                self.assertFalse(output.exists())
            source.write_bytes(raw)
            self.assertEqual(bench.main(policy + replay + out), 0)
            self.assertEqual(output.read_text(), stdout.getvalue())
            self.assertEqual(json.loads(output.read_text()), bench.reevaluate_v3(source))
            build.assert_not_called()

    def test_fresh_components_require_dart_head_and_matching_packaged_flutter(self):
        import write_cli_toolchain_pins as cli

        pins = {key: bench.PROFILE_B_RELEASE[key] for key in ('flutter_revision', 'engine_revision')}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(cli, 'source_pins', return_value=pins) as flutter, \
                mock.patch.object(cli, 'git', return_value=bench.PROFILE_B_IDENTITY['dart_sdk_revision']) as git:
            root = Path(tmp)
            internal = root / 'shorebird/bin/internal'
            internal.mkdir(parents=True)
            (internal / 'flutter.version').write_text(pins['flutter_revision'] + '\n')
            (internal / 'engine.version').write_text(pins['engine_revision'] + '\n')
            bench._check_profile_b_components(root)
            flutter.assert_called_once_with(root)
            git.assert_called_once_with(root / 'dart-sdk', 'rev-parse', '--verify', 'HEAD')
            git.return_value = 'a' * 40
            with self.assertRaisesRegex(ValueError, 'dart-sdk HEAD'):
                bench._check_profile_b_components(root)
            for key, name in (('flutter_revision', 'flutter.version'), ('engine_revision', 'engine.version')):
                with self.subTest(key=key):
                    (internal / name).write_text('b' * 40 + '\n')
                    with self.assertRaisesRegex(ValueError, key):
                        bench._check_profile_b_components(root)
                    flutter.return_value = {**pins, key: 'b' * 40}
                    with self.assertRaisesRegex(ValueError, key):
                        bench._check_profile_b_components(root)
                    flutter.return_value = pins
                    (internal / name).write_text(pins[key] + '\n')

    def test_fresh_cli_checks_profile_checkout_and_binaries_before_measurement(self):
        import dart_sdk_lock
        import diversification_profile as profiles

        canonical, diversified = _inputs(False), _inputs(True)
        canonical['sha256'].update(bench.PROFILE_B_BUILDS['canonical'])
        diversified['sha256'].update(bench.PROFILE_B_BUILDS['diversified'])
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(bench.sys, 'platform', 'darwin'), \
                mock.patch.object(bench.platform, 'machine', return_value='arm64'), \
                mock.patch.object(profiles, 'load_json') as load, \
                mock.patch.object(profiles, 'opcode_names', return_value=['Trap']), \
                mock.patch.object(profiles, 'check') as check, \
                mock.patch.object(dart_sdk_lock, 'check', return_value=bench.PROFILE_B_IDENTITY) as pins, \
                mock.patch.object(bench, '_check_profile_b_components') as components, \
                mock.patch.object(bench, 'build_variant') as build, \
                mock.patch.object(bench, 'run_one', return_value=_measurement()) as run, \
                mock.patch.object(bench, 'load_average', return_value=0.0), \
                mock.patch.object(bench.sys, 'stdout', new_callable=io.StringIO), \
                mock.patch.object(bench.sys, 'stderr', new_callable=io.StringIO):
            output = Path(tmp) / 'benchmark.json'
            args = ['--budget-policy', bench.PROFILE_B_POLICY, '--bytecode-profile', 'private-profile',
                    '--canonical-build', 'C', '--diversified-build', 'B', '--output', str(output)]
            load.side_effect = [{**bench.PROFILE_B_RELEASE, 'flutter_revision': 'x' * 40}]
            with self.assertRaises(SystemExit):
                bench.main(args)
            load.side_effect = [bench.PROFILE_B_RELEASE]
            pins.return_value = {**bench.PROFILE_B_IDENTITY, 'dart_sdk_revision': '0' * 40}
            with self.assertRaises(SystemExit):
                bench.main(args)
            pins.return_value = bench.PROFILE_B_IDENTITY
            components.side_effect = bench.subprocess.CalledProcessError(128, 'git')
            load.side_effect = [bench.PROFILE_B_RELEASE]
            with self.assertRaises(SystemExit):
                bench.main(args)
            components.assert_called_once_with(Path(bench.__file__).resolve().parents[1])
            components.side_effect = None
            load.side_effect = [bench.PROFILE_B_RELEASE, {'private': True}] * 3
            check.side_effect = profiles.ProfileError('foreign profile')
            with self.assertRaises(SystemExit):
                bench.main(args)
            check.assert_called_once_with({'private': True}, names=['Trap'],
                                          expect_id=bench.PROFILE_B_IDENTITY['profile_id'])
            check.side_effect = None
            build.assert_not_called()
            build.side_effect = [canonical, _inputs(True), canonical, diversified]
            with self.assertRaises(SystemExit):
                bench.main(args)
            run.assert_not_called()
            self.assertFalse(output.exists())
            self.assertEqual(bench.main(args), 0)
            receipt = json.loads(output.read_text())
            self.assertEqual(receipt['provenance'], {'kind': 'measurement'})
            self.assertEqual(bench.validate_benchmark(receipt, require_idle=True), 'passed_idle')
            self.assertNotIn('private', output.read_text())


class BenchmarkP5Test(unittest.TestCase):
    def test_percentile_and_round_trip(self) -> None:
        self.assertEqual(bench.percentile([10, 20, 30, 40, 50], 95), 48.0)
        report = json.loads(json.dumps(_report(process_wall_ms=60.0, workload_exec_ms=35.0)))
        self.assertEqual(report['version'], 3)
        self.assertEqual(report['deltas']['process_wall_p95_pct'], 200.0)
        self.assertEqual(report['deltas']['runtime_dylib_size_delta_bytes'], 1)
        self.assertEqual(report['deltas']['update_sbr_size_delta_bytes'], 1)
        self.assertEqual(bench.validate_benchmark(report, require_idle=True), 'passed_idle')

    def test_p50_passes_but_each_p95_can_fail(self) -> None:
        for metric, value, flag in (
            ('cold_start_inproc_ms', 11.0, 'cold_start_inproc_within_budget'),
            ('workload_cpu_ms', 6.0, 'cpu_within_budget'),
            ('peak_rss_kib', 23000.0, 'rss_within_budget'),
        ):
            with self.subTest(metric=metric):
                report = _report(tail={metric: value})
                self.assertEqual(report['canonical'][metric]['p50'], report['diversified'][metric]['p50'])
                self.assertFalse(report['budget_assessment'][flag])
                with self.assertRaisesRegex(ValueError, 'exceeded performance budgets'):
                    bench.validate_benchmark(report)
                report['budget_assessment'][flag] = True
                with self.assertRaisesRegex(ValueError, flag):
                    bench.validate_benchmark(report)

    def test_no_rounding_at_budget_boundary(self) -> None:
        exact = _report(cold_start_inproc_ms=10.5, workload_cpu_ms=5.25, peak_rss_kib=22000)
        self.assertEqual(bench.validate_benchmark(exact), 'passed_idle')
        # With 25 samples, p95 interpolates 20% of index 22 and 80% of index 23.
        report = _report(cold_start_inproc_ms=10.497)
        variant = report['diversified']
        for sample in variant['samples'][-2:]:
            sample['cold_start_inproc_ms'] = 10.501
        summary = bench.summarize_samples(samples=variant['samples'], **_inputs(True))
        self.assertEqual(summary['cold_start_inproc_ms']['p95'], 10.5002)
        close = bench.evaluate_report(report['canonical'], summary)
        self.assertEqual(round(close['deltas']['cold_start_inproc_p95_pct'], 2), 5.0)
        with self.assertRaisesRegex(ValueError, 'exceeded performance budgets'):
            bench.validate_benchmark(close)

    def test_unknown_or_busy_host_never_idle(self) -> None:
        for values in ({'before': 4.001}, {'after': 5}, {'before': None}, {'after': None}, {'cpus': None}):
            with self.subTest(values=values):
                report = _report(**values)
                self.assertFalse(report['budget_assessment']['host_idle'])
                self.assertEqual(bench.validate_benchmark(report), 'passed_noisy_host')
                with self.assertRaisesRegex(ValueError, 'requires an idle host'):
                    bench.validate_benchmark(report, require_idle=True)
                report['budget_assessment'].update(host_idle=True, host_contended=False)
                with self.assertRaisesRegex(ValueError, 'host_idle'):
                    bench.validate_benchmark(report)
        with mock.patch.object(bench.os, 'getloadavg', side_effect=OSError):
            self.assertIsNone(bench.load_average())

    def test_requires_matching_results_enough_samples_and_interleaving(self) -> None:
        with self.assertRaisesRegex(ValueError, 'canonical result 42 != diversified result 21'):
            _report(result=21)
        with self.assertRaisesRegex(ValueError, 'at least 25'):
            bench.validate_benchmark(_report(count=24))
        report = _report()
        report['canonical']['samples'].pop()
        with self.assertRaisesRegex(ValueError, 'uneven'):
            bench.validate_benchmark(report)
        for key, value, reason in (
            ('result', 7, 'inconsistent workload'),
            ('run_index', 3, 'interleaved'),
            ('process_wall_ms', 12.0, 'timings'),
            ('install_verify_ms', 11.0, 'timings'),
        ):
            with self.subTest(key=key):
                report = _report()
                report['canonical']['samples'][0][key] = value
                with self.assertRaisesRegex(ValueError, reason):
                    bench.validate_benchmark(report)

    def test_rejects_invalid_input_and_tampered_summaries(self) -> None:
        with self.assertRaisesRegex(ValueError, 'nonfinite benchmark delta'):
            bench.evaluate_report(_summary(False, install_verify_ms=5e-324), _summary(True))
        for mutation in (
            lambda r: r.update(version=2),
            lambda r: r.update(canonical=None),
            lambda r: r.update(host='/private/hostname'),
            lambda r: r['environment'].pop('load_avg_1m_after'),
            lambda r: r['environment'].update(load_avg_1m_before=float('nan')),
            lambda r: r['environment'].update(cpu_count=True),
            lambda r: r['environment'].update(wait_for_idle_seconds=True),
            lambda r: r['environment'].update(wait_for_idle_seconds=5, load_avg_1m_before=5.0),
            lambda r: r['budget_assessment'].update(cpu_within_budget=1),
            lambda r: r['budget_assessment'].update(rss_within_budget=False),
            lambda r: r['budgets'].update(startup_cpu_max_pct=500.0),
            lambda r: r['deltas'].update(workload_cpu_p95_pct=-1),
            lambda r: r['canonical'].update(iterations=99),
            lambda r: r['canonical']['cold_start_inproc_ms'].update(p95=1.0),
            lambda r: r['canonical']['sha256'].pop('harness'),
            lambda r: r['canonical']['sha256'].update(snapshot='x' * 64),
            lambda r: r['canonical']['sha256'].update(runtime_dylib='a' * 64),
            lambda r: r['canonical']['sizes'].update(base_sbr_bytes=False),
            lambda r: r['canonical']['samples'][0].pop('workload_cpu_ms'),
            lambda r: r['canonical']['samples'][0].update(workload_cpu_ms=True),
            lambda r: r['canonical']['samples'][0].update(peak_rss_kib=float('inf')),
            lambda r: r['canonical']['samples'][0].update(workload_exec_ms=float('nan')),
            lambda r: r['canonical']['samples'][0].update(cold_start_inproc_ms=0),
            lambda r: r['canonical']['samples'][0].update(result=False),
            lambda r: r['canonical']['samples'][0].update(install_verify_ms=-1),
            lambda r: r['canonical']['samples'][0].update(run_index=False),
        ):
            with self.subTest(line=mutation.__code__.co_firstlineno):
                report = _report()
                mutation(report)
                with self.assertRaises(ValueError):
                    bench.validate_benchmark(report)

    def test_harness_output_units_and_timing_fields(self) -> None:
        for host, raw_rss in (('darwin', 20480000), ('linux', 20000)):
            with self.subTest(host=host), mock.patch.object(bench.sys, 'platform', host), \
                    mock.patch.object(bench.time, 'perf_counter', side_effect=[0, 0.020]), \
                    mock.patch.object(bench.subprocess, 'run') as run:
                run.return_value.stdout = (
                    'RESULT=42 STARTUP_US=10000 INSTALL_US=120 WORK_US=5000 '
                    f'WORK_CPU_US=5000 MAXRSS={raw_rss}\n'
                )
                self.assertEqual(bench.run_one(dict(harness='h', snapshot='s', update_sbr='u')), _measurement())

    def test_cli_writes_over_budget_report_and_preserves_run_order(self) -> None:
        canonical = _inputs(False)
        diversified = _inputs(True)
        order = []

        def run_one(info):
            order.append('A' if info is canonical else 'B')
            return _measurement(workload_cpu_ms=5 if info is canonical else 6)

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(bench, 'build_variant', side_effect=[canonical, diversified]), \
                mock.patch.object(bench, 'run_one', side_effect=run_one), \
                mock.patch.object(bench, 'load_average', side_effect=[1.0, 2.0]), \
                mock.patch.object(bench.sys, 'stdout', new_callable=io.StringIO) as stdout:
            output = Path(tmp) / 'benchmark.json'
            result = bench.main([
                '--canonical-build', 'A', '--diversified-build', 'B',
                '--bytecode-profile', 'private-profile', '--output', str(output),
            ])
            self.assertEqual(result, 0)
            self.assertEqual(''.join(order), 'AB' * 3 + 'ABBA' * 12 + 'AB')
            rendered = output.read_text(encoding='utf-8')
            self.assertEqual(rendered, stdout.getvalue())
            self.assertNotIn('private-profile', rendered)
            self.assertNotIn(tmp, rendered)
            report = json.loads(rendered)
            self.assertNotIn('wait_for_idle_seconds', report['environment'])
            self.assertEqual(report['environment']['load_avg_1m_before'], 1.0)
            self.assertEqual(report['environment']['load_avg_1m_after'], 2.0)
            with self.assertRaisesRegex(ValueError, 'exceeded performance budgets'):
                bench.validate_benchmark(report)

    def test_waits_after_warmups_and_keeps_noisy_end_reading(self) -> None:
        loads = iter([4.001, 4.0, 5.0])
        run_counts = []

        def read_load():
            run_counts.append(run.call_count)
            return next(loads)

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(bench, 'build_variant', side_effect=[_inputs(False), _inputs(True)]), \
                mock.patch.object(bench, 'run_one', return_value=_measurement()) as run, \
                mock.patch.object(bench, 'load_average', side_effect=read_load), \
                mock.patch.object(bench.os, 'cpu_count', return_value=8), \
                mock.patch.object(bench, 'time') as clock, \
                mock.patch.object(bench.sys, 'stdout', new_callable=io.StringIO):
            clock.monotonic.side_effect = [10, 10]
            output = Path(tmp) / 'benchmark.json'
            result = bench.main([
                '--canonical-build', 'A', '--diversified-build', 'B', '--bytecode-profile', 'P',
                '--output', str(output), '--wait-for-idle-seconds', '30',
            ])
            self.assertEqual(result, 0)
            self.assertEqual(run_counts, [6, 6, 56])
            self.assertEqual(run.call_count, 56)
            clock.sleep.assert_called_once_with(5.0)
            report = json.loads(output.read_text(encoding='utf-8'))
            self.assertEqual(report['environment']['wait_for_idle_seconds'], 30)
            self.assertEqual(report['environment']['load_avg_1m_before'], 4.0)
            self.assertEqual(report['environment']['load_avg_1m_after'], 5.0)
            self.assertEqual(bench.validate_benchmark(report), 'passed_noisy_host')
            with self.assertRaisesRegex(ValueError, 'requires an idle host'):
                bench.validate_benchmark(report, require_idle=True)

    def test_idle_timeout_stops_before_measurements(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(bench, 'build_variant', side_effect=[_inputs(False), _inputs(True)]), \
                mock.patch.object(bench, 'run_one') as run, \
                mock.patch.object(bench, 'load_average', side_effect=[None, 5.0]), \
                mock.patch.object(bench.os, 'cpu_count', return_value=8), \
                mock.patch.object(bench, 'time') as clock, \
                mock.patch.object(bench.sys, 'stderr', new_callable=io.StringIO) as stderr:
            clock.monotonic.side_effect = [10, 10.5, 12]
            output = Path(tmp) / 'benchmark.json'
            result = bench.main([
                '--canonical-build', 'A', '--diversified-build', 'B', '--bytecode-profile', 'P',
                '--output', str(output), '--wait-for-idle-seconds', '2',
            ])
            self.assertEqual(result, 1)
            self.assertIn('Timed out after 2s', stderr.getvalue())
            clock.sleep.assert_called_once_with(1.5)
            self.assertEqual(run.call_count, 6)
            self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
