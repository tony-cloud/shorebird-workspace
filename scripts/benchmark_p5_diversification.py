#!/usr/bin/env python3
"""Interleaved P5 benchmark comparing canonical vs diversified AOT+bytecode builds.

Runs interleaved A/B/B/A cold processes on the same 50,000-iteration workload.
The default gate compares p95 startup to a runnable isolate, workload CPU and
peak RSS. The Flutter 3.50.4 profile B policy uses p96 for startup only.
Process wall time includes startup, workload and shutdown. Install/verification
is part of startup and is also measured separately.
"""

from __future__ import annotations

import argparse
from decimal import Decimal
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
import zlib


BENCH_DRIVER = r"""
import 'bench_body.dart';
@pragma('vm:entry-point')
int runWorkload() {
  var acc = 0;
  for (var i = 0; i < 50000; ++i) {
    acc = (acc + compute(i)) & 0x3fffffff;
  }
  return acc;
}
void main() {}
"""

BENCH_BODY_BASE = r"""
int compute(int x) => (x * 3 + 1) ^ (x >> 1);
"""

BENCH_BODY_UPDATE = r"""
class Accum {
  final int seed;
  const Accum(this.seed);
  int step(int x) => ((x * 7 + seed) ^ (x >> 2)) + 3;
}
int compute(int x) {
  final a = Accum(19);
  var v = a.step(x);
  if ((x & 3) == 0) v += a.step(x + 1);
  return v;
}
"""

BENCH_HARNESS = r"""
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sys/resource.h>
#include <vector>
#include "include/dart_api.h"
#include "include/dart_engine.h"

static void Check(Dart_Handle h) {
  if (Dart_IsError(h)) {
    std::cerr << Dart_GetError(h) << std::endl;
    std::exit(1);
  }
}

static std::vector<uint8_t> Read(const char* path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) { std::cerr << "Cannot read " << path << std::endl; std::exit(2); }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(input)), {});
}

static struct rusage Usage() {
  struct rusage ru = {};
  if (getrusage(RUSAGE_SELF, &ru) != 0) {
    std::perror("getrusage");
    std::exit(9);
  }
  return ru;
}

static int64_t CpuUs(const struct rusage& ru) {
  return (static_cast<int64_t>(ru.ru_utime.tv_sec) * 1000000LL + ru.ru_utime.tv_usec) +
         (static_cast<int64_t>(ru.ru_stime.tv_sec) * 1000000LL + ru.ru_stime.tv_usec);
}

int main(int argc, char** argv) {
  if (argc != 3) return 2;
  using clock = std::chrono::steady_clock;
  const auto t0 = clock::now();
  const auto sbr = Read(argv[2]);
  char* error = nullptr;
  if (!DartEngine_Init(&error)) { std::cerr << error << std::endl; return 3; }
  const auto snapshot = DartEngine_AotSnapshotFromFile(argv[1], &error);
  if (error) { std::cerr << error << std::endl; return 4; }
  Dart_InitializeParams init = {};
  init.version = DART_INITIALIZE_PARAMS_CURRENT_VERSION;
  error = Dart_Initialize(&init);
  if (error) { std::cerr << error << std::endl; return 5; }
  Dart_IsolateFlags flags;
  Dart_IsolateFlagsInitialize(&flags);
  auto isolate = Dart_CreateIsolateGroup(
      snapshot.script_uri, "bench", snapshot.snapshot_data, snapshot.snapshot_text,
      &flags, nullptr, nullptr, &error);
  if (error || !isolate) { std::cerr << (error ? error : "null") << std::endl; return 6; }
  Dart_EnterScope();
  const auto t_install0 = clock::now();
  Check(Dart_ReloadBytecodePatch(sbr.data(), sbr.size()));
  const auto t_install1 = clock::now();
  Dart_ExitScope();
  Dart_ExitIsolate();
  error = Dart_IsolateMakeRunnable(isolate);
  if (error) { std::cerr << error << std::endl; return 7; }
  Dart_EnterIsolate(isolate);
  Dart_EnterScope();
  const auto t_ready = clock::now();
  auto library = Dart_RootLibrary();
  auto entry = Dart_NewStringFromCString("runWorkload");
  const auto cpu0 = CpuUs(Usage());
  const auto t_work0 = clock::now();
  auto res = Dart_Invoke(library, entry, 0, nullptr);
  const auto t_work1 = clock::now();
  const auto cpu1 = CpuUs(Usage());
  Check(res);
  int64_t val = 0;
  Check(Dart_IntegerToInt64(res, &val));
  Dart_ExitScope();
  Dart_ShutdownIsolate();
  DartEngine_Shutdown();
  error = Dart_Cleanup();
  if (error) { std::cerr << error << std::endl; return 8; }
  const auto peak_rss = Usage().ru_maxrss;
  auto us = [](auto a, auto b) {
    return std::chrono::duration_cast<std::chrono::microseconds>(b - a).count();
  };
  std::cout << "RESULT=" << val
            << " STARTUP_US=" << us(t0, t_ready)
            << " INSTALL_US=" << us(t_install0, t_install1)
            << " WORK_US=" << us(t_work0, t_work1)
            << " WORK_CPU_US=" << (cpu1 - cpu0)
            << " MAXRSS=" << peak_rss << std::endl;
  return 0;
}
"""

STARTUP_CPU_MAX_PCT = 5.0
RSS_MAX_PCT = 10.0
PROFILE_B_POLICY = 'flutter-3.50.4-profile-b'
PROFILE_B_STARTUP_MAX_PCT = 6.0
PROFILE_B_HOST = 'darwin-arm64'
PROFILE_B_RELEASE = {
    'flutter_version': '3.50.4',
    'flutter_revision': 'd3e05edbf6a60122a6d1aa57bd1f34e498c91419',
    'engine_revision': 'abce8153932c84e0322803c3dfd16611150945b2',
}
PROFILE_B_IDENTITY = {
    **PROFILE_B_RELEASE,
    'dart_sdk_revision': 'e5239acff8f2e3ec3cc2cc90aa072ae44cff5b32',
    'profile_id': 'sha256:adfec2fc7603a8bf27e158ca19ca6c90b7ad4e4e9ab3f3d3cbc5aec90e8bd676',
}
# Stable inputs from hardening-p5-profile-b-3504-20270101. The harness,
# snapshots and patches are generated in each run's temporary directory.
PROFILE_B_BUILDS = {
    'canonical': {
        'dart': '63aa8148a6a5993e1cd63ed0d625f7b43b65b24be5b5c78a6448d6e6521481e7',
        'gen_snapshot': 'b2edb7e7d7fd366c0f4b4e5b1534c97b700c92c00812a34e8ddba21273ff317b',
        'platform_dill': '7ca84e83a164d85ac0776240023622c50273b51a901f3a7d424f0a5cc7894c1e',
        'runtime_dylib': '4a4763dc9151f374514c71eeaba73410a8d74620fae0c8aa27b5752360a3a911',
    },
    'diversified': {
        'dart': 'a5c869ffa5e84c7dff77b7b996188946c4955d0bce8e17b8729af60d3311a647',
        'gen_snapshot': 'be24fbdc7be03dccfd3cd3a834b2feedd5f1417daffe33520a8f64c96f994258',
        'platform_dill': '7ca84e83a164d85ac0776240023622c50273b51a901f3a7d424f0a5cc7894c1e',
        'runtime_dylib': '62849b634476370fd44812864b2959909517fba2ba54781b81ee9c09bec54be1',
    },
}
# Map paired sample digests to the uncompressed idle, precision-idle and
# quality-idle v3 receipt digests. This identifies exact sample reuse only.
PROFILE_B_ARCHIVES = {
    'b73e059a723bc8b3a856f47ed84274d4ba45cba19c463fa1261a019cf0f3fd3e':
        '29d4f55dda98b686f08ebfe224d16019edef864d49bd51b656dcf0272ec03e7e',
    '6ea3c6b903d26019307448b28d96ca48c599de1cc73bdcd0786afcb39b7523fb':
        '49b9d5502efffd3aee23bedd749a9e7d425d541e835418566e54d62afd6aa58a',
    'da319c579143ba108e7015c57b4aac934222c406b38c8155198715a400142e11':
        'e32bfb56cfbaeaf54d47743dd9e52953caf08a66ffc72d6c68777f900ee5557f',
}
MIN_ITERATIONS = 25
METRICS = (
    'cold_start_inproc_ms', 'install_verify_ms', 'workload_exec_ms',
    'workload_cpu_ms', 'process_wall_ms', 'peak_rss_kib',
)
ARTIFACT_KEYS = ('runtime_dylib', 'snapshot', 'base_sbr', 'update_sbr')
HASH_KEYS = (*ARTIFACT_KEYS, 'dart', 'gen_snapshot', 'platform_dill', 'harness')
METHODOLOGY = (
    'Interleaved A/B/B/A cold processes after 3 warmups per variant, '
    '50,000 bytecode iterations. Startup ends at the runnable isolate. '
    'steady_clock measures startup, install and invocation. getrusage(RUSAGE_SELF) '
    'measures invocation CPU and process peak RSS. Idle requires both one-minute '
    'load averages at or below half the logical CPU count.'
)


def run_index(i: int, *, diversified: bool) -> int:
    """Global zero-based position of a variant's ith measured process."""
    return 2 * i + (i % 2 ^ int(diversified))


def percentile(values: list[float], p: int) -> float:
    if not values:
        raise ValueError('percentile requires at least one value')
    ordered = sorted(values)
    i, remainder = divmod((len(ordered) - 1) * p, 100)
    if not remainder:
        return ordered[i]
    # Interpolate the recorded decimal measurements before comparing to a budget.
    low, high = Decimal(str(ordered[i])), Decimal(str(ordered[i + 1]))
    return float(low + (high - low) * remainder / 100)


def pct_delta(base: float, cand: float) -> float:
    baseline = Decimal(str(base))
    delta = float((Decimal(str(cand)) - baseline) * 100 / baseline)
    if not math.isfinite(delta):
        raise ValueError('nonfinite benchmark delta')
    return delta


def _positive_number(value: object) -> bool:
    return type(value) in (float, int) and 0 < value <= sys.maxsize and math.isfinite(value)


def _is_idle(load: float | None, cpu_count: int | None) -> bool:
    return cpu_count is not None and load is not None and load <= cpu_count / 2


def summarize_samples(sizes: dict[str, int], samples: list[dict], *, sha256: dict[str, str]) -> dict:
    if not isinstance(samples, list) or not samples:
        raise ValueError('samples must be a non-empty list')
    if (not isinstance(sizes, dict) or sizes.keys() != {f'{key}_bytes' for key in ARTIFACT_KEYS}
            or any(type(size) is not int or size <= 0 for size in sizes.values())):
        raise ValueError('expected positive artifact sizes')
    if (not isinstance(sha256, dict) or sha256.keys() != set(HASH_KEYS)
            or any(not isinstance(h, str) or not re.fullmatch('[a-f0-9]{64}', h) for h in sha256.values())):
        raise ValueError('missing or invalid binary input SHA-256')
    for sample in samples:
        if not isinstance(sample, dict) or sample.keys() != {'result', 'run_index', *METRICS}:
            raise ValueError('invalid sample fields')
        if type(sample['result']) is not int or not 0 <= sample['result'] <= 0x3fffffff:
            raise ValueError('invalid workload result')
        if type(sample['run_index']) is not int:
            raise ValueError('invalid sample run_index')
        for metric in METRICS:
            if not _positive_number(sample[metric]):
                raise ValueError(f'{metric} must be positive and finite')
        if (sample['install_verify_ms'] > sample['cold_start_inproc_ms']
                or sample['cold_start_inproc_ms'] + sample['workload_exec_ms'] > sample['process_wall_ms']):
            raise ValueError('inconsistent sample timings')
    results = {s['result'] for s in samples}
    if len(results) != 1:
        raise ValueError('inconsistent workload results')
    summary = {
        'iterations': len(samples),
        'workload_result': next(iter(results)),
        'sizes': sizes,
        'sha256': sha256,
        'samples': samples,
    }
    for metric in METRICS:
        values = [s[metric] for s in samples]
        summary[metric] = {f'p{p}': percentile(values, p) for p in (50, 95)}
    return summary


def evaluate_report(
    canonical: dict,
    diversified: dict,
    *,
    load_avg_1m_before: float | None = None,
    load_avg_1m_after: float | None = None,
    cpu_count: int | None = None,
    host: str | None = None,
    wait_for_idle_seconds: int = 0,
    budget_policy: str | None = None,
) -> dict:
    if canonical['workload_result'] != diversified['workload_result']:
        raise ValueError(
            f"canonical result {canonical['workload_result']} != diversified result {diversified['workload_result']}"
        )
    if canonical['iterations'] != diversified['iterations']:
        raise ValueError('uneven sample counts')
    for is_diversified, variant in enumerate((canonical, diversified)):
        for i, sample in enumerate(variant['samples']):
            if sample['run_index'] != run_index(i, diversified=bool(is_diversified)):
                raise ValueError('sample order is not interleaved A/B/B/A')
    if cpu_count is not None and (type(cpu_count) is not int or not 0 < cpu_count <= sys.maxsize):
        raise ValueError('invalid CPU count')
    loads = (load_avg_1m_before, load_avg_1m_after)
    for load in loads:
        if load is not None and (type(load) not in (int, float) or not 0 <= load <= sys.maxsize):
            raise ValueError('invalid host load')
    idle = all(_is_idle(load, cpu_count) for load in loads)
    if type(wait_for_idle_seconds) is not int or not 0 <= wait_for_idle_seconds <= sys.maxsize:
        raise ValueError('invalid idle wait duration')
    environment = {
        'cpu_count': cpu_count,
        'load_avg_1m_before': load_avg_1m_before,
        'load_avg_1m_after': load_avg_1m_after,
    }
    if wait_for_idle_seconds:
        if not _is_idle(load_avg_1m_before, cpu_count):
            raise ValueError('idle wait requires a measured idle baseline')
        environment['wait_for_idle_seconds'] = wait_for_idle_seconds
    deltas = {
        f"{metric.rsplit('_', 1)[0]}_{p}_pct": pct_delta(canonical[metric][p], diversified[metric][p])
        for metric in METRICS for p in ('p50', 'p95')
    }
    for key in ('update_sbr', 'runtime_dylib'):
        deltas[f'{key}_size_delta_bytes'] = (
            diversified['sizes'][f'{key}_bytes'] - canonical['sizes'][f'{key}_bytes']
        )
    assessment = {
        'cpu_within_budget': deltas['workload_cpu_p95_pct'] <= STARTUP_CPU_MAX_PCT,
        'cold_start_inproc_within_budget': deltas['cold_start_inproc_p95_pct'] <= STARTUP_CPU_MAX_PCT,
        'rss_within_budget': deltas['peak_rss_p95_pct'] <= RSS_MAX_PCT,
        'host_idle': idle,
        'host_contended': not idle,
        'device_frame_time': 'unmeasured (host harness has no Flutter rasterizer)',
    }
    report = {
        'schema': 'open-shorebird.p5-benchmark',
        'version': 3,
        'host': f'{sys.platform}-{platform.machine()}' if host is None else host,
        'environment': environment,
        'methodology': METHODOLOGY,
        'canonical': canonical,
        'diversified': diversified,
        'deltas': deltas,
        'budgets': {'startup_cpu_max_pct': STARTUP_CPU_MAX_PCT, 'rss_max_pct': RSS_MAX_PCT},
        'budget_assessment': assessment,
    }
    if budget_policy is None:
        return report
    if budget_policy != PROFILE_B_POLICY:
        raise ValueError('unsupported P5 benchmark budget policy')
    return _profile_b_report(report)


def _render(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + '\n'


def _check_profile_b_builds(canonical: dict, diversified: dict) -> None:
    for name, variant in (('canonical', canonical), ('diversified', diversified)):
        for key, expected in PROFILE_B_BUILDS[name].items():
            if variant['sha256'][key] != expected:
                raise ValueError(f'{PROFILE_B_POLICY} requires the pinned {name} {key} SHA-256')


def _profile_b_report(v3: dict) -> dict:
    if v3['host'] != PROFILE_B_HOST:
        raise ValueError(f'{PROFILE_B_POLICY} requires {PROFILE_B_HOST}')
    _check_profile_b_builds(v3['canonical'], v3['diversified'])
    samples = [v3[name]['samples'] for name in ('canonical', 'diversified')]
    encoded = json.dumps(samples, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
    source = PROFILE_B_ARCHIVES.get(hashlib.sha256(encoded).hexdigest())
    provenance = {'kind': 'measurement'}
    if source is not None:
        if hashlib.sha256(_render(v3).encode('utf-8')).hexdigest() != source:
            raise ValueError('archived samples require the original v3 receipt metadata')
        provenance = {
            'kind': 'reevaluation', 'source_version': 3, 'source_receipt_sha256': source,
            'source_budget_assessment': v3['budget_assessment'],
        }
    report = {
        **v3, 'version': 4, 'budget_policy': PROFILE_B_POLICY,
        'identity': PROFILE_B_IDENTITY.copy(), 'provenance': provenance,
        'budgets': {
            'startup_p96_max_pct': PROFILE_B_STARTUP_MAX_PCT,
            'cpu_p95_max_pct': STARTUP_CPU_MAX_PCT,
            'rss_p95_max_pct': RSS_MAX_PCT,
        },
    }
    metric = 'cold_start_inproc_ms'
    for name in ('canonical', 'diversified'):
        variant = v3[name]
        p96 = percentile([sample[metric] for sample in variant['samples']], 96)
        report[name] = {**variant, metric: {**variant[metric], 'p96': p96}}
    delta = pct_delta(report['canonical'][metric]['p96'], report['diversified'][metric]['p96'])
    report['deltas'] = {**v3['deltas'], 'cold_start_inproc_p96_pct': delta}
    report['budget_assessment'] = {
        **v3['budget_assessment'], 'cold_start_inproc_within_budget': delta <= PROFILE_B_STARTUP_MAX_PCT,
    }
    return report


def _check_report(actual: object, expected: object, field: str) -> None:
    # JSON booleans compare equal to 0 and 1 in Python.
    if type(actual) is not type(expected):
        raise ValueError(f'invalid type for {field}')
    if isinstance(expected, dict):
        if actual.keys() != expected.keys():
            raise ValueError(f'missing or unexpected fields in {field}')
        for key, value in expected.items():
            _check_report(actual[key], value, f'{field}.{key}')
    elif actual != expected:
        raise ValueError(f'inconsistent {field}')


def _recompute(report: dict) -> dict:
    """Check the entire receipt before deciding whether its budgets passed."""
    if (not isinstance(report, dict) or report.get('schema') != 'open-shorebird.p5-benchmark'
            or type(report.get('version')) is not int or report['version'] not in (3, 4)):
        raise ValueError('expected open-shorebird.p5-benchmark version 3 or 4')
    host = report.get('host')
    if not isinstance(host, str) or not re.fullmatch(r'(darwin|linux)-[A-Za-z0-9_]+', host):
        raise ValueError('invalid benchmark host')
    variants = []
    try:
        for name in ('canonical', 'diversified'):
            variant = report[name]
            variants.append(summarize_samples(variant['sizes'], variant['samples'], sha256=variant['sha256']))
        env = report['environment']
        expected = evaluate_report(
            *variants, host=host, cpu_count=env['cpu_count'],
            load_avg_1m_before=env['load_avg_1m_before'], load_avg_1m_after=env['load_avg_1m_after'],
            wait_for_idle_seconds=env.get('wait_for_idle_seconds', 0),
            budget_policy=PROFILE_B_POLICY if report['version'] == 4 else None,
        )
    except (KeyError, TypeError, OverflowError) as exc:
        raise ValueError(f'missing or malformed benchmark input: {exc}') from exc
    _check_report(report, expected, 'benchmark')
    if variants[0]['iterations'] < MIN_ITERATIONS:
        raise ValueError(f'P5 benchmark requires at least {MIN_ITERATIONS} samples per variant')
    for key in ('runtime_dylib', 'base_sbr', 'update_sbr'):
        if variants[0]['sha256'][key] == variants[1]['sha256'][key]:
            raise ValueError(f'identical canonical and diversified {key} hashes')
    return expected


def reevaluate_v3(path: Path) -> dict:
    """Reassess an exact archived v3 run, including one that exceeded its budgets."""
    raw = path.read_bytes()
    if path.suffix == '.gz':
        raw = gzip.decompress(raw)
    if hashlib.sha256(raw).hexdigest() not in PROFILE_B_ARCHIVES.values():
        raise ValueError('expected an original archived Flutter 3.50.4 profile B v3 receipt')
    return _profile_b_report(_recompute(json.loads(raw)))


def validate_benchmark(report: dict, *, require_idle: bool = False) -> str:
    """Recompute a v3 or v4 receipt from raw data and enforce the host budgets."""
    expected = _recompute(report)
    assessment = expected['budget_assessment']
    exceeded = [key for key, ok in assessment.items() if key.endswith('_within_budget') and not ok]
    if exceeded:
        raise ValueError(f"P5 benchmark exceeded performance budgets: {', '.join(exceeded)}")
    if require_idle and not assessment['host_idle']:
        raise ValueError('P5 benchmark requires an idle host with measured load before and after')
    return 'passed_idle' if assessment['host_idle'] else 'passed_noisy_host'


def build_variant(root: Path, build_dir: Path, work: Path, profile: Path | None) -> dict:
    is_macos = sys.platform == 'darwin'
    lib_name = 'libdart_engine_aot_shared_product.dylib' if is_macos else 'libdart_engine_aot_shared_product.so'
    dart = build_dir / 'dart'
    gen_snapshot = build_dir / 'gen_snapshot_product'
    platform_dill = build_dir / 'vm_platform_product.dill'
    runtime_lib = build_dir / lib_name
    for path in (dart, gen_snapshot, platform_dill, runtime_lib):
        if not path.is_file():
            raise FileNotFoundError(f'Missing {path}')

    sys.path.insert(0, str(root / 'dart-sdk' / 'tools'))
    from test_aot_full_replacement import digest_artifact, host_abi
    abi = host_abi(runtime_lib, gen_snapshot, platform_dill, True)

    work.mkdir(parents=True, exist_ok=True)
    driver = work / 'driver.dart'
    body = work / 'bench_body.dart'
    driver.write_text(BENCH_DRIVER, encoding='utf-8')
    body.write_text(BENCH_BODY_BASE, encoding='utf-8')

    pflags = [f'--bytecode-profile={profile.resolve()}'] if profile else []
    full = ['--shorebird-full-replacement', f'--shorebird-host-abi={abi}']
    bc_cmd = [
        str(dart), str(root / 'dart-sdk' / 'pkg' / 'dart2bytecode' / 'bin' / 'dart2bytecode.dart'),
        '-Ddart.vm.product=true', f'--platform={platform_dill}', *full, *pflags,
    ]
    base_sbr = work / 'base.sbr'
    subprocess.run([*bc_cmd, '-o', str(base_sbr), str(driver)], cwd=root / 'dart-sdk', check=True)

    dill = work / 'native.dill'
    subprocess.run([
        str(dart), str(root / 'dart-sdk' / 'pkg' / 'vm' / 'bin' / 'gen_kernel.dart'),
        '--aot', '--no-tfa', '-Ddart.vm.product=true', *full,
        f'--shorebird-replacement-base={base_sbr}',
        f'--platform={platform_dill}', f'--output={dill}', str(driver),
    ], cwd=root / 'dart-sdk', check=True)

    snapshot = work / 'native.snapshot'
    snap_kind = 'app-aot-macho-dylib' if is_macos else 'app-aot-elf'
    snap_flag = f'--macho={snapshot}' if is_macos else f'--elf={snapshot}'
    subprocess.run([
        str(gen_snapshot), f'--snapshot-kind={snap_kind}',
        '--shorebird-full-replacement', snap_flag, str(dill),
    ], cwd=root / 'dart-sdk', check=True)
    if is_macos:
        subprocess.run(['codesign', '--force', '--sign', '-', str(snapshot)], check=True, capture_output=True)

    body.write_text(BENCH_BODY_UPDATE, encoding='utf-8')
    update_sbr = work / 'update.sbr'
    subprocess.run([*bc_cmd, f'--patch-base={base_sbr}', '-o', str(update_sbr), str(driver)],
                   cwd=root / 'dart-sdk', check=True)

    harness_cc = work / 'bench_harness.cc'
    harness_cc.write_text(BENCH_HARNESS, encoding='utf-8')
    harness_bin = work / 'bench_harness'
    subprocess.run([
        'c++', '-std=c++17', '-O2',
        f'-I{root / "dart-sdk" / "runtime"}', f'-I{root / "dart-sdk" / "runtime" / "engine"}',
        str(harness_cc), f'-L{build_dir}', '-ldart_engine_aot_shared_product',
        f'-Wl,-rpath,{build_dir}', '-o', str(harness_bin),
    ], check=True)

    artifacts = {
        'runtime_dylib': runtime_lib,
        'harness': harness_bin,
        'snapshot': snapshot,
        'base_sbr': base_sbr,
        'update_sbr': update_sbr,
        'dart': dart,
        'gen_snapshot': gen_snapshot,
        'platform_dill': platform_dill,
    }
    return {
        **artifacts,
        'sizes': {f'{key}_bytes': artifacts[key].stat().st_size for key in ARTIFACT_KEYS},
        'sha256': {key: digest_artifact(artifacts[key]) for key in HASH_KEYS},
    }


def run_one(info: dict) -> dict:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(info['harness']), str(info['snapshot']), str(info['update_sbr'])],
        capture_output=True, text=True, check=True,
    )
    t1 = time.perf_counter()
    m = re.search(
        r'RESULT=(\d+)\s+STARTUP_US=(\d+)\s+INSTALL_US=(\d+)\s+WORK_US=(\d+)\s+WORK_CPU_US=(\d+)\s+MAXRSS=(\d+)',
        proc.stdout,
    )
    if not m:
        raise RuntimeError(f'Missing benchmark output: {proc.stdout}')
    raw_rss = int(m.group(6))
    # macOS ru_maxrss is in bytes; Linux ru_maxrss is in KiB.
    rss_kib = raw_rss / 1024.0 if sys.platform == 'darwin' else float(raw_rss)
    return {
        'result': int(m.group(1)),
        'cold_start_inproc_ms': int(m.group(2)) / 1000.0,
        'install_verify_ms': int(m.group(3)) / 1000.0,
        'workload_exec_ms': int(m.group(4)) / 1000.0,
        'workload_cpu_ms': int(m.group(5)) / 1000.0,
        'process_wall_ms': (t1 - t0) * 1000.0,
        'peak_rss_kib': rss_kib,
    }


def load_average() -> float | None:
    try:
        load = os.getloadavg()[0]
    except (AttributeError, OSError):
        return None
    return load if math.isfinite(load) and load >= 0 else None


def baseline_load(cpu_count: int | None, wait_seconds: int) -> float | None:
    if not wait_seconds:
        return load_average()
    deadline = time.monotonic() + wait_seconds
    while True:
        load = load_average()
        if _is_idle(load, cpu_count):
            return load
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f'Timed out after {wait_seconds}s waiting for idle load '
                f'(1m load={load}, logical CPUs={cpu_count}). No samples were measured.'
            )
        time.sleep(min(5.0, remaining))


def _check_profile_b_components(root: Path) -> None:
    from write_cli_toolchain_pins import git, source_pins

    pins = source_pins(root)
    for key in ('flutter_revision', 'engine_revision'):
        path = root / 'shorebird/bin/internal' / key.replace('_revision', '.version')
        if pins[key] != PROFILE_B_RELEASE[key] or path.read_text(encoding='utf-8').strip() != pins[key]:
            raise ValueError(f'{PROFILE_B_POLICY} requires matching checkout and packaged {key}')
    if git(root / 'dart-sdk', 'rev-parse', '--verify', 'HEAD') != PROFILE_B_IDENTITY['dart_sdk_revision']:
        raise ValueError(f'{PROFILE_B_POLICY} requires the pinned dart-sdk HEAD')


def _check_profile_b_checkout(root: Path, profile: Path) -> None:
    import dart_sdk_lock
    import diversification_profile

    if f'{sys.platform}-{platform.machine()}' != PROFILE_B_HOST:
        raise ValueError(f'{PROFILE_B_POLICY} requires {PROFILE_B_HOST}')
    release = diversification_profile.load_json(root / 'shorebird/bin/internal/flutter.release.json')
    _check_report(release, PROFILE_B_RELEASE, 'Flutter release')
    lock = dart_sdk_lock.check(root / 'flutter')
    for key in ('engine_revision', 'dart_sdk_revision'):
        if lock[key] != PROFILE_B_IDENTITY[key]:
            raise ValueError(f'{PROFILE_B_POLICY} requires the pinned {key}')
    _check_profile_b_components(root)
    diversification_profile.check(
        diversification_profile.load_json(profile), names=diversification_profile.opcode_names(),
        expect_id=PROFILE_B_IDENTITY['profile_id'],
    )


def _write_report(path: Path, report: dict, *, exclusive: bool = False) -> None:
    rendered = _render(report)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x' if exclusive else 'w', encoding='utf-8') as output:
        output.write(rendered)
    print(rendered, end='')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--budget-policy', choices=[PROFILE_B_POLICY],
                        help='opt into the pinned v4 budget policy (default: v3)')
    parser.add_argument('--reevaluate-v3', type=Path, metavar='RECEIPT',
                        help='apply the selected policy to an archived profile B v3 JSON or JSON.gz')
    parser.add_argument('--canonical-build', type=Path)
    parser.add_argument('--diversified-build', type=Path)
    parser.add_argument('--bytecode-profile', type=Path)
    parser.add_argument('--iterations', type=int, help='measured pairs (default: 25)')
    parser.add_argument(
        '--wait-for-idle-seconds', type=int, metavar='N',
        help='after warmups, wait up to N seconds for 1m load at or below half the logical CPU count '
             '(default 0 skips waiting). On timeout, exit before measuring.',
    )
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, help='optional parent dir for temporary build artifacts')
    args = parser.parse_args(argv)
    builds = (args.canonical_build, args.diversified_build, args.bytecode_profile)
    if args.reevaluate_v3:
        if not args.budget_policy:
            parser.error('--reevaluate-v3 requires --budget-policy')
        if any(value is not None for value in (*builds, args.work_dir, args.iterations, args.wait_for_idle_seconds)):
            parser.error('--reevaluate-v3 cannot be combined with measurement options')
        try:
            _write_report(args.output, reevaluate_v3(args.reevaluate_v3), exclusive=True)
        except (OSError, ValueError, EOFError, zlib.error) as exc:
            parser.error(str(exc))
        return 0
    if not all(builds):
        parser.error('measurement requires --canonical-build, --diversified-build and --bytecode-profile')
    if args.iterations is None:
        args.iterations = MIN_ITERATIONS
    if args.wait_for_idle_seconds is None:
        args.wait_for_idle_seconds = 0
    if args.iterations < 1:
        parser.error('--iterations must be >= 1')
    if not 0 <= args.wait_for_idle_seconds <= sys.maxsize:
        parser.error('--wait-for-idle-seconds must be a nonnegative duration in seconds')
    if sys.platform not in ('darwin', 'linux'):
        parser.error('the host harness requires macOS or Linux')

    root = Path(__file__).resolve().parent.parent
    if args.budget_policy:
        try:
            _check_profile_b_checkout(root, args.bytecode_profile)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            parser.error(str(exc))
    tmp_parent = str(args.work_dir) if args.work_dir else None
    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='p5-bench-', dir=tmp_parent) as td:
        work = Path(td)
        c_info = build_variant(root, args.canonical_build.resolve(), work / 'canonical', None)
        d_info = build_variant(root, args.diversified_build.resolve(), work / 'diversified', args.bytecode_profile.resolve())
        if args.budget_policy:
            try:
                _check_profile_b_builds(c_info, d_info)
            except ValueError as exc:
                parser.error(str(exc))
        for _ in range(3):
            run_one(c_info)
            run_one(d_info)
        variants = (c_info, d_info)
        samples = ([], [])
        cpu_count = os.cpu_count()
        try:
            load_before = baseline_load(cpu_count, args.wait_for_idle_seconds)
        except TimeoutError as exc:
            print(exc, file=sys.stderr)
            return 1
        for i in range(args.iterations):
            order = (0, 1) if i % 2 == 0 else (1, 0)
            for index, variant in enumerate(order, start=2 * i):
                samples[variant].append({'run_index': index, **run_one(variants[variant])})
        load_after = load_average()
        summaries = [
            summarize_samples(info['sizes'], measured, sha256=info['sha256'])
            for info, measured in zip(variants, samples)
        ]

    report = evaluate_report(
        *summaries, load_avg_1m_before=load_before, load_avg_1m_after=load_after, cpu_count=cpu_count,
        wait_for_idle_seconds=args.wait_for_idle_seconds, budget_policy=args.budget_policy,
    )
    _write_report(args.output, report)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
