#!/usr/bin/env python3
"""Interleaved P5 benchmark comparing canonical vs diversified AOT+bytecode builds.

Runs interleaved A/B/B/A cold processes on an identical 50,000-iteration
bytecode workload and records:
  - in-process cold-start p50/p95 (`std::chrono::steady_clock`)
  - process wall-clock cold-start p50/p95
  - patch install/verify time p50/p95
  - bytecode workload execution time p50/p95
  - user+sys CPU time p50/p95 (`getrusage(RUSAGE_SELF)`)
  - peak RSS KiB p50/p95 (`/usr/bin/time -l` on macOS or `ru_maxrss`)
  - artifact sizes (`runtime_dylib`, `snapshot`, `base.sbr`, `update.sbr`)
  - host load average and budget evaluation (5% CPU/startup, 10% RSS)
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time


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
  const auto t_work0 = clock::now();
  auto res = Dart_Invoke(Dart_RootLibrary(), Dart_NewStringFromCString("runWorkload"), 0, nullptr);
  Check(res);
  int64_t val = 0;
  Check(Dart_IntegerToInt64(res, &val));
  const auto t_work1 = clock::now();
  Dart_ExitScope();
  Dart_ShutdownIsolate();
  DartEngine_Shutdown();
  error = Dart_Cleanup();
  if (error) { std::cerr << error << std::endl; return 8; }
  const auto t1 = clock::now();
  struct rusage ru = {};
  getrusage(RUSAGE_SELF, &ru);
  const int64_t cpu_us =
      (static_cast<int64_t>(ru.ru_utime.tv_sec) * 1000000LL + ru.ru_utime.tv_usec) +
      (static_cast<int64_t>(ru.ru_stime.tv_sec) * 1000000LL + ru.ru_stime.tv_usec);
  auto us = [](auto a, auto b) {
    return std::chrono::duration_cast<std::chrono::microseconds>(b - a).count();
  };
  std::cout << "RESULT=" << val
            << " TOTAL_US=" << us(t0, t1)
            << " INSTALL_US=" << us(t_install0, t_install1)
            << " WORK_US=" << us(t_work0, t_work1)
            << " CPU_US=" << cpu_us
            << " MAXRSS=" << ru.ru_maxrss << std::endl;
  return 0;
}
"""

STARTUP_CPU_MAX_PCT = 5.0
RSS_MAX_PCT = 10.0


def percentile(values: list[float], p: float) -> float:
    if not values:
        raise ValueError('percentile requires at least one value')
    ordered = sorted(values)
    k = (len(ordered) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def pct_delta(base: float, cand: float) -> float:
    return round(((cand - base) / base) * 100.0, 2) if base else 0.0


def summarize_samples(sizes: dict[str, int], samples: list[dict]) -> dict:
    if not samples:
        raise ValueError('samples must be non-empty')
    results = {s['result'] for s in samples}
    if len(results) != 1:
        raise ValueError(f'inconsistent workload results: {sorted(results)}')
    inproc = [s['inproc_ms'] for s in samples]
    wall = [s['wall_ms'] for s in samples]
    install = [s['install_ms'] for s in samples]
    work = [s['work_ms'] for s in samples]
    cpu = [s['cpu_ms'] for s in samples]
    rss = [s['rss_kb'] for s in samples]
    return {
        'iterations': len(samples),
        'workload_result': next(iter(results)),
        'sizes': sizes,
        'cold_start_inproc_ms': {'p50': round(percentile(inproc, 50), 3), 'p95': round(percentile(inproc, 95), 3)},
        'cold_start_wall_ms': {'p50': round(percentile(wall, 50), 3), 'p95': round(percentile(wall, 95), 3)},
        'install_verify_ms': {'p50': round(percentile(install, 50), 3), 'p95': round(percentile(install, 95), 3)},
        'workload_exec_ms': {'p50': round(percentile(work, 50), 3), 'p95': round(percentile(work, 95), 3)},
        'cpu_rusage_ms': {'p50': round(percentile(cpu, 50), 3), 'p95': round(percentile(cpu, 95), 3)},
        'peak_rss_kib': {'p50': round(percentile(rss, 50), 1), 'p95': round(percentile(rss, 95), 1)},
    }


def evaluate_report(
    canonical: dict,
    diversified: dict,
    *,
    load_avg_1m: float | None = None,
    cpu_count: int | None = None,
) -> dict:
    if canonical['workload_result'] != diversified['workload_result']:
        raise ValueError(
            f"canonical result {canonical['workload_result']} != diversified result {diversified['workload_result']}"
        )
    deltas = {
        'cold_start_inproc_p50_pct': pct_delta(canonical['cold_start_inproc_ms']['p50'], diversified['cold_start_inproc_ms']['p50']),
        'cold_start_inproc_p95_pct': pct_delta(canonical['cold_start_inproc_ms']['p95'], diversified['cold_start_inproc_ms']['p95']),
        'cold_start_wall_p50_pct': pct_delta(canonical['cold_start_wall_ms']['p50'], diversified['cold_start_wall_ms']['p50']),
        'cold_start_wall_p95_pct': pct_delta(canonical['cold_start_wall_ms']['p95'], diversified['cold_start_wall_ms']['p95']),
        'install_verify_p50_pct': pct_delta(canonical['install_verify_ms']['p50'], diversified['install_verify_ms']['p50']),
        'workload_exec_p50_pct': pct_delta(canonical['workload_exec_ms']['p50'], diversified['workload_exec_ms']['p50']),
        'cpu_rusage_p50_pct': pct_delta(canonical['cpu_rusage_ms']['p50'], diversified['cpu_rusage_ms']['p50']),
        'peak_rss_p50_pct': pct_delta(canonical['peak_rss_kib']['p50'], diversified['peak_rss_kib']['p50']),
        'update_sbr_size_delta_bytes': diversified['sizes']['update_sbr_bytes'] - canonical['sizes']['update_sbr_bytes'],
        'runtime_dylib_size_delta_bytes': diversified['sizes']['runtime_dylib_bytes'] - canonical['sizes']['runtime_dylib_bytes'],
    }
    contended = bool(load_avg_1m is not None and cpu_count and load_avg_1m > max(2.0, cpu_count * 0.5))
    assessment = {
        'cpu_within_budget': deltas['cpu_rusage_p50_pct'] <= STARTUP_CPU_MAX_PCT,
        'cold_start_inproc_within_budget': deltas['cold_start_inproc_p50_pct'] <= STARTUP_CPU_MAX_PCT,
        'rss_within_budget': deltas['peak_rss_p50_pct'] <= RSS_MAX_PCT,
        'host_contended': contended,
        'device_frame_time': 'unmeasured (host harness has no Flutter rasterizer; physical device required)',
    }
    return {
        'schema': 'open-shorebird.p5-benchmark',
        'version': 2,
        'host': f'{sys.platform}-{platform.machine()}',
        'environment': {
            'os': platform.platform(),
            'cpu_count': cpu_count,
            'load_avg_1m': round(load_avg_1m, 2) if load_avg_1m is not None else None,
        },
        'methodology': 'interleaved A/B/B/A cold-process runs with 3 warmups, 50k bytecode workload iterations, steady_clock + getrusage(RUSAGE_SELF)',
        'canonical': canonical,
        'diversified': diversified,
        'deltas': deltas,
        'budgets': {'startup_cpu_max_pct': STARTUP_CPU_MAX_PCT, 'rss_max_pct': RSS_MAX_PCT},
        'budget_assessment': assessment,
    }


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
    from test_aot_full_replacement import host_abi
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

    return {
        'harness': harness_bin,
        'snapshot': snapshot,
        'base_sbr': base_sbr,
        'update_sbr': update_sbr,
        'sizes': {
            'runtime_dylib_bytes': runtime_lib.stat().st_size,
            'snapshot_bytes': snapshot.stat().st_size,
            'base_sbr_bytes': base_sbr.stat().st_size,
            'update_sbr_bytes': update_sbr.stat().st_size,
        },
    }


def run_one(info: dict) -> dict:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(info['harness']), str(info['snapshot']), str(info['update_sbr'])],
        capture_output=True, text=True, check=True,
    )
    t1 = time.perf_counter()
    m = re.search(
        r'RESULT=(\d+)\s+TOTAL_US=(\d+)\s+INSTALL_US=(\d+)\s+WORK_US=(\d+)\s+CPU_US=(\d+)\s+MAXRSS=(\d+)',
        proc.stdout,
    )
    if not m:
        raise RuntimeError(f'Missing benchmark output: {proc.stdout}')
    raw_rss = int(m.group(6))
    # macOS ru_maxrss is in bytes; Linux ru_maxrss is in KiB.
    rss_kb = raw_rss / 1024.0 if sys.platform == 'darwin' else float(raw_rss)
    return {
        'result': int(m.group(1)),
        'inproc_ms': int(m.group(2)) / 1000.0,
        'install_ms': int(m.group(3)) / 1000.0,
        'work_ms': int(m.group(4)) / 1000.0,
        'cpu_ms': int(m.group(5)) / 1000.0,
        'wall_ms': (t1 - t0) * 1000.0,
        'rss_kb': rss_kb,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--canonical-build', type=Path, required=True)
    parser.add_argument('--diversified-build', type=Path, required=True)
    parser.add_argument('--bytecode-profile', type=Path, required=True)
    parser.add_argument('--iterations', type=int, default=25)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, help='optional parent dir for temporary build artifacts')
    args = parser.parse_args(argv)
    if args.iterations < 1:
        parser.error('--iterations must be >= 1')

    root = Path(__file__).resolve().parent.parent
    tmp_parent = str(args.work_dir) if args.work_dir else None
    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='p5-bench-', dir=tmp_parent) as td:
        work = Path(td)
        c_info = build_variant(root, args.canonical_build.resolve(), work / 'canonical', None)
        d_info = build_variant(root, args.diversified_build.resolve(), work / 'diversified', args.bytecode_profile.resolve())
        for _ in range(3):
            run_one(c_info)
            run_one(d_info)
        c_samples, d_samples = [], []
        for i in range(args.iterations):
            if i % 2 == 0:
                c_samples.append(run_one(c_info))
                d_samples.append(run_one(d_info))
            else:
                d_samples.append(run_one(d_info))
                c_samples.append(run_one(c_info))
        c_summary = summarize_samples(c_info['sizes'], c_samples)
        d_summary = summarize_samples(d_info['sizes'], d_samples)

    load_1m = os.getloadavg()[0] if hasattr(os, 'getloadavg') else None
    report = evaluate_report(c_summary, d_summary, load_avg_1m=load_1m, cpu_count=os.cpu_count())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(report, indent=2, sort_keys=True) + '\n'
    args.output.write_text(rendered, encoding='utf-8')
    print(rendered, end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
