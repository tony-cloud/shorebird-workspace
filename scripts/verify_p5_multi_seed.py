#!/usr/bin/env python3
"""Verify P5 multi-seed diversification determinism, diversity, and cross-profile refusal.

Covers HARDENING_AND_UPSTREAM_DEPENDENCY_PLAN.md §9 requirements:
  - Derive and validate at least 16 deterministic seeds (strict bijection over
    all public opcodes, Trap == 0, < 16 non-Trap fixed points, production-valid).
  - Verify pairwise opcode-map diversity across all seed pairs.
  - When `--dart` and `--platform` are supplied, compile a representative Dart
    workload (closures, generics, exceptions, async) with `dart2bytecode`:
      1. Exact byte-for-byte reproducibility from the same seed across repeated
         compilations.
      2. Intended diversity across all N seeds (distinct component AND distinct
         post-header body SHA-256 digests).
      3. Extraction-resistance check (`DBC3` vs `DBP3` header/digest/divergence)
         on every seed.
      4. Fail-closed cross-profile `--patch-base` refusal (seed A baseline with
         seed B profile, and canonical baseline with profiled compiler).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diversification_profile as dp  # noqa: E402
import verify_p5_extraction_resistance as vper  # noqa: E402

SAMPLE_DART_WORKLOAD = """\
import 'dart:async';

class Box<T> {
  final T value;
  const Box(this.value);
  R map<R>(R Function(T) fn) => fn(value);
}

int computeWithClosuresAndExceptions(int seed) {
  final adder = (int x) => (x * 7 + seed) ^ (x >> 1);
  var total = 0;
  for (var i = 0; i < 16; ++i) {
    final boxed = Box<int>(i);
    try {
      if (i == 13) throw FormatException('expected-control-$seed');
      total += boxed.map(adder);
    } on FormatException catch (e) {
      total ^= e.message.length;
    }
  }
  return total;
}

Future<int> computeAsync(int seed) async {
  return computeWithClosuresAndExceptions(seed);
}

Future<void> main() async {
  final value = await computeAsync(42);
  print(value);
}
"""


def deterministic_seed(index: int, *, namespace: str = 'open-shorebird.p5-multiseed.v1') -> bytes:
    """Derive a reproducible 32-byte test seed for 1-based seed index."""
    if index < 1:
        raise ValueError(f'seed index must be >= 1, got {index}')
    return hashlib.sha256(f'{namespace}:{index:04d}'.encode('ascii')).digest()


def pairwise_hamming_stats(maps: list[list[int]]) -> dict[str, Any]:
    """Compute min/mean/max pairwise Hamming distance on non-Trap opcodes."""
    if len(maps) < 2:
        return {'pairs': 0, 'min_diff': 0, 'mean_diff': 0.0, 'max_diff': 0}
    diffs: list[int] = []
    width = len(maps[0]) - 1  # excluding Trap at index 0
    for i in range(len(maps)):
        for j in range(i + 1, len(maps)):
            d = sum(1 for a, b in zip(maps[i][1:], maps[j][1:]) if a != b)
            diffs.append(d)
    return {
        'pairs': len(diffs),
        'non_trap_opcodes': width,
        'min_diff': min(diffs),
        'mean_diff': round(sum(diffs) / len(diffs), 2),
        'max_diff': max(diffs),
    }


def verify_profiles(seed_count: int = 16, *, opcode_names: list[str] | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Derive, validate, and cross-check `seed_count` deterministic profiles."""
    if seed_count < 2:
        raise ValueError('seed_count must be >= 2')
    names = opcode_names if opcode_names is not None else dp.opcode_names()
    failures: list[str] = []
    profiles: list[dict[str, Any]] = []
    profile_ids: list[str] = []
    wire_maps: list[list[int]] = []
    fixed_point_counts: list[int] = []

    for i in range(1, seed_count + 1):
        seed = deterministic_seed(i)
        prof_a = dp.derive_profile(seed, names)
        prof_b = dp.derive_profile(seed, names)
        if dp.canonical_json(prof_a) != dp.canonical_json(prof_b):
            failures.append(f'seed {i}: profile derivation not deterministic')
        try:
            pid = dp.check(prof_a, names=names, production=True)
        except dp.ProfileError as err:
            failures.append(f'seed {i}: profile check failed: {err}')
            continue
        wire = prof_a['bytecode']['wire_opcodes']
        fixed = sum(1 for idx in range(1, len(wire)) if wire[idx] == idx)
        profiles.append(prof_a)
        profile_ids.append(pid)
        wire_maps.append(wire)
        fixed_point_counts.append(fixed)

    unique_ids = len(set(profile_ids))
    if unique_ids != seed_count:
        failures.append(f'expected {seed_count} unique profile_ids, got {unique_ids}')

    hamming = pairwise_hamming_stats(wire_maps)
    if hamming['pairs'] > 0 and hamming['min_diff'] < 100:
        failures.append(f"unexpectedly low pairwise opcode distance: min_diff={hamming['min_diff']}")

    summary = {
        'seed_count': seed_count,
        'unique_profile_ids': unique_ids,
        'all_production_valid': len(failures) == 0,
        'fixed_points_max': max(fixed_point_counts) if fixed_point_counts else None,
        'pairwise_hamming': hamming,
        'profile_ids': profile_ids,
        'failures': failures,
    }
    return profiles, summary


def compile_bytecode(
    *,
    dart: Path,
    dart_sdk: Path,
    platform_dill: Path,
    source: Path,
    output: Path,
    profile_path: Path | None = None,
    patch_base: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        str(dart),
        str(dart_sdk / 'pkg' / 'dart2bytecode' / 'bin' / 'dart2bytecode.dart'),
        '-Ddart.vm.product=true',
        f'--platform={platform_dill}',
    ]
    if profile_path is not None:
        cmd.append(f'--bytecode-profile={profile_path}')
    if patch_base is not None:
        cmd.append(f'--patch-base={patch_base}')
    cmd.extend(['-o', str(output), str(source)])
    return subprocess.run(cmd, cwd=dart_sdk, capture_output=True, text=True)


def run_compiler_verification(
    *,
    profiles: list[dict[str, Any]],
    dart: Path,
    dart_sdk: Path,
    platform_dill: Path,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Compile a workload across all profiles and verify reproducibility, diversity, and cross-profile refusal."""
    failures: list[str] = []
    tmp_parent = str(work_dir) if work_dir else None
    if work_dir:
        work_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix='p5-multiseed-', dir=tmp_parent) as td:
        work = Path(td)
        src = work / 'workload.dart'
        src.write_text(SAMPLE_DART_WORKLOAD, encoding='utf-8')

        dbc3_path = work / 'canonical.bytecode'
        res_canon = compile_bytecode(
            dart=dart, dart_sdk=dart_sdk, platform_dill=platform_dill,
            source=src, output=dbc3_path,
        )
        if res_canon.returncode != 0 or not dbc3_path.is_file():
            raise RuntimeError(f'canonical dart2bytecode failed: {res_canon.stderr}')
        dbc3_bytes = dbc3_path.read_bytes()
        dbc3_sha = hashlib.sha256(dbc3_bytes).hexdigest()

        per_seed: list[dict[str, Any]] = []
        component_shas: set[str] = set()
        body_shas: set[str] = set()
        profile_paths: list[Path] = []
        dbp3_paths: list[Path] = []
        reproducible = False

        for idx, profile in enumerate(profiles, start=1):
            p_path = work / f'profile-{idx:02d}.json'
            p_path.write_text(json.dumps(profile, indent=2, sort_keys=True) + '\n', encoding='utf-8')
            profile_paths.append(p_path)

            out_path = work / f'seed-{idx:02d}.bytecode'
            res = compile_bytecode(
                dart=dart, dart_sdk=dart_sdk, platform_dill=platform_dill,
                source=src, output=out_path, profile_path=p_path,
            )
            if res.returncode != 0 or not out_path.is_file():
                failures.append(f'seed {idx}: dart2bytecode failed: {res.stderr.strip()}')
                continue
            data = out_path.read_bytes()
            dbp3_paths.append(out_path)

            if idx == 1:
                repeat_path = work / 'seed-01-repeat.bytecode'
                res_rep = compile_bytecode(
                    dart=dart, dart_sdk=dart_sdk, platform_dill=platform_dill,
                    source=src, output=repeat_path, profile_path=p_path,
                )
                if res_rep.returncode != 0 or not repeat_path.is_file():
                    failures.append(f'seed 1 repeat compile failed: {res_rep.stderr.strip()}')
                else:
                    reproducible = repeat_path.read_bytes() == data
                    if not reproducible:
                        failures.append('seed 1 repeated compilation was not byte-identical')

            ext = vper.evaluate_extraction_resistance(
                profile=profile,
                production=True,
                canonical_component=dbc3_bytes,
                diversified_component=data,
                scan_paths=[out_path],
            )
            if not ext['accepted']:
                failures.append(f"seed {idx}: extraction resistance failed: {ext['failures']}")

            comp_sha = hashlib.sha256(data).hexdigest()
            body_sha = hashlib.sha256(data[40:]).hexdigest()
            component_shas.add(comp_sha)
            body_shas.add(body_sha)
            per_seed.append({
                'seed_index': idx,
                'profile_id': ext['profile_id'],
                'size_bytes': len(data),
                'component_sha256': comp_sha,
                'body_sha256': body_sha,
                'differing_bytes_vs_canonical': ext['component_divergence']['differing_bytes'],
                'byte_divergence_ratio': ext['component_divergence']['byte_divergence_ratio'],
            })

        if len(component_shas) != len(profiles):
            failures.append(f'expected {len(profiles)} unique DBP3 component hashes, got {len(component_shas)}')
        if len(body_shas) != len(profiles):
            failures.append(f'expected {len(profiles)} unique DBP3 body hashes, got {len(body_shas)}')

        # Cross-profile --patch-base refusals
        cross_profile_refused = False
        canonical_base_refused = False
        if len(profile_paths) >= 2 and len(dbp3_paths) >= 1:
            bad_cross = work / 'refused-cross.bytecode'
            r_cross = compile_bytecode(
                dart=dart, dart_sdk=dart_sdk, platform_dill=platform_dill,
                source=src, output=bad_cross,
                profile_path=profile_paths[1], patch_base=dbp3_paths[0],
            )
            cross_profile_refused = (r_cross.returncode != 0) and (not bad_cross.exists())
            if not cross_profile_refused:
                failures.append('cross-profile --patch-base (seed 1 base with seed 2 profile) was not refused')

            bad_canon = work / 'refused-canon.bytecode'
            r_canon = compile_bytecode(
                dart=dart, dart_sdk=dart_sdk, platform_dill=platform_dill,
                source=src, output=bad_canon,
                profile_path=profile_paths[0], patch_base=dbc3_path,
            )
            canonical_base_refused = (r_canon.returncode != 0) and (not bad_canon.exists())
            if not canonical_base_refused:
                failures.append('canonical --patch-base with profiled compiler was not refused')

    return {
        'canonical_size_bytes': len(dbc3_bytes),
        'canonical_sha256': dbc3_sha,
        'seeds_compiled': len(per_seed),
        'unique_component_hashes': len(component_shas),
        'unique_body_hashes': len(body_shas),
        'same_seed_byte_identical': reproducible,
        'cross_profile_patch_base_refused': cross_profile_refused,
        'canonical_patch_base_in_profiled_refused': canonical_base_refused,
        'per_seed': per_seed,
        'failures': failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seeds', type=int, default=16, help='Number of deterministic seeds to verify (default: 16)')
    parser.add_argument('--dart', type=Path, help='Optional Dart VM binary to compile real DBC3/DBP3 workloads')
    parser.add_argument('--platform', type=Path, help='vm_platform_product.dill (required when --dart is set)')
    parser.add_argument('--dart-sdk', type=Path, default=dp.ROOT / 'dart-sdk')
    parser.add_argument('--work-dir', type=Path, help='Optional parent directory for temporary compilation files')
    parser.add_argument('--output', type=Path, help='Optional path to write JSON verdict')
    args = parser.parse_args(argv)

    if args.seeds < 16:
        parser.error('--seeds must be >= 16 to satisfy P5 multi-seed contract')
    if (args.dart is None) != (args.platform is None):
        parser.error('--dart and --platform must be provided together')

    profiles, profile_summary = verify_profiles(args.seeds)
    failures = list(profile_summary['failures'])
    compiler_summary: dict[str, Any] | None = None
    if args.dart is not None and args.platform is not None and not failures:
        compiler_summary = run_compiler_verification(
            profiles=profiles,
            dart=args.dart.resolve(),
            dart_sdk=args.dart_sdk.resolve(),
            platform_dill=args.platform.resolve(),
            work_dir=args.work_dir,
        )
        failures.extend(compiler_summary['failures'])

    report = {
        'schema': 'open-shorebird.p5-multiseed-verification',
        'version': 1,
        'accepted': len(failures) == 0,
        'mode': 'profiles-and-compiler' if compiler_summary is not None else 'profiles-only',
        'profiles': profile_summary,
        'compiler': compiler_summary,
        'failures': failures,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding='utf-8')
    print(rendered, end='')
    return 0 if report['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
