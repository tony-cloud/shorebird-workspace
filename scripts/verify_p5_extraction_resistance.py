#!/usr/bin/env python3
"""Verify P5 bytecode diversification & extraction-resistance invariants.

Checks (fail-closed):
  1. Diversification profile validity against `constants_kbc.h` (`Trap == 0`,
     bijection, `< 16` fixed points, optional `--production` check refusing the
     DEVELOPMENT-ONLY profile).
  2. Bytecode header format & profile binding (`DBC3` canonical `0x44424333` vs
     `DBP3` profiled `0x44425033` + 32-byte raw profile SHA-256 digest).
  3. Paired canonical-vs-diversified divergence: verifies that when both a
     canonical `DBC3` and diversified `DBP3` component (or raw instruction
     streams) are supplied, the diversified component carries the exact profile
     digest and measurably remaps bytecode bytes without altering structure.
  4. Secret / key / seed non-leakage scan across packaged artifacts & binaries
     (ensuring no diversification seed JSON, private key PEM headers, or
     `aot_patch_key_hex` appear in shipped outputs).
  5. Optional P6 export-surface integration (`verify_export_surface.py` verdict).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diversification_profile as dp  # noqa: E402

MAGIC_DBC3 = 0x44424333
MAGIC_DBP3 = 0x44425033
SUPPORTED_FORMAT_VERSION = 3

FORBIDDEN_SECRET_MARKERS: tuple[tuple[str, bytes], ...] = (
    ('diversification_seed_schema', b'open-shorebird.diversification-seed'),
    ('private_key_pem', b'-----BEGIN PRIVATE KEY-----'),
    ('ec_private_key_pem', b'-----BEGIN EC PRIVATE KEY-----'),
    ('rsa_private_key_pem', b'-----BEGIN RSA PRIVATE KEY-----'),
    ('aot_patch_key_hex', b'aot_patch_key_hex:'),
)


def parse_bytecode_header(data: bytes) -> dict[str, Any]:
    """Parse a Dart bytecode component header (`DBC3` or `DBP3`, little-endian)."""
    if len(data) < 8:
        raise ValueError(f'bytecode component too small ({len(data)} bytes)')
    magic, version = struct.unpack_from('<II', data, 0)
    if magic == MAGIC_DBC3:
        return {
            'kind': 'canonical',
            'magic': 'DBC3',
            'format_version': version,
            'profile_id': None,
            'header_bytes': 8,
            'size_bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest(),
        }
    if magic == MAGIC_DBP3:
        if len(data) < 40:
            raise ValueError(f'DBP3 bytecode component truncated before 32-byte digest ({len(data)} bytes)')
        digest_hex = data[8:40].hex()
        return {
            'kind': 'diversified',
            'magic': 'DBP3',
            'format_version': version,
            'profile_id': f'sha256:{digest_hex}',
            'header_bytes': 40,
            'size_bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest(),
        }
    raise ValueError(f'unrecognized bytecode magic 0x{magic:08x}')


def scan_for_leaked_secrets(paths: list[Path], *, extra_forbidden: list[bytes] | None = None) -> list[dict[str, str]]:
    """Scan files or directory trees for forbidden secret/seed markers."""
    markers = list(FORBIDDEN_SECRET_MARKERS)
    for idx, needle in enumerate(extra_forbidden or ()):
        if needle:
            markers.append((f'explicit_secret_{idx}', needle))

    findings: list[dict[str, str]] = []
    files: list[Path] = []
    for root in paths:
        if root.is_file():
            files.append(root)
        elif root.is_dir():
            for child in sorted(root.rglob('*')):
                if child.is_file() and not child.is_symlink():
                    files.append(child)

    for path in files:
        blob = path.read_bytes()
        for label, needle in markers:
            if needle in blob:
                findings.append({'path': str(path), 'marker': label})
    return findings


def evaluate_extraction_resistance(
    *,
    profile: dict[str, Any],
    opcode_names: list[str] | None = None,
    production: bool = False,
    canonical_component: bytes | None = None,
    diversified_component: bytes | None = None,
    scan_paths: list[Path] | None = None,
    forbidden_seeds: list[bytes] | None = None,
    export_surface_verdict: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run all P5 extraction-resistance checks and return a structured verdict."""
    failures: list[str] = []
    try:
        profile_id = dp.check(profile, names=opcode_names, production=production)
    except dp.ProfileError as err:
        return {
            'schema': 'open-shorebird.p5-extraction-resistance',
            'version': 1,
            'accepted': False,
            'profile_id': None,
            'failures': [f'invalid diversification profile: {err}'],
            'secrets_leaked': 0,
        }

    wire_opcodes = profile['bytecode']['wire_opcodes']
    non_trap_total = len(wire_opcodes) - 1
    fixed_points = sum(1 for i in range(1, len(wire_opcodes)) if wire_opcodes[i] == i)
    remapped_opcodes = non_trap_total - fixed_points
    remap_ratio = round(remapped_opcodes / non_trap_total, 4) if non_trap_total > 0 else 0.0

    canonical_info: dict[str, Any] | None = None
    diversified_info: dict[str, Any] | None = None
    pair_metrics: dict[str, Any] | None = None

    if canonical_component is not None:
        try:
            canonical_info = parse_bytecode_header(canonical_component)
            if canonical_info['magic'] != 'DBC3' or canonical_info['format_version'] != SUPPORTED_FORMAT_VERSION:
                failures.append(
                    f"canonical component must be DBC3 v{SUPPORTED_FORMAT_VERSION}, "
                    f"got {canonical_info['magic']} v{canonical_info['format_version']}"
                )
        except ValueError as err:
            failures.append(f'canonical component parse error: {err}')

    if diversified_component is not None:
        try:
            diversified_info = parse_bytecode_header(diversified_component)
            if diversified_info['magic'] != 'DBP3' or diversified_info['format_version'] != SUPPORTED_FORMAT_VERSION:
                failures.append(
                    f"diversified component must be DBP3 v{SUPPORTED_FORMAT_VERSION}, "
                    f"got {diversified_info['magic']} v{diversified_info['format_version']}"
                )
            elif diversified_info['profile_id'] != profile_id:
                failures.append(
                    f"DBP3 header profile_id {diversified_info['profile_id']!r} "
                    f"does not match expected {profile_id!r}"
                )
        except ValueError as err:
            failures.append(f'diversified component parse error: {err}')

    if canonical_info and diversified_info and canonical_component and diversified_component:
        canon_body = canonical_component[canonical_info['header_bytes']:]
        div_body = diversified_component[diversified_info['header_bytes']:]
        if len(canon_body) != len(div_body):
            failures.append(
                f'canonical ({len(canon_body)} B) and diversified ({len(div_body)} B) '
                'post-header payload lengths differ'
            )
        else:
            differing = sum(1 for a, b in zip(canon_body, div_body) if a != b)
            ratio = round(differing / len(canon_body), 4) if canon_body else 0.0
            pair_metrics = {
                'body_bytes': len(canon_body),
                'differing_bytes': differing,
                'byte_divergence_ratio': ratio,
                'header_overhead_bytes': diversified_info['header_bytes'] - canonical_info['header_bytes'],
            }
            if len(canon_body) > 0 and differing == 0:
                failures.append('diversified component body is byte-identical to canonical component')

    leak_findings = scan_for_leaked_secrets(scan_paths or [], extra_forbidden=forbidden_seeds)
    if leak_findings:
        failures.append(f'detected {len(leak_findings)} secret/seed leak(s) in scanned artifacts')

    surface_ok: bool | None = None
    if export_surface_verdict is not None:
        if export_surface_verdict.get('schema') != 'open-shorebird.export-surface-verdict':
            failures.append(f"unexpected export-surface schema: {export_surface_verdict.get('schema')!r}")
            surface_ok = False
        elif export_surface_verdict.get('accepted') is not True:
            failures.append(f"export-surface gate failed: {export_surface_verdict.get('failures')}")
            surface_ok = False
        else:
            surface_ok = True

    return {
        'schema': 'open-shorebird.p5-extraction-resistance',
        'version': 1,
        'accepted': not failures,
        'profile_id': profile_id,
        'production_profile': not (profile_id in dp.development_profile_ids()),
        'opcode_permutation': {
            'total_public_opcodes': len(wire_opcodes),
            'trap_fixed_at_zero': wire_opcodes[0] == 0,
            'non_trap_fixed_points': fixed_points,
            'max_allowed_fixed_points': dp.MAX_FIXED_POINTS - 1,
            'remapped_opcodes': remapped_opcodes,
            'opcode_remap_ratio': remap_ratio,
        },
        'canonical_component': canonical_info,
        'diversified_component': diversified_info,
        'component_divergence': pair_metrics,
        'secrets_leaked': len(leak_findings),
        'secret_findings': leak_findings,
        'export_surface_passed': surface_ok,
        'failures': failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True, help='Path to diversification-profile.json')
    parser.add_argument('--production', action='store_true', help='Refuse DEVELOPMENT-ONLY diversification profile')
    parser.add_argument('--constants', type=Path, default=dp.CONSTANTS_KBC)
    parser.add_argument('--no-opcode-table', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--canonical-bytecode', type=Path, help='Optional canonical DBC3 component')
    parser.add_argument('--diversified-bytecode', type=Path, help='Optional diversified DBP3 component')
    parser.add_argument('--scan', action='append', default=[], type=Path,
                        help='Artifact file or directory to scan for leaked secrets/seeds')
    parser.add_argument('--export-surface', type=Path, help='Optional verify_export_surface.py JSON verdict')
    parser.add_argument('--output', type=Path, help='Optional output JSON receipt path')
    args = parser.parse_args(argv)

    profile = dp.load_json(args.profile)
    names = None if args.no_opcode_table else dp.opcode_names(args.constants)
    canon = args.canonical_bytecode.read_bytes() if args.canonical_bytecode else None
    div = args.diversified_bytecode.read_bytes() if args.diversified_bytecode else None
    surface = json.loads(args.export_surface.read_text(encoding='utf-8')) if args.export_surface else None

    report = evaluate_extraction_resistance(
        profile=profile,
        opcode_names=names,
        production=args.production,
        canonical_component=canon,
        diversified_component=div,
        scan_paths=args.scan,
        export_surface_verdict=surface,
    )
    rendered = json.dumps(report, indent=2, sort_keys=True) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding='utf-8')
    print(rendered, end='')
    return 0 if report['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
