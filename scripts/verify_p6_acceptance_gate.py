#!/usr/bin/env python3
"""Aggregate and validate P4, P5, and P6 acceptance receipts honestly.

Enforces the P6 contract ("Accept only the combinations exercised"):
  - Separates host/emulator/VM/development-key evidence from physical-device,
    store-signed, and production-key evidence so local fixtures can never
    masquerade as production release certification.
  - Verifies each supplied P6 lifecycle receipt (`accepted == true`, optional
    `in_place_repair` + `data_preserved == true`), export-surface verdict
    (`accepted == true`), P5 receipt, and P4 matrix summary.
  - Marks every unexercised or incomplete target/profile explicitly as
    `unadvertised`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


ADVERTISABLE_TARGETS: tuple[str, ...] = (
    'android-arm64:hardened',
    'macos-arm64:hardened',
    'ios-arm64:hardened',
    'windows-arm64:hardened',
    'linux-x64:hardened',
    'macos-arm64:hardened-diversified',
)

EVIDENCE_TIERS = (
    'unadvertised',
    'host-or-unit-only',
    'emulator-or-vm-dev-keys',
    'physical-device-dev-keys',
    'production-certified',
)


def classify_lifecycle_tier(lifecycle: dict, *, physical_device: bool, production_keys: bool) -> str:
    if not lifecycle.get('accepted', False):
        return 'unadvertised'
    release = lifecycle.get('release') or {}
    dev_exc = str(release.get('security_development_exceptions', '')).lower() == 'true'
    if production_keys and physical_device and not dev_exc:
        return 'production-certified'
    if physical_device:
        return 'physical-device-dev-keys'
    return 'emulator-or-vm-dev-keys'


REQUIRED_P5_TRANSPORT_CHECKS: tuple[str, ...] = (
    'dart_https_valid_ca_and_host',
    'dart_https_downgrade_redirect_blocked',
    'authenticated_tls_cannot_admit_tampered_artifact',
    'dart_https_wrong_host_rejected',
    'dart_https_untrusted_ca_rejected',
)

REQUIRED_P5_SPKI_CHECKS: tuple[str, ...] = (
    'spki_pin_valid_current_and_backup',
    'spki_pin_zero_downtime_rotation_overlap',
    'spki_pin_broken_rotation_rejected',
    'spki_pin_missing_active_cert_rejected',
)

MIN_MULTISEED_COUNT = 16


def evaluate_acceptance(
    *,
    p5_receipt: dict | None = None,
    p5_benchmark: dict | None = None,
    p5_transport: dict | None = None,
    p5_extraction: dict | None = None,
    p5_multiseed: dict | None = None,
    lifecycles: list[tuple[str, dict, bool, bool]] | None = None,
    surfaces: list[tuple[str, dict]] | None = None,
    p4_matrix: dict | None = None,
    require_in_place_repair: bool = False,
    require_idle_benchmark: bool = False,
) -> dict:
    """Validate cross-phase P4/P5/P6 receipts and build an honest target matrix."""
    errors: list[str] = []
    targets: dict[str, dict] = {
        key: {
            'tier': 'unadvertised',
            'lifecycle_passed': False,
            'in_place_repair_data_preserved': None,
            'export_surface_passed': False,
            'toolchain_id': None,
            'notes': [],
        }
        for key in ADVERTISABLE_TARGETS
    }

    p5_status = 'missing'
    if p5_receipt is not None:
        if p5_receipt.get('schema') != 'open-shorebird.hardening-p5-validation':
            errors.append(f"unexpected P5 receipt schema: {p5_receipt.get('schema')!r}")
        else:
            p5_status = p5_receipt.get('status', 'unknown')
            if p5_status != 'passed_host_and_unit_gate':
                errors.append(f'P5 receipt status is not passed_host_and_unit_gate: {p5_status!r}')
            else:
                targets['macos-arm64:hardened-diversified']['tier'] = 'host-or-unit-only'
                targets['macos-arm64:hardened-diversified']['notes'].append(
                    'P5 host runtime/FFI/transport gate passed; full Flutter app + physical device pending'
                )

    p5_benchmark_status = 'missing'
    if p5_benchmark is not None:
        if p5_benchmark.get('schema') != 'open-shorebird.p5-benchmark':
            errors.append(f"unexpected P5 benchmark schema: {p5_benchmark.get('schema')!r}")
            p5_benchmark_status = 'invalid'
        else:
            assessment = p5_benchmark.get('budget_assessment') or {}
            within_budget = (
                assessment.get('cpu_within_budget') is True
                and assessment.get('cold_start_inproc_within_budget') is True
                and assessment.get('rss_within_budget') is True
            )
            host_idle = assessment.get('host_contended') is False
            if not within_budget:
                errors.append(f"P5 benchmark exceeded performance budgets: {assessment}")
                p5_benchmark_status = 'over_budget'
            elif require_idle_benchmark and not host_idle:
                errors.append('P5 benchmark was recorded on a contended host (--require-idle-benchmark)')
                p5_benchmark_status = 'noisy_host'
            else:
                p5_benchmark_status = 'passed_idle' if host_idle else 'passed_noisy_host'

    p5_transport_status = 'missing'
    if p5_transport is not None:
        if p5_transport.get('schema') != 'open-shorebird.p5-transport-evidence':
            errors.append(f"unexpected P5 transport schema: {p5_transport.get('schema')!r}")
            p5_transport_status = 'invalid'
        else:
            checks = set(p5_transport.get('dart_https_checks') or ())
            missing_checks = [c for c in REQUIRED_P5_TRANSPORT_CHECKS if c not in checks]
            spki_missing: list[str] = []
            if 'spki_pin_checks' in p5_transport:
                spki_seen = set(p5_transport.get('spki_pin_checks') or ())
                spki_missing = [c for c in REQUIRED_P5_SPKI_CHECKS if c not in spki_seen]
            if missing_checks or spki_missing:
                if missing_checks:
                    errors.append(f'P5 transport evidence missing checks: {missing_checks}')
                if spki_missing:
                    errors.append(f'P5 transport evidence missing SPKI checks: {spki_missing}')
                p5_transport_status = 'incomplete'
            else:
                p5_transport_status = 'passed'

    p5_extraction_status = 'missing'
    if p5_extraction is not None:
        if p5_extraction.get('schema') != 'open-shorebird.p5-extraction-resistance':
            errors.append(f"unexpected P5 extraction schema: {p5_extraction.get('schema')!r}")
            p5_extraction_status = 'invalid'
        elif p5_extraction.get('accepted') is not True or int(p5_extraction.get('secrets_leaked', 0)) != 0:
            errors.append(f"P5 extraction-resistance gate failed: {p5_extraction.get('failures')}")
            p5_extraction_status = 'failed'
        else:
            p5_extraction_status = 'passed'

    p5_multiseed_status = 'missing'
    if p5_multiseed is not None:
        if p5_multiseed.get('schema') != 'open-shorebird.p5-multiseed-verification':
            errors.append(f"unexpected P5 multi-seed schema: {p5_multiseed.get('schema')!r}")
            p5_multiseed_status = 'invalid'
        else:
            profiles = p5_multiseed.get('profiles') or {}
            compiler = p5_multiseed.get('compiler')
            seed_count = int(profiles.get('seed_count', 0))
            unique_profiles = int(profiles.get('unique_profile_ids', 0))
            profiles_ok = (
                profiles.get('all_production_valid') is True
                and seed_count >= MIN_MULTISEED_COUNT
                and unique_profiles == seed_count
            )
            compiler_ok = True
            if isinstance(compiler, dict):
                compiler_ok = (
                    compiler.get('same_seed_byte_identical') is True
                    and int(compiler.get('seeds_compiled', 0)) == seed_count
                    and int(compiler.get('unique_component_hashes', 0)) == seed_count
                    and int(compiler.get('unique_body_hashes', 0)) == seed_count
                    and compiler.get('cross_profile_patch_base_refused') is True
                    and compiler.get('canonical_patch_base_in_profiled_refused') is True
                )
            if p5_multiseed.get('accepted') is not True or not profiles_ok or not compiler_ok:
                errors.append(
                    f"P5 multi-seed gate failed: seed_count={seed_count}, unique_profile_ids={unique_profiles}, "
                    f"failures={p5_multiseed.get('failures')}"
                )
                p5_multiseed_status = 'failed'
            else:
                p5_multiseed_status = 'passed_compiler' if isinstance(compiler, dict) else 'passed_profiles'

    p4_status = 'missing'
    if p4_matrix is not None:
        if p4_matrix.get('schema') == 'open-shorebird.p4-matrix':
            cells = p4_matrix.get('cells') or []
            seen_cells = {
                (c.get('runtime'), c.get('database'))
                for c in cells
                if isinstance(c, dict)
            }
            expected_cells = {
                ('native-aot', 'sqlite'),
                ('native-aot', 'postgres'),
                ('interpreter', 'sqlite'),
                ('interpreter', 'postgres'),
            }
            if (
                p4_matrix.get('version') == 1
                and p4_matrix.get('live_gate') == 'open'
                and len(cells) == 4
                and seen_cells == expected_cells
            ):
                p4_status = 'passed'
            else:
                p4_status = 'incomplete'
                errors.append(
                    f'P4 matrix is incomplete or closed: live_gate={p4_matrix.get("live_gate")!r}, '
                    f'cells={sorted(seen_cells)!r}'
                )
        elif p4_matrix.get('status') == 'passed' and p4_matrix.get('live_gate') == 'open':
            p4_status = 'passed'
        else:
            p4_status = p4_matrix.get('status', 'incomplete')
            errors.append(f'P4 matrix is not passed/open: status={p4_status!r}')

    for target_key, surface in (surfaces or []):
        if surface.get('schema') != 'open-shorebird.export-surface-verdict':
            errors.append(f'{target_key}: invalid export-surface schema {surface.get("schema")!r}')
            continue
        entry = targets.setdefault(target_key, {
            'tier': 'unadvertised',
            'lifecycle_passed': False,
            'in_place_repair_data_preserved': None,
            'export_surface_passed': False,
            'toolchain_id': None,
            'notes': [],
        })
        if surface.get('accepted') is True:
            entry['export_surface_passed'] = True
        else:
            errors.append(f'{target_key}: export surface failed: {surface.get("failures")}')

    for target_key, lifecycle, physical_device, production_keys in (lifecycles or []):
        if lifecycle.get('schema') != 'open-shorebird.hardened-lifecycle-evidence':
            errors.append(f'{target_key}: invalid lifecycle schema {lifecycle.get("schema")!r}')
            continue
        entry = targets.setdefault(target_key, {
            'tier': 'unadvertised',
            'lifecycle_passed': False,
            'in_place_repair_data_preserved': None,
            'export_surface_passed': False,
            'toolchain_id': None,
            'notes': [],
        })
        if not lifecycle.get('accepted', False):
            errors.append(f'{target_key}: lifecycle failed: {lifecycle.get("failures")}')
            continue
        release = lifecycle.get('release') or {}
        if production_keys and str(release.get('security_development_exceptions', '')).lower() == 'true':
            errors.append(f'{target_key}: cannot claim production_keys when security_development_exceptions is true')
            continue
        if require_in_place_repair and not (lifecycle.get('in_place_repair') and lifecycle.get('data_preserved')):
            errors.append(f'{target_key}: require_in_place_repair set, but data_preserved is not verified true')
            continue
        entry['lifecycle_passed'] = True
        entry['in_place_repair_data_preserved'] = lifecycle.get('data_preserved')
        entry['toolchain_id'] = release.get('toolchain_id')
        tier = classify_lifecycle_tier(lifecycle, physical_device=physical_device, production_keys=production_keys)
        if EVIDENCE_TIERS.index(tier) > EVIDENCE_TIERS.index(entry['tier']):
            entry['tier'] = tier

    production_ready_targets = [k for k, v in targets.items() if v['tier'] == 'production-certified']
    unadvertised_targets = [k for k, v in targets.items() if v['tier'] == 'unadvertised']

    return {
        'schema': 'open-shorebird.p6-acceptance-report',
        'version': 1,
        'valid': not errors,
        'errors': errors,
        'p4_matrix_status': p4_status,
        'p5_gate_status': p5_status,
        'p5_benchmark_status': p5_benchmark_status,
        'p5_transport_status': p5_transport_status,
        'p5_extraction_status': p5_extraction_status,
        'p5_multiseed_status': p5_multiseed_status,
        'production_ready_targets': sorted(production_ready_targets),
        'unadvertised_targets': sorted(unadvertised_targets),
        'targets': targets,
    }


def _parse_spec(raw: str) -> tuple[str, Path]:
    if '=' not in raw:
        raise ValueError(f'expected TARGET=PATH, got {raw!r}')
    target, path = raw.split('=', 1)
    return target.strip(), Path(path.strip())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--p5-receipt', type=Path)
    parser.add_argument('--p5-benchmark', type=Path)
    parser.add_argument('--p5-transport', type=Path)
    parser.add_argument('--p5-extraction', type=Path)
    parser.add_argument('--p5-multiseed', type=Path)
    parser.add_argument('--p4-matrix', type=Path)
    parser.add_argument('--surface', action='append', default=[], help='TARGET=SURFACE_VERDICT_JSON')
    parser.add_argument('--lifecycle', action='append', default=[], help='TARGET=LIFECYCLE_JSON (emulator/VM/dev-keys)')
    parser.add_argument('--device-lifecycle', action='append', default=[], help='TARGET=LIFECYCLE_JSON (physical device, dev keys)')
    parser.add_argument('--production-lifecycle', action='append', default=[], help='TARGET=LIFECYCLE_JSON (physical device, production keys)')
    parser.add_argument('--require-in-place-repair', action='store_true')
    parser.add_argument('--require-idle-benchmark', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)

    p5 = json.loads(args.p5_receipt.read_text(encoding='utf-8')) if args.p5_receipt else None
    p5_bench = json.loads(args.p5_benchmark.read_text(encoding='utf-8')) if args.p5_benchmark else None
    p5_trans = json.loads(args.p5_transport.read_text(encoding='utf-8')) if args.p5_transport else None
    p5_ext = json.loads(args.p5_extraction.read_text(encoding='utf-8')) if args.p5_extraction else None
    p5_multi = json.loads(args.p5_multiseed.read_text(encoding='utf-8')) if args.p5_multiseed else None
    p4 = json.loads(args.p4_matrix.read_text(encoding='utf-8')) if args.p4_matrix else None
    surfaces = [(t, json.loads(p.read_text(encoding='utf-8'))) for t, p in (_parse_spec(s) for s in args.surface)]
    lifecycles = []
    for raw, phys, prod in (
        *[(s, False, False) for s in args.lifecycle],
        *[(s, True, False) for s in args.device_lifecycle],
        *[(s, True, True) for s in args.production_lifecycle],
    ):
        t, p = _parse_spec(raw)
        lifecycles.append((t, json.loads(p.read_text(encoding='utf-8')), phys, prod))

    report = evaluate_acceptance(
        p5_receipt=p5,
        p5_benchmark=p5_bench,
        p5_transport=p5_trans,
        p5_extraction=p5_ext,
        p5_multiseed=p5_multi,
        lifecycles=lifecycles,
        surfaces=surfaces,
        p4_matrix=p4,
        require_in_place_repair=args.require_in_place_repair,
        require_idle_benchmark=args.require_idle_benchmark,
    )
    rendered = json.dumps(report, indent=2, sort_keys=True) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding='utf-8')
    print(rendered, end='')
    return 0 if report['valid'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
