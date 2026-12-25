#!/usr/bin/env python3
"""Enforce P5/P6 packaged engine binary and export-surface budgets.

Wraps `scripts/inventory_release_binaries.py` and fails closed if any packaged
runtime binary regresses on:
  - debug info presence (`debug_info` / `elf_debug_info` must be False)
  - exported BoringSSL symbols (`boringssl == 0`)
  - exported Dart VM internal API symbols (`dart_api == 0`)
  - exported Rust internal updater symbols (bounded per platform)
  - required Shorebird public C ABI symbols / forbidden private admission exports
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import sys
import tempfile


@dataclass(frozen=True)
class PlatformBudget:
    max_rust_internal: int
    min_shorebird_exports: int
    max_total_exports: int | None
    required_shorebird_substrings: tuple[str, ...] = (
        'shorebird_init',
        'shorebird_check_for_downloadable_update',
        'shorebird_update_with_result',
        'shorebird_init_selection_v3',
        'shorebird_set_patch_decryption_key_provider_v2',
    )


PLATFORM_BUDGETS: dict[str, PlatformBudget] = {
    'android': PlatformBudget(max_rust_internal=0, min_shorebird_exports=15, max_total_exports=250),
    'macos': PlatformBudget(max_rust_internal=4, min_shorebird_exports=25, max_total_exports=600),
    'ios': PlatformBudget(max_rust_internal=4, min_shorebird_exports=20, max_total_exports=600),
    # Linux GTK links libupdater.a with private_admission_elf.map + hidden
    # visibility, leaving only the 3 Rust stdlib compiler-runtime stubs
    # (`rust_eh_personality`, `EMPTY_PANIC`, `ARGV_INIT_ARRAY`), matching macOS/iOS.
    'linux': PlatformBudget(max_rust_internal=4, min_shorebird_exports=15, max_total_exports=500),
    'windows': PlatformBudget(max_rust_internal=0, min_shorebird_exports=15, max_total_exports=500),
}

FORBIDDEN_EXPORT_PATTERNS: tuple[str, ...] = (
    'shorebird_testing_reset',
    'shorebird_bypass',
    'shorebird_disable_integrity',
)

# Private P3/P4 engine-linked admission & key-resolution bridges that MUST stay
# hidden from the public dynamic export surface (mirrors
# flutter/engine/src/flutter/shell/common/shorebird/check_installation_provider_exports.py).
PRIVATE_ADMISSION_EXPORTS: frozenset[str] = frozenset({
    'shorebird_admit_installed_yaml',
    'shorebird_admission_open',
    'shorebird_commit_load_source',
    'shorebird_dynamic_operation_allowed',
    'shorebird_has_installation_key_provider_v3',
    'shorebird_init_selection_v3_with_host',
    'shorebird_init_with_host',
    'shorebird_open_admitted_linux_base',
    'shorebird_open_linux_bundled_base',
    'shorebird_record_configuration_refusal',
    'shorebird_reject_staged_patch',
    'shorebird_resolve_interpreter_key_v3',
    'shorebird_validate_patch_source',
})

PRIVATE_ADMISSION_PREFIXES: tuple[str, ...] = (
    'shorebird_bind_',
    'shorebird_last_admission_',
)

V3_PROVIDER_REQUIRED_EXPORTS: tuple[str, ...] = (
    'shorebird_begin_installation_enrollment_v3',
    'shorebird_complete_installation_enrollment_v3',
    'shorebird_free_string',
    'shorebird_init_selection_v3',
    'shorebird_set_installation_key_provider_v3',
)


def evaluate_inventory(
    inventory: dict,
    *,
    platform: str | None = None,
    require_v3_provider_exports: bool = False,
) -> dict:
    """Evaluate an `inventory_release_binaries.py` JSON dict against P6 budgets."""
    failures: list[str] = []
    if inventory.get('errors'):
        failures.append(f"inventory reported parse errors: {inventory['errors']}")

    records = inventory.get('records') or []
    runtime_records = [r for r in records if r.get('role') == 'runtime']
    if not runtime_records:
        failures.append('no runtime engine binaries found in inventory')

    checked: list[dict] = []
    for rec in runtime_records:
        name = rec.get('basename', '<unknown>')
        rec_os = (platform or rec.get('os') or '').lower()
        budget = PLATFORM_BUDGETS.get(rec_os)
        if budget is None:
            failures.append(f'{name}: unsupported runtime OS/platform {rec_os!r}')
            continue

        debug_info = bool(rec.get('debug_info') or rec.get('elf_debug_info'))
        counts = rec.get('export_counts') or {}
        boringssl = int(counts.get('boringssl', 0))
        dart_api = int(counts.get('dart_api', 0))
        rust_internal = int(counts.get('rust_internal', 0))
        shorebird_count = int(counts.get('shorebird', 0))
        total_exports = int(rec.get('export_count', 0))

        rec_failures: list[str] = []
        if debug_info:
            rec_failures.append('contains debug info (must be stripped)')
        if boringssl != 0:
            rec_failures.append(f'exports {boringssl} BoringSSL symbols (must be 0)')
        if dart_api != 0:
            rec_failures.append(f'exports {dart_api} Dart VM API symbols (must be 0)')
        if rust_internal > budget.max_rust_internal:
            rec_failures.append(
                f'exports {rust_internal} rust_internal symbols (max {budget.max_rust_internal})'
            )
        if shorebird_count < budget.min_shorebird_exports:
            rec_failures.append(
                f'exports only {shorebird_count} shorebird symbols (min {budget.min_shorebird_exports})'
            )
        if budget.max_total_exports is not None and total_exports > budget.max_total_exports:
            rec_failures.append(
                f'exports {total_exports} total symbols (max {budget.max_total_exports})'
            )

        by_cat = rec.get('exports_by_category') or {}
        shorebird_syms = list(by_cat.get('shorebird') or [])
        if shorebird_syms:
            normalized = [s.lstrip('_') for s in shorebird_syms]
            required = list(budget.required_shorebird_substrings)
            if require_v3_provider_exports:
                for sym in V3_PROVIDER_REQUIRED_EXPORTS:
                    if sym not in required:
                        required.append(sym)
            for req in required:
                if req not in normalized:
                    rec_failures.append(f'missing required Shorebird ABI export {req!r}')
            for sym in normalized:
                for forbidden in FORBIDDEN_EXPORT_PATTERNS:
                    if forbidden in sym:
                        rec_failures.append(f'forbidden export {sym!r}')
                if sym in PRIVATE_ADMISSION_EXPORTS or sym.startswith(PRIVATE_ADMISSION_PREFIXES):
                    rec_failures.append(f'leaked private admission export {sym!r}')

        for f in rec_failures:
            failures.append(f'{name} ({rec_os}/{rec.get("arch", "?")}): {f}')

        checked.append({
            'basename': name,
            'os': rec_os,
            'arch': rec.get('arch'),
            'sha256': rec.get('sha256'),
            'size': rec.get('size'),
            'debug_info': debug_info,
            'export_count': total_exports,
            'export_counts': counts,
            'passed': not rec_failures,
            'failures': rec_failures,
        })

    return {
        'schema': 'open-shorebird.export-surface-verdict',
        'version': 1,
        'accepted': not failures,
        'runtime_binary_count': len(checked),
        'binaries': checked,
        'failures': failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', nargs='+', type=Path,
                        help='inventory JSON file (--from-inventory) or packaged artifacts/directories')
    parser.add_argument('--from-inventory', action='store_true',
                        help='treat the single input as an existing inventory_release_binaries.py JSON')
    parser.add_argument('--platform', choices=tuple(sorted(PLATFORM_BUDGETS)),
                        help='override target platform budget')
    parser.add_argument('--require-v3-provider-exports', action='store_true',
                        help='also require P4 v3 installation key provider & enrollment public ABI symbols')
    parser.add_argument('--output', type=Path, help='optional output JSON verdict path')
    args = parser.parse_args(argv)

    if args.from_inventory:
        if len(args.inputs) != 1:
            parser.error('--from-inventory expects exactly one JSON path')
        inventory = json.loads(args.inputs[0].read_text(encoding='utf-8'))
    else:
        inv_script = Path(__file__).resolve().parent / 'inventory_release_binaries.py'
        with tempfile.TemporaryDirectory(prefix='export-surface-') as td:
            inv_out = Path(td) / 'inventory.json'
            subprocess.run(
                [sys.executable, str(inv_script), '--output', str(inv_out), *(str(p) for p in args.inputs)],
                check=True,
            )
            inventory = json.loads(inv_out.read_text(encoding='utf-8'))

    verdict = evaluate_inventory(
        inventory,
        platform=args.platform,
        require_v3_provider_exports=args.require_v3_provider_exports,
    )
    rendered = json.dumps(verdict, indent=2, sort_keys=True) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding='utf-8')
    print(rendered, end='')
    return 0 if verdict['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
