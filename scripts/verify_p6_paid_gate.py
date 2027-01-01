#!/usr/bin/env python3
"""Replay unsigned paid repair evidence with the idle profile B benchmark.

The input digests identify the bytes used for this report. They do not
establish who produced the receipts or whether the software is ready to ship.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

import p4_matrix as matrix
from p4_matrix import require
import verify_p6_acceptance_gate as gate
import verify_p6_android_pair as android


P5_INPUTS = ('p5_receipt', 'p5_benchmark', 'p5_transport', 'p5_extraction', 'p5_multiseed')
P5_STATUSES = {
    'p5_gate_status': 'passed_host_and_unit_gate',
    'p5_benchmark_status': 'passed_idle',
    'p5_transport_status': 'passed_native_and_dart',
    'p5_extraction_status': 'passed',
    'p5_multiseed_status': 'passed_compiler',
}


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse includes unrecognized arguments verbatim, including private paths.
        self.print_usage(sys.stderr)
        self.exit(2, 'error: invalid or missing paid gate arguments\n')


def verify_paid_gate(*, android_pair, database, windows_x64, windows_arm64,
                     linux_x64=None, linux_arm64=None, **p5_paths):
    require(set(p5_paths) == set(P5_INPUTS), 'expected all five P5 receipts')
    require(database in matrix.DATABASES, 'expected SQLite or PostgreSQL')
    require((linux_x64 is None) == (linux_arm64 is None), 'supply both Linux architectures or neither')
    hashes = {}

    def load(role, path):
        try:
            raw = path.read_bytes()
            receipt = matrix.decode(raw)
        except (OSError, ValueError):
            raise matrix.InvalidEvidence(f'malformed or inaccessible {role} receipt') from None
        hashes[role] = sha256(raw).hexdigest()
        return receipt

    p5 = {name: load(name, p5_paths[name]) for name in P5_INPUTS}
    benchmark = p5['p5_benchmark']
    require(benchmark.get('version') == 4, 'expected a P5 v4 benchmark')

    saved = load('android_pair', android_pair)
    root = android_pair.parent
    pair = android.verify_pair(root / 'sqlite', root / 'postgres', require_transitions=True)
    # Python dictionary equality would allow true to replace 1 in a publication.
    require(json.dumps(saved, sort_keys=True, allow_nan=False) == json.dumps(pair, sort_keys=True, allow_nan=False),
            'Android pair differs from the replayed transitions')
    run, = (row for row in pair['runs'] if row['database']['driver'] == database)
    repair = load(android.TARGET, root / database / 'p6-android-repair.json')
    require(hashes[android.TARGET] == run['repair_sha256'], 'selected repair differs from the Android pair')

    lifecycles = [(android.TARGET, repair, False, False)]
    for platform, x64, arm64 in (('windows', windows_x64, windows_arm64), ('linux', linux_x64, linux_arm64)):
        if platform == 'linux' and x64 is None:
            continue
        for arch, path in (('x64', x64), ('arm64', arm64)):
            target = f'{platform}-{arch}:hardened'
            lifecycles.append((target, load(target, path), False, False))

    acceptance = gate.evaluate_acceptance(**p5, lifecycles=lifecycles, require_idle_benchmark=True,
                                          require_in_place_repair=True)
    for key, expected in P5_STATUSES.items():
        require(acceptance[key] == expected, f'expected {key} to be {expected}')
    require(acceptance['valid'] is True and acceptance['errors'] == []
            and acceptance['production_ready_targets'] == [] and acceptance['p4_matrix_status'] == 'missing',
            'expected a valid partial acceptance report without production or P4 claims')
    for target, *_ in lifecycles:
        evidence = acceptance['targets'][target]
        require(evidence['tier'] == 'emulator-or-vm-dev-keys'
                and evidence['lifecycle_passed'] is True and evidence['in_place_repair_data_preserved'] is True
                and evidence['export_surface_passed'] is True and evidence['export_surface_status'] == 'passed',
                f'incomplete paid repair or export checks for {target}')

    return {
        'schema': 'open-shorebird.p6-paid-gate',
        'version': 1,
        'acceptance': acceptance,
        'benchmark': {key: benchmark[key] for key in ('version', 'budget_policy', 'identity', 'provenance')},
        'extraction': {key: p5['p5_extraction'][key] for key in ('profile_id', 'export_surface_passed')},
        'android': {'driver': run['database']['driver'], 'pair_version': pair['version']},
        'inputs_sha256': hashes,
    }


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    for name in (*P5_INPUTS, 'android_pair', 'windows_x64', 'windows_arm64', 'linux_x64', 'linux_arm64'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, action='append', metavar='PATH',
                            required=name not in ('linux_x64', 'linux_arm64'))
    parser.add_argument('--database', choices=matrix.DATABASES, action='append', required=True)
    parser.add_argument('--output', type=Path, action='append', metavar='PATH', help='write a new report file')
    args = vars(parser.parse_args(argv))
    try:
        require(all(len(values) == 1 for values in args.values() if values), 'duplicate paid gate argument')
        inputs = {name: values[0] for name, values in args.items() if values}
        output = inputs.pop('output', None)
        report = verify_paid_gate(**inputs)
        rendered = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + '\n'
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open('x', encoding='utf-8', newline='\n') as stream:
                stream.write(rendered)
    except FileExistsError:
        print('error: output already exists, choose a new path', file=sys.stderr)
        return 1
    except matrix.InvalidEvidence as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    except (OSError, KeyError, AttributeError, IndexError, TypeError, ValueError, OverflowError, RecursionError):
        print('error: malformed or inaccessible paid gate input or output', file=sys.stderr)
        return 1
    print(rendered, end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
