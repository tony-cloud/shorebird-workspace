#!/usr/bin/env python3
"""Replay unsigned P6 Android emulator observations against a validated lifecycle."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import struct
import sys
import zlib

from hardened_lifecycle import MOBILE_GATE_SIGNAL
from p4_matrix import decode, digest, positive, require
from verify_p6_acceptance_gate import evaluate_acceptance


TARGET = 'android-arm64:hardened'
APKS = ('fixture.apk', 'tampered-config.apk', 'replaced-engine.apk', 'fixture.apk')
VARIANTS = ('baseline', 'tampered-config', 'replaced-engine', 'reinstalled')
TIMINGS = ('native_first_frame_ms', 'dart_first_frame_us', 'raster_us')
SHARED = {'variant', 'run', 'outcome', 'code', 'micros', 'lines'}
FIELDS = SHARED | {'apk_sha256', 'pid', 'sentinel', 'visible_png_sha256', *TIMINGS}


def summary(samples):
    return {'count': len(samples), 'median': median(samples), 'min': min(samples), 'max': max(samples)}


def frame_timings(rows):
    return {name: summary([row[name][0] for row in rows]) for name in TIMINGS}


def region_digest(screen):
    """Check the capture's single-IDAT RGBA format without interpreting its content."""
    require(screen.startswith(b'\x89PNG\r\n\x1a\n'), 'missing PNG signature')
    offset = 8
    chunks = {}
    for name in (b'IHDR', b'IDAT', b'IEND'):
        length = int.from_bytes(screen[offset:offset + 4], 'big')
        end = offset + 8 + length
        require(end + 4 <= len(screen) and screen[offset + 4:offset + 8] == name
                and zlib.crc32(screen[offset + 4:end]) == int.from_bytes(screen[end:end + 4], 'big'),
                'invalid PNG chunk or checksum')
        chunks[name] = screen[offset + 8:end]
        offset = end + 4
    require(offset == len(screen) and not chunks[b'IEND']
            and chunks[b'IHDR'] == struct.pack('>IIBBBBB', 720, 400, 8, 6, 0, 0, 0),
            'expected the 720x400 RGBA8 PNG region')
    stride = 1 + 720 * 4
    stream = zlib.decompressobj()
    try:
        pixels = stream.decompress(chunks[b'IDAT'], 400 * stride + 1)
    except zlib.error:
        raise ValueError('invalid PNG compression') from None
    require(stream.eof and not stream.unused_data and not stream.unconsumed_tail
            and len(pixels) == 400 * stride and all(code <= 4 for code in pixels[::stride]),
            'invalid PNG scanlines')
    return sha256(screen).hexdigest()


def replay(lifecycle, observations, installed, screen):
    gate = evaluate_acceptance(lifecycles=[(TARGET, lifecycle, False, False)])
    entry = gate['targets'][TARGET]
    require(gate['valid'] and entry['lifecycle_passed'] and entry['export_surface_passed'],
            'P6 Android hardened lifecycle and export checks must pass')
    require(lifecycle.get('artifact_verification', {}).get('stage') == 'final-host'
            and lifecycle['release']['security_development_exceptions'] == 'false'
            and lifecycle['startup_cost'].get('metric') == 'integrity_gate_admission'
            and lifecycle.get('in_place_repair') is True and 'data_preserved' not in lifecycle
            and lifecycle['subject'] == APKS[0], 'expected a final-host admission fixture')
    artifact = lifecycle.get('artifact_sha256')
    require(set(observations) == {'environment', 'api_level', 'abi', 'renderer', 'artifact_sha256', 'launches'}
            and observations['environment'] == lifecycle.get('environment') == 'emulator'
            and observations['abi'] == lifecycle.get('abi') == 'arm64-v8a'
            and positive(observations['api_level']) and observations['api_level'] == 34
            and observations['renderer'] == 'swiftshader'
            and digest(artifact) and observations['artifact_sha256'] == artifact,
            'unexpected emulator or package identity')
    require(len(installed) == 4 and all(set(item) == {'apk', 'sha256'} and item['apk'] == apk
            and digest(item['sha256']) for item, apk in zip(installed, APKS)), 'invalid install sequence')
    packages = dict(zip(VARIANTS, (item['sha256'] for item in installed)))
    require(packages['baseline'] == packages['reinstalled'] == artifact and len(set(packages.values())) == 3,
            'expected the original APK, two distinct mutations and the original APK again')
    visible = region_digest(screen)
    rows = observations['launches']
    # The gate enforces ordered, equally sized clean groups around the two refusals.
    require(isinstance(rows, list) and len(rows) == len(lifecycle['launches']) >= 6,
            'expected repeated baseline and restored launches and both refusals')
    pids = set()
    groups = {variant: [] for variant in VARIANTS}
    for index, (row, launch) in enumerate(zip(rows, lifecycle['launches'])):
        require(isinstance(row, dict) and set(row) == FIELDS
                and all(type(row[k]) is type(launch[k]) and row[k] == launch[k] for k in SHARED)
                and all(MOBILE_GATE_SIGNAL.fullmatch(line) for line in row['lines'])
                and all(positive(value) for value in launch['admission_samples_us']),
                f'launch {index + 1} differs from lifecycle evidence or has invalid fields')
        require(row['apk_sha256'] == packages[row['variant']] and row['visible_png_sha256'] == visible,
                'installed package or visible region differs')
        require(positive(row['pid']) and row['pid'] not in pids, 'invalid or reused process ID')
        pids.add(row['pid'])
        if index == 0:
            marker = row['sentinel']
            require(isinstance(marker, list) and len(marker) == 1 and isinstance(marker[0], list)
                    and len(marker[0]) == 2 and digest(marker[0][0]), 'invalid private sentinel')
            sentinel = marker[0][0]
        require(row['sentinel'] == [[sentinel, 'false' if index else 'true']],
                'private sentinel changed or creation flag disagrees')
        for name in TIMINGS:
            values = row[name]
            require(isinstance(values, list) and len(values) == 1 and positive(values[0]),
                    f'expected one positive integer for {name}')
        groups[row['variant']].append(row)

    return {
        'schema': 'open-shorebird.p6-android-observation-replay', 'version': 1,
        'scope': 'Unsigned emulator diagnostic. PNG hashes compare one region without image recognition '
                 'or authentication. No paid repair, app-data preservation or production claim.',
        'target': TARGET, 'artifact_sha256': artifact, 'visible_png_sha256': visible,
        'launch_count': len(rows), 'frame_timings': frame_timings(rows),
        'per_variant': {variant: frame_timings(group) for variant, group in groups.items()},
        'integrity_gate_admission_us': summary(lifecycle['startup_cost']['samples_us']),
    }


def read_input(path):
    with path.open('rb') as stream:
        data = stream.read(2 * 1024 * 1024 + 1)
    require(len(data) <= 2 * 1024 * 1024, 'fixture input exceeds 2 MiB')
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    names = ('lifecycle', 'observations', 'installed', 'screen')
    for name in names:
        parser.add_argument('--' + name, type=Path, required=True, action='append')
    parser.add_argument('--output', type=Path, action='append', default=[])
    args = parser.parse_args(argv)
    try:
        require(all(len(getattr(args, name)) == 1 for name in names) and len(args.output) <= 1,
                'duplicate input or output argument')
        lifecycle, observations, installed, screen = [getattr(args, name)[0] for name in names]
        report = replay(decode(read_input(lifecycle)), decode(read_input(observations)),
                        [decode(line) for line in read_input(installed).splitlines()], read_input(screen))
        rendered = json.dumps(report, indent=2, sort_keys=True) + '\n'
        if args.output:
            output = args.output[0]
            require(not output.exists() or not any(output.samefile(path) for path in
                    (lifecycle, observations, installed, screen)), 'output would overwrite an input')
            output.write_text(rendered, encoding='utf-8')
    except (ValueError, OSError, OverflowError, RecursionError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    print(rendered, end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
