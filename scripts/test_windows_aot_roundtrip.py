#!/usr/bin/env python3
"""Reconstruct and execute a Windows AOT snapshot with the compiled patch CLI."""

import argparse
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

from verify_native_desktop_arch import require_binary


def run(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout


def check_output(runtime, snapshot, expected):
    actual = run(runtime, snapshot).strip()
    if actual != expected:
        raise SystemExit(f'{snapshot.name} printed {actual!r}, expected {expected!r}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', choices=('x64', 'arm64'), required=True)
    parser.add_argument('--tool', type=Path, required=True)
    parser.add_argument('--dart', type=Path, default=shutil.which('dart.exe'))
    args = parser.parse_args()
    if not args.dart:
        parser.error('Cannot find dart.exe on PATH. Pass --dart with the SDK executable.')
    dart = args.dart.resolve()
    runtime = dart.with_name('dartaotruntime.exe')
    tool = args.tool.resolve()
    for binary in (dart, runtime, tool):
        require_binary(binary, args.arch, expected_format='pe')

    with tempfile.TemporaryDirectory(prefix='Windows AOT round trip ') as temp:
        root = Path(temp)
        source = root / 'sample program.dart'
        base = root / 'base snapshot.aot'
        patch = root / 'patch snapshot.aot'
        plain = root / 'plain patch.json'
        encrypted = root / 'encrypted patch.json'
        restored = root / 'restored snapshot.aot'
        for snapshot, message in ((base, 'base'), (patch, 'patched')):
            source.write_text(f"void main() => print('{message}');\n", encoding='utf-8')
            run(dart, 'compile', 'aot-snapshot', source, '-o', snapshot)
            check_output(runtime, snapshot, message)

        identity = ['--flavor-id=test', '--license-type=test']
        run(tool, 'link', f'--base={base}', f'--patch={patch}', f'--output={plain}',
            '--app-id=windows-roundtrip', '--app-build-id=1', *identity,
            f'--sdk-hash={hashlib.sha256(dart.read_bytes()).hexdigest()}',
            '--target-os=windows', f'--target-arch={args.arch}')
        key = f'--key-hex={secrets.token_hex(32)}'
        run(tool, 'encrypt', f'--input={plain}', f'--output={encrypted}',
            '--key-id=test', key, f'--nonce-hex={secrets.token_hex(12)}')
        inputs = [f'--input={encrypted}', f'--base={base}', key]
        digest = hashlib.sha256(encrypted.read_bytes()).hexdigest()
        run(tool, 'verify', *inputs, *identity, f'--artifact-sha256={digest}')
        report = json.loads(run(tool, 'dump-blobs', *inputs, f'--output={restored}'))
        expected = {'target_os': 'windows', 'target_arch': args.arch, 'runtime_mode': 'native-aot'}
        for name, value in expected.items():
            actual = report['metadata'][name]
            if actual != value:
                raise SystemExit(f'{name} is {actual!r}, expected {value!r}')
        if restored.read_bytes() != patch.read_bytes():
            raise SystemExit('Reconstructed snapshot differs from the compiled patch')
        check_output(runtime, restored, 'patched')
        print(f'Windows {args.arch} AOT patch round trip passed')


if __name__ == '__main__':
    main()
