#!/usr/bin/env python3
"""Build the disposable P6 Android arm64 Maven fixture on the Ubuntu CI runner."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

import hardened_toolchain as ht
from artifact_catalog import toolchain_id_from_checkout


ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / 'flutter/engine/src'
OUT = ENGINE / 'out/android_release_arm64'
FIXTURE = ROOT / 'artifacts/p6-android-arm64-fixture'
MODULES = ('arm64_v8a_release', 'flutter_embedding_release')
NATIVE_FLAGS = (
    'dart_dynamic_modules=false', 'dart_enable_aot_patching=true',
    'dart_enable_shorebird_interpreter=false', 'shorebird_enable_aot_patching=true',
    'shorebird_use_interpreter=false', 'flutter_prebuilt_dart_sdk=false',
)
TARGET_FLAGS = ('target_os="android"', 'target_cpu="arm64"',
                'flutter_runtime_mode="release"', 'stripped_symbols=true')


def checkout_revisions() -> dict:
    def revision(path: Path, ref: str) -> str:
        return subprocess.check_output(['git', '-C', path, 'rev-parse', '--verify', ref],
                                       text=True).strip()

    workspace = revision(ROOT, 'HEAD')
    if workspace != os.environ['GITHUB_SHA']:
        raise ValueError('workspace differs from the dispatched commit')
    modules = ('dart-sdk', 'depot_tools', 'flutter', 'shorebird', 'shorebird-server', 'updater')
    pins = {name: revision(ROOT, 'HEAD:' + name) for name in modules}
    heads = {name: revision(ROOT / name, 'HEAD') for name in modules}
    if heads != pins:
        raise ValueError('submodule checkout differs from the dispatched gitlinks')
    engine = (ROOT / 'flutter/bin/internal/engine.version').read_text().strip()
    if not re.fullmatch(r'[0-9a-f]{40}', engine):
        raise ValueError('invalid Flutter engine revision')
    return {'workspace_revision': workspace, 'gitlinks': pins, 'heads': heads, 'engine_key': engine}


def verify_security(path: Path, pin: str, identity: str) -> None:
    expected = {
        'schema': ht.TOOLCHAIN_SCHEMA, 'contract_version': 2, 'security_profile': 'hardened',
        'toolchain_id': identity, 'development_exceptions': False,
        'release_root': pin, 'min_delegations_version': 1,
    }
    if path.read_text() != ht.toolchain_security_text({'toolchain_security': expected}):
        raise ValueError('security metadata does not match the public fixture pin and checkout')


def write_checksums(directory: Path, version: str) -> None:
    expected = {'args.gn', 'toolchain_security.json', 'manifest.json'}
    for module in MODULES:
        for ext in ('jar', 'pom'):
            expected.add(f'download.flutter.io/io/flutter/{module}/{version}/{module}-{version}.{ext}')
    files = set()
    for path in directory.rglob('*'):
        if path.is_symlink():
            raise ValueError('unexpected symlink in fixture')
        if not path.is_dir():
            files.add(path.relative_to(directory).as_posix())
    if files != expected:
        raise ValueError('missing or unexpected fixture files')
    sums = [f'{hashlib.sha256((directory / name).read_bytes()).hexdigest()}  {name}\n'
            for name in sorted(expected)]
    (directory / 'SHA256SUMS').write_text(''.join(sums), encoding='ascii')


def main() -> None:
    pin = os.environ['PIN']
    if not pin:
        raise ValueError('missing P6 public root')
    revisions = checkout_revisions()
    identity = toolchain_id_from_checkout(ROOT, 'hardened')
    tool = [sys.executable, ROOT / 'scripts/hardened_toolchain.py', '--profile', 'hardened',
            '--production', '--release-root', pin, '--min-delegations-version', '1']
    flags = subprocess.check_output([*tool, 'gn-args', '--engine', 'native'], text=True).strip()
    subprocess.run(['./flutter/tools/gn', '--android', '--runtime-mode=release', '--stripped',
                    '--android-cpu=arm64', '--target-dir=android_release_arm64', '--no-prebuilt-dart-sdk',
                    '--gn-args=' + ' '.join((*NATIVE_FLAGS, flags))], cwd=ENGINE, check=True)
    args = OUT / 'args.gn'
    subprocess.run([ROOT / 'scripts/verify_engine_args.sh', args, *NATIVE_FLAGS, *TARGET_FLAGS], check=True)
    subprocess.run([*tool, 'verify-args', args, '--engine', 'native'], check=True)
    # android_jar depends on both the Java embedding and the stripped engine.
    subprocess.run(['ninja', '-C', OUT, 'flutter/shell/platform/android:android_jar'],
                   cwd=ENGINE, check=True)

    FIXTURE.mkdir(parents=True, exist_ok=False)
    security = FIXTURE / 'toolchain_security.json'
    subprocess.run([*tool, 'toolchain-security', '--output', security], check=True)
    verify_security(security, pin, identity)
    # Retain only the verified public assignments, excluding machine-local GN settings.
    values = ht.parse_args_gn(args.read_text())
    names = [arg.split('=', 1)[0] for arg in (*TARGET_FLAGS, *NATIVE_FLAGS, *flags.split())]
    (FIXTURE / 'args.gn').write_text(''.join(f'{name} = {values[name]}\n' for name in names))

    subprocess.run([sys.executable, ROOT / 'scripts/package_android_maven.py',
                    '--out-dir', OUT, '--mirror-root', FIXTURE, '--engine-revision', revisions['engine_key'],
                    '--toolchain-id', identity, '--artifact', MODULES[0], '--include-embedding'], check=True)
    version = '1.0.0-sb.' + identity.removeprefix('sha256:')
    maven = FIXTURE / 'download.flutter.io/io/flutter'
    abi = maven / MODULES[0] / version
    with zipfile.ZipFile(abi / f'{MODULES[0]}-{version}.jar') as jar:
        entry = 'lib/arm64-v8a/libflutter.so'
        if jar.namelist() != [entry] or jar.read(entry) != (OUT / 'lib.stripped/libflutter.so').read_bytes():
            raise ValueError('ABI JAR does not contain exactly the stripped Android arm64 engine')
    with zipfile.ZipFile(maven / MODULES[1] / version / f'{MODULES[1]}-{version}.jar') as jar:
        if 'io/flutter/embedding/engine/shorebird/ShorebirdInstallationKeyStore.class' not in jar.namelist():
            raise ValueError('missing Android installation key provider in embedding JAR')
    result = subprocess.run([*tool, 'verify-surface', '--platform', 'android',
                             '--require-v3-provider-exports', abi], stdout=subprocess.PIPE, text=True)
    print(result.stdout, end='')
    result.check_returncode()
    surface = json.loads(result.stdout)
    if surface['runtime_binary_count'] != 1 or surface['binaries'][0]['arch'] != 'arm64':
        raise ValueError('expected one arm64 engine in the packaged Android JAR')
    manifest = {**revisions, 'testing_only': True, 'toolchain_id': identity, 'maven_version': version,
                'libflutter_sha256': surface['binaries'][0]['sha256']}
    (FIXTURE / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    write_checksums(FIXTURE, version)


if __name__ == '__main__':
    main()
