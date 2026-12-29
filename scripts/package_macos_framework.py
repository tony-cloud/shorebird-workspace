#!/usr/bin/env python3
"""Stage a thin release FlutterMacOS binary while retaining the private GN symbols."""

from __future__ import annotations

import argparse
from copy import copy
import hashlib
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import zipfile

from artifact_members import measure_zip
from hardened_toolchain import ToolchainError, parse_args_gn
from inventory_release_binaries import parse_macho

ENGINE = 'FlutterMacOS.framework/Versions/A/FlutterMacOS'


def _inspect(path: Path, arch: str) -> tuple[list[str], bytes, bool, bool]:
    data = path.read_bytes()
    binary = parse_macho(data)
    if (binary['os'], binary['arch'], binary['macho_filetype']) != ('macos', arch, 6):
        raise ValueError(f'{path}: expected a thin macOS {arch} dylib')
    # parse_macho has already checked the 64-bit load command bounds.
    cursor = 32
    uuid = None
    signed = False
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, cursor)
        if cmd == 0x1B:  # LC_UUID
            if size != 24 or uuid is not None:
                raise ValueError(f'{path}: invalid or duplicate Mach-O UUID')
            uuid = data[cursor + 8:cursor + size]
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE
            signed = True
        cursor += size
    if not uuid or not any(uuid):
        raise ValueError(f'{path}: missing Mach-O UUID for private symbols')
    return sorted(binary['exports']), uuid, signed, binary['debug_info']


def stage_engine(release: Path, arch: str, source: Path, scratch: Path) -> Path:
    fields = parse_args_gn((release / 'args.gn').read_text(encoding='utf-8'))
    if (fields.get('flutter_runtime_mode') != '"release"' or fields.get('target_os') != '"mac"'
            or fields.get('target_cpu') != f'"{arch}"' or fields.get('is_debug') != 'false'):
        raise ValueError(f'{release}: expected a macOS {arch} release build')
    if not stat.S_ISREG(source.lstat().st_mode) or (source.parent / '_CodeSignature').exists():
        raise ValueError(f'{source}: expected a regular GN engine before framework signing')
    exports, uuid, signed, _ = _inspect(source, arch)
    staged = scratch / 'FlutterMacOS'
    if staged.exists() or staged.is_symlink():
        raise ValueError(f'{staged}: expected a fresh staging path')
    # Apple's -x -S leaves a synthetic N_OPT debug record. -N removes the
    # nlist table and keeps the dynamic linker's export trie.
    subprocess.run(['/usr/bin/xcrun', 'strip', '-N', '-o', str(staged), str(source)], check=True)
    staged.chmod(0o755)
    new_exports, new_uuid, new_signed, debug = _inspect(staged, arch)
    if debug:
        raise ValueError(f'{staged}: stripped engine still contains debug information')
    if uuid != new_uuid:
        raise ValueError(f'{staged}: stripping changed the private symbol UUID')
    if not exports or exports != new_exports:
        raise ValueError(f'{staged}: missing or changed macOS exports')
    if (signed or arch == 'arm64') and not new_signed:
        raise ValueError(f'{staged}: missing linker signature')
    if new_signed:
        subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(staged)], check=True)
    return staged


def package(release: Path, arch: str, output: Path, scratch: Path) -> Path:
    """Replace only the dylib in GN's archive and reuse those bytes for universal composition."""
    archive = release / f'zip_archives/darwin-{arch}-release/FlutterMacOS.framework.zip'
    source = release / ENGINE
    members = measure_zip(archive)
    engine = members.get(ENGINE)
    if (not engine or engine.kind != 'F' or engine.sha256 != hashlib.sha256(source.read_bytes()).hexdigest()
            or any('_CodeSignature' in Path(name).parts for name in members)):
        raise ValueError(f'{archive}: expected the original GN framework before bundle signing')
    staged = stage_engine(release, arch, source, scratch)
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as raw, zipfile.ZipFile(output, 'x') as result:
        for info in raw.infolist():
            if info.filename == ENGINE:
                result.write(staged, ENGINE, compress_type=info.compress_type)
            else:
                with raw.open(info) as reader, result.open(copy(info), 'w') as writer:
                    shutil.copyfileobj(reader, writer)
    return staged


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', required=True, type=Path)
    parser.add_argument('--arch', choices=('arm64', 'x64'), required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix='shorebird-macos-release-') as scratch:
            package(args.out_dir, args.arch, args.output, Path(scratch))
    except (OSError, ValueError, ToolchainError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        parser.exit(1, f'macOS packaging: {error}\n')


if __name__ == '__main__':
    main()
