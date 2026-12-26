#!/usr/bin/env python3
r"""Verify a signed Apple install using the publisher's independently retained pins.

    python3 scripts/verify_signed_ios_install.py --managed-install "$R" \
        --cli-sha256 "$CLI_SHA256" --signing-identity "$CERT_SHA1" \
        --tamper --scratch "$PRIVATE_EXTERNAL_DIRECTORY"

Use --macos for the ARM64 interpreter image. The default target is iOS.
Omit both --tamper and --scratch to check only the mounted installation.
Use an existing private 0700 directory on ownership-enforcing external APFS.
The harness copies only the authenticated CLI and install into a new sparse
image there. It mounts and detaches only its own images. No source DMG, key,
password, privileged operation or write through the state link is needed.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile

import apple_boot_data as apple
import signed_ios_launcher as launcher


ENGINE = 'flutter/bin/cache/artifacts/engine/ios-release/'
STATE = 'flutter/bin/cache/shorebird/state'
SCOPE = '.shorebird-install/local-scope.json'
CATALOG = 'flutter/bin/internal/artifact-catalog.v4.json'
EXTRA = '.dart_tool/unlisted_dependency.dart'
TOOLS = (
    'flutter/bin/cache/dart-sdk/bin/dart',
    ENGINE + 'ios_linker',
    ENGINE + 'gen_snapshot_arm64',
    ENGINE + 'Flutter.xcframework/ios-arm64/Flutter.framework/Flutter',
    'bin/internal/tools/patch/patch',
)
MAC_ENGINE = 'flutter/bin/cache/artifacts/engine/darwin-x64-release/'
MAC_TOOLS = (
    'flutter/bin/cache/dart-sdk/bin/dart',
    'flutter/bin/cache/dart-sdk/bin/dartaotruntime',
    'flutter/bin/cache/dart-sdk/bin/snapshots/dart2bytecode.dart.snapshot',
    MAC_ENGINE + 'gen_snapshot_arm64',
    MAC_ENGINE + 'analyze_snapshot_arm64',
    MAC_ENGINE + 'FlutterMacOS.xcframework/macos-arm64/FlutterMacOS.framework/Versions/A/FlutterMacOS',
    'bin/internal/tools/patch/patch',
)
COMMON = ('bin/shorebird', '.dart_tool/package_config.json', CATALOG + '.sig')
HDIUTIL = '/usr/bin/hdiutil'


def run(*command, check=True, scratch=None):
    env = dict(launcher.CLEAN)
    if scratch:
        env['TMPDIR'] = str(scratch)
    result = subprocess.run(command, capture_output=True, env=env, stdin=subprocess.DEVNULL)
    if check and result.returncode:
        raise ValueError(f'{command[0]} failed ({result.returncode}): {result.stderr.decode(errors="replace")}')
    return result


def tools(profile):
    return MAC_TOOLS if profile == launcher.MACOS else TOOLS


def verify(root, pins, expected=None):
    cli = launcher.verified_cli(root, **pins)
    profile = launcher.deployment(pins.get('scope', launcher.SCOPE))
    result = run(cli, '--verify-install', root, *(root / path for path in tools(profile)), check=False)
    message = result.stderr.decode(errors='replace').strip()
    if expected is None:
        if result.returncode or result.stdout or message:
            raise ValueError(f'Intact signed install verification failed ({result.returncode}): {message}')
        return
    if result.returncode <= 0 or result.stdout or expected not in message.splitlines():
        raise ValueError(f'Expected {expected!r}, got status {result.returncode} and {message!r}')
    print(f'Rejected {expected}', flush=True)


def reject_cli(root, pins, *, writable=False):
    profile = launcher.deployment(pins.get('scope', launcher.SCOPE))
    reason = 'Expected a read-only local APFS installation' if writable else f'Invalid signed {profile.platform} launcher bytes'
    try:
        launcher.verified_cli(root, **pins)
    except ValueError as error:
        if not str(error).startswith(reason + ':'):
            raise
    else:
        raise ValueError(f'Admission succeeded despite {reason}')
    if not writable:
        # Test the independent certificate policy even if the hash check already failed.
        cli = root.parent.parent / 'shorebird'
        result = run('/usr/bin/codesign', '--verify', '--strict', '-R', '=' + pins['expected_requirement'], cli,
                     check=False)
        if result.returncode <= 0:
            raise ValueError('Developer ID verification did not reject the altered launcher')
    print(f'Rejected {reason}', flush=True)


def check_scratch(path):
    info = path.lstat()
    fs = apple._mount(path)
    if (not path.is_absolute() or path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700
            or fs.type_name != b'apfs' or fs.flags & (apple.MNT_LOCAL | apple.MNT_RDONLY |
                                                     apple.MNT_IGNORE_OWNERSHIP) != apple.MNT_LOCAL
            or fs.extended_flags & apple.MNT_EXT_ROOT_DATA_VOL or fs.flags & apple.MNT_ROOTFS):
        raise ValueError('Expected private non-boot APFS scratch directory with ownership enabled')


def attached_device(attachment, mount):
    devices = [entry['dev-entry'] for entry in attachment['system-entities']
               if entry.get('mount-point') == str(mount)]
    if len(devices) != 1 or not re.fullmatch(r'/dev/disk[0-9]+s[0-9]+', devices[0]):
        raise ValueError(f'Cannot identify scratch APFS mount at {mount}')
    return devices[0]


@contextmanager
def attached(image, *, readonly):
    scratch = image.parent
    mount = scratch / 'mounted'
    if os.path.lexists(mount):
        raise ValueError(f'Expected unused scratch mountpoint at {mount}')
    mode = '-readonly' if readonly else '-readwrite'
    result = run(HDIUTIL, 'attach', mode, '-nobrowse', '-noautoopen', '-owners', 'on',
                 '-mountpoint', mount, '-plist', image, scratch=scratch)
    device = attached_device(plistlib.loads(result.stdout), mount)

    def confirm_mount():
        fs = apple._mount(mount)
        if (fs.mounted_at != os.fsencode(mount) or fs.mounted_from != os.fsencode(device)
                or fs.type_name != b'apfs' or not fs.flags & apple.MNT_LOCAL
                or fs.flags & apple.MNT_IGNORE_OWNERSHIP or bool(fs.flags & apple.MNT_RDONLY) != readonly):
            raise ValueError(f'Unexpected scratch device or mount flags at {mount}')

    confirm_mount()
    try:
        yield mount
    finally:
        # Never detach another device if the scratch mount disappears or changes.
        confirm_mount()
        run(HDIUTIL, 'detach', device, scratch=scratch)
        if mount.exists():
            mount.rmdir()


@contextmanager
def editable(path):
    mode = stat.S_IMODE(path.lstat().st_mode)
    path.chmod(mode | stat.S_IWUSR)
    try:
        yield
    finally:
        path.chmod(mode)


def mutate(mount, path, case):
    # Check the parent separately. The state entry intentionally points outside the image.
    parent = path.parent
    if (not path.is_relative_to(mount) or parent.resolve(strict=True) != parent
            or parent.stat().st_dev != mount.stat().st_dev):
        raise ValueError(f'Unsafe scratch member parent: {parent}')
    if case == EXTRA:
        with editable(parent), path.open('xb') as stream:
            stream.write(b'// unexpected dependency\n')
        path.chmod(0o444)
        return
    info = path.lstat()
    if case == STATE:
        if not stat.S_ISLNK(info.st_mode):
            raise ValueError('Expected installed state link')
        with editable(parent):
            path.unlink()
            path.symlink_to(mount.parent / 'other-state')
        return
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != mount.stat().st_dev:
        raise ValueError(f'Unsafe scratch member: {path}')
    with editable(path):
        if case == 'ad-hoc':
            run('/usr/bin/codesign', '--force', '--sign', '-', '--timestamp=none', path, scratch=mount.parent)
            run('/usr/bin/codesign', '--verify', '--strict', path)
            return
        if case in (SCOPE, launcher.RECORD, launcher.MACOS.record):
            record = json.loads(path.read_bytes())
            if case == SCOPE:
                record['scope'] = (launcher.SCOPE if record['scope'] == launcher.MACOS.scope
                                   else launcher.MACOS.scope)
            else:
                record['build_uid'] = os.getuid() + 1
            path.write_bytes(json.dumps(record, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode())
            return
        # Keep size, type, mode and all other files intact to exercise digest checks.
        with path.open('r+b') as stream:
            byte = stream.read(1)
            if not byte:
                raise ValueError(f'Empty scratch member: {path}')
            stream.seek(0)
            stream.write(bytes([byte[0] ^ 1]))


def expected_error(case, root, profile=launcher.IOS):
    prefix = 'Shorebird installed members: '
    if case == EXTRA:
        return prefix + f'Unexpected installed member {case}.'
    if case == STATE:
        return prefix + f'Incorrect installed link at {case}.'
    if case in (*tools(profile), *COMMON):
        return prefix + f'Incorrect installed digest at {case}.'
    return f'signed {profile.platform} launcher: digest mismatch: {root / case}'


def tamper(source, pins, scratch):
    check_scratch(scratch)
    profile = launcher.deployment(pins.get('scope', launcher.SCOPE))
    work = Path(tempfile.mkdtemp(prefix=f'{profile.label}-check-', dir=scratch))
    print(f'Scratch directory {work}', flush=True)
    base = work / 'base.sparseimage'
    variant = work / 'variant.sparseimage'
    relative = source.relative_to(source.parent.parent)
    (work / 'other-state').mkdir(mode=0o700)
    try:
        fs = os.statvfs(source)
        size_mb = (fs.f_blocks * fs.f_frsize) // (1024 * 1024) + 512
        run(HDIUTIL, 'create', '-type', 'SPARSE', '-size', f'{size_mb}m', '-fs', 'APFS',
            '-uid', str(os.getuid()), '-gid', str(os.getgid()), '-mode', '0700',
            '-volname', 'ShorebirdTest', base, scratch=work)
        with attached(base, readonly=False) as mount:
            (mount / relative.parent).mkdir()
            shutil.copy2(source.parent.parent / 'shorebird', mount / 'shorebird')
            shutil.copytree(source, mount / relative, symlinks=True)
            reject_cli(mount / relative, pins, writable=True)
        with attached(base, readonly=True) as mount:
            verify(mount / relative, pins)
            record = json.loads((mount / relative / profile.record).read_bytes())
            sdk = record['sdk_members_sha256']
            if not re.fullmatch('[a-f0-9]{64}', sdk):
                raise ValueError('Invalid authenticated SDK digest')
        cases = ('cli', 'ad-hoc', launcher.VERIFIER, launcher.MEMBERS, profile.record, SCOPE,
                 CATALOG, f'flutter/bin/internal/members/{sdk}.tsv', *tools(profile), *COMMON, EXTRA, STATE)
        for case in cases:
            print(f'Checking {case}', flush=True)
            run('/bin/cp', '-c', base, variant, scratch=work)
            cli_case = case in ('cli', 'ad-hoc')
            with attached(variant, readonly=False) as mount:
                path = mount / 'shorebird' if cli_case else mount / relative / case
                mutate(mount, path, case)
            with attached(variant, readonly=True) as mount:
                root = mount / relative
                if cli_case:
                    reject_cli(root, pins)
                else:
                    verify(root, pins, expected_error(case, root, profile))
            variant.unlink()
    except BaseException:
        print(f'Check failed. Retained scratch files at {work} for inspection.', file=sys.stderr)
        raise
    # Never recursively remove a directory which might contain a mounted image.
    base.unlink()
    (work / 'other-state').rmdir()
    work.rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--managed-install', required=True)
    parser.add_argument('--cli-sha256', required=True)
    parser.add_argument('--signing-identity', required=True)
    parser.add_argument('--macos', action='store_true', help='require the signed macOS interpreter deployment')
    parser.add_argument('--tamper', action='store_true')
    parser.add_argument('--scratch', type=Path)
    args = parser.parse_args()
    if args.tamper != bool(args.scratch):
        parser.error('Use --tamper and --scratch together')
    source = Path(args.managed_install)
    if str(source) != args.managed_install:
        parser.error('Use the canonical managed install path')
    scope = launcher.MACOS.scope if args.macos else launcher.SCOPE
    pins = dict(expected_sha256=args.cli_sha256, scope=scope,
                expected_requirement=launcher.requirement(args.signing_identity, scope=scope))
    verify(source, pins)
    print(f'Verified signed install {source}', flush=True)
    if args.tamper:
        tamper(source, pins, args.scratch)
        verify(source, pins)
        print('Verified original signed install after all tamper cases', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError) as error:
        sys.exit(str(error))
