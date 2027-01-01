#!/usr/bin/env python3
"""Measure fixture access under the same restricted token as the Windows app."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid

from verify_native_desktop_arch import require_native_host
from windows_arm64_runtime import _CRT
import windows_fixture_dirs as dirs


_PROOF = b'STANDARD_USER_VERIFIED same_user=1 admin=0 elevated=0 integrity=medium'
_DENIED = 5  # ERROR_ACCESS_DENIED

# Keep Python and its working directory outside the tree being measured. In
# particular, the baseline may deny the child even directory listing access.
_ACCESS = r"""
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
import sys

kernel = c.WinDLL('kernel32', use_last_error=True)
open_file = kernel.CreateFileW
open_file.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE)
open_file.restype = w.HANDLE
kernel.CloseHandle.argtypes = (w.HANDLE,)
kernel.CloseHandle.restype = w.BOOL
kernel.DeleteFileW.argtypes = (w.LPCWSTR,)
kernel.DeleteFileW.restype = w.BOOL

def access(path, mask, disposition=3):  # OPEN_EXISTING
    handle = open_file(str(path), mask, 7, None, disposition, 0, None)
    if handle == w.HANDLE(-1).value:
        return c.get_last_error()
    if not kernel.CloseHandle(handle):
        raise c.WinError(c.get_last_error())
    return 0

def marker(directory, *, readonly=False):
    path = directory / 'access-probe.tmp'
    code = access(path, 2, 1)  # FILE_WRITE_DATA, CREATE_NEW
    if code:
        return code
    if not kernel.DeleteFileW(str(path)):
        # A failed delete must never hide a successful write to the bundle.
        return 0 if readonly else c.get_last_error()
    return 0

private, data, cache, *images = map(Path, sys.argv[1:])
codes = [access(private, 0x80000000), marker(data), marker(cache), marker(images[0].parent, readonly=True)]
for image in images:
    # GENERIC_READ, GENERIC_EXECUTE, FILE_WRITE_DATA, WRITE_DAC
    codes.extend(access(image, mask) for mask in (0x80000000, 0x20000000, 2, 0x00040000))
print(*codes)
"""


class _ProbeError(RuntimeError):
    """Only fixed messages and validated numeric diagnostics reach the log."""


def _launch(launcher, command, phase):
    env = {key: os.environ[key] for key in ('SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP')}
    env['PATH'] = os.path.join(env['SYSTEMROOT'], 'System32')
    result = subprocess.run(
        [launcher, '--timeout-ms', '30000', '--', *command], cwd=Path(command[0]).parent,
        env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=35,
    )
    code = result.returncode & 0xFFFFFFFF
    lines = result.stderr.splitlines()
    if code or lines[:1] != [_PROOF]:
        diagnostic = re.search(rb'^STANDARD_USER_ERROR [^\r\n]+ \(win32=([0-9]{1,10})\)\r?$',
                               result.stderr, re.M)
        suffix = f' win32={int(diagnostic[1])}' if diagnostic else ''
        reason = 'failed' if code else 'missing token proof'
        raise _ProbeError(f'{phase} {reason} exit=0x{code:08X}{suffix}')
    return result.stdout


def _measure(launcher, phase, private, data, cache, images):
    output = _launch(launcher, [sys.executable, '-I', '-B', '-S', '-c', _ACCESS,
                                private, data, cache, *images], phase)
    fields = ['private_read', 'data_create', 'cache_create', 'bundle_create']
    for index in range(len(images)):
        label = 'exe' if index == 0 else f'dll{index}'
        fields.extend(f'{label}_{operation}' for operation in ('read', 'execute', 'write', 'write_dac'))
    codes = output.split()
    if len(codes) != len(fields) or any(not re.fullmatch(rb'[0-9]{1,10}', value)
                                        or int(value) > 0xFFFFFFFF for value in codes):
        raise _ProbeError(f'{phase} invalid access result')
    result = dict(zip(fields, map(int, codes)))
    print(json.dumps({'fixture': phase, 'win32': result}), flush=True)
    return result


def _exercise(launcher, probe, work):
    dlls = sorted(path for path in probe.parent.iterdir() if path.suffix.lower() == '.dll')
    sources = [probe, *dlls]
    if (not dlls or any(not _CRT.fullmatch(path.name.lower()) for path in dlls)
            or any(not path.is_file() or path.resolve(strict=True) != path for path in sources)):
        raise _ProbeError('Expected an isolated probe with staged Visual C++ runtime DLLs')
    private = work / 'private'
    private.write_bytes(b'control')
    baseline = work / 'baseline'
    baseline.mkdir()
    images = [baseline / path.name for path in sources]
    for source, image in zip(sources, images):
        shutil.copyfile(source, image)
    old_data, old_cache = work / 'baseline-data', work / 'baseline-cache'
    old_data.mkdir(mode=0o700)
    old_cache.mkdir(mode=0o700)
    before = _measure(launcher, 'baseline', private, old_data, old_cache, images)

    bundle, data, cache = work / 'released', work / 'app-data', work / 'cache'
    dirs.copy_bundle(baseline, bundle)
    dirs.create_writable(data)
    dirs.create_writable(cache)
    copied = [bundle / image.name for image in images]
    after = _measure(launcher, 'adjusted', private, data, cache, copied)
    if before['private_read'] not in (0, _DENIED) or after['private_read'] != before['private_read']:
        raise _ProbeError('Private control access unexpected or changed')
    for key, value in after.items():
        if key == 'private_read':
            continue
        expected = _DENIED if key == 'bundle_create' or key.endswith(('_write', '_write_dac')) else 0
        if value != expected:
            raise _ProbeError(f'Adjusted {key} win32={value} expected={expected}')
    if _launch(launcher, [copied[0]], 'runtime').splitlines() != [b'ARM64_RUNTIME_OK']:
        raise _ProbeError('Unexpected runtime result')


def _work_path():
    root = Path(os.environ['RUNNER_TEMP']).anchor
    if not re.fullmatch(r'[a-zA-Z]:\\', root):
        raise _ProbeError('Expected a local runner drive')
    return Path(root) / ('p4-' + uuid.uuid4().hex[:6])


def _run(launcher, probe):
    require_native_host('windows', 'arm64')
    if (not launcher.is_absolute() or launcher.name.lower() != 'standard_user_launcher.exe'
            or not launcher.is_file() or launcher.resolve(strict=True) != launcher
            or not probe.is_absolute() or probe.name.lower() != 'runtime_probe.exe'):
        raise _ProbeError('Expected absolute standard-user launcher and runtime probe paths')
    work = _work_path()
    work.mkdir(mode=0o700)
    try:
        _exercise(launcher, probe, work)
    finally:
        shutil.rmtree(work)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error('Expected --launcher and --probe')


def main():
    parser = _Parser(description=__doc__)
    parser.add_argument('--launcher', required=True, type=Path)
    parser.add_argument('--probe', required=True, type=Path)
    args = parser.parse_args()
    try:
        _run(args.launcher, args.probe)
    except Exception as error:
        reason = 'Fixture setup, access check or cleanup failed'
        if isinstance(error, _ProbeError):
            reason = str(error)
        elif isinstance(error, subprocess.TimeoutExpired):
            reason = 'Standard-user fixture probe timed out'
        elif isinstance(error, OSError) and getattr(error, 'winerror', None) is not None:
            reason += f' win32={error.winerror}'
        print(reason, file=sys.stderr)
        return 1
    print('Standard-user fixture access and ARM64 runtime passed')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
