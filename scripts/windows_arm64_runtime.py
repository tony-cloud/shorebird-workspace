#!/usr/bin/env python3
"""Stage the selected Visual Studio ARM64 release CRT for a Windows /MD bundle."""
from __future__ import annotations

import argparse
from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess

from verify_native_desktop_arch import require_native_host


_VERSION = re.compile(r'14\.\d+\.\d+(?:\.\d+)?')
_CRT = re.compile(r'(?:msvcp140(?:_1|_2|_atomic_wait|_codecvt_ids)?|'
                  r'vcruntime140(?:_1|_threads)?|concrt140|vccorlib140)\.dll')
_DEPENDENCIES = re.compile(r'Image has the following (?:delay[ -]load )?dependencies:', re.I)


class _StageError(RuntimeError):
    """Only authored reasons can be printed in the workflow log."""


def _require(condition, reason):
    if not condition:
        raise _StageError(reason)


def _checked(path, *, directory=False):
    _require(path.is_absolute() and '..' not in path.parts and
             (path.is_dir() if directory else path.is_file()) and path.resolve(strict=True) == path,
             'Required path is missing or redirected')
    return path


def _system32():
    import ctypes

    require_native_host('windows', 'arm64')
    buffer = ctypes.create_unicode_buffer(32768)
    size = ctypes.WinDLL('kernel32').GetSystemDirectoryW(buffer, len(buffer))
    _require(0 < size < len(buffer), 'Windows system directory unavailable')
    return _checked(Path(buffer.value), directory=True)


def _native_pe(path, *, dll):
    # Native ARM64X DLLs also expose AA64. The x64-compatible 8664 view cannot
    # establish native ARM64 provenance.
    with _checked(path).open('rb') as source:
        header = source.read(64)
        _require(len(header) == 64 and header[:2] == b'MZ', 'Invalid DOS header')
        source.seek(struct.unpack_from('<I', header, 0x3c)[0])
        pe = source.read(26)
    _require(len(pe) == 26 and pe[:6] == b'PE\0\0\x64\xaa' and
             bool(pe[23] & 0x20) == dll and pe[24:] == b'\x0b\x02',
             'Expected native ARM64 PE32+ image of the requested type')


def _toolchain(env):
    vs = _checked(Path(env.get('GYP_MSVS_OVERRIDE_PATH', '')), directory=True)
    tools = _checked(Path(env.get('VCTOOLSINSTALLDIR', '')), directory=True)
    _require(tools.parent == vs / 'VC/Tools/MSVC' and _VERSION.fullmatch(tools.name) and
             env.get('VCTOOLSVERSION', tools.name) == tools.name, 'Unexpected Visual Studio toolset')
    linker = tools / 'bin/HostARM64/ARM64/link.exe'
    _require(Path(env.get('NATIVE_BUILD_LINKER', linker)) == linker, 'Unexpected native linker')
    _native_pe(linker, dll=False)

    root = _checked(vs / 'VC/Redist/MSVC', directory=True)
    series = tools.name.split('.')[:2]
    # VS 2022 kept the v143 toolset name for both 14.3x and 14.4x.
    family = 'v143' if series[1].startswith('4') else 'v14' + series[1][0]

    def compatible(path):
        return (path.name.lower() == family or
                (_VERSION.fullmatch(path.name) and path.name.split('.')[:2] == series))

    if env.get('VCTOOLSREDISTDIR'):
        version = Path(env['VCTOOLSREDISTDIR'])
        _require(version.parent == root and compatible(version),
                 'Unexpected Visual Studio redistributable directory')
    else:
        # MSVC tools and their redistributables can have different patch levels.
        candidates = [p for p in root.iterdir() if compatible(p) and p.is_dir()]
        _require(len(candidates) == 1, 'Missing or ambiguous Visual Studio redistributable version')
        version, = candidates
    arm64 = _checked(version / 'arm64', directory=True)
    crts = [p for p in arm64.iterdir() if re.fullmatch(r'Microsoft\.VC14\d\.CRT', p.name, re.I)]
    _require(len(crts) == 1, 'Missing or ambiguous ARM64 release CRT directory')
    return linker, _checked(crts[0], directory=True)


def _parse_dependents(output):
    names = set()
    reading = False
    for raw in output.splitlines():
        line = raw.strip()
        if _DEPENDENCIES.fullmatch(line):
            reading = True
        elif reading and line == 'Summary':
            break
        elif reading and line:
            _require(re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,249}\.[dD][lL][lL]', line),
                     'Invalid DLL import in linker output')
            names.add(line.lower())
    _require(names, 'No DLL imports found in linker output')
    return names


def _imports(linker, path, env):
    result = subprocess.run([str(linker), '/dump', '/nologo', '/dependents', str(path)],
                            cwd=linker.parent, env=env, capture_output=True, timeout=60)
    _require(result.returncode == 0, 'Native linker could not inspect dependencies')
    return _parse_dependents(result.stdout.decode('ascii', errors='replace'))


_VERIFY_SIGNER = r"""
$ErrorActionPreference = 'Stop'
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1" -ErrorAction Stop
$sig = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:SB_CRT_DLL
if ($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Authenticode' -or
    $sig.SignerCertificate.GetNameInfo('SimpleName', $false) -ne 'Microsoft Corporation' -or
    $sig.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') { exit 1 }
exit 0
"""


def _verify_signer(path, system, env):
    powershell = _checked(system / 'WindowsPowerShell/v1.0/powershell.exe')
    modules = powershell.parent / 'Modules'
    _checked(modules / 'Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1')
    result = subprocess.run([str(powershell), '-NoProfile', '-NonInteractive', '-Command', _VERIFY_SIGNER],
                            cwd=system, env={**env, 'PSModulePath': str(modules), 'SB_CRT_DLL': str(path)},
                            capture_output=True, timeout=60)
    _require(result.returncode == 0, 'Expected valid Microsoft Authenticode signature on release CRT')


def _stage(executable, env, records):
    system = _system32()
    linker, crt = _toolchain({key.upper(): value for key, value in env.items()})
    # Pin the tools and exclude ambient LINK, _LINK_, PowerShell module paths
    # and CI credentials from the inspection processes.
    child = {'SystemRoot': str(system.parent), 'WINDIR': str(system.parent),
             'PATH': str(system), 'VSLANG': '1033'}
    bundle = executable.parent
    _require(executable.suffix.lower() == '.exe', 'Expected Windows runner executable')
    _native_pe(executable, dll=False)
    names = _imports(linker, executable, child)
    engine = bundle / 'flutter_windows.dll'
    if engine.exists() or engine.is_symlink() or engine.name in names:
        _native_pe(engine, dll=True)
        names.update(_imports(linker, engine, child))

    sources = {}
    while names:
        name = min(names)
        names.remove(name)
        if name in records:
            continue
        dest = bundle / name
        records[name] = dict(name=name, bundle=dest.is_file(), system32=(system / name).is_file(), staged=False)
        if not _CRT.fullmatch(name):
            _require(not re.match(r'(?:msvcp\d|vcruntime\d|concrt\d|vccorlib\d|ucrtbased\.)', name),
                     'Unsupported or debug CRT import')
            continue
        _require(not dest.exists() and not dest.is_symlink(), 'Release CRT destination already exists')
        source = crt / name
        _native_pe(source, dll=True)
        digest = hashlib.sha256(source.read_bytes()).digest()
        _verify_signer(source, system, child)
        names.update(_imports(linker, source, child))
        sources[name] = (source, digest)
    _require(sources, 'Expected at least one Visual C++ release CRT import')

    # Validate the entire dependency set before creating any bundle files.
    created = []
    try:
        for name, (source, digest) in sources.items():
            dest = bundle / name
            with dest.open('xb') as output:
                created.append(dest)
                output.write(source.read_bytes())
            _require(hashlib.sha256(_checked(dest).read_bytes()).digest() == digest,
                     'Staged CRT differs from the verified source')
    except Exception:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    for name in sources:
        records[name]['staged'] = True


def stage_arm64_runtime(executable: Path, *, env: Mapping[str, str] | None = None) -> dict:
    """Stage imported libraries and report their pre-staging locations without paths."""
    records = {}
    try:
        _stage(Path(executable).absolute(), os.environ if env is None else env, records)
    except Exception as error:
        reason = str(error) if isinstance(error, _StageError) else 'Native runtime inspection or copy failed'
        print(json.dumps({'error': reason, 'imports': [records[key] for key in sorted(records)]}), flush=True)
        raise RuntimeError(reason) from None
    result = {'staged': sorted(key for key, item in records.items() if item['staged']),
              'imports': [records[key] for key in sorted(records)]}
    print(json.dumps(result), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable', type=Path)
    try:
        stage_arm64_runtime(parser.parse_args().executable)
    except RuntimeError:
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
