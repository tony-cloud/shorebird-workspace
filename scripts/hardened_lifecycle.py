#!/usr/bin/env python3
"""Lifecycle negatives of an installed hardened release (P6 runbook).

docs/HARDENING_CONTRACTS.md section 12.6. One command per platform runs the
device-side half of the hardened acceptance on a real installation:

  baseline         the release as built: the integrity gate passes and logs
                   "Integrity check passed (N us)" (gate admission time)
  tampered-config  shorebird.yaml edited after signing (base_url redirected):
                   the gate refuses with config_digest_mismatch
  replaced-engine  one byte of a measured (non-writable) section of the engine
                   library flipped, then the package re-signed the way an
                   attacker can (ad-hoc / own key): the gate refuses with
                   module_mismatch
  reinstalled      the original release installed again: the gate passes

The evidence records every launch's gate logs and outcome. startup_cost
summarizes the first successful integrity check per launch. It does not
measure elapsed time to first frame or application readiness.

Subcommands:
  desktop  --platform macos|linux|windows --app <bundle>   (runs locally)
           --arch arm64|x64 selects the slice of a universal macOS app
  android  --apk <apk> --package <id> --keystore <ks>      (adb, apksigner)
  ios      --app <Runner.app> --device <udid> --identity <codesign id>
           (xcrun devicectl; the identity re-signs mutated copies)

Nothing here needs a production key: the release under test is whatever the
operator built (a development-root build is fine for the gate's behaviour, and
the evidence names the release's toolchain ID and development flag).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import mmap
import os
import plistlib
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

PASSED = re.compile(r'Integrity check passed \((\d+) us\)')
REFUSED_UPDATER = re.compile(r'integrity check failed: ([a-z_]+)(?: \([^)]*\))*(?: \((\d+) us\))?')
REFUSED_ENGINE = re.compile(r'Shorebird (?:integrity check failed|installed policy refused) \(([a-z_]+)\)')
MOBILE_GATE_SIGNAL = re.compile(
    rf'{PASSED.pattern}|{REFUSED_ENGINE.pattern}|integrity check failed: [a-z_]+'
)
MANIFEST_PREFIX = 'shorebird_build_manifest:'
SHA256 = re.compile(r'[0-9a-f]{64}')
MOBILE_SOURCES = {'android': 'android-app-private', 'ios': 'ios-app-private'}
ANDROID_ARCHES = {'arm64-v8a': 'aarch64', 'armeabi-v7a': 'arm', 'x86_64': 'x86_64', 'x86': 'x86'}
MACOS_ARCHES = {'arm64': ('aarch64', '-arm64', 0x0100000C), 'x64': ('x86_64', '-x86_64', 0x01000007)}
LOADER_PATHS = {
    'android': 'assets/flutter_assets/shorebird.yaml',
    'ios': 'Frameworks/App.framework/flutter_assets/shorebird.yaml',
    'macos': 'Contents/Frameworks/App.framework/Versions/A/Resources/flutter_assets/shorebird.yaml',
    'linux': 'data/flutter_assets/shorebird.yaml',
    'windows': 'data/flutter_assets/shorebird.yaml',
}

EXPECTED = {
    'baseline': ('passed', None),
    'tampered-config': ('refused', 'config_digest_mismatch'),
    'replaced-engine': ('refused', 'module_mismatch'),
    'reinstalled': ('passed', None),
}


class LifecycleError(Exception):
    pass


# --- log parsing -----------------------------------------------------------


def parse_integrity(text: str) -> dict:
    """The gate's outcome in a launch log (updater or engine line)."""
    passed = PASSED.findall(text)
    refused = [m.group(1) for m in REFUSED_UPDATER.finditer(text)]
    refused += REFUSED_ENGINE.findall(text)
    if refused:
        codes = sorted(set(refused))
        return {'outcome': 'refused' if not passed and len(codes) == 1 else 'ambiguous', 'code': ','.join(codes),
                'micros': None}
    if passed:
        return {'outcome': 'passed', 'code': None, 'micros': int(passed[0])}
    return {'outcome': 'unknown', 'code': None, 'micros': None}


def integrity_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines()
            if 'ntegrity check' in line or REFUSED_ENGINE.search(line)]


# --- mutations ---------------------------------------------------------------


def tamper_config(data: bytes) -> bytes:
    """Redirect base_url (or add a line) above the signed manifest line."""
    text = data.decode('utf-8')
    lines = text.splitlines(keepends=True)
    if not lines or not lines[-1].startswith(MANIFEST_PREFIX):
        raise LifecycleError('shorebird.yaml has no trailing shorebird_build_manifest line; '
                             'is this a hardened release?')
    for index, line in enumerate(lines[:-1]):
        if line.startswith('base_url:'):
            lines[index] = 'base_url: https://attacker.invalid\n'
            break
    else:
        lines.insert(len(lines) - 1, 'auto_update: true\n')
    tampered = ''.join(lines).encode('utf-8')
    if tampered == data:
        raise LifecycleError('the config mutation changed nothing')
    return tampered


def _macho_slices(data: bytes | mmap.mmap) -> list[tuple[int, int]]:
    """File offset and CPU type of each 64-bit Mach-O slice."""
    magic = struct.unpack_from('>I', data, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):  # fat
        count = struct.unpack_from('>I', data, 4)[0]
        wide = magic == 0xCAFEBABF
        slices = []
        for index in range(count):
            if wide:
                cpu, _, offset, size, _, _ = struct.unpack_from('>iiQQII', data, 8 + index * 32)
            else:
                cpu, _, offset, size, _ = struct.unpack_from('>iiIII', data, 8 + index * 20)
            if size < 32 or offset + size > len(data):
                raise LifecycleError('invalid Mach-O slice bounds')
            slices.append((offset, cpu))
    else:
        slices = [(0, struct.unpack_from('<I', data, 4)[0])]
    for base, cpu in slices:
        if struct.unpack_from('<II', data, base) != (0xFEEDFACF, cpu):
            raise LifecycleError('invalid 64-bit Mach-O slice or CPU type')
    return slices


def _macho_cstring_offsets(data: bytes) -> list[tuple[int, int]]:
    """(file offset, size) of __TEXT,__cstring in every 64-bit slice."""
    found = []
    for base, _ in _macho_slices(data):
        ncmds = struct.unpack_from('<I', data, base + 16)[0]
        cursor = base + 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from('<II', data, cursor)
            if cmd == 0x19:  # LC_SEGMENT_64
                segname = data[cursor + 8:cursor + 24].rstrip(b'\0')
                nsects = struct.unpack_from('<I', data, cursor + 64)[0]
                for section in range(nsects):
                    at = cursor + 72 + section * 80
                    sectname = data[at:at + 16].rstrip(b'\0')
                    sec_size = struct.unpack_from('<Q', data, at + 40)[0]
                    sec_offset = struct.unpack_from('<I', data, at + 48)[0]
                    if segname == b'__TEXT' and sectname == b'__cstring':
                        found.append((base + sec_offset, sec_size))
            cursor += size
    return found


def _elf_rodata(data: bytes) -> list[tuple[int, int]]:
    if data[:4] != b'\x7fELF':
        raise LifecycleError('not an ELF file')
    is64 = data[4] == 2
    endian = '<' if data[5] == 1 else '>'
    if is64:
        shoff = struct.unpack_from(endian + 'Q', data, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(endian + 'HHH', data, 0x3A)
    else:
        shoff = struct.unpack_from(endian + 'I', data, 0x20)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(endian + 'HHH', data, 0x2E)

    def header(index):
        at = shoff + index * shentsize
        if is64:
            name, _, flags, _, offset, size = struct.unpack_from(endian + 'IIQQQQ', data, at)
        else:
            name, _, flags, _, offset, size = struct.unpack_from(endian + 'IIIIII', data, at)
        return name, flags, offset, size

    _, _, strtab, _ = header(shstrndx)
    found = []
    for index in range(shnum):
        name, flags, offset, size = header(index)
        label = data[strtab + name:data.index(b'\0', strtab + name)]
        if label == b'.rodata' and not flags & 0x1:  # SHF_WRITE
            found.append((offset, size))
    return found


def _pe_rdata(data: bytes) -> list[tuple[int, int]]:
    if data[:2] != b'MZ':
        raise LifecycleError('not a PE file')
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        raise LifecycleError('not a PE file')
    nsections = struct.unpack_from('<H', data, pe + 6)[0]
    optional = struct.unpack_from('<H', data, pe + 20)[0]
    table = pe + 24 + optional
    found = []
    for index in range(nsections):
        at = table + index * 40
        name = data[at:at + 8].rstrip(b'\0')
        raw_size, raw_offset = struct.unpack_from('<II', data, at + 16)
        characteristics = struct.unpack_from('<I', data, at + 36)[0]
        if name == b'.rdata' and not characteristics & 0x80000000:  # IMAGE_SCN_MEM_WRITE
            found.append((raw_offset, raw_size))
    return found


def flip_measured_byte(data: bytes) -> bytes:
    """Flip one byte inside a non-writable (measured) section of every slice."""
    if data[:4] == b'\x7fELF':
        regions = _elf_rodata(data)
    elif data[:2] == b'MZ':
        regions = _pe_rdata(data)
    else:
        regions = _macho_cstring_offsets(data)
    regions = [(offset, size) for offset, size in regions if size > 32]
    if not regions:
        raise LifecycleError('no measured read-only section to modify')
    mutated = bytearray(data)
    for offset, size in regions:
        mutated[offset + size // 2] ^= 0x20
    return bytes(mutated)


# --- package layouts -----------------------------------------------------------


@dataclass
class Layout:
    config: Path
    engine: Path
    executable: Path | None = None


def desktop_layout(platform: str, app: Path, executable: str | None = None) -> Layout:
    if platform == 'macos':
        info = plistlib.loads((app / 'Contents' / 'Info.plist').read_bytes())
        frameworks = app / 'Contents' / 'Frameworks'
        config = frameworks / 'App.framework' / 'Resources' / 'flutter_assets' / 'shorebird.yaml'
        engine = frameworks / 'FlutterMacOS.framework' / 'Versions' / 'A' / 'FlutterMacOS'
        exe = app / 'Contents' / 'MacOS' / (executable or info['CFBundleExecutable'])
    elif platform in ('linux', 'windows'):
        config = app / 'data' / 'flutter_assets' / 'shorebird.yaml'
        engine = app / ('lib/libflutter_linux_gtk.so' if platform == 'linux' else 'flutter_windows.dll')
        if executable:
            exe = app / executable
        else:
            candidates = sorted(p for p in app.iterdir() if p.is_file() and (
                p.suffix == '.exe' if platform == 'windows' else os.access(p, os.X_OK)))
            if len(candidates) != 1:
                raise LifecycleError(f'pass --executable; candidates: {[p.name for p in candidates]}')
            exe = candidates[0]
    elif platform == 'ios':
        config = app / 'Frameworks' / 'App.framework' / 'flutter_assets' / 'shorebird.yaml'
        engine = app / 'Frameworks' / 'Flutter.framework' / 'Flutter'
        exe = None
    else:
        raise LifecycleError(f'unsupported platform {platform}')
    for path in (config, engine):
        if not path.is_file():
            raise LifecycleError(f'missing {path}')
    return Layout(config, engine, exe)


def prepare_variant(platform: str, original: Path, work: Path, variant: str,
                    resign: Callable[[Path, Layout], None] | None = None,
                    executable: str | None = None) -> Path:
    """Copy the installation and apply the variant's mutation."""
    target = work / variant / original.name
    if target.exists():
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(original, target, symlinks=True)
    layout = desktop_layout(platform, target, executable)
    if variant == 'tampered-config':
        layout.config.write_bytes(tamper_config(layout.config.read_bytes()))
    elif variant == 'replaced-engine':
        layout.engine.write_bytes(flip_measured_byte(layout.engine.read_bytes()))
        if resign is not None:
            resign(target, layout)
    return target


def mutate_apk(source: Path, target: Path, variant: str, abi: str, *,
               config_mutator: Callable[[bytes], bytes] = tamper_config) -> None:
    """Rewrite an APK with the variant's mutation (unsigned; sign afterwards)."""
    config_name = 'assets/flutter_assets/shorebird.yaml'
    engine_name = f'lib/{abi}/libflutter.so'
    seen = set()
    with zipfile.ZipFile(source) as zin, zipfile.ZipFile(target, 'w') as zout:
        for info in zin.infolist():
            if info.filename.startswith('META-INF/') and info.filename.split('/')[-1].split('.')[-1] in (
                    'SF', 'RSA', 'EC', 'DSA', 'MF'):
                continue  # the old v1 signature; apksigner writes a new one
            data = zin.read(info)
            if variant == 'tampered-config' and info.filename == config_name:
                original = data
                data = config_mutator(original)
                if data == original:
                    raise LifecycleError('the config mutation changed nothing')
                seen.add(config_name)
            elif variant == 'replaced-engine' and info.filename == engine_name:
                data = flip_measured_byte(data)
                seen.add(engine_name)
            clone = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            clone.compress_type = info.compress_type
            clone.external_attr = info.external_attr
            zout.writestr(clone, data)
    wanted = {'tampered-config': config_name, 'replaced-engine': engine_name}.get(variant)
    if wanted and wanted not in seen:
        raise LifecycleError(f'{source} has no {wanted}')


# --- running -------------------------------------------------------------------


@dataclass
class Launch:
    variant: str
    run: int
    lines: list[str]
    outcome: str
    code: str | None
    micros: int | None
    app_outcome: str | None = None
    data_sentinel_sha256: str | None = None
    admission_samples_us: list[int] = field(default_factory=list)


@dataclass
class Evidence:
    platform: str
    subject: str
    launches: list[Launch] = field(default_factory=list)
    release: dict = field(default_factory=dict)
    in_place_repair: bool = False
    app_outcome_pattern: str | None = None
    expected_data_sentinel_sha256: str | None = None
    artifact_verification: dict | None = None
    surface: dict | None = None
    surface_verdict: dict | None = None
    data_sentinel_source: str | None = None
    environment: str | None = None
    abi: str | None = None
    artifact_sha256: str | None = None

    def add(
        self,
        variant: str,
        run: int,
        text: str,
        *,
        data_sentinel_sha256: str | None = None,
    ) -> Launch:
        parsed = parse_integrity(text)
        app_outcome = None
        if self.app_outcome_pattern:
            matches = {m.group(0).strip() for m in re.finditer(self.app_outcome_pattern, text, re.M)}
            if len(matches) == 1:
                app_outcome = matches.pop() or None
        launch = Launch(
            variant,
            run,
            [match.group(0) for match in MOBILE_GATE_SIGNAL.finditer(text)]
            if self.platform in MOBILE_SOURCES else integrity_lines(text),
            parsed['outcome'],
            parsed['code'],
            parsed['micros'],
            app_outcome=app_outcome,
            data_sentinel_sha256=data_sentinel_sha256,
            admission_samples_us=[int(sample) for sample in PASSED.findall(text)],
        )
        self.launches.append(launch)
        return launch

    def preflight_failures(self) -> list[str]:
        failures = []
        report = self.artifact_verification
        if report is not None:
            try:
                if not isinstance(report, dict):
                    raise LifecycleError('invalid artifact verifier report')
                checked = _checked_artifact_report(report, report.get('stage'), self.platform, self.release)
                if self.platform == 'android' and self.abi is not None:
                    if ANDROID_ARCHES.get(self.abi) not in {m['arch'] for m in checked['modules']}:
                        raise LifecycleError('requested Android ABI is missing from the verified release')
            except LifecycleError as error:
                failures.append(f'artifact_verification: {error}')
        if self.surface_verdict is not None and self.surface_verdict.get('accepted') is not True:
            failures.append('surface_verdict: failed')
        return failures

    def verdict(self) -> dict:
        failures = self.preflight_failures()
        sentinel_valid = True
        if self.expected_data_sentinel_sha256 is not None or self.data_sentinel_source is not None:
            if not SHA256.fullmatch(self.expected_data_sentinel_sha256 or ''):
                failures.append('data sentinel: expected a lowercase SHA-256 digest')
                sentinel_valid = False
            if self.platform in MOBILE_SOURCES and (
                    not self.in_place_repair or self.data_sentinel_source != MOBILE_SOURCES[self.platform]):
                failures.append('data sentinel: mobile repair requires an in-place install and an app-private marker')
                sentinel_valid = False
        for variant, (outcome, code) in EXPECTED.items():
            runs = [launch for launch in self.launches if launch.variant == variant]
            if not runs:
                failures.append(f'{variant}: not run')
            for launch in runs:
                if launch.outcome != outcome or (code and launch.code != code):
                    failures.append(f'{variant} run {launch.run}: {launch.outcome} {launch.code or ""}'
                                    f' (expected {outcome} {code or ""})'.rstrip())
                if self.app_outcome_pattern and launch.app_outcome is None:
                    failures.append(f'{variant} run {launch.run}: missing or conflicting app outcome matching '
                                    f'{self.app_outcome_pattern!r}')
                if self.expected_data_sentinel_sha256 is not None:
                    if launch.data_sentinel_sha256 != self.expected_data_sentinel_sha256:
                        failures.append(
                            f'{variant} run {launch.run}: data sentinel changed '
                            f'({launch.data_sentinel_sha256} != {self.expected_data_sentinel_sha256})'
                        )
        samples = [launch.micros for launch in self.launches
                   if launch.outcome == 'passed' and launch.micros is not None]
        cost = None
        if samples:
            ordered = sorted(samples)
            p95_idx = min(len(ordered) - 1, int((len(ordered) - 1) * 0.95 + 0.5))
            cost = {
                'metric': 'integrity_gate_admission',
                'samples_us': samples,
                'p50_us': int(statistics.median(ordered)),
                'p95_us': ordered[p95_idx],
                'max_us': ordered[-1],
                'min_us': ordered[0],
            }
        data_preserved = None
        if self.expected_data_sentinel_sha256 is not None:
            data_preserved = sentinel_valid and set(EXPECTED).issubset(
                launch.variant for launch in self.launches
            ) and all(
                launch.data_sentinel_sha256 == self.expected_data_sentinel_sha256
                for launch in self.launches
            )
        result = {
            'accepted': not failures,
            'failures': failures,
            'startup_cost': cost,
        }
        if self.in_place_repair:
            result['in_place_repair'] = True
        if data_preserved is not None:
            result['data_preserved'] = data_preserved
        if self.artifact_verification is not None:
            result['artifact_verification'] = self.artifact_verification
        if self.surface is not None:
            result['surface'] = self.surface
        if self.surface_verdict is not None:
            result['surface_verdict'] = self.surface_verdict
        return result

    def to_json(self) -> dict:
        return {
            'schema': 'open-shorebird.hardened-lifecycle-evidence',
            'version': 1,
            'platform': self.platform,
            'subject': self.subject,
            'release': self.release,
            **{key: value for key, value in (
                ('data_sentinel_source', self.data_sentinel_source),
                ('expected_data_sentinel_sha256', self.expected_data_sentinel_sha256),
                ('environment', self.environment),
                ('abi', self.abi),
                ('artifact_sha256', self.artifact_sha256),
            ) if value is not None},
            'launches': [launch.__dict__ for launch in self.launches],
            **self.verdict(),
        }


def release_facts(config: bytes) -> dict:
    """Toolchain identity of the release under test (from its manifest line)."""
    text = config.decode('utf-8', 'replace')
    facts = {}
    for key in ('security_profile', 'toolchain_id', 'diversification_profile_id', 'security_development_exceptions'):
        match = re.search(rf'^{key}: *(.+)$', text, re.M)
        if match:
            value = match.group(1).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            facts[key] = value
    spki_match = re.search(r'^update_service_spki_pins: *(.+)$', text, re.M)
    if spki_match:
        facts['spki_pins_count'] = len([p for p in spki_match.group(1).strip().split(',') if p.strip()])
    line = text.rstrip('\n').splitlines()[-1] if text.strip() else ''
    if line.startswith(MANIFEST_PREFIX):
        try:
            payload = line.split(':', 1)[1].strip().split('.')[1]
            raw = base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4))
            manifest = json.loads(raw)
            if not isinstance(manifest, dict):
                raise ValueError('manifest must be a JSON object')
            facts['manifest_sha256'] = hashlib.sha256(raw).hexdigest()
            facts['manifest_contract_version'] = manifest.get('contract_version')
            facts['modules'] = manifest.get('modules')
            if isinstance(manifest.get('development_exceptions'), bool):
                facts.setdefault('security_development_exceptions', str(manifest['development_exceptions']).lower())
        except (ValueError, IndexError):
            facts['manifest'] = 'unparsable'
    return facts


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def _unique_fields(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise LifecycleError('duplicate field in artifact verifier report')
    return result


def _module_measurements(entries: object, platform: str) -> dict[str, str]:
    measurements = {}
    if not isinstance(entries, list) or not entries:
        raise LifecycleError('missing artifact module measurements')
    for entry in entries:
        if not isinstance(entry, dict) or entry.get('platform') != platform:
            raise LifecycleError('artifact module platform mismatch')
        arch, measurement = entry.get('arch'), entry.get('measurement')
        if (not isinstance(arch, str) or not re.fullmatch(r'[a-z0-9_]+', arch) or arch in measurements or
                not isinstance(measurement, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', measurement)):
            raise LifecycleError('invalid or duplicate artifact module measurement')
        measurements[arch] = measurement
    return measurements


def _macos_abi(layout: Layout, release: dict, arch: str | None) -> str | None:
    def cpus(path: Path) -> set[int]:
        try:
            with path.open('rb') as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
                return {cpu for _, cpu in _macho_slices(data)}
        except (ValueError, struct.error, OverflowError) as error:
            raise LifecycleError(f'invalid Mach-O image: {path.name}') from error

    engine = cpus(layout.engine)
    modules = release.get('modules') or []
    if arch is None:
        if len(engine) > 1 or len(modules) > 1:
            raise LifecycleError('select --arch arm64 or --arch x64 for a universal macOS release')
        return None
    module, _, cpu = MACOS_ARCHES[arch]
    if module not in _module_measurements(modules, 'macos'):
        raise LifecycleError(f'macOS manifest does not bind the requested {arch} engine')
    if cpu not in engine or layout.executable is None or cpu not in cpus(layout.executable):
        raise LifecycleError(f'macOS executable and engine must both contain the requested {arch} slice')
    return f'darwin-{arch}'


def verify_artifact_report(stdout: str, *, stage: str, platform: str, release: dict,
                           record_manifest: str | None = None, target_records: dict[str, str] | None = None,
                           target_arches: list[str] | None = None) -> dict:
    """Check the last stdout line of a successful Flutter verifier. Retain only release evidence."""
    try:
        report = json.loads(stdout.strip().splitlines()[-1], object_pairs_hook=_unique_fields)
    except (ValueError, IndexError) as error:
        raise LifecycleError('artifact verifier printed no valid JSON report') from error
    if record_manifest is not None and target_records:
        raise LifecycleError('use either a manifest digest or loader target records')
    if stage != 'build' and record_manifest is None and not target_records:
        raise LifecycleError(f'{stage} requires a registered manifest digest or loader target records')
    checked = _checked_artifact_report(report, stage, platform, release)
    digest = release['manifest_sha256'] if record_manifest is None else record_manifest
    expected = target_records or {LOADER_PATHS[platform]: digest}
    if {m['path']: m['manifest_sha256'] for m in checked['manifests']} != expected:
        raise LifecycleError('artifact verifier loader paths or manifest digests differ from the release record')
    if target_arches and set(target_arches) != {m['arch'] for m in checked['modules']}:
        raise LifecycleError('artifact verifier module identities differ from the requested architectures')
    return checked


def _checked_artifact_report(report: dict, stage: str, platform: str, release: dict) -> dict:
    final = stage == 'final-host'
    status = 'verified' if final else 'pending'
    if (stage not in ('build', 'component', 'final-host') or not isinstance(report, dict) or
            report.get('verified') is not True or report.get('content_verified') is not True or
            report.get('stage') != stage or report.get('distribution_verified') is not final or
            not isinstance(report.get('distribution'), dict) or report['distribution'].get('status') != status):
        raise LifecycleError(f'artifact verifier did not confirm the requested {stage} stage')
    if final and release.get('security_development_exceptions') != 'false':
        raise LifecycleError('final-host requires a release without development exceptions')
    loader = LOADER_PATHS.get(platform)
    if loader is None:
        raise LifecycleError('unsupported artifact verifier platform')
    manifests = {}
    if not isinstance(report.get('manifests'), list):
        raise LifecycleError('artifact verifier provided no loader records')
    for record in report['manifests']:
        if not isinstance(record, dict):
            raise LifecycleError('invalid artifact manifest record')
        path, digest = record.get('path'), record.get('manifest_sha256')
        if (not isinstance(path, str) or path in manifests or
                not isinstance(digest, str) or not SHA256.fullmatch(digest)):
            raise LifecycleError('invalid or duplicate artifact manifest record')
        manifests[path] = digest
    if loader not in manifests or manifests[loader] != release.get('manifest_sha256'):
        raise LifecycleError('verified manifest does not match the packaged release')
    signed = release.get('modules')
    if not isinstance(signed, list) or not all(isinstance(m, dict) for m in signed):
        raise LifecycleError('missing packaged module bindings')
    modules = _module_measurements(report.get('modules'), platform)
    if modules != _module_measurements([m for m in signed if m.get('platform') == platform], platform):
        raise LifecycleError('artifact verifier module identities differ from the requested release')
    return {
        'verified': True, 'content_verified': True, 'stage': stage,
        'distribution_verified': final, 'distribution': {'status': status},
        'manifests': [{'path': path, 'manifest_sha256': digest} for path, digest in manifests.items()],
        'modules': [{'platform': platform, 'arch': arch, 'measurement': measurement}
                    for arch, measurement in modules.items()],
    }


def run_lifecycle(evidence: Evidence, runs: int,
                  launch: Callable[[str, int], str],
                  *,
                  read_sentinel: Callable[[], str | None] | None = None) -> dict:
    """baseline xN, tampered-config, replaced-engine, reinstalled xN."""
    if evidence.platform in MOBILE_SOURCES and read_sentinel is not None:
        raise LifecycleError('mobile markers must come from the app observation for each launch')
    failures = evidence.preflight_failures()
    if failures:
        raise LifecycleError(', '.join(failures))
    for variant, count in (('baseline', runs), ('tampered-config', 1), ('replaced-engine', 1),
                           ('reinstalled', runs)):
        for run in range(1, count + 1):
            output = launch(variant, run)
            sentinel = read_sentinel() if read_sentinel is not None else None
            launched = evidence.add(variant, run, output, data_sentinel_sha256=sentinel)
            detail = launched.code or (f'({launched.micros} us)' if launched.micros is not None else '')
            print(f'[lifecycle] {variant} #{run}: {launched.outcome} {detail}'.rstrip(), flush=True)
    return evidence.to_json()


def _run_capture(argv: list[str], seconds: float, cwd: Path | None = None) -> tuple[str, int]:
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=cwd)
    try:
        output, _ = process.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            output, _ = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            output, _ = process.communicate()
    return output.decode('utf-8', 'replace'), process.pid


def desktop_launcher(platform: str, app: Path, work: Path, seconds: float,
                     executable: str | None,
                     *,
                     in_place_repair: bool = False, arch: str | None = None) -> Callable[[str, int], str]:
    prefix = ['/usr/bin/arch', MACOS_ARCHES[arch][1]] if arch else []

    def resign(target: Path, layout: Layout) -> None:
        if platform == 'macos':
            for path in (layout.engine.parents[2], target):  # FlutterMacOS.framework, the app
                subprocess.run(['codesign', '--force', '--sign', '-', str(path)], check=True,
                               capture_output=True)

    copies: dict[str, Path] = {}
    installed_in_place = {'variant': None, 'path': work / 'in-place' / app.name}

    def launch(variant: str, run: int) -> str:
        if in_place_repair:
            target = installed_in_place['path']
            if installed_in_place['variant'] != variant:
                if target.exists():
                    shutil.rmtree(target)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(app, target, symlinks=True)
                layout = desktop_layout(platform, target, executable)
                if variant == 'tampered-config':
                    layout.config.write_bytes(tamper_config(layout.config.read_bytes()))
                elif variant == 'replaced-engine':
                    layout.engine.write_bytes(flip_measured_byte(layout.engine.read_bytes()))
                    resign(target, layout)
                installed_in_place['variant'] = variant
            bundle_path = target
        else:
            if variant not in copies:
                copies[variant] = prepare_variant(
                    platform, app, work, variant if variant != 'reinstalled' else 'reinstalled', resign, executable)
            bundle_path = copies[variant]
        layout = desktop_layout(platform, bundle_path, executable)
        output, pid = _run_capture([*prefix, str(layout.executable)], seconds, cwd=layout.executable.parent)
        if platform == 'macos':
            # The updater logs through os_log; the engine's refusal also reaches stderr.
            unified = subprocess.run(['/usr/bin/log', 'show', '--last', f'{int(seconds) + 30}s', '--style', 'compact',
                                      '--predicate', f'processID == {pid}'], capture_output=True, text=True)
            output += unified.stdout
        return output

    return launch


def android_launcher(args, work: Path) -> Callable[[str, int], str]:
    sdk = Path(args.android_sdk or os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT') or '')
    tools = sorted((sdk / 'build-tools').glob('*'))
    if not tools:
        raise LifecycleError('set ANDROID_HOME (needs build-tools with zipalign and apksigner)')
    build_tools = tools[-1]
    adb = [args.adb] + (['-s', args.serial] if args.serial else [])
    apks: dict[str, Path] = {'baseline': Path(args.apk), 'reinstalled': Path(args.apk)}

    def build(variant: str) -> Path:
        unsigned = work / f'{variant}-unsigned.apk'
        aligned = work / f'{variant}-aligned.apk'
        signed = work / f'{variant}.apk'
        mutate_apk(Path(args.apk), unsigned, variant, args.abi)
        subprocess.run([str(build_tools / 'zipalign'), '-f', '-p', '4', str(unsigned), str(aligned)], check=True)
        sign = [str(build_tools / 'apksigner'), 'sign', '--ks', args.keystore, '--out', str(signed)]
        if args.ks_pass:
            sign += ['--ks-pass', args.ks_pass]
        if args.ks_key_alias:
            sign += ['--ks-key-alias', args.ks_key_alias]
        subprocess.run(sign + [str(aligned)], check=True)
        return signed

    installed = {'variant': None}

    def launch(variant: str, run: int) -> str:
        if variant not in apks:
            apks[variant] = build(variant)
        if installed['variant'] != variant:
            if getattr(args, 'in_place_repair', False):
                subprocess.run(adb + ['install', '-r', str(apks[variant])], check=True, capture_output=True)
            else:
                subprocess.run(adb + ['uninstall', args.package], capture_output=True)
                subprocess.run(adb + ['install', str(apks[variant])], check=True, capture_output=True)
            installed['variant'] = variant
        subprocess.run(adb + ['shell', 'am', 'force-stop', args.package], check=True)
        subprocess.run(adb + ['logcat', '-c'], check=True)
        resolved = subprocess.run(
            adb + ['shell', 'cmd', 'package', 'resolve-activity', '--brief', args.package],
            capture_output=True, text=True,
        )
        component = f'{args.package}/.MainActivity'
        if resolved.returncode == 0:
            for line in reversed(resolved.stdout.splitlines()):
                cand = line.strip()
                if '/' in cand and not cand.startswith('priority='):
                    component = cand
                    break
        start_proc = subprocess.run(
            adb + ['shell', 'am', 'start', '-W', '-n', component],
            capture_output=True, text=True,
        )
        if start_proc.returncode != 0:
            subprocess.run(
                adb + ['shell', 'monkey', '-p', args.package, '-c', 'android.intent.category.LAUNCHER', '1'],
                check=True, capture_output=True, text=True,
            )
        time.sleep(args.seconds)
        log = subprocess.run(adb + ['logcat', '-d'], check=True, capture_output=True, text=True).stdout
        subprocess.run(adb + ['shell', 'am', 'force-stop', args.package], check=True)
        return log

    return launch


def ios_launcher(args, work: Path) -> Callable[[str, int], str]:
    app = Path(args.app)

    def resign(target: Path, layout: Layout) -> None:
        sign = ['codesign', '--force', '--sign', args.identity]
        subprocess.run(sign + [str(layout.engine.parent)], check=True, capture_output=True)
        entitlements = []
        if args.entitlements:
            entitlements = ['--entitlements', args.entitlements]
        subprocess.run(sign + entitlements + [str(target)], check=True, capture_output=True)

    copies: dict[str, Path] = {'baseline': app, 'reinstalled': app}
    device = ['xcrun', 'devicectl', 'device']
    installed = {'variant': None}

    def launch(variant: str, run: int) -> str:
        if variant not in copies:
            copies[variant] = prepare_variant('ios', app, work, variant, resign)
            if variant == 'tampered-config':
                resign(copies[variant], desktop_layout('ios', copies[variant]))
        if installed['variant'] != variant:
            if not getattr(args, 'in_place_repair', False):
                subprocess.run(device + ['uninstall', 'app', '--device', args.device, args.bundle_id],
                               capture_output=True)
            subprocess.run(device + ['install', 'app', '--device', args.device, str(copies[variant])], check=True)
            installed['variant'] = variant
        output, _ = _run_capture(device + ['process', 'launch', '--device', args.device, '--console',
                                           '--terminate-existing', args.bundle_id], args.seconds)
        return output

    return launch


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', required=True, type=Path, help='evidence JSON')
    parser.add_argument('--runs', type=int, default=5, help='baseline and reinstalled launches (gate admission time)')
    parser.add_argument('--seconds', type=float, default=6.0, help='how long each launch runs')
    parser.add_argument('--work', type=Path, help='work directory for mutated copies (default: a temp dir)')
    parser.add_argument('--in-place-repair', action='store_true',
                        help='replace the same installed bundle/package in place (adb install -r on Android) without wiping app data')
    parser.add_argument('--data-sentinel-file', type=Path,
                        help='desktop only: app-data file whose SHA-256 must stay unchanged across launches')
    parser.add_argument('--app-outcome-regex',
                        help='optional regex that must match application-visible output on every launch')
    parser.add_argument('--measure-surface', action='store_true',
                        help='measure packaged binary/export surface with scripts/inventory_release_binaries.py')
    parser.add_argument('--enforce-surface', action='store_true',
                        help='also enforce P6 export-surface budgets via scripts/verify_export_surface.py (implies --measure-surface)')
    parser.add_argument('--require-v3-provider-exports', action='store_true',
                        help='require P4 v3 installation key provider exports (implies --enforce-surface)')
    parser.add_argument('--verify-artifact-flutter', type=Path,
                        help='optional path to managed flutter binary to run shorebird-verify-artifact before lifecycle')
    parser.add_argument('--verify-artifact-stage', choices=('build', 'component', 'final-host'),
                        help='stage passed to shorebird-verify-artifact (default: build)')
    records = parser.add_mutually_exclusive_group()
    records.add_argument('--record-manifest', metavar='SHA256', action='append',
                         help='registered manifest digest for a single loader')
    records.add_argument('--target-record', metavar='LOADER-PATH=SHA256', action='append', default=[],
                         help='registered manifest digest for each loader (repeat for multiple loaders)')
    parser.add_argument('--target-arch', action='append', default=[], metavar='ARCH',
                        help='architecture requested at build time, e.g. aarch64 (repeat for multiple architectures)')
    sub = parser.add_subparsers(dest='command', required=True)
    desktop = sub.add_parser('desktop')
    desktop.add_argument('--platform', required=True, choices=('macos', 'linux', 'windows'))
    desktop.add_argument('--app', required=True, type=Path, help='.app, Linux bundle or Windows Release dir')
    desktop.add_argument('--executable', help='executable name inside the bundle')
    desktop.add_argument('--arch', choices=tuple(MACOS_ARCHES),
                         help='macOS runtime architecture (required for a universal release)')
    android = sub.add_parser('android')
    android.add_argument('--apk', required=True)
    android.add_argument('--package', required=True)
    android.add_argument('--abi', choices=tuple(ANDROID_ARCHES), default='arm64-v8a')
    android.add_argument('--keystore', required=True, help='the release keystore (same key as the release)')
    android.add_argument('--ks-pass', help='apksigner --ks-pass value, e.g. env:KS_PASS')
    android.add_argument('--ks-key-alias')
    android.add_argument('--serial')
    android.add_argument('--adb', default='adb')
    android.add_argument('--android-sdk')
    ios = sub.add_parser('ios')
    ios.add_argument('--app', required=True, help='the signed Runner.app of the release')
    ios.add_argument('--bundle-id', required=True)
    ios.add_argument('--device', required=True, help='devicectl device identifier')
    ios.add_argument('--identity', required=True, help='codesign identity for the mutated copies')
    ios.add_argument('--entitlements', help='entitlements plist for re-signing the app')
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error('--runs must be at least 1')
    if args.command == 'desktop' and args.arch and args.platform != 'macos':
        parser.error('desktop --arch is only supported on macOS')
    if args.command in MOBILE_SOURCES and args.data_sentinel_file:
        parser.error('--data-sentinel-file is desktop only. Mobile repair requires an app-private marker.')
    if not args.verify_artifact_flutter and (
            args.verify_artifact_stage or args.record_manifest or args.target_record or args.target_arch):
        parser.error('artifact verification options require --verify-artifact-flutter')
    stage = args.verify_artifact_stage or 'build'
    if stage != 'build' and not (args.record_manifest or args.target_record):
        parser.error(f'{stage} requires --record-manifest or --target-record')
    if args.record_manifest and (len(args.record_manifest) != 1 or not SHA256.fullmatch(args.record_manifest[0])):
        parser.error('--record-manifest requires one lowercase SHA-256 digest')
    record_manifest = args.record_manifest[0] if args.record_manifest else None
    target_records = {}
    for record in args.target_record:
        path, _, digest = record.rpartition('=')
        if not path or path in target_records or not SHA256.fullmatch(digest):
            parser.error('--target-record requires distinct LOADER-PATH=SHA256 entries')
        target_records[path] = digest
    if len(set(args.target_arch)) != len(args.target_arch):
        parser.error('duplicate --target-arch')
    if args.require_v3_provider_exports:
        args.enforce_surface = True

    work = args.work or Path(tempfile.mkdtemp(prefix='hardened-lifecycle-'))
    work.mkdir(parents=True, exist_ok=True)
    try:
        if args.command == 'desktop':
            layout = desktop_layout(args.platform, args.app, args.executable)
            evidence = Evidence(
                args.platform,
                str(args.app),
                in_place_repair=args.in_place_repair,
                app_outcome_pattern=args.app_outcome_regex,
            )
            evidence.release = release_facts(layout.config.read_bytes())
            if args.platform == 'macos':
                evidence.abi = _macos_abi(layout, evidence.release, args.arch)
            verify_platform = args.platform
            surface_subject = args.app
        elif args.command == 'android':
            with zipfile.ZipFile(args.apk) as apk:
                config = apk.read('assets/flutter_assets/shorebird.yaml')
                if f'lib/{args.abi}/libflutter.so' not in apk.namelist():
                    raise LifecycleError(f'APK has no engine for {args.abi}')
            evidence = Evidence(
                'android',
                args.apk,
                in_place_repair=args.in_place_repair,
                app_outcome_pattern=args.app_outcome_regex,
                abi=args.abi,
                artifact_sha256=_sha256_file(Path(args.apk)),
            )
            evidence.release = release_facts(config)
            verify_platform = 'android'
            surface_subject = Path(args.apk)
        else:
            layout = desktop_layout('ios', Path(args.app))
            evidence = Evidence(
                'ios',
                args.app,
                in_place_repair=args.in_place_repair,
                app_outcome_pattern=args.app_outcome_regex,
            )
            evidence.release = release_facts(layout.config.read_bytes())
            verify_platform = 'ios'
            surface_subject = Path(args.app)

        if args.verify_artifact_flutter:
            verify_proc = subprocess.run(
                [str(args.verify_artifact_flutter), '--no-version-check',
                 'shorebird-verify-artifact',
                 f'--platform={verify_platform}',
                 f'--stage={stage}',
                 f'--artifact={surface_subject}',
                 *(f'--target-arch={arch}' for arch in args.target_arch),
                 *(f'--record-manifest={digest}' for digest in args.record_manifest or []),
                 *(f'--target-record={record}' for record in args.target_record)],
                capture_output=True, text=True,
            )
            if verify_proc.returncode != 0:
                raise LifecycleError(f'artifact verifier exited with status {verify_proc.returncode}')
            evidence.artifact_verification = verify_artifact_report(
                verify_proc.stdout, stage=stage, platform=verify_platform, release=evidence.release,
                record_manifest=record_manifest, target_records=target_records, target_arches=args.target_arch,
            )
        if args.measure_surface or args.enforce_surface:
            inv_script = Path(__file__).resolve().parent / 'inventory_release_binaries.py'
            inv_out = work / 'surface-inventory.json'
            inv_target = surface_subject
            if args.command == 'android' and surface_subject.is_file():
                inv_target = work / 'surface-extract'
                inv_target.mkdir(parents=True, exist_ok=True)
                engine_member = f'lib/{args.abi}/libflutter.so'
                with zipfile.ZipFile(surface_subject) as apk:
                    if engine_member not in apk.namelist():
                        raise LifecycleError(f'{surface_subject} has no {engine_member}')
                    (inv_target / 'libflutter.so').write_bytes(apk.read(engine_member))
            subprocess.run(
                [sys.executable, str(inv_script), '--output', str(inv_out), str(inv_target)],
                check=True, capture_output=True, text=True,
            )
            evidence.surface = json.loads(inv_out.read_text(encoding='utf-8'))
            if (not isinstance(evidence.surface, dict) or evidence.surface.get('errors') or
                    not isinstance(evidence.surface.get('records'), list) or
                    not any(isinstance(row, dict) and row.get('role') == 'runtime'
                            for row in evidence.surface['records'])):
                raise LifecycleError('surface inventory could not establish the packaged runtime')
            if args.enforce_surface:
                import verify_export_surface as ves  # noqa: E402
                evidence.surface_verdict = ves.evaluate_inventory(
                    evidence.surface,
                    platform=verify_platform,
                    require_v3_provider_exports=args.require_v3_provider_exports,
                )
                if evidence.surface_verdict.get('accepted') is not True:
                    raise LifecycleError(f"surface verification failed: {evidence.surface_verdict.get('failures')}")
        read_sentinel = None
        if args.data_sentinel_file:
            initial = _sha256_file(args.data_sentinel_file)
            if initial is None:
                raise LifecycleError(f'data sentinel file does not exist: {args.data_sentinel_file}')
            evidence.expected_data_sentinel_sha256 = initial
            evidence.data_sentinel_source = 'desktop-file'
            read_sentinel = lambda: _sha256_file(args.data_sentinel_file)
        if args.command == 'desktop':
            launcher = desktop_launcher(
                args.platform, args.app, work, args.seconds, args.executable,
                in_place_repair=args.in_place_repair, arch=args.arch,
            )
        elif args.command == 'android':
            launcher = android_launcher(args, work)
        else:
            launcher = ios_launcher(args, work)
        result = run_lifecycle(evidence, args.runs, launcher, read_sentinel=read_sentinel)
    except (LifecycleError, subprocess.CalledProcessError, OSError, KeyError, json.JSONDecodeError,
            zipfile.BadZipFile) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    finally:
        if args.work is None:
            shutil.rmtree(work, ignore_errors=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'accepted': result['accepted'], 'failures': result['failures'],
                      'startup_cost': result['startup_cost']}, sort_keys=True))
    return 0 if result['accepted'] else 2


if __name__ == '__main__':
    sys.exit(main())
