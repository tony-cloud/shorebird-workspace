#!/usr/bin/env python3
"""Real, isolated desktop (Linux/Windows, x64/arm64) P4 Protocol 3 lifecycle.

Replaces the retired pre-P4 HTTP/V1/V2 desktop CI harnesses with a full
hardened Protocol 3 proof using Python stdlib + repository P4 scripts only:
  - First-party loopback HTTPS (`testdata/first-party-tls`) for Go server +
    CLI publication + app update checks (never plaintext HTTP).
  - Disposable production-shaped 2-of-2 release root (`provision_release_keys.py`,
    `development_exceptions: false`) matching the job-built hardened engine.
  - Signed `artifact-catalog.v4.json` + `.sig`, `shorebird_dart_sdk.pins`,
    `toolchain_security.json`, and `shorebird_artifact_trust.json` served from a
    loopback split-mode artifact origin (never `--local-engine`).
  - Real platform deployment trust:
      * Linux: `linux-protected-deployment` (root-owned `/opt/shorebird-p4-e2e-*`,
        `/etc/shorebird/deployments.d/<manifest>.json`, non-root app identity,
        and ephemeral unlocked D-Bus Secret Service via `gnome-keyring-daemon`).
      * Windows: `windows-authenticode-engine` (ephemeral self-signed code-signing
        cert in LocalMachine My/Root cleaned up in `finally`, `signtool sign` on
        `flutter_windows.dll`, and stock Windows CNG + DPAPI key provider).
  - Real stock `shorebird release` -> `release-finalize` -> 2-of-2 root
    `selection_v3_issue.py` -> `shorebird patch` (`pro`, `enterprise`) ->
    real Flutter desktop app FFI Protocol 3 enrollment, variant switches,
    offline cold boots, rollback/rollforward, lease expiry, signer revocation,
    and tamper refusal/repair with persisted app data.

`plan` is read-only on any host. The optional desktop repair adds a sanitized
p6-lifecycle.json receipt after cleanup.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, field
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = ROOT / 'scripts'
FIXTURE = ROOT / 'testapps/license_flavor_patch_test'
TLS = ROOT / 'testdata/first-party-tls'
TLS_MANIFEST_SHA256 = '2ba26538b3675cca7fa83b71b8cd0b482e96732b94b3865119f894d5648c89d0'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import artifact_catalog as catalog  # noqa: E402
import artifact_members as members  # noqa: E402
import artifact_producer as producer  # noqa: E402
from artifact_routes import (  # noqa: E402
    CATALOG_V4,
    ENGINE_PREFIX,
    materialize_route,
    sdk_route,
    toolchain_base,
)
from hardened_lifecycle import MOBILE_GATE_SIGNAL, parse_integrity, tamper_config  # noqa: E402
import p6_linux_repair  # noqa: E402
import p6_windows_repair  # noqa: E402
from prepare_flutter_version_tag import TAG as FLUTTER_VERSION  # noqa: E402
import provision_release_keys as provision  # noqa: E402
import release_trust  # noqa: E402
import selection_v3 as wire  # noqa: E402
from validate_hardening_contracts import canonical_json, validate_artifact_catalog  # noqa: E402
import verify_native_desktop_arch as architecture  # noqa: E402

SCHEMA = 'desktop-p4-e2e-v3'
VERSION = '1.0.0+1'
PROJECT_NAME = 'license_flavor_patch_test'
PUBLIC_FLUTTER_STORAGE = 'https://storage.googleapis.com'
CONTROL_MAX = 4 * 1024 * 1024
TRANSFER_MAX = 2 * 1024 * 1024 * 1024
CHECK = '/api/v1/patches/check'
CHALLENGE = '/api/v1/patches/key-challenges'
REDEEM = '/api/v1/patches/key-redemptions'
AUTHORITY = '/api/v1/patches/update-authority'
EVENTS = '/api/v1/patches/events'
BIND = '/p4-fixture/account/bind'
PYTHON = Path(sys.executable).absolute()

REQUIRED_STAGES: tuple[str, ...] = (
    'isolated-hardened-toolchain',
    'https-service-and-trust',
    'stock-release-and-finalize',
    'clean-installed-base',
    'stock-patch-pro',
    'stock-patch-enterprise',
    'paid-assignment-before-enrollment',
    'account-binding-and-enrollment',
    'invalid-selection-refusal',
    'paid-pro-activation-and-offline',
    'variant-switch-enterprise-and-lower-patch',
    'stock-rollback-and-rollforward',
    'bounded-offline-lease-expiry',
    'online-signer-revocation-and-recovery',
    'tampered-config-refusal-and-repair',
    'released-bundle-unchanged',
)

CLEANUP_OK = 'owned platform processes, services, private work, deployment trust, app cache and keys removed'
STANDARD_USER_PROOF = b'STANDARD_USER_VERIFIED same_user=1 admin=0 elevated=0 integrity=medium'
# Only literal operations from windows_native/standard_user_launcher.cpp may
# cross the stderr boundary shared by the launcher and its child.
STANDARD_USER_OPERATIONS = frozenset({
    *(prefix + operation for prefix in (b'', b'candidate ', b'child ') for operation in (
        b'GetTokenInformation size', b'GetTokenInformation', b'invalid integrity SID', b'account changed',
        b'expected medium integrity', b'elevated token',
    )),
    *(prefix + operation for prefix in (b'candidate ', b'child ') for operation in (
        b'GetTokenInformation elevation', b'invalid elevation size', b'privileged group not deny-only',
        b'lookup change notify privilege', b'unexpected token privilege',
    )),
    b'CreateRestrictedToken', b'refusing to raise integrity',
    b'create medium integrity SID', b'set medium integrity',
    b'invalid standard stream', b'duplicate standard stream', b'attribute list size',
    b'attribute list', b'set child job', b'set child streams', b'CreateProcessAsUserW',
    b'open caller token', b'CreateJobObjectW', b'set job limits', b'open suspended child token',
    b'write verification', b'ResumeThread', b'unexpected child suspension count', b'wait for child',
    b'read child exit code', b'reserved child exit code', b'terminate child tree', b'query child tree',
    b'child tree cleanup timed out', b'expected --timeout-ms N -- <absolute-exe> [args...]',
    b'invalid timeout', b'timeout out of range', b'timeout must be positive', b'expected absolute .exe path',
})

EXCERPT_CREDENTIAL = re.compile(
    r'(?i)\b(?:bearer|basic|token|authorization|password|passwd|secret|api[_-]?key|private[_-]?key|key)\b'
    r'["\']?\s*[:=]?\s*\S+'
)
EXCERPT_URL = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*://\S+')
EXCERPT_PATH = re.compile(r'(?:[A-Za-z]:)?[\\/][^\s\'")\]]*|\S+[\\/]\S+')
EXCERPT_OPAQUE = re.compile(r'\b[A-Za-z0-9_+=-]{24,}\b')


class FixtureError(RuntimeError):
    """Authored, secret-free diagnostic error that may survive cleanup."""


class WindowsLauncherError(FixtureError):
    def __init__(self, returncode: int, stderr: bytes):
        if returncode == 124:
            super().__init__('STANDARD_USER_TIMEOUT (exit 124)')
            return
        diagnostic = 'STANDARD_USER_ERROR unexpected launcher failure'
        # The launcher prints its failure last. Reject partial or decorated lines.
        last = stderr[-160:].removesuffix(b'\n').removesuffix(b'\r').rpartition(b'\n')[2]
        match = re.fullmatch(rb'STANDARD_USER_ERROR (.{1,80}) \(win32=([0-9]{1,10})\)', last)
        if match and match[1] in STANDARD_USER_OPERATIONS and int(match[2]) <= 0xffffffff:
            diagnostic = last.decode('ascii')
        super().__init__(f'{diagnostic} (exit 125)')


def require(condition: object, reason: str) -> None:
    if not condition:
        raise FixtureError(reason)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_hash(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == 'nt':
        path.write_bytes(data)
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data)


def write_json(path: Path, doc: dict) -> None:
    write_private(path, canonical_json(doc))


def tree_hashes(root: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise FixtureError('Unexpected symlink inside verified desktop bundle')
        if path.is_file():
            result[path.relative_to(root).as_posix()] = file_hash(path)
    return result


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return int(sock.getsockname()[1])


def wait_for(check, seconds: float, reason: str):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.25)
    raise FixtureError(f'Timed out waiting for {reason}')


def sanitized_tail_bytes(raw: bytes, max_lines: int = 24) -> list[str]:
    if len(raw) > 64 * 1024:
        raw = raw[-64 * 1024:]
    lines: list[str] = []
    for line in raw.decode('ascii', 'ignore').splitlines():
        line = EXCERPT_CREDENTIAL.sub('<redacted>', line)
        line = EXCERPT_URL.sub('<url>', line)
        line = EXCERPT_PATH.sub('<path>', line)
        line = EXCERPT_OPAQUE.sub('<opaque>', line)
        line = re.sub(r'\s+', ' ', re.sub(r'[^\x20-\x7e]', '', line)).strip()[:400]
        if line and line not in lines:
            lines.append(line)
    return lines[-max_lines:]


def sanitized_tail(path: Path, max_lines: int = 24) -> list[str]:
    if not path.is_file():
        return []
    size = path.stat().st_size
    with path.open('rb') as handle:
        if size > 64 * 1024:
            handle.seek(size - 64 * 1024)
        raw = handle.read(64 * 1024)
    return sanitized_tail_bytes(raw, max_lines=max_lines)


def target_host(target_os: str, arch: str) -> str:
    require(target_os in ('linux', 'windows') and arch in ('x64', 'arm64'),
            f'Unsupported desktop target {target_os}/{arch}')
    return f'{target_os}-{arch}'


def runtime_arch(arch: str) -> str:
    require(arch in architecture.RUNTIME_ARCH, f'Unsupported desktop architecture {arch}')
    return architecture.RUNTIME_ARCH[arch]


def bundle_dir(work: Path, target_os: str, arch: str) -> Path:
    root = work / 'app' / 'build' / target_os / arch
    return root / ('runner/Release' if target_os == 'windows' else 'release/bundle')


def verify_binary(path: Path, arch: str) -> dict:
    try:
        return architecture.require_binary(
            path, arch, expected_format='pe' if path.suffix.lower() in ('.exe', '.dll') else 'elf',
        )
    except (ValueError, OSError) as error:
        raise FixtureError(str(error)) from None


def load_verified_tls_corpus(dest: Path) -> dict[str, Path]:
    """Verify pinned first-party TLS corpus (2020-2050, SAN IP:127.0.0.1) into dest."""
    manifest_bytes = (TLS / 'manifest.json').read_bytes().replace(b'\r\n', b'\n')
    require(sha256_bytes(manifest_bytes) == TLS_MANIFEST_SHA256,
            'First-party TLS corpus manifest digest mismatch')
    pins = json.loads(manifest_bytes.decode('utf-8'))['files_sha256']
    dest.mkdir(parents=True, exist_ok=True)
    needed = ('update-ca.pem', 'update-ca.der', 'ip-leaf.pem', 'ip-leaf-key.pem', 'provider-ca.pem')
    out: dict[str, Path] = {}
    for name in needed:
        rel = f'certificates/{name}'
        raw = (TLS / rel).read_bytes()
        if name.endswith('.pem'):
            raw = raw.replace(b'\r\n', b'\n')
        require(sha256_bytes(raw) == pins[rel], f'First-party TLS corpus file digest mismatch: {name}')
        target = dest / name
        write_private(target, raw)
        out[name] = target
    require(out['update-ca.der'].read_bytes() != out['provider-ca.pem'].read_bytes(),
            'First-party TLS roots must be distinct')
    return out


def tls_client_context(ca_pem: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=str(ca_pem))
    # Python 3.13 / OpenSSL 3.5 strict X509 rejects static test roots missing AKI;
    # full CA chain & hostname/IP verification remain enforced.
    if hasattr(ssl, 'VERIFY_X509_STRICT'):
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def tls_server_context(cert_pem: Path, key_pem: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert_pem), str(key_pem))
    return ctx


def zip_directory(source: Path, dest: Path, *, root_prefix: str = '') -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source.rglob('*')):
            if path.is_symlink():
                raise FixtureError(f'Unexpected symlink in archive source: {path.name}')
            if not path.is_file():
                continue
            rel = path.relative_to(source).as_posix()
            arcname = f'{root_prefix}/{rel}' if root_prefix else rel
            info = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IMODE(path.stat().st_mode) & 0xFFFF) << 16
            archive.writestr(info, path.read_bytes(), zipfile.ZIP_DEFLATED)


def zip_files(files: dict[str, Path], dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as archive:
        for arcname, source in sorted(files.items()):
            require(source.is_file(), f'Missing staged archive member: {arcname}')
            info = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IMODE(source.stat().st_mode) & 0xFFFF) << 16
            archive.writestr(info, source.read_bytes(), zipfile.ZIP_DEFLATED)


ALL_SDK_HOSTS = (
    'darwin-arm64',
    'darwin-x64',
    'linux-arm64',
    'linux-x64',
    'windows-arm64',
    'windows-x64',
)


def desktop_official_companion_routes(target_os: str, arch: str) -> tuple[str, ...]:
    host = target_host(target_os, arch)
    if target_os == 'linux':
        return (f'{ENGINE_PREFIX}{host}-debug/{host}-flutter-gtk.zip',)
    return (
        f'{ENGINE_PREFIX}{host}-debug/{host}-flutter.zip',
        f'{ENGINE_PREFIX}{host}/flutter-cpp-client-wrapper.zip',
    )


def build_signed_desktop_catalog(
    *,
    mirror_root: Path,
    toolchain_security: dict,
    engine_revision: str,
    upstream_engine_revision: str,
    dart_sdk_revision: str,
    target_os: str,
    arch: str,
    catalog_seed: bytes,
    catalog_key_id: str,
    route_files: dict[str, tuple[Path, str, str]],
    official_companions: list[dict] | tuple[dict, ...] = (),
) -> tuple[dict, bytes, dict, str]:
    """Assemble and sign an artifact-catalog.v4.json + .sig + sdk pins for a single desktop host.

    `route_files` maps route template -> (zip_path, host, platform).
    Contract v2 `shorebird_dart_sdk.pins` requires all 6 host SDK entries; any
    inactive host missing from `route_files` receives a minimal deterministic
    placeholder ZIP so `ShorebirdArtifactPins.load` + `checkSdk` validate every
    pinned host while the active host uses its real built `dart-sdk-<host>.zip`.
    Returns (catalog_doc, catalog_bytes, signature_doc, pins_text).
    """
    toolchain_id = toolchain_security['toolchain_id']
    tbase = toolchain_base(toolchain_id)
    artifacts: list[dict] = []
    sdk_zip_infos: dict[str, tuple[str, int, str, int]] = {}
    all_routes = dict(route_files)
    placeholder_dir = mirror_root / '_sdk_placeholders'
    for host_name in ALL_SDK_HOSTS:
        route = sdk_route(host_name)
        if route not in all_routes:
            placeholder_dir.mkdir(parents=True, exist_ok=True)
            placeholder_zip = placeholder_dir / f'dart-sdk-{host_name}.zip'
            with zipfile.ZipFile(placeholder_zip, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr('dart-sdk/version', f'3.11.0-p4-ci-placeholder-{host_name}\n')
            all_routes[route] = (placeholder_zip, host_name, host_name)

    for route, (src_path, host, plat) in sorted(all_routes.items()):
        require(src_path.is_file(), f'Missing staged artifact for route {route}')
        rel = materialize_route(route, engine_revision, toolchain_id)
        dst = mirror_root / tbase / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.resolve() != src_path.resolve():
            shutil.copy2(src_path, dst)
        raw_sha, raw_size = catalog._sha256_file(dst)
        member_pin = None
        if route.endswith('.zip'):
            is_sdk = route.startswith(ENGINE_PREFIX + 'dart-sdk-')
            index_bytes = members.render(members.measure_zip(dst, sdk_host=host if is_sdk else None))
            idx_sha = sha256_bytes(index_bytes)
            idx_size = len(index_bytes)
            index_dst = mirror_root / tbase / 'members' / f'{idx_sha}.tsv'
            index_dst.parent.mkdir(parents=True, exist_ok=True)
            index_dst.write_bytes(index_bytes)
            member_pin = {'sha256': idx_sha, 'size': idx_size}
            if is_sdk:
                sdk_zip_infos[host] = (raw_sha, raw_size, idx_sha, idx_size)
        artifacts.append({
            'path': route,
            'class': 'custom-toolchain',
            'origin': 'project-artifacts',
            'revision': engine_revision,
            'host': host,
            'platform': plat,
            'sha256': raw_sha,
            'size': raw_size,
            'required': True,
            'members': member_pin,
        })
    artifacts.extend(official_companions)

    doc = {
        'schema': 'open-shorebird.artifact-catalog',
        'contract_version': 4,
        'toolchain_id': toolchain_id,
        'security_profile': toolchain_security['security_profile'],
        'diversification_profile_id': toolchain_security.get('diversification_profile_id'),
        'engine_revision': engine_revision,
        'upstream_engine_revision': upstream_engine_revision,
        'origins': {
            'project-artifacts': {
                'class': 'custom-project',
                'base_url': 'https://p4-desktop-ci.invalid',
            },
            'flutter-official': {
                'class': 'official',
                'base_url': PUBLIC_FLUTTER_STORAGE,
            },
        },
        'artifacts': artifacts,
    }
    errors = validate_artifact_catalog(doc)
    require(not errors, 'Generated desktop artifact catalog failed schema validation: ' + '; '.join(errors[:5]))
    doc_bytes = canonical_json(doc)
    cat_sha = sha256_bytes(doc_bytes)
    sig_bytes = catalog.ed25519_sign(catalog_seed, catalog.SIGNATURE_DOMAIN + cat_sha.encode('ascii'))
    sig_doc = {
        'schema': 'open-shorebird.artifact-catalog-signature',
        'contract_version': 1,
        'algorithm': 'ed25519',
        'key_id': catalog_key_id,
        'catalog_sha256': cat_sha,
        'signature': b64(sig_bytes),
    }
    (mirror_root / tbase / CATALOG_V4).write_bytes(doc_bytes)
    (mirror_root / tbase / (CATALOG_V4 + '.sig')).write_bytes(canonical_json(sig_doc))

    pins_lines = [
        'schema open-shorebird.dart-sdk-lock',
        'contract_version 2',
        f'engine_revision {engine_revision}',
        f'dart_sdk_revision {dart_sdk_revision}',
        f'upstream_engine_revision {upstream_engine_revision}',
        f'catalog_sha256 {cat_sha}',
        f'toolchain_id {toolchain_id}',
        f'security_profile {toolchain_security["security_profile"]}',
        f'diversification_profile_id {toolchain_security.get("diversification_profile_id") or "none"}',
    ]
    for host_name in sorted(sdk_zip_infos):
        raw_sha, raw_size, idx_sha, idx_size = sdk_zip_infos[host_name]
        pins_lines.append(f'asset dart-sdk-{host_name}.zip {raw_sha} {raw_size} {idx_sha} {idx_size}')
    pins_text = '\n'.join(pins_lines) + '\n'
    return doc, doc_bytes, sig_doc, pins_text


def build_artifact_trust_json(catalog_key_id: str, catalog_pub_bytes: bytes) -> dict:
    entry = catalog.trust_entry(catalog_pub_bytes, 'production', 'Disposable P4 desktop CI catalog signer')
    require(entry['key_id'] == catalog_key_id, 'Catalog key_id mismatch')
    return {
        'schema': 'open-shorebird.artifact-catalog-trust',
        'contract_version': 1,
        'keys': [entry],
    }


def extract_manifest_sha256(compiled_yaml: bytes) -> str:
    text = compiled_yaml.decode('utf-8')
    line = text.rstrip('\n').splitlines()[-1]
    require(line.startswith('shorebird_build_manifest: '), 'Missing shorebird_build_manifest trailing line')
    parts = line.split(':', 1)[1].strip().split('.')
    require(len(parts) == 4 and parts[0] in ('v2', 'v3'), 'Unexpected shorebird_build_manifest token format')
    payload = base64.urlsafe_b64decode(parts[1] + '=' * (-len(parts[1]) % 4))
    return sha256_bytes(payload)


def desktop_p4_main_dart(account_ca_pem: bytes, bind_url: str, account_session: str, *,
                         windows_p6_repair: bool = False, linux_p6_repair: bool = False) -> str:
    """Stock Dart desktop app exercising real Protocol 3 FFI + persistent data marker."""
    entry_marker = '''  final entry = Platform.environment['SHOREBIRD_P4_DART_ENTRY'];
  if (entry != null) {
    File(entry).writeAsStringSync(Platform.environment['SHOREBIRD_P4_NONCE']!, flush: true);
  }
''' if windows_p6_repair or linux_p6_repair else ''
    return f'''import 'dart:async';
import 'dart:convert';
import 'dart:ffi' hide Size;
import 'dart:ffi' as ffi show Size;
import 'dart:io';
import 'dart:isolate';
import 'dart:math';

import 'package:flutter/material.dart';

const _content = String.fromEnvironment('P4_CONTENT', defaultValue: 'base');
const _accountCaB64 = {json.dumps(b64(account_ca_pem))};
const _accountUrl = {json.dumps(bind_url)};
const _accountSession = {json.dumps(account_session)};

final class _UpdateResult extends Struct {{
  @Int32()
  external int status;
  external Pointer<Uint8> message;
}}

DynamicLibrary _updater() => Platform.isWindows
    ? DynamicLibrary.open('flutter_windows.dll')
    : DynamicLibrary.process();

DynamicLibrary _allocator() => Platform.isWindows
    ? DynamicLibrary.open('ucrtbase.dll')
    : DynamicLibrary.process();

int _runningPatch() =>
    _updater().lookupFunction<UintPtr Function(), int Function()>(
      'shorebird_current_boot_patch_number',
    )();

int _nextPatch() =>
    _updater().lookupFunction<UintPtr Function(), int Function()>(
      'shorebird_next_boot_patch_number',
    )();

String? _readCString(Pointer<Uint8> result) {{
  for (var length = 0; length < 8192; length++) {{
    if (result[length] == 0) return utf8.decode(result.asTypedList(length));
  }}
  return null;
}}

Map<String, Object?>? _selectionStatus() {{
  final dylib = _updater();
  final result = dylib
      .lookupFunction<Pointer<Uint8> Function(), Pointer<Uint8> Function()>(
        'shorebird_selection_status_json',
      )();
  if (result == nullptr) return null;
  try {{
    final raw = _readCString(result);
    if (raw == null) return null;
    final status = jsonDecode(raw) as Map<String, dynamic>;
    return {{
      'version': status['version'],
      'generation': status['accepted']['generation'],
      'epoch': status['accepted']['epoch'],
      'grant_sha256': status['accepted']['digest'],
      'patch_number': status['accepted']['patch_number'],
      'next_reason': status['next_boot']['reason'],
    }};
  }} finally {{
    dylib.lookupFunction<
      Void Function(Pointer<Uint8>),
      void Function(Pointer<Uint8>)
    >('shorebird_free_status_string')(result);
  }}
}}

int _performUpdate() {{
  final dylib = _updater();
  final result = dylib
      .lookupFunction<
        Pointer<_UpdateResult> Function(Pointer<Char>),
        Pointer<_UpdateResult> Function(Pointer<Char>)
      >('shorebird_update_with_result')(nullptr);
  try {{
    if (result == nullptr) return -1;
    return result.ref.status;
  }} finally {{
    dylib.lookupFunction<
      Void Function(Pointer<_UpdateResult>),
      void Function(Pointer<_UpdateResult>)
    >('shorebird_free_update_result')(result);
  }}
}}

String? _beginEnrollment() {{
  final dylib = _updater();
  final result = dylib
      .lookupFunction<Pointer<Uint8> Function(), Pointer<Uint8> Function()>(
        'shorebird_begin_installation_enrollment_v3',
      )();
  if (result == nullptr) return null;
  try {{
    return _readCString(result);
  }} finally {{
    dylib.lookupFunction<
      Void Function(Pointer<Uint8>),
      void Function(Pointer<Uint8>)
    >('shorebird_free_string')(result);
  }}
}}

bool _completeEnrollment(String receipt) {{
  final bytes = utf8.encode(receipt);
  if (bytes.isEmpty || bytes.length > 8192) return false;
  final alloc = _allocator();
  final buffer = alloc
      .lookupFunction<
        Pointer<Uint8> Function(ffi.Size),
        Pointer<Uint8> Function(int)
      >('malloc')(bytes.length);
  if (buffer == nullptr) return false;
  try {{
    buffer.asTypedList(bytes.length).setAll(0, bytes);
    return _updater().lookupFunction<
      Bool Function(Pointer<Uint8>, ffi.Size),
      bool Function(Pointer<Uint8>, int)
    >('shorebird_complete_installation_enrollment_v3')(buffer, bytes.length);
  }} finally {{
    alloc.lookupFunction<
      Void Function(Pointer<Uint8>),
      void Function(Pointer<Uint8>)
    >('free')(buffer);
  }}
}}

Future<Map<String, Object?>> _enroll() async {{
  final publicContext = await Isolate.run(_beginEnrollment);
  if (publicContext == null) return {{'ok': false, 'step': 'begin_null'}};
  final ca = base64Decode(_accountCaB64);
  final accountContext = SecurityContext(withTrustedRoots: false)
    ..setTrustedCertificatesBytes(ca);
  final client = HttpClient(context: accountContext)
    ..connectionTimeout = const Duration(seconds: 10)
    ..findProxy = (_) => 'DIRECT';
  try {{
    final request = await client.postUrl(Uri.parse(_accountUrl));
    final body = utf8.encode(publicContext);
    request
      ..followRedirects = false
      ..contentLength = body.length
      ..headers.set(HttpHeaders.contentTypeHeader, 'application/json')
      ..headers.set(HttpHeaders.authorizationHeader, 'Bearer $_accountSession')
      ..add(body);
    final response = await request.close().timeout(const Duration(seconds: 30));
    if (response.statusCode != 200 ||
        response.contentLength < 1 ||
        response.contentLength > 8192) {{
      return {{
        'ok': false,
        'step': 'bind_http_${{response.statusCode}}_len_${{response.contentLength}}',
      }};
    }}
    final receipt = await utf8.decoder.bind(response).join();
    final ok = await Isolate.run(() => _completeEnrollment(receipt));
    return {{'ok': ok, 'step': ok ? 'ok' : 'complete_false'}};
  }} finally {{
    client.close(force: true);
  }}
}}

String _readOrCreateDataMarker(String dirPath) {{
  final dir = Directory(dirPath)..createSync(recursive: true);
  final file = File('${{dir.path}}${{Platform.pathSeparator}}data_marker.txt');
  if (file.existsSync()) {{
    final existing = file.readAsStringSync().trim();
    if (RegExp(r'^[0-9a-f]{{32}}$').hasMatch(existing)) return existing;
  }}
  final rng = Random.secure();
  final hex = List.generate(16, (_) => rng.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
  file.writeAsStringSync('$hex\\n', flush: true);
  return hex;
}}

void main() {{
{entry_marker}  WidgetsFlutterBinding.ensureInitialized();
  runApp(
    const MaterialApp(
      home: Scaffold(body: Center(child: Text('P4 desktop content: $_content'))),
    ),
  );
  // Return synchronously from main() so Flutter's _runMain invokes
  // _reportShorebirdMainResult(true) before our P4 action runs and exits.
  Timer.run(_runP4Action);
}}

Future<void> _runP4Action() async {{
  final env = Platform.environment;
  final nonce = env['SHOREBIRD_P4_NONCE'] ?? '';
  final action = env['SHOREBIRD_P4_ACTION'] ?? 'probe';
  final dataDir = env['SHOREBIRD_P4_DATA_DIR'] ?? '';
  if (!RegExp(r'^[0-9a-f]{{32}}$').hasMatch(nonce) || dataDir.isEmpty) {{
    return;
  }}
  try {{
    final marker = _readOrCreateDataMarker(dataDir);
    final running = _runningPatch();
    Object? result;
    String? enrollStep;
    switch (action) {{
      case 'probe':
        result = null;
      case 'update':
      case 'refused-update':
        result = await Isolate.run(_performUpdate);
      case 'enroll':
        final enrolled = await _enroll();
        result = enrolled['ok'];
        enrollStep = enrolled['step'] as String?;
      default:
        throw const FormatException('unknown action');
    }}
    final observation = {{
      'nonce': nonce,
      'content': _content,
      'running': running,
      'next': _nextPatch(),
      'selection': _selectionStatus(),
      'result': result,
      if (enrollStep != null) 'enroll_step': enrollStep,
      'data_marker': marker,
    }};
    stdout.writeln('P4_LIVE ${{jsonEncode(observation)}}');
    await stdout.flush();
    exit(0);
  }} catch (_) {{
    stdout.writeln('P4_LIVE ${{jsonEncode({{'nonce': nonce, 'failed': true}})}}');
    await stdout.flush();
    exit(1);
  }}
}}
'''


class StagedArtifactHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def serve(self):
        rel = urllib.parse.urlsplit(self.path).path.lstrip('/')
        if not rel or '..' in rel.split('/'):
            self.send_error(404)
            return
        candidate = (self.server.mirror_root / rel).resolve()
        if not candidate.is_relative_to(self.server.mirror_root) or not candidate.is_file():
            self.send_error(404)
            return
        try:
            with candidate.open('rb') as src:
                self.server.downloads += int(self.command == 'GET')
                self.send_response(200)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Length', str(os.fstat(src.fileno()).st_size))
                self.end_headers()
                if self.command == 'GET':
                    shutil.copyfileobj(src, self.wfile, 128 * 1024)
        except OSError:
            self.close_connection = True

    do_GET = do_HEAD = serve


@contextmanager
def staged_artifact_origin(mirror_root: Path):
    with ThreadingHTTPServer(('127.0.0.1', 0), StagedArtifactHandler) as server:
        server.mirror_root = mirror_root.resolve()
        server.downloads = 0
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}', server
        finally:
            server.shutdown()
            thread.join()


class HttpsApi:
    def __init__(self, port: int, context: ssl.SSLContext, token: str | None = None):
        self.port = port
        self.context = context
        self.token = token

    def send(self, method: str, route: str, body: dict | None = None, *,
             expected: tuple[int, ...] = (200,), authenticated: bool = True) -> dict:
        conn = http.client.HTTPSConnection('127.0.0.1', self.port, timeout=30, context=self.context)
        headers = {'Accept': 'application/json'}
        if authenticated and self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        raw = None
        if body is not None:
            headers['Content-Type'] = 'application/json'
            raw = canonical_json(body)
        try:
            conn.request(method, route, body=raw, headers=headers)
            response = conn.getresponse()
            data = response.read(CONTROL_MAX + 1)
            require(response.status in expected and len(data) <= CONTROL_MAX,
                    f'Go HTTPS API {method} {route} returned HTTP {response.status}')
            return json.loads(data) if data else {}
        finally:
            conn.close()


@dataclass
class DeviceTraffic:
    mutation: str | None = None
    selection: dict | None = None
    query: dict | None = None
    redemption: dict | None = None
    operations: list[tuple[str, int]] = field(default_factory=list)
    attempts: list[str] = field(default_factory=list)


class LoopbackTlsRecorder(ThreadingHTTPServer):
    """Loopback HTTPS fault boundary mirroring scripts/p4_lifecycle.py."""

    daemon_threads = True

    def __init__(self, upstream_port: int, client_ctx: ssl.SSLContext, server_ctx: ssl.SSLContext, port: int = 0):
        self.upstream = upstream_port
        self.client = client_ctx
        self.current = DeviceTraffic()
        self.bind_installation = None
        super().__init__(('127.0.0.1', port), _RecorderProxy)
        self.socket = server_ctx.wrap_socket(self.socket, server_side=True)

    def handle_error(self, _request, _address):
        pass


class _RecorderProxy(BaseHTTPRequestHandler):
    server: LoopbackTlsRecorder
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def send_json_bytes(self, status: int, data: bytes) -> None:
        self.send_response(status)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def forward(self) -> None:
        traffic = self.server.current
        conn = None
        try:
            path = urllib.parse.urlsplit(self.path).path
            size = int(self.headers.get('Content-Length', '0'))
            if size < 0 or size > TRANSFER_MAX or self.headers.get('Transfer-Encoding'):
                self.send_json_bytes(413, b'{}')
                return
            if path in (BIND, CHECK, CHALLENGE, REDEEM, AUTHORITY):
                if size > (256 * 1024 if path == CHECK else 8192):
                    self.send_json_bytes(413, b'{}')
                    return
                body = self.rfile.read(size)
                if path == BIND:
                    callback = self.server.bind_installation
                    if callback is None:
                        self.send_json_bytes(403, b'{}')
                    else:
                        status, reply = callback(self.headers.get('Authorization', ''), body)
                        self.send_json_bytes(status, canonical_json(reply))
                    return
            else:
                body = None

            delivery = path.startswith('/storage/dl/releases/immutable-v3/') and (
                '/deliveries/' in path or '/transports/' in path
            )
            label = {CHECK: 'check', CHALLENGE: 'challenge', REDEEM: 'redeem',
                     AUTHORITY: 'authority', EVENTS: 'events'}.get(path)
            if delivery:
                label = 'delivery'
            if label:
                traffic.attempts.append(label)

            conn = http.client.HTTPSConnection('127.0.0.1', self.server.upstream, timeout=300, context=self.server.client)
            conn.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
            for name in ('Authorization', 'Content-Length', 'Content-Type', 'Accept', 'Cache-Control', 'Range', 'User-Agent'):
                if self.headers.get(name) is not None:
                    conn.putheader(name, self.headers[name])
            conn.putheader('Host', self.headers['Host'])
            conn.endheaders()
            if body is not None:
                conn.send(body)
            else:
                left = size
                while left:
                    part = self.rfile.read(min(left, 1024 * 1024))
                    if not part:
                        raise OSError('Truncated request body')
                    conn.send(part)
                    left -= len(part)
            response = conn.getresponse()
            if label:
                traffic.operations.append((label, response.status))
            if path == REDEEM and response.status == 200 and traffic.mutation == 'capture-enrollment':
                traffic.redemption = json.loads(body)
            if path == CHECK and response.status == 200 and body is not None:
                raw_resp = response.read(CONTROL_MAX + 1)
                require(len(raw_resp) <= CONTROL_MAX, 'Oversized check response')
                parsed = json.loads(raw_resp)
                traffic.query = json.loads(body)
                traffic.selection = parsed
                if traffic.mutation == 'wrong-signer':
                    mutated = json.loads(raw_resp)
                    sig_raw = bytearray(base64.b64decode(mutated['selection']['signature']))
                    sig_raw[0] ^= 0x55
                    mutated['selection']['signature'] = b64(bytes(sig_raw))
                    self.send_json_bytes(200, canonical_json(mutated))
                    return
                if traffic.mutation == 'downgrade':
                    self.send_json_bytes(200, canonical_json({
                        'patch_available': False, 'patch': None, 'rolled_back_patch_numbers': [],
                    }))
                    return
                self.send_json_bytes(200, raw_resp)
                return

            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in ('connection', 'transfer-encoding', 'keep-alive'):
                    self.send_header(key, value)
            self.send_header('Connection', 'close')
            self.end_headers()
            while True:
                chunk = response.read(128 * 1024)
                if not chunk:
                    break
                self.wfile.write(chunk)
            self.close_connection = True
        except Exception:
            self.close_connection = True
        finally:
            if conn is not None:
                conn.close()

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = forward


def signer_command(role: str, key_path: Path) -> list[str]:
    provision.check_key_file(key_path)
    return [str(PYTHON), str(ROOT / 'scripts/release_trust.py'), 'sign', '--key', str(key_path), '--signer-role', role]


def make_ephemeral_ed25519(work: Path, role: str) -> tuple[dict, list[str], Path]:
    seed = secrets.token_bytes(32)
    key_path = work / f'{role}-{uuid.uuid4().hex}.pem'
    write_private(key_path, provision.private_pem(seed).encode('ascii'))
    pub = catalog.ed25519_public_key(seed)
    return ({
        'key_id': release_trust.key_id(pub),
        'public_key': b64(pub),
        'not_before': str(int(time.time()) - 120),
        'not_after': str(int(time.time()) + 86400),
    }, signer_command(role, key_path), key_path)


def validate_app_observation(obs: dict, expected_nonce: str, expected_content: str | None = None) -> dict:
    require(isinstance(obs, dict) and obs.get('nonce') == expected_nonce and not obs.get('failed'),
            'Desktop P4 app observation failed or nonce mismatch')
    require(obs.get('content') in ('base', 'pro', 'enterprise'), 'Unexpected desktop P4 content value')
    if expected_content is not None:
        require(obs['content'] == expected_content,
                f'Expected desktop content {expected_content}, got {obs["content"]}')
    require(type(obs.get('running')) is int and type(obs.get('next')) is int,
            'Invalid running/next patch numbers in observation')
    marker = obs.get('data_marker')
    require(isinstance(marker, str) and re.fullmatch(r'[0-9a-f]{32}', marker) is not None,
            'Missing or invalid persisted desktop app data marker')
    return obs


def extract_p4_observation(output: str, nonce: str) -> dict | None:
    for line in reversed(output.splitlines()):
        if 'P4_LIVE {' in line:
            try:
                parsed = json.loads(line.split('P4_LIVE ', 1)[1])
            except ValueError:
                continue
            if parsed.get('nonce') == nonce:
                return parsed
    return None


def _dart_started(path: Path, nonce: str) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    require(stat.S_ISREG(info.st_mode) and info.st_size == 32 and path.read_bytes() == nonce.encode(),
            'Invalid Dart entry marker')
    return True


def _win_ps_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return an env whose PSModulePath points strictly to Windows PowerShell 5.1."""
    env = {k: v for k, v in os.environ.items() if k.lower() != 'psmodulepath'}
    sysroot = os.environ.get('SystemRoot', r'C:\Windows')
    env['PSModulePath'] = str(Path(sysroot) / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'Modules')
    if extra:
        env.update(extra)
    return env


def _windows_local_app_data() -> Path:
    # The engine uses the known folder even when LOCALAPPDATA is overridden.
    import ctypes
    from ctypes import wintypes
    folder = ctypes.c_void_p()
    guid = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID('F1B32785-6FBA-4FCF-9D55-7B8E7F157091').bytes_le)
    get_folder = ctypes.WinDLL('shell32').SHGetKnownFolderPath
    get_folder.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
    get_folder.restype = ctypes.c_long
    require(get_folder(ctypes.byref(guid), 0, None, ctypes.byref(folder)) == 0 and folder.value,
            'Cannot determine LocalAppData known folder')
    try:
        return Path(ctypes.wstring_at(folder))
    finally:
        free = ctypes.WinDLL('ole32').CoTaskMemFree
        free.argtypes = [ctypes.c_void_p]
        free.restype = None
        free(folder)


def _windows_system_directory() -> Path:
    import ctypes
    from ctypes import wintypes
    get_system_directory = ctypes.WinDLL('kernel32').GetSystemDirectoryW
    get_system_directory.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    get_system_directory.restype = wintypes.UINT
    buffer = ctypes.create_unicode_buffer(32768)
    size = get_system_directory(buffer, len(buffer))
    require(0 < size < len(buffer), 'Windows system directory unavailable')
    return Path(buffer.value)


def _windows_app_env() -> dict[str, str]:
    # The launcher passes its environment to the app unchanged. The runner's
    # job credentials and build tool directories belong to the parent only.
    system = _windows_system_directory()
    require(system.is_absolute() and system.name.lower() == 'system32' and ';' not in str(system)
            and system.is_dir() and system.resolve(strict=True) == system,
            'Invalid Windows system directory')
    folders = ('USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA', 'TEMP', 'TMP')
    return {
        **{key: os.environ[key] for key in folders if key in os.environ},
        'SYSTEMROOT': str(system.parent), 'WINDIR': str(system.parent), 'PATH': str(system),
    }


def _rmtree_safe(path: Path) -> None:
    def _on_error(func, p, _exc_info):
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_on_error)
    else:
        shutil.rmtree(path, onerror=_on_error)


def _remove_owned_tree(path: Path) -> None:
    _rmtree_safe(path)
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise FixtureError('Owned directory still exists after cleanup')


def find_windows_signtool(arch: str | None = None) -> Path:
    kits = Path(r'C:\Program Files (x86)\Windows Kits\10\bin')
    if kits.is_dir():
        is_arm64 = (arch == 'arm64') if arch is not None else (platform.machine().lower() in ('arm64', 'aarch64'))
        order = ('arm64', 'x64') if is_arm64 else ('x64', 'arm64')
        for arch_dir in order:
            matches = sorted(kits.glob(f'10.*/{arch_dir}/signtool.exe'), reverse=True)
            if matches:
                return matches[0]
    found = shutil.which('signtool.exe') or shutil.which('signtool')
    require(found is not None, 'Windows SDK signtool.exe is required for Authenticode signing')
    return Path(found)


class DesktopP4Lifecycle:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.platform = args.platform
        self.arch = args.arch
        self.host = target_host(self.platform, self.arch)
        self.wire_arch = runtime_arch(self.arch)
        self.work: Path = args.work
        self.work_owned = False
        self.manifest: dict = {
            'schema': SCHEMA,
            'result': 'failed',
            'runtime_acceptance': False,
            'platform': self.platform,
            'target_arch': self.arch,
            'runtime_arch': self.wire_arch,
            'validation': f'real {self.platform} {self.arch} hardened P4 Protocol 3 lifecycle',
            'stages': [],
        }
        self.processes: list[subprocess.Popen] = []
        self.logs: list = []
        self.proxy: LoopbackTlsRecorder | None = None
        self.proxy_thread: threading.Thread | None = None
        self.server: subprocess.Popen | None = None
        self.keyring_proc: subprocess.Popen | None = None
        self.linux_xdg_root: Path | None = None
        self.linux_install_root: Path | None = None
        self.linux_deployment: p6_linux_repair.ProtectedInstall | None = None
        self.linux_receipts: list[Path] = []
        self.last_bind_error: str | None = None
        self.last_app_tail: list[str] = []
        self.win_cert_thumbprint: str | None = None
        self.win_cert_sha256: str | None = None
        self.win_cert_subject: str | None = None
        self.p6_receipt: dict | None = None
        self.launch_nonces: set[str] = set()
        self.app_cache: Path | None = None
        self.installation_dir: Path | None = None
        self.data_marker: str | None = None
        self.patches: dict[str, dict] = {}
        self.binding: dict | None = None
        self.binding_context: dict | None = None
        self.current_grant: tuple[dict, str] | None = None
        self.installation: str | None = None
        self.subject_ref = 'desktop-p4-user-' + uuid.uuid4().hex
        self.account_session = secrets.token_urlsafe(32)
        self.admin_email = 'desktop-p4@example.invalid'
        self.admin_password = secrets.token_urlsafe(24) + '!9Aa'
        self.jwt_secret = secrets.token_urlsafe(48)
        self.native_master = b64(secrets.token_bytes(32))

    @property
    def _repair(self) -> bool:
        return self.args.windows_p6_repair or self.args.linux_p6_repair

    def stage(self, name: str, evidence: object = True) -> None:
        self.manifest['stages'].append({'name': name, 'evidence': evidence})
        print(f'[desktop-p4] {name}: verified', flush=True)

    def spawn(self, command: list[str], *, cwd: Path | None = None, env: dict | None = None,
              log_name: str) -> subprocess.Popen:
        log_path = self.work / f'{log_name}.private.log'
        handle = log_path.open('ab')
        self.logs.append(handle)
        proc = subprocess.Popen(
            [str(x) for x in command],
            cwd=str(cwd or ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=handle,
            stderr=subprocess.STDOUT,
        )
        self.processes.append(proc)
        return proc

    def stop_proc(self, proc: subprocess.Popen | None) -> None:
        if proc is None:
            return
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
        if proc in self.processes:
            self.processes.remove(proc)

    def run_cmd(self, name: str, command: list[str], *, cwd: Path | None = None,
                env: dict | None = None, timeout: int | None = None,
                capture: bool = False) -> str:
        self.manifest['operation'] = name
        log_path = self.work / f'{name}.private.log'
        if capture:
            proc = subprocess.run(
                [str(x) for x in command],
                cwd=str(cwd or ROOT),
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout or self.args.build_timeout,
            )
            log_path.write_bytes(proc.stdout + proc.stderr)
            if proc.returncode != 0:
                self.manifest['command_failure'] = {
                    'operation': name,
                    'exit_code': proc.returncode,
                    'tail': sanitized_tail(log_path),
                }
                raise FixtureError(f'{name} failed (exit {proc.returncode})')
            return proc.stdout.decode('utf-8', 'replace')
        with log_path.open('ab') as handle:
            proc = subprocess.run(
                [str(x) for x in command],
                cwd=str(cwd or ROOT),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
                timeout=timeout or self.args.build_timeout,
            )
        if proc.returncode != 0:
            self.manifest['command_failure'] = {
                'operation': name,
                'exit_code': proc.returncode,
                'tail': sanitized_tail(log_path),
            }
            raise FixtureError(f'{name} failed (exit {proc.returncode})')
        return ''

    def preflight(self) -> dict[str, dict]:
        architecture.require_native_host(self.platform, self.arch)
        out = self.args.engine_src / 'out' / self.args.host_engine
        exe = '.exe' if self.platform == 'windows' else ''
        required = [
            out / f'dart-sdk/bin/dart{exe}',
            out / f'dart-sdk/bin/dartaotruntime{exe}',
            out / 'dart-sdk/bin/snapshots/frontend_server_aot.dart.snapshot',
            out / f'font-subset{exe}',
            out / 'icudtl.dat',
            out / 'zip_archives/flutter_patched_sdk_product.zip',
            self.args.tooling_dart,
            self.args.patch_tool,
            self.args.toolchain_security,
        ]
        if self.platform == 'linux':
            required += [out / 'libflutter_linux_gtk.so', out / f'zip_archives/{self.host}-release/{self.host}-flutter-gtk.zip']
        else:
            required += [out / 'flutter_windows.dll', out / f'zip_archives/{self.host}-release/{self.host}-flutter.zip']
        missing = [str(p.name) for p in required if not p.is_file()]
        require(not missing, 'Missing prebuilt hardened desktop inputs: ' + ', '.join(missing))
        require(self.args.pub_cache.is_dir() and self.args.trust_dir.is_dir(),
                'Missing --pub-cache or --trust-dir directory')
        if self.platform == 'linux':
            require(os.geteuid() != 0, 'Linux protected deployment requires a non-root user')
            require(os.environ.get('DISPLAY') and os.environ.get('DBUS_SESSION_BUS_ADDRESS'),
                    'Linux desktop lifecycle requires active DISPLAY and DBUS_SESSION_BUS_ADDRESS')
            for tool in ('git', 'go', 'cmake', 'ninja', 'clang++', 'sudo', 'gnome-keyring-daemon', 'gdbus'):
                require(shutil.which(tool) is not None, f'Required Linux tool missing: {tool}')
        else:
            for tool in ('git', 'go'):
                require(shutil.which(tool) is not None, f'Required Windows tool missing: {tool}')
            find_windows_signtool(self.arch)

        engine_lib = out / ('libflutter_linux_gtk.so' if self.platform == 'linux' else 'flutter_windows.dll')
        gen_snap = next((out / d / f'gen_snapshot{exe}' for d in ('.', 'gen_snapshot', 'clang_x64', 'clang_arm64')
                         if (out / d / f'gen_snapshot{exe}').is_file()), None)
        require(gen_snap is not None, 'Prebuilt gen_snapshot missing')
        binaries = [
            (f'dart{exe}', out / f'dart-sdk/bin/dart{exe}'),
            (f'dartaotruntime{exe}', out / f'dart-sdk/bin/dartaotruntime{exe}'),
            (f'font-subset{exe}', out / f'font-subset{exe}'),
            (engine_lib.name, engine_lib),
            (f'gen_snapshot{exe}', gen_snap),
            (f'tooling-dart{exe}', self.args.tooling_dart),
            (f'patch{exe}', self.args.patch_tool),
        ]
        if self.args.windows_p6_repair:
            binaries.append(('standard-user-launcher.exe', self.args.standard_user_launcher))
        return {label: verify_binary(path, self.arch) for label, path in binaries}

    def _start_linux_secret_service(self) -> None:
        """Start an isolated unlocked gnome-keyring-daemon on the private D-Bus session."""
        bus_addr = os.environ.get('DBUS_SESSION_BUS_ADDRESS', '')
        require(bus_addr.startswith('unix:') and ';' not in bus_addr,
                'DBUS_SESSION_BUS_ADDRESS must be a single local unix: session bus')
        # Place XDG_* directly under /tmp (root-owned sticky 1777) inside a
        # private 0700 directory so OpenMarkerDirectory's strict ancestor check
        # (`st_mode & 0o022 == 0` unless sticky root) never fails on CI runners
        # whose $RUNNER_TEMP ancestors (e.g. /home/runner/work) are 0775.
        xdg_root = Path('/tmp') / f'sb-p4-xdg-{uuid.uuid4().hex}'
        xdg_root.mkdir(mode=0o700, parents=False, exist_ok=False)
        os.chmod(xdg_root, 0o700)
        self.linux_xdg_root = xdg_root
        xdg_data = xdg_root / 'data'
        xdg_cache = xdg_root / 'cache'
        xdg_config = xdg_root / 'config'
        xdg_run = xdg_root / 'run'
        for d in (xdg_data, xdg_cache, xdg_config, xdg_run):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        self.xdg_env = {
            'XDG_DATA_HOME': str(xdg_data),
            'XDG_CACHE_HOME': str(xdg_cache),
            'XDG_CONFIG_HOME': str(xdg_config),
            'XDG_RUNTIME_DIR': str(xdg_run),
        }
        env = {**os.environ, **self.xdg_env}
        if self.args.linux_p6_repair:
            home = xdg_root / 'home'
            home.mkdir(mode=0o700)
            env['HOME'] = str(home)
        # Start gnome-keyring-daemon in foreground unlocked mode with ephemeral passphrase.
        proc = subprocess.Popen(
            ['gnome-keyring-daemon', '--foreground', '--replace', '--unlock', '--components=secrets'],
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        assert proc.stdin is not None
        self.keyring_proc = proc
        self.processes.append(proc)
        proc.stdin.write(b'ephemeral-ci-keyring-pass\n')
        proc.stdin.flush()
        proc.stdin.close()

        # Poll GetNameOwner on org.freedesktop.DBus (NEVER calls org.freedesktop.secrets
        # directly during wait, avoiding D-Bus service auto-activation of a separate
        # locked daemon before our --unlock process claims the bus name).
        def secrets_owned() -> bool:
            require(proc.poll() is None, f'gnome-keyring-daemon exited early (code {proc.returncode})')
            r = subprocess.run(
                ['gdbus', 'call', '--session', '--dest', 'org.freedesktop.DBus',
                 '--object-path', '/org/freedesktop/DBus',
                 '--method', 'org.freedesktop.DBus.GetNameOwner', 'org.freedesktop.secrets'],
                env=env, capture_output=True, text=True, timeout=5,
            )
            return r.returncode == 0 and "':" in r.stdout

        wait_for(secrets_owned, 15, 'org.freedesktop.secrets D-Bus owner')

        def default_unlocked() -> str | None:
            require(proc.poll() is None, f'gnome-keyring-daemon exited (code {proc.returncode})')
            r_def = subprocess.run(
                ['gdbus', 'call', '--session', '--dest', 'org.freedesktop.secrets',
                 '--object-path', '/org/freedesktop/secrets',
                 '--method', 'org.freedesktop.Secret.Service.ReadAlias', 'default'],
                env=env, capture_output=True, text=True, timeout=5,
            )
            r_ses = subprocess.run(
                ['gdbus', 'call', '--session', '--dest', 'org.freedesktop.secrets',
                 '--object-path', '/org/freedesktop/secrets',
                 '--method', 'org.freedesktop.Secret.Service.ReadAlias', 'session'],
                env=env, capture_output=True, text=True, timeout=5,
            )
            if r_def.returncode != 0 or r_ses.returncode != 0:
                return None
            m_def = re.search(r"'(/[^']*)'", r_def.stdout)
            m_ses = re.search(r"'(/[^']*)'", r_ses.stdout)
            if not m_def or not m_ses:
                return None
            default_col, session_col = m_def.group(1), m_ses.group(1)
            if default_col == '/' or default_col == session_col:
                return None
            r_lock = subprocess.run(
                ['gdbus', 'call', '--session', '--dest', 'org.freedesktop.secrets',
                 '--object-path', default_col,
                 '--method', 'org.freedesktop.DBus.Properties.Get',
                 'org.freedesktop.Secret.Collection', 'Locked'],
                env=env, capture_output=True, text=True, timeout=5,
            )
            if r_lock.returncode == 0 and '<false>' in r_lock.stdout:
                return default_col
            return None

        wait_for(default_unlocked, 15, 'unlocked persistent Secret Service default collection')

    def _provision_windows_authenticode_cert(self) -> tuple[str, str]:
        """Create an ephemeral self-signed Authenticode cert in LocalMachine\\My + Root."""
        ps = r'''
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
Import-Module PKI -ErrorAction Stop
if (-not (Get-PSDrive -Name Cert -ErrorAction SilentlyContinue)) {
  New-PSDrive -Name Cert -PSProvider Certificate -Root '\' | Out-Null
}
$options = @{}
if ($env:SB_CERT_CNG -eq '1') {
  $options = @{ Provider = 'Microsoft Software Key Storage Provider'; KeyAlgorithm = 'RSA' }
}
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $env:SB_CERT_SUBJECT -CertStoreLocation "Cert:\LocalMachine\My" -NotAfter (Get-Date).AddHours(4) @options
$cerPath = Join-Path $env:SB_CERT_WORK "ephemeral-code-sign.cer"
Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
  $digest = [BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-', '').ToLowerInvariant()
} finally { $sha.Dispose() }
Write-Output ("THUMBPRINT=" + $cert.Thumbprint)
Write-Output ("SHA256=" + $digest)
'''
        subject = 'CN=Shorebird Desktop P4 CI Ephemeral'
        if self.args.windows_p6_repair:
            # Retain ownership even if exporting or importing the new cert fails.
            self.win_cert_subject = subject = f'CN=Shorebird P4 CI {uuid.uuid4().hex}'
        env = _win_ps_env({'SB_CERT_WORK': str(self.work), 'SB_CERT_SUBJECT': subject,
                           'SB_CERT_CNG': '1' if self.args.windows_p6_repair else '0'})
        out = self.run_cmd('provision-win-authenticode', [
            'powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', ps,
        ], env=env, capture=True)
        thumb = re.search(r'^THUMBPRINT=([0-9A-Fa-f]{40})\r?$', out, re.M)
        digest = re.search(r'^SHA256=([0-9a-f]{64})\r?$', out, re.M)
        require(thumb is not None and digest is not None, 'Failed to provision ephemeral Windows code-signing cert')
        self.win_cert_thumbprint = thumb.group(1)
        self.win_cert_sha256 = digest.group(1)
        return self.win_cert_thumbprint, self.win_cert_sha256

    def _cleanup_windows_authenticode_cert(self) -> None:
        if self.win_cert_subject:
            ps = r'''
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
if (-not (Get-PSDrive -Name Cert -ErrorAction SilentlyContinue)) {
  New-PSDrive -Name Cert -PSProvider Certificate -Root '\' | Out-Null
}
$mine = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq $env:SB_CERT_SUBJECT)
$roots = @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -eq $env:SB_CERT_SUBJECT)
if ($mine.Count -gt 1 -or $roots.Count -gt 1) { throw 'Ambiguous certificate owner' }
$missing = $env:SB_THUMB -and ($mine.Count -ne 1 -or $roots.Count -ne 1)
foreach ($cert in ($mine + $roots)) {
  if ($env:SB_THUMB -and $cert.Thumbprint -ne $env:SB_THUMB) { throw 'Unexpected certificate' }
}
foreach ($cert in $roots) {
  Remove-Item -LiteralPath $cert.PSPath -Force
  if (Test-Path -LiteralPath $cert.PSPath) { throw 'Root certificate still present' }
}
foreach ($cert in $mine) {
  $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
  try {
    $keyName = $rsa.Key.KeyName
    $provider = $rsa.Key.Provider
    if (-not $keyName -or -not $rsa.Key.IsMachineKey) { throw 'Cannot identify fixture key' }
  } finally {
    if ($rsa) { $rsa.Dispose() }
    Remove-Item -LiteralPath $cert.PSPath -Force -DeleteKey
  }
  if ((Test-Path -LiteralPath $cert.PSPath) -or
      [System.Security.Cryptography.CngKey]::Exists($keyName, $provider, [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey)) {
    throw 'Fixture certificate or key still present'
  }
}
if ($missing) { throw 'Missing fixture certificate' }
'''
            subprocess.run(
                ['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', ps],
                env=_win_ps_env({'SB_CERT_SUBJECT': self.win_cert_subject, 'SB_THUMB': self.win_cert_thumbprint or ''}),
                capture_output=True, timeout=30, check=True,
            )
            self.win_cert_subject = self.win_cert_thumbprint = None
            return
        if not self.win_cert_thumbprint:
            return
        thumb = self.win_cert_thumbprint
        self.win_cert_thumbprint = None
        ps = (
            'Import-Module Microsoft.PowerShell.Security -ErrorAction SilentlyContinue; '
            'if (-not (Get-PSDrive -Name Cert -ErrorAction SilentlyContinue)) { '
            'New-PSDrive -Name Cert -PSProvider Certificate -Root "\\" | Out-Null }; '
            f'Remove-Item -LiteralPath "Cert:\\LocalMachine\\My\\{thumb}" -Force -ErrorAction SilentlyContinue; '
            f'Remove-Item -LiteralPath "Cert:\\LocalMachine\\Root\\{thumb}" -Force -ErrorAction SilentlyContinue'
        )
        subprocess.run(
            ['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', ps],
            env=_win_ps_env(),
            capture_output=True, timeout=30,
        )

    def _sign_windows_bundle(self, bundle: Path) -> None:
        for rel in ('flutter_windows.dll', f'{PROJECT_NAME}.exe'):
            self._sign_windows_binary(bundle / rel)

    def _sign_windows_binary(self, target: Path) -> None:
        signtool = find_windows_signtool(self.arch)
        require(self.win_cert_thumbprint is not None, 'Windows Authenticode certificate not provisioned')
        require(target.is_file(), f'Missing Windows binary to sign: {target.name}')
        self.run_cmd(f'signtool-{target.name}', [
            str(signtool), 'sign', '/fd', 'SHA256', '/sm', '/sha1', self.win_cert_thumbprint, str(target),
        ])

    def _resign_windows_engine(self, dll: Path) -> None:
        self._sign_windows_binary(dll)
        ps = r'''
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
$signature = Get-AuthenticodeSignature -LiteralPath $env:SB_ENGINE_DLL
if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode') { exit 1 }
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
  [BitConverter]::ToString($sha.ComputeHash($signature.SignerCertificate.RawData)).Replace('-', '').ToLowerInvariant()
} finally { $sha.Dispose() }
'''
        signer = self.run_cmd('verify-replaced-engine', [
            'powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', ps,
        ], env=_win_ps_env({'SB_ENGINE_DLL': str(dll)}), capture=True)
        require(signer.strip() == self.win_cert_sha256, 'Replaced engine signer mismatch')

    def _pick_linux_protected_parent(self) -> Path:
        for candidate in (Path('/opt'), Path('/usr/local/share'), Path('/usr/local/lib')):
            if not candidate.is_dir() or candidate.is_symlink():
                continue
            ok = True
            cur = candidate
            while True:
                info = cur.lstat()
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                        or (info.st_mode & 0o022) != 0 or os.access(cur, os.W_OK)):
                    ok = False
                    break
                if cur == cur.parent:
                    break
                cur = cur.parent
            if ok:
                return candidate
        raise FixtureError('No root-owned 0755 Linux protected parent directory found (/opt, /usr/local/share, /usr/local/lib)')

    def _install_linux_protected_bundle(self, built_bundle: Path) -> Path:
        if self.args.linux_p6_repair:
            require(built_bundle == bundle_dir(self.work, 'linux', self.arch) and self.linux_deployment is None,
                    'Unexpected source for protected Linux installation')
            p6_linux_repair.tree(built_bundle)
        manifest_sha = extract_manifest_sha256((built_bundle / 'data/flutter_assets/shorebird.yaml').read_bytes())
        parent = self._pick_linux_protected_parent()
        install_root = parent / f'shorebird-p4-e2e-{uuid.uuid4().hex}'
        receipt_path = Path(f'/etc/shorebird/deployments.d/{manifest_sha}.json')
        if self.args.linux_p6_repair:
            self.linux_deployment = p6_linux_repair.ProtectedInstall(self, install_root, manifest_sha)
            self.linux_deployment.install(built_bundle)
            self.linux_install_root = install_root
            self.linux_receipts.append(self.linux_deployment.receipt)
            return install_root
        receipt_tmp = self.work / f'receipt-{manifest_sha}.json'
        write_json(receipt_tmp, {'install_root': str(install_root), 'manifest_sha256': manifest_sha})
        # Copy bundle into root-owned protected tree and write root-owned 0755
        # deployment receipt (force umask 0022 + explicit chmod 0755 on
        # /etc/shorebird and deployments.d so group-write bits are never set).
        script = (
            'set -euo pipefail\n'
            'umask 0022\n'
            'install -d -o root -g root -m 0755 /etc/shorebird /etc/shorebird/deployments.d\n'
            'chown root:root /etc/shorebird /etc/shorebird/deployments.d\n'
            'chmod 0755 /etc/shorebird /etc/shorebird/deployments.d\n'
            'rm -rf "$1"\n'
            'cp -a "$2" "$1"\n'
            'chown -R root:root "$1"\n'
            'find "$1" -type d -exec chmod 0755 {} +\n'
            'find "$1" -type f -exec chmod 0644 {} +\n'
            'chmod 0755 "$1/' + PROJECT_NAME + '"\n'
            'install -o root -g root -m 0644 "$3" "$4"\n'
        )
        self.run_cmd('install-linux-protected', [
            'sudo', 'bash', '-c', script, '_', str(install_root), str(built_bundle), str(receipt_tmp), str(receipt_path),
        ])
        self.linux_install_root = install_root
        self.linux_receipts.append(receipt_path)
        return install_root

    def _cleanup_linux_protected(self) -> None:
        if self.args.linux_p6_repair:
            if self.linux_deployment is not None:
                self.linux_deployment.cleanup()
                self.linux_deployment = None
            self.linux_receipts.clear()
            self.linux_install_root = None
            return
        targets = [str(p) for p in self.linux_receipts if p.exists()]
        if self.linux_install_root is not None:
            targets.append(str(self.linux_install_root))
        self.linux_receipts.clear()
        self.linux_install_root = None
        if targets:
            subprocess.run(['sudo', 'rm', '-rf', *targets], capture_output=True, timeout=30)

    def _snapshot_repo(self, src: Path, dst: Path) -> str:
        ref = subprocess.check_output(['git', '-C', str(src), 'rev-parse', 'HEAD'], text=True).strip()
        self.run_cmd(f'clone-{src.name}', ['git', 'clone', '--no-hardlinks', '--no-checkout', str(src), str(dst)])
        self.run_cmd(f'checkout-{src.name}', ['git', '-C', str(dst), 'checkout', '--detach', ref])
        return ref

    def _remap_package_config(self, src: Path, dst: Path, mappings: list[tuple[Path, Path]]) -> None:
        cfg = json.loads(src.read_text(encoding='utf-8'))
        for pkg in cfg['packages']:
            uri = urllib.parse.urljoin(src.as_uri(), pkg['rootUri'])
            absolute = Path(urllib.request.url2pathname(urllib.parse.urlparse(uri).path)).resolve()
            for old, new in mappings:
                try:
                    absolute = new / absolute.relative_to(old.resolve())
                    break
                except ValueError:
                    pass
            pkg['rootUri'] = absolute.as_uri()
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(json.dumps(cfg), encoding='utf-8')

    def prepare(self) -> None:
        self.work.mkdir(mode=0o700, parents=True, exist_ok=not self._repair)
        self.work_owned = True
        self.tls = load_verified_tls_corpus(self.work / 'tls')
        self.client_tls = tls_client_context(self.tls['update-ca.pem'])

        # Load disposable production-shaped 2-of-2 release trust & toolchain security.
        self.store = provision.Store.open(self.args.trust_dir, create=False, mode='production')
        self.release_pin_bytes = self.store.pin_bytes()
        self.release_pin_path = self.work / 'p4-root.json'
        self.release_trust_path = self.work / 'p4-release-trust.json'
        write_private(self.release_pin_path, self.release_pin_bytes)
        write_json(self.release_trust_path, self.store.bundle())
        self.release_trust_bytes = self.release_trust_path.read_bytes()
        self.toolchain_security = json.loads(self.args.toolchain_security.read_text(encoding='utf-8'))
        require(self.toolchain_security.get('security_profile') == 'hardened'
                and self.toolchain_security.get('development_exceptions') is False
                and self.toolchain_security.get('release_root') == b64(self.release_pin_bytes),
                'toolchain_security.json does not match the supplied production-shaped --trust-dir')

        if self.platform == 'linux':
            self._start_linux_secret_service()
        else:
            self._provision_windows_authenticode_cert()

        # Build isolated snapshots of shorebird & flutter + signed v4 artifact catalog.
        # Hardened Shorebird CLI resolves its vended Flutter checkout directly at
        # `<shorebirdRoot>/flutter` (shorebird_env.dart:flutterDirectoryForRevision).
        self.cli_root = self.work / 'c'
        self.flutter_root = self.cli_root / 'flutter'
        self.pub_cache = self.work / 'pub-cache'
        self._snapshot_repo(ROOT / 'shorebird', self.cli_root)
        flutter_ref = self._snapshot_repo(ROOT / 'flutter', self.flutter_root)
        # Tag only the disposable clone so `flutter create` reports the same
        # stable version as the staged cache, including on Windows ARM64.
        self.run_cmd('tag-isolated-flutter', [
            'git', '-C', str(self.flutter_root),
            '-c', 'user.name=shorebird-p4', '-c', 'user.email=p4@localhost',
            'tag', '-a', '-f', FLUTTER_VERSION, '-m', FLUTTER_VERSION, 'HEAD',
        ])
        shutil.copytree(self.args.pub_cache, self.pub_cache)

        out = self.args.engine_src / 'out' / self.args.host_engine
        exe = '.exe' if self.platform == 'windows' else ''
        engine_rev = (ROOT / 'flutter/bin/internal/engine.version').read_text(encoding='utf-8').strip()
        upstream_rev = os.environ.get('BASE_FLUTTER_ENGINE_REVISION', '').strip() or (
            (ROOT / 'flutter/bin/internal/upstream_engine.version').read_text(encoding='utf-8').strip()
            if (ROOT / 'flutter/bin/internal/upstream_engine.version').is_file()
            else '9cd60c2018612c4602571f959abc20236181c996'
        )
        dart_rev = subprocess.check_output(['git', '-C', str(ROOT / 'dart-sdk'), 'rev-parse', 'HEAD'], text=True).strip()
        flutter_commit_date = subprocess.check_output(
            ['git', '-C', str(ROOT / 'flutter'), 'show', '-s', '--format=%ci', 'HEAD'], text=True,
        ).strip()

        # Package staged custom ZIPs from job-built outputs into the loopback mirror.
        zips_dir = self.work / 'staged-zips'
        zips_dir.mkdir(parents=True, exist_ok=True)
        dart_sdk_zip = zips_dir / f'dart-sdk-{self.host}.zip'
        zip_directory(out / 'dart-sdk', dart_sdk_zip, root_prefix='dart-sdk')
        patch_zip = zips_dir / f'patch-{self.host}.zip'
        zip_files({f'patch{exe}': self.args.patch_tool}, patch_zip)

        gen_snap = next(out / d / f'gen_snapshot{exe}' for d in ('.', 'gen_snapshot', 'clang_x64', 'clang_arm64')
                        if (out / d / f'gen_snapshot{exe}').is_file())
        host_artifacts_zip = out / 'zip_archives' / self.host / 'artifacts.zip'
        if not host_artifacts_zip.is_file():
            host_artifacts_zip = zips_dir / f'{self.host}-artifacts.zip'
            # Official debug companion zips (`<host>-debug/<host>-flutter*.zip`)
            # also unpack into `bin/cache/artifacts/engine/<host>/` and supply
            # the upstream debug `gen_snapshot`. Omit `gen_snapshot` here so
            # `shorebirdMergeMembers` has no conflicting bytes in the shared
            # `<host>/` directory; our custom release `gen_snapshot` is staged
            # in `<host>-release/` (the directory used by `--release` builds).
            host_members = {
                'frontend_server_aot.dart.snapshot': out / 'dart-sdk/bin/snapshots/frontend_server_aot.dart.snapshot',
                'icudtl.dat': out / 'icudtl.dat',
                f'impellerc{exe}': out / f'impellerc{exe}',
            }
            shader_lib = self.args.engine_src / 'flutter/impeller/compiler/shader_lib'
            require(shader_lib.is_dir(), 'Missing impeller compiler shader_lib directory')
            for shader_file in sorted(shader_lib.rglob('*')):
                if shader_file.is_file():
                    host_members['shader_lib/' + shader_file.relative_to(shader_lib).as_posix()] = shader_file
            zip_files({k: v for k, v in host_members.items() if v.is_file()}, host_artifacts_zip)

        font_subset_zip = out / f'zip_archives/{self.host}/font-subset.zip'
        if not font_subset_zip.is_file():
            font_subset_zip = zips_dir / f'{self.host}-font-subset.zip'
            zip_files({f'font-subset{exe}': out / f'font-subset{exe}'}, font_subset_zip)

        route_files: dict[str, tuple[Path, str, str]] = {
            sdk_route(self.host): (dart_sdk_zip, self.host, self.host),
            f'tools/patch-{self.host}.zip': (patch_zip, self.host, self.host),
            f'{ENGINE_PREFIX}flutter_patched_sdk_product.zip': (
                out / 'zip_archives/flutter_patched_sdk_product.zip', 'any', 'any',
            ),
            f'{ENGINE_PREFIX}{self.host}/artifacts.zip': (host_artifacts_zip, self.host, self.host),
            f'{ENGINE_PREFIX}{self.host}/font-subset.zip': (font_subset_zip, self.host, self.host),
        }
        patched_sdk_zip = out / 'zip_archives/flutter_patched_sdk.zip'
        if not patched_sdk_zip.is_file():
            patched_sdk_zip = out / 'zip_archives/flutter_patched_sdk_product.zip'
        route_files[f'{ENGINE_PREFIX}flutter_patched_sdk.zip'] = (patched_sdk_zip, 'any', 'any')
        if self.platform == 'linux':
            route_files[f'{ENGINE_PREFIX}{self.host}-release/{self.host}-flutter-gtk.zip'] = (
                out / f'zip_archives/{self.host}-release/{self.host}-flutter-gtk.zip', self.host, self.host,
            )
            rel_art = out / f'zip_archives/{self.host}-release/artifacts.zip'
            if not rel_art.is_file():
                rel_art = zips_dir / f'{self.host}-release-artifacts.zip'
                zip_files({'gen_snapshot': gen_snap}, rel_art)
            route_files[f'{ENGINE_PREFIX}{self.host}-release/artifacts.zip'] = (rel_art, self.host, self.host)
        else:
            # `shorebird release windows --stage-only` verifies `final-host`
            # Authenticode signing on `flutter_windows.dll` immediately after
            # `flutter build windows --release`, so sign `flutter_windows.dll`
            # inside the staged Windows release engine archive before catalog
            # hashing (Authenticode regions are excluded from PE measurement).
            src_win_zip = out / f'zip_archives/{self.host}-release/{self.host}-flutter.zip'
            win_unpack = self.work / 'signed-win-engine'
            with zipfile.ZipFile(src_win_zip, 'r') as zf:
                zf.extractall(win_unpack)
            win_dll = win_unpack / 'flutter_windows.dll'
            require(win_dll.is_file(), 'Missing flutter_windows.dll inside staged Windows engine zip')
            signtool = find_windows_signtool(self.arch)
            require(self.win_cert_thumbprint is not None, 'Windows Authenticode certificate not provisioned')
            self.run_cmd('signtool-staged-flutter_windows.dll', [
                str(signtool), 'sign', '/fd', 'SHA256', '/sm', '/sha1', self.win_cert_thumbprint, str(win_dll),
            ])
            signed_win_zip = zips_dir / f'{self.host}-flutter.zip'
            zip_directory(win_unpack, signed_win_zip)
            route_files[f'{ENGINE_PREFIX}{self.host}-release/{self.host}-flutter.zip'] = (
                signed_win_zip, self.host, self.host,
            )

        cat_key_meta = self.store.key('artifact-catalog')
        cat_seed = catalog.load_private_seed(self.store.dir / cat_key_meta['file'])
        cat_pub = catalog.ed25519_public_key(cat_seed)
        self.mirror_root = self.work / 'staged-mirror'
        companion_routes = desktop_official_companion_routes(self.platform, self.arch)
        official_companions = producer._measure_official_companions(
            self.work / 'official-companions',
            {
                'upstream_engine_revision': upstream_rev,
                'toolchain_id': self.toolchain_security['toolchain_id'],
            },
            PUBLIC_FLUTTER_STORAGE,
            routes=companion_routes,
        )
        self.catalog_doc, cat_bytes, sig_doc, pins_text = build_signed_desktop_catalog(
            mirror_root=self.mirror_root,
            toolchain_security=self.toolchain_security,
            engine_revision=engine_rev,
            upstream_engine_revision=upstream_rev,
            dart_sdk_revision=dart_rev,
            target_os=self.platform,
            arch=self.arch,
            catalog_seed=cat_seed,
            catalog_key_id=cat_key_meta['key_id'],
            route_files=route_files,
            official_companions=official_companions,
        )
        trust_doc = build_artifact_trust_json(cat_key_meta['key_id'], cat_pub)
        sig_bytes = canonical_json(sig_doc)
        flutter_versions = {
            'frameworkVersion': FLUTTER_VERSION,
            'flutterVersion': FLUTTER_VERSION,
            'frameworkRevision': flutter_ref,
            'engineRevision': engine_rev,
            'frameworkCommitDate': flutter_commit_date,
            'channel': 'stable',
            'repositoryUrl': 'https://github.com/tony-cloud/flutter.git',
            'dartSdkVersion': '3.14.4',
            'devToolsVersion': '2.52.0',
        }
        engine_stamp_meta = {
            'git_revision': engine_rev,
            'git_revision_date': flutter_commit_date,
            'build_date': flutter_commit_date,
            'content_hash': engine_rev,
            'build_time_ms': 0,
        }

        # Stage prebuilt Dart SDK, Flutter cache stamps, and complete P2/P4
        # `bin/internal/` trust overlay into both isolated flutter & cli trees
        # (matching scripts/install_toolchain.py).
        shutil.copytree(out / 'dart-sdk', self.flutter_root / 'bin/cache/dart-sdk')
        (self.flutter_root / 'bin/cache/engine.stamp').write_text(engine_rev + '\n', encoding='utf-8', newline='\n')
        (self.flutter_root / 'bin/cache/engine.realm').write_text('\n', encoding='utf-8', newline='\n')
        (self.flutter_root / 'bin/cache/flutter.version.json').write_bytes(canonical_json(flutter_versions))
        (self.flutter_root / 'bin/cache/engine_stamp.json').write_bytes(canonical_json(engine_stamp_meta))
        (self.flutter_root / 'version').write_text(FLUTTER_VERSION + '\n', encoding='utf-8', newline='\n')
        for internal_dir in (self.flutter_root / 'bin/internal', self.cli_root / 'bin/internal'):
            internal_dir.mkdir(parents=True, exist_ok=True)
            (internal_dir / 'engine.version').write_text(engine_rev + '\n', encoding='utf-8', newline='\n')
            (internal_dir / 'shorebird_dart_sdk.pins').write_text(pins_text, encoding='utf-8', newline='\n')
            write_json(internal_dir / 'shorebird_artifact_trust.json', trust_doc)
            write_json(internal_dir / 'toolchain_security.json', self.toolchain_security)
            (internal_dir / 'shorebird_release_trust.json').write_bytes(self.release_trust_bytes)
            (internal_dir / CATALOG_V4).write_bytes(cat_bytes)
            (internal_dir / f'{CATALOG_V4}.sig').write_bytes(sig_bytes)
        (self.cli_root / 'bin/internal/flutter.version').write_text(flutter_ref + '\n', encoding='utf-8', newline='\n')

        mappings = [(ROOT / 'shorebird', self.cli_root), (ROOT / 'flutter', self.flutter_root),
                    (self.args.pub_cache, self.pub_cache)]
        self._remap_package_config(ROOT / 'shorebird/.dart_tool/package_config.json',
                                   self.cli_root / '.dart_tool/package_config.json', mappings)
        self._remap_package_config(ROOT / 'flutter/packages/flutter_tools/.dart_tool/package_config.json',
                                   self.flutter_root / 'packages/flutter_tools/.dart_tool/package_config.json', mappings)

        if self.platform == 'windows':
            bat_fl = ('@echo off\r\n"%~dp0cache\\dart-sdk\\bin\\dart.exe" '
                      '"--packages=%~dp0..\\packages\\flutter_tools\\.dart_tool\\package_config.json" '
                      '"%~dp0..\\packages\\flutter_tools\\bin\\flutter_tools.dart" %*\r\n')
            bat_da = '@echo off\r\n"%~dp0cache\\dart-sdk\\bin\\dart.exe" %*\r\n'
            (self.flutter_root / 'bin/flutter.bat').write_bytes(bat_fl.encode('ascii'))
            (self.flutter_root / 'bin/dart.bat').write_bytes(bat_da.encode('ascii'))
        else:
            sh_fl = ('#!/bin/sh\nexec "$(dirname "$0")/cache/dart-sdk/bin/dart" '
                     '"--packages=$(dirname "$0")/../packages/flutter_tools/.dart_tool/package_config.json" '
                     '"$(dirname "$0")/../packages/flutter_tools/bin/flutter_tools.dart" "$@"\n')
            sh_da = '#!/bin/sh\nexec "$(dirname "$0")/cache/dart-sdk/bin/dart" "$@"\n'
            for nm, body in (('flutter', sh_fl), ('dart', sh_da)):
                w = self.flutter_root / 'bin' / nm
                w.write_text(body, encoding='ascii', newline='\n')
                w.chmod(0o700)
        for rel in (
            'bin/cache/artifacts',
            'bin/cache/downloads',
            'bin/cache/shorebird/state',
            'bin/cache/shorebird/working',
        ):
            (self.flutter_root / rel).mkdir(parents=True, exist_ok=True)
        (self.cli_root / 'bin/cache').mkdir(parents=True, exist_ok=True)
        (self.flutter_root / '.shorebird_precache').write_text('desktop-p4-e2e: staged signed catalog\n', encoding='utf-8', newline='\n')

        self.cli_bin = self.cli_root / f'bin/shorebird-p4{exe}'
        self.run_cmd('compile-cli', [
            str(self.args.tooling_dart), 'compile', 'exe',
            '--packages=' + str(self.cli_root / '.dart_tool/package_config.json'),
            str(self.cli_root / 'packages/shorebird_cli/bin/shorebird.dart'),
            '-o', str(self.cli_bin),
        ], env=self._base_env())

        self.server_bin = self.work / f'shorebird-server{exe}'
        self.run_cmd('compile-server', [
            'go', 'build', '-modcacherw', '-o', str(self.server_bin), './cmd/server',
        ], cwd=ROOT / 'shorebird-server', env=self._base_env())

        self.stage('isolated-hardened-toolchain', {
            'toolchain_id': self.toolchain_security['toolchain_id'],
            'catalog_sha256': sha256_bytes(canonical_json(self.catalog_doc)),
            'engine_revision': engine_rev,
        })

    def _base_env(self) -> dict[str, str]:
        env = dict(os.environ)
        for key in tuple(env):
            if key.startswith(('SHOREBIRD_', 'PATCH_DELIVERY_', 'PATCH_SIGNING_')):
                del env[key]
        env.update({
            'GOCACHE': str(self.work / 'go-cache'),
            'GOPATH': str(self.work / 'go-path'),
            'GOMODCACHE': str(self.work / 'go-path/pkg/mod'),
            'PUB_CACHE': str(self.pub_cache),
            'FLUTTER_ROOT': str(self.flutter_root),
            'FLUTTER_STORAGE_BASE_URL': PUBLIC_FLUTTER_STORAGE,
            'CI': 'true',
            'BOT': 'true',
            'FLUTTER_SUPPRESS_ANALYTICS': 'true',
            'DART_SUPPRESS_ANALYTICS': 'true',
            'PATH': str(self.flutter_root / 'bin') + os.pathsep + os.environ.get('PATH', ''),
        })
        if self.platform == 'windows':
            cfg_dir = self.work / 'config'
            cfg_dir.mkdir(parents=True, exist_ok=True)
            for key in tuple(env):
                if key.lower() == 'psmodulepath':
                    del env[key]
            sysroot = os.environ.get('SystemRoot', r'C:\Windows')
            env['PSModulePath'] = str(Path(sysroot) / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'Modules')
            env['APPDATA'] = str(cfg_dir)
        else:
            env['HOME'] = str(self.work / 'cli-home')
            (self.work / 'cli-home').mkdir(mode=0o700, exist_ok=True)
            env.update(getattr(self, 'xdg_env', {}))
        return env

    def _service_config(self, app_id: str | None = None) -> dict:
        return {
            'audience': self.origin,
            'apps': {} if app_id is None else {
                app_id: {
                    'root': b64(self.release_pin_bytes),
                    'minimum_build_delegations': self.toolchain_security.get('min_delegations_version', 1),
                    'releases': {
                        VERSION: {
                            'online_key_id': self.online_key[0]['key_id'],
                            'signer': self.online_key[1],
                            'native_master': self.native_master,
                        },
                    },
                },
            },
        }

    def _start_server(self) -> None:
        self.stop_proc(self.server)
        self.server = self.spawn([str(self.server_bin)], env=self.server_env, log_name='go-server')
        probe = HttpsApi(self.go_port, self.client_tls)

        def ready():
            require(self.server.poll() is None, 'Go HTTPS server exited unexpectedly')
            try:
                return probe.send('GET', '/health', authenticated=False)
            except Exception:
                return False

        health = wait_for(ready, 30, 'Go HTTPS server readiness')
        require(health.get('status') in ('ok', 'ready'), 'Unexpected Go server health status')

    def _start_proxy(self, port: int = 0) -> None:
        self.proxy = LoopbackTlsRecorder(
            self.go_port,
            self.client_tls,
            tls_server_context(self.tls['ip-leaf.pem'], self.tls['ip-leaf-key.pem']),
            port=port,
        )
        self.proxy.bind_installation = self._handle_bind
        self.proxy_thread = threading.Thread(target=self.proxy.serve_forever, daemon=True)
        self.proxy_thread.start()

    def _stop_online_services(self) -> None:
        self.stop_proc(self.server)
        self.server = None
        if self.proxy is not None:
            self.proxy.shutdown()
            self.proxy.server_close()
            self.proxy = None
        if self.proxy_thread is not None:
            self.proxy_thread.join(timeout=10)
            if self._repair:
                require(not self.proxy_thread.is_alive(), 'Desktop fixture proxy did not stop')
            self.proxy_thread = None

    @property
    def _windows_arm64_repair(self) -> bool:
        return self.args.windows_p6_repair and self.platform == 'windows' and self.arch == 'arm64'

    def _copy_launch_bundle(self, source: Path, destination: Path) -> None:
        if self._windows_arm64_repair:
            from windows_fixture_dirs import copy_bundle

            require(destination in (self.work / 'released', self.work / 'tampered-copy'),
                    'Unexpected Windows launch directory')
            copy_bundle(source, destination)
        else:
            shutil.copytree(source, destination)

    def _claim_windows_cache(self) -> None:
        base = _windows_local_app_data()
        candidate = base / 'shorebird_updater' / str(uuid.UUID(self.app_id))
        require(candidate.resolve() == candidate, 'Unexpected redirected Windows updater cache')
        # FML JoinPaths uses backslashes. InstallationKeyNamespacePath appends
        # the literal forward-slash suffix before Windows hashes its UTF-8 bytes.
        namespace = f'{candidate}/installation-v3/{self.app_id}'
        installation = base / 'shorebird-installation-v3' / sha256_bytes(namespace.encode())
        self._require_unused_installation(installation)
        try:
            if self._windows_arm64_repair:
                from windows_fixture_dirs import create_writable

                candidate.parent.mkdir(exist_ok=True)
                create_writable(candidate)
            else:
                candidate.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            raise FixtureError('Refusing existing Windows updater cache') from None
        self.cache_identity = candidate.stat()
        self.app_cache = candidate
        self.installation_dir = installation

    @staticmethod
    def _require_unused_installation(path: Path) -> None:
        require(path.resolve() == path, 'Unexpected redirected Windows installation directory')
        try:
            path.lstat()
        except FileNotFoundError:
            return
        raise FixtureError('Refusing existing Windows installation directory')

    def _check_windows_cache(self) -> None:
        require(self.app_cache is not None and self.app_cache.resolve() == self.app_cache and
                os.path.samestat(self.cache_identity, self.app_cache.stat()),
                'Windows updater cache ownership changed')

    def _cleanup_windows_installation(self) -> None:
        directory = self.installation_dir
        if directory is None or not self.launch_nonces:
            return
        self._check_windows_cache()
        require(directory.resolve() == directory, 'Redirected Windows installation directory')
        try:
            files = list(directory.iterdir())
        except FileNotFoundError:
            require(self.binding_context is None, 'Missing enrolled Windows installation directory')
            return
        for path in files:
            require(re.fullmatch(r'lock|identity\.dpapi|grant-[0-9a-f]{64}\.dpapi|tmp-[0-9a-f]{64}', path.name)
                    and path.resolve() == path and path.is_file() and path.stat().st_nlink == 1,
                    'Unexpected file in Windows installation directory')
        marker = directory / 'identity.dpapi'
        require(marker in files or self.binding_context is None, 'Missing enrolled Windows identity')
        if marker in files:
            require(0 < marker.stat().st_size <= 16384, 'Invalid Windows installation identity size')
            # Only the public identity record is opened. Validate its scope and
            # public point before deleting the exact non-exportable CNG key.
            ps = r'''
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$context = [Text.Encoding]::UTF8.GetBytes('open-shorebird.installation-marker.v3:' + $env:SB_SCOPE)
$record = [Security.Cryptography.ProtectedData]::Unprotect(
  [IO.File]::ReadAllBytes($env:SB_IDENTITY), $context, [Security.Cryptography.DataProtectionScope]::CurrentUser)
$n = $context.Length
if ($record.Length -ne ($n + 98) -or $record[$n] -notin 1,2 -or $record[$n+33] -ne 4 -or
    [Convert]::ToBase64String($record, 0, $n) -cne [Convert]::ToBase64String($context)) { exit 1 }
$point = [Convert]::ToBase64String($record, $n+33, 65)
if ($env:SB_POINT -and $env:SB_POINT -cne $point) { exit 1 }
$providerName = if ($record[$n] -eq 1) { 'Microsoft Platform Crypto Provider' } else { 'Microsoft Software Key Storage Provider' }
$provider = [Security.Cryptography.CngProvider]::new($providerName)
$alias = 'open-shorebird.installation.v3.' + [BitConverter]::ToString($record, $n+1, 32).Replace('-', '').ToLowerInvariant()
$key = [Security.Cryptography.CngKey]::Open($alias, $provider, [Security.Cryptography.CngKeyOpenOptions]::Silent)
try {
  $public = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
  if ($key.IsMachineKey -or $key.ExportPolicy -ne 0 -or $public.Length -ne 72 -or
      [Convert]::ToBase64String($public, 8, 64) -cne [Convert]::ToBase64String($record, $n+34, 64)) { exit 1 }
  $key.Delete()
} finally { $key.Dispose() }
if ([Security.Cryptography.CngKey]::Exists($alias, $provider)) { exit 1 }
'''
            subprocess.run(
                ['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', ps],
                env=_win_ps_env({'SB_SCOPE': directory.name, 'SB_IDENTITY': str(marker),
                                 'SB_POINT': (self.binding_context or {}).get('public_key', '')}),
                capture_output=True, timeout=30, check=True,
            )
        for path in files:
            path.unlink()
        directory.rmdir()

    def _policy_doc(self, revoked: tuple[str, ...] = ()) -> dict:
        return {
            'expires_at': str(int(time.time()) + 12 * 3600),
            'roles': {
                'patch-artifact': [self.patch_key[0]],
                'online-selection': [self.online_key[0]],
            },
            'revoked_key_ids': sorted(revoked),
        }

    def bootstrap_service(self, artifact_origin: str) -> None:
        self.artifact_origin = artifact_origin
        self.patch_key = make_ephemeral_ed25519(self.work, 'patch-artifact')
        self.online_key = make_ephemeral_ed25519(self.work, 'online-selection')
        self.go_port = free_port()
        self._start_proxy()
        self.port = self.proxy.server_port
        self.origin = f'https://127.0.0.1:{self.port}'
        self.v3_cfg_path = self.work / 'selection-v3-server.json'
        self.server_env = {
            **os.environ,
            'DB_DRIVER': 'sqlite',
            'DB_PATH': str(self.work / 'p4.sqlite'),
            'STORAGE_DRIVER': 'local',
            'STORAGE_LOCAL_DIR': str(self.work / 'objects'),
            'SERVER_HOST': '127.0.0.1',
            'SERVER_PORT': str(self.go_port),
            'SERVER_BASE_URL': self.origin,
            'SERVER_SELF_UPDATE': 'off',
            'SERVER_TLS_CERT_FILE': str(self.tls['ip-leaf.pem']),
            'SERVER_TLS_KEY_FILE': str(self.tls['ip-leaf-key.pem']),
            'SHOREBIRD_SELECTION_V3_CONFIG': str(self.v3_cfg_path),
            'JWT_SECRET': self.jwt_secret,
            'DEFAULT_ADMIN_EMAIL': self.admin_email,
            'DEFAULT_ADMIN_PASSWORD': self.admin_password,
            'SMTP_HOST': '',
        }
        write_json(self.v3_cfg_path, self._service_config())
        self._start_server()

        self.api = HttpsApi(self.port, self.client_tls)
        session = self.api.send('POST', '/auth/token', {
            'email': self.admin_email, 'password': self.admin_password,
        }, authenticated=False)
        self.api.token = session['token']
        if session.get('must_change_password'):
            new_pw = secrets.token_urlsafe(24) + '!9Bb'
            self.api.send('PATCH', '/api/v1/users/me/password', {
                'current_password': self.admin_password, 'new_password': new_pw,
            }, expected=(204,))
            self.admin_password = new_pw
        org = self.api.send('POST', '/api/v1/organizations', {'name': f'Desktop P4 {self.host}'}, expected=(200, 201))
        app = self.api.send('POST', '/api/v1/apps', {
            'organization_id': org['id'], 'display_name': f'Desktop P4 {self.host}',
        }, expected=(201,))
        self.app_id = str(uuid.UUID(app['id']))
        if self.args.windows_p6_repair:
            self._claim_windows_cache()
        self.app_route = '/api/v1/apps/' + self.app_id
        write_json(self.v3_cfg_path, self._service_config(self.app_id))
        self._start_server()

        # Verify wrong CA is rejected by HTTPS client.
        bad_ctx = tls_client_context(self.tls['provider-ca.pem'])
        try:
            HttpsApi(self.port, bad_ctx).send('GET', '/health', authenticated=False)
            raise FixtureError('Expected wrong TLS CA to be rejected')
        except (ssl.SSLError, OSError):
            pass

        manifest_key = self.store.key('build-manifest')
        self.role_policy_path = self.work / 'update-role-policy.json'
        write_json(self.role_policy_path, self._policy_doc())
        self.cli_env = {
            **self._base_env(),
            'SHOREBIRD_ORIGIN_MODE': 'split',
            'SHOREBIRD_HOSTED_URL': self.origin,
            'AUTH_SERVICE_URL': self.origin + '/auth',
            'SHOREBIRD_ARTIFACT_BASE_URL': self.artifact_origin,
            'SHOREBIRD_PUBLICATION_CA_FILE': str(self.tls['update-ca.pem']),
            'SHOREBIRD_RELEASE_TRUST': str(self.release_trust_path),
            'SHOREBIRD_TOKEN': 'sb_api_' + self.api.token,
            'SHOREBIRD_BUILD_MANIFEST_SIGNER': json.dumps(signer_command('build-manifest', self.store.dir / manifest_key['file'])),
            'SHOREBIRD_BUILD_MANIFEST_SIGNER_KEY_ID': manifest_key['key_id'],
            'SHOREBIRD_PATCH_ARTIFACT_SIGNER': json.dumps(self.patch_key[1]),
            'SHOREBIRD_PATCH_ARTIFACT_SIGNER_KEY_ID': self.patch_key[0]['key_id'],
            'SHOREBIRD_UPDATE_ROLE_POLICY': str(self.role_policy_path),
        }
        if self.platform == 'windows':
            assert self.win_cert_sha256 is not None
            self.cli_env['SHOREBIRD_WINDOWS_SIGNING_CERT_SHA256'] = self.win_cert_sha256
        self.verifier_env = {
            k: v for k, v in self.cli_env.items()
            if k not in ('SHOREBIRD_TOKEN', 'SHOREBIRD_BUILD_MANIFEST_SIGNER', 'SHOREBIRD_PATCH_ARTIFACT_SIGNER')
        }
        self.stage('https-service-and-trust', {'app_id': self.app_id, 'wrong_ca_rejected': True})

    def _write_app_yaml(self, license_type: str | None = None) -> None:
        ca_der_b64 = b64(self.tls['update-ca.der'].read_bytes())
        lines = [
            f'app_id: {self.app_id}',
            f'base_url: {self.origin}',
            f'update_service_ca_der: {ca_der_b64}',
            'selection_protocol: 3',
            'auto_update: false',
            'aot_patch_runtime_mode: native-aot',
            f'aot_patch_app_build_id: {VERSION}',
            'patch_verification: strict',
            'patch_response_verification: required',
            'native_patch_max_bytes: 268435456',
        ]
        if license_type is not None:
            lines.append(f'aot_patch_license_type: {license_type}')
        (self.project / 'shorebird.yaml').write_bytes(('\n'.join(lines) + '\n').encode('utf-8'))

    def prepare_app(self) -> None:
        self.project = self.work / 'app'
        self.data_dir = self.work / 'app-data'
        if self._windows_arm64_repair:
            from windows_fixture_dirs import create_writable

            create_writable(self.data_dir)
        else:
            self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copytree(FIXTURE, self.project, ignore=shutil.ignore_patterns(
            '.git', '.dart_tool', 'build', 'Pods', '.symlinks', '.gradle', 'windows', 'linux', 'macos', 'ios', 'android',
        ))
        pubspec = self.project / 'pubspec.yaml'
        text = re.sub(r'^version:.*\n?', '', pubspec.read_text(encoding='utf-8'), flags=re.M)
        pubspec.write_text(text + f'\nversion: {VERSION}\n', encoding='utf-8', newline='\n')
        (self.project / 'lib/main.dart').write_text(
            desktop_p4_main_dart(self.tls['update-ca.pem'].read_bytes(), self.origin + BIND, self.account_session,
                                 windows_p6_repair=self.args.windows_p6_repair,
                                 linux_p6_repair=self.args.linux_p6_repair),
            encoding='utf-8', newline='\n',
        )
        flutter_bin = self.flutter_root / ('bin/flutter.bat' if self.platform == 'windows' else 'bin/flutter')
        self.run_cmd(f'flutter-create-{self.platform}', [
            str(flutter_bin), '--no-version-check', 'create',
            f'--platforms={self.platform}', f'--project-name={PROJECT_NAME}', '.',
        ], cwd=self.project, env=self.cli_env)
        self._write_app_yaml()
        self.native_sources = tree_hashes(self.project / self.platform)

    def _authority_sign(self, request_dir: Path, output: Path, *, draft: bool = False) -> dict:
        prereq = json.loads((request_dir / 'preconditions.json').read_text(encoding='utf-8'))
        cmd = [
            str(PYTHON), str(ROOT / 'scripts/selection_v3_issue.py'), 'issue',
            '--pin', str(self.release_pin_path),
            '--trust', str(request_dir / 'trust.json'),
            '--request', str(request_dir / 'request.json'),
            '--registry-dir', str(self.work / 'issuer-registry'),
            '--evidence', str(request_dir / 'evidence.json'),
            '--minimum-build-delegations', str(self.toolchain_security.get('min_delegations_version', 1)),
            '--expected-generation', str(prereq['expected_generation']),
            '--output', str(output),
        ]
        if prereq.get('expected_delegation_sha256') is not None:
            cmd += ['--expected-delegation-sha256', str(prereq['expected_delegation_sha256'])]
        if draft:
            verifier = [str(self.cli_bin), 'release-package-verify', '--request-dir', str(request_dir)]
            cmd += ['--draft-platform', self.platform, '--package-verifier', json.dumps(verifier)]
        for key in self.store.keys('root'):
            ext = signer_command('root', self.store.dir / key['file'])
            cmd += ['--signer', f"{key['key_id']}={json.dumps(ext)}"]
        self.run_cmd('root-authority-sign', cmd, cwd=self.project, env=self.verifier_env)
        return json.loads(output.read_text(encoding='utf-8'))

    def _read_authority(self, previous=None):
        resp = self.api.send('GET', self.release_route + '/update-authority')
        self.authority = wire.verify_authority(
            resp['delegation'], resp['trust'], self.release_pin_bytes, int(time.time()),
            previous=previous, production=True, live=True,
            minimum=self.toolchain_security.get('min_delegations_version', 1),
        )
        require(len(self.authority.targets) == 1, 'Expected one measured desktop target')
        self.target_id, self.target = next(iter(self.authority.targets.items()))
        require(self.target['platform'] == self.platform and self.target['arch'] == self.wire_arch
                and self.target['runtime_profile'] == 'native-aot',
                'Authority target differs from desktop platform/arch')
        return resp

    def _verify_final_host(self, manifest_sha: str, *, capture: bool = False) -> str:
        flutter_bin = self.flutter_root / ('bin/flutter.bat' if self.platform == 'windows' else 'bin/flutter')
        verify_env = {
            **(self.verifier_env if capture else self.cli_env),
            'SHOREBIRD_SECURITY_PROFILE': self.toolchain_security['security_profile'],
            'SHOREBIRD_TOOLCHAIN_ID': self.toolchain_security['toolchain_id'],
            'SHOREBIRD_RELEASE_ROOT': self.toolchain_security['release_root'],
            'SHOREBIRD_RELEASE_MIN_DELEGATIONS_VERSION': str(
                self.toolchain_security.get('min_delegations_version', 1)
            ),
            'SHOREBIRD_SECURITY_DEVELOPMENT_EXCEPTIONS': 'false',
            'SHOREBIRD_SELECTION_PROTOCOL': '3',
        }
        return self.run_cmd('verify-final-host', [
            str(flutter_bin), '--no-version-check', 'shorebird-verify-artifact',
            f'--artifact={self.distribution}',
            f'--platform={self.platform}',
            '--stage=final-host',
            f'--target-arch={self.wire_arch}',
            f'--record-manifest={manifest_sha}',
        ], cwd=self.project, env=verify_env, capture=capture)

    def release_and_finalize(self) -> None:
        self.run_cmd('stock-release', [
            str(self.cli_bin), '--json', 'release', self.platform, '--stage-only', '--dart-define=P4_CONTENT=base',
        ], cwd=self.project, env=self.cli_env)
        releases = self.api.send('GET', self.app_route + '/releases')['releases']
        require(len(releases) == 1 and releases[0].get('selection_protocol') == 3,
                'Expected one staged Protocol 3 desktop release')
        self.release_id = releases[0]['id']
        self.release_route = f'{self.app_route}/releases/{self.release_id}'

        built = bundle_dir(self.work, self.platform, self.arch)
        if self.platform == 'linux':
            self.distribution = self._install_linux_protected_bundle(built)
            self.runner = self.distribution / PROJECT_NAME
            engine_bin = self.distribution / 'lib/libflutter_linux_gtk.so'
            aot_bin = self.distribution / 'lib/libapp.so'
        else:
            self.distribution = self.work / 'released'
            self._copy_launch_bundle(built, self.distribution)
            self.runner = self.distribution / f'{PROJECT_NAME}.exe'
            if self._windows_arm64_repair:
                from windows_arm64_runtime import stage_arm64_runtime

                self.manifest['operation'] = 'stage-windows-arm64-runtime'
                try:
                    self.manifest['windows_arm64_runtime'] = stage_arm64_runtime(self.runner)
                except RuntimeError:
                    raise FixtureError('Windows ARM64 runtime staging failed') from None
            self._sign_windows_bundle(self.distribution)
            engine_bin = self.distribution / 'flutter_windows.dll'
            aot_bin = self.distribution / 'data/app.so'
        for b in (self.runner, engine_bin, aot_bin):
            verify_binary(b, self.arch)
        self.bundle_hashes = tree_hashes(self.distribution)

        # Pre-verify the final-host bundle directly with `flutter shorebird-verify-artifact`
        # so any platform deployment-trust diagnostic is captured verbatim before
        # `shorebird release-finalize` invokes the same check.
        manifest_sha = extract_manifest_sha256(
            (self.distribution / 'data/flutter_assets/shorebird.yaml').read_bytes()
        )
        self._verify_final_host(manifest_sha)

        req_dir = self.work / 'release-approval'
        req_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        finalize_base = [
            str(self.cli_bin), '--json', 'release-finalize',
            '--platform', self.platform, '--release-version', VERSION, '--arch', self.wire_arch,
            '--final-host', f'{self.platform}={self.distribution}',
            '--authority-work-dir', str(req_dir),
        ]
        self.run_cmd('release-finalize-prepare', finalize_base, cwd=self.project, env=self.cli_env)
        envelope_path = self.work / 'approved-release.json'
        self._authority_sign(req_dir, envelope_path, draft=True)
        self.run_cmd('release-finalize-activate', [*finalize_base, '--authority-envelope', str(envelope_path)],
                     cwd=self.project, env=self.cli_env)
        self._read_authority()
        self.stage('stock-release-and-finalize', {
            'release_id': self.release_id,
            'generation': self.authority.generation,
            'target_id': self.target_id,
        })

    def publish_patch(self, variant: str) -> None:
        self._write_app_yaml('paid')
        work = self.work / f'publish-{variant}'
        work.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            self.run_cmd(f'stock-patch-{variant}', [
                str(self.cli_bin), '--json', 'patch', self.platform,
                '--release-version', VERSION, '--track', 'stable', '--variant', variant,
                '--publication-work-dir', str(work), '--allow-build-flag-diffs',
                f'--dart-define=P4_CONTENT={variant}',
            ], cwd=self.project, env=self.cli_env)
        finally:
            self._write_app_yaml()
        patches = self.api.send('GET', self.release_route + '/patches')['patches']
        old_ids = {p['patch_id'] for p in self.patches.values()}
        added = [p for p in patches if p['patch_id'] not in old_ids]
        require(len(added) == 1, f'Expected one published patch for {variant}')
        self.patches[variant] = {'patch_id': added[0]['patch_id'], 'patch_number': added[0]['patch_number']}
        self.stage(f'stock-patch-{variant}', self.patches[variant])

    def _cas(self, *, version: bool = False) -> dict:
        d = {
            'expected_generation': self.authority.generation,
            'expected_delegation_sha256': self.authority.signed.digest,
            'request_id': str(uuid.uuid4()),
        }
        if version:
            d['version'] = 3
        return d

    def _handle_bind(self, authorization: str, raw: bytes) -> tuple[int, dict]:
        try:
            if not hmac.compare_digest(authorization, 'Bearer ' + self.account_session):
                return 403, {}
            public = wire.decode(raw, 8192)
            required = {
                'app_id': self.app_id, 'release_version': VERSION, 'target_id': self.target_id,
                'client_id_hash': self.installation, 'generation': self.authority.generation,
                'delegation_sha256': self.authority.signed.digest,
            }
            require(set(public) == {*required, 'installation_key_id', 'public_key'}
                    and all(public[k] == v for k, v in required.items()),
                    'Enrollment context mismatch')
            if self.binding is not None:
                require(public == self.binding_context, 'Binding context changed')
                return 200, self.binding
            req = {
                **self._cas(), 'target_id': self.target_id, 'subject_ref': self.subject_ref,
                'entitlement_revision': 'desktop-p4-enroll', 'public_key': public['public_key'],
                'expected_binding_revision': '0',
            }
            wire.validate('binding-request', req)
            reply = self.api.send('PUT', f'{self.release_route}/installation-bindings/{self.installation}',
                                  req, expected=(200, 201))
            wire.validate('binding-response', reply)
            self.binding_context = public
            self.binding = reply
            return 200, reply
        except Exception as error:
            self.last_bind_error = (
                str(error)[:120] if isinstance(error, FixtureError) else type(error).__name__
            )
            return 403, {}

    def _assign(self, variant: str, *, until: int | None = None, denied: bool = False) -> None:
        assert self.current_grant is not None and self.installation is not None
        grant, grant_hash = self.current_grant
        body = {
            **self._cas(version=True),
            'target_id': self.target_id,
            'client_id_hash': self.installation,
            'channel': 'stable',
            'variant_id': variant,
            'entitlement_revision': 'desktop-p4-' + uuid.uuid4().hex,
            'not_before': str(int(time.time())),
            'offline_valid_until': str(until) if until is not None else None,
            'expected_epoch': grant['descriptor']['epoch'],
            'expected_grant_sha256': grant_hash,
        }
        wire.validate('assignment-request', body)
        receipt = self.api.send('POST', self.release_route + '/selections', body,
                                expected=(403,) if denied else (200, 201))
        if denied:
            require(receipt.get('code') == 'entitlement_denied', 'Expected entitlement_denied before enrollment')
        else:
            wire.validate('assignment-response', receipt)
            self.current_grant = (receipt['grant'], receipt['grant_sha256'])

    def _run_linux_app(self, exe: Path, env: dict, timeout: int, copy_refusal: bool) -> tuple[bytes, dict]:
        from p6_linux_launcher import linux_runner_env, start_linux_runner, verify_linux_proof

        expected = self.work / 'tampered-copy' / PROJECT_NAME if copy_refusal else self.runner
        require(exe == expected and exe.resolve(strict=True) == exe and exe.is_file(),
                'Unexpected Linux fixture executable')
        proc, nonce = start_linux_runner([str(exe)], cwd=str(exe.parent), env=linux_runner_env(env))
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate(timeout=10)
            if not copy_refusal:
                raise
        except BaseException:
            self.stop_proc(proc)
            raise
        combined = stdout + b'\n' + stderr
        require(nonce == env['SHOREBIRD_P4_NONCE'] and proc.returncode != 125 and
                (copy_refusal or proc.returncode == 0), 'Linux launcher or app failed')
        proof = verify_linux_proof(combined, nonce)
        require(proof['uids'] == [os.geteuid()] * 4, 'Linux app user differs from the fixture user')
        return combined, proof

    def _launch_app(self, label: str, action: str, *, expected_content: str | None = None,
                    expected_running: int | None = None, mutation: str | None = None,
                    offline: bool = False, app_exe: Path | None = None,
                    expect_tampered: bool = False) -> tuple[dict | None, dict, DeviceTraffic]:
        if offline:
            require(self.server is None and self.proxy is None, 'Offline launch requires stopped services')
        traffic = DeviceTraffic(mutation=mutation)
        if self.proxy is not None:
            self.proxy.current = traffic
        nonce = secrets.token_hex(16)
        if self.args.windows_p6_repair:
            env = _windows_app_env()
        else:
            env = dict(os.environ)
            for key in tuple(env):
                if key.startswith(('SHOREBIRD_', 'PATCH_DELIVERY_', 'PATCH_SIGNING_')):
                    del env[key]
            for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
                env.pop(key, None)
        env.update({
            'NO_PROXY': '127.0.0.1,localhost',
            'no_proxy': '127.0.0.1,localhost',
            'SHOREBIRD_P4_NONCE': nonce,
            'SHOREBIRD_P4_ACTION': action,
            'SHOREBIRD_P4_DATA_DIR': str(self.data_dir),
        })
        if self.platform == 'linux':
            app_home = (self.linux_xdg_root / 'home') if self.linux_xdg_root is not None else (self.work / 'app-home')
            app_home.mkdir(mode=0o700, exist_ok=True)
            os.chmod(app_home, 0o700)
            env['HOME'] = str(app_home)
            env.update(getattr(self, 'xdg_env', {}))
        exe = app_exe or self.runner
        # On a tampered bundle, hardened desktop engines log the integrity
        # refusal and refuse to start Dart AOT (`Failed to create AOT data` on
        # Linux GTK / early engine failure on Windows), so the empty GUI window
        # may stay open until terminated. Bound the wait and collect its
        # captured stdout/stderr on TimeoutExpired.
        timeout = min(15, self.args.runtime_timeout) if expect_tampered else self.args.runtime_timeout
        command = [str(exe)]
        if self.args.windows_p6_repair:
            self._check_windows_cache()
            if not self.launch_nonces:
                self._require_unused_installation(self.installation_dir)
        if self._repair:
            self.last_app_tail = []
            require(nonce not in self.launch_nonces, 'Desktop fixture reused a launch nonce')
            self.launch_nonces.add(nonce)
            # A synchronous marker survives a crash between entering main and P4_LIVE.
            entry = self.data_dir / f'dart-entry-{nonce}'
            require(not _dart_started(entry, nonce), 'Existing Dart entry marker')
            env['SHOREBIRD_P4_DART_ENTRY'] = str(entry)
        if self.args.windows_p6_repair:
            command = [str(self.args.standard_user_launcher), '--timeout-ms', str(timeout * 1000),
                       '--', str(exe.absolute())]
            timeout += 15  # The launcher bounds the child and tears down its job first.
        try:
            if self.args.linux_p6_repair:
                raw_combined, proof = self._run_linux_app(exe, env, timeout, expect_tampered)
            else:
                proc = subprocess.run(
                    command, cwd=str(exe.parent), env=env,
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                )
                raw_combined = (proc.stdout or b'') + b'\n' + (proc.stderr or b'')
        except subprocess.TimeoutExpired as exc:
            if self.args.linux_p6_repair:
                raise
            if self.args.windows_p6_repair:
                self.last_app_tail = ['STANDARD_USER_TIMEOUT']
                raise
            if not expect_tampered:
                raise
            out_bytes = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or '').encode('utf-8', 'replace')
            err_bytes = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or '').encode('utf-8', 'replace')
            raw_combined = out_bytes + b'\n' + err_bytes
        if self.args.windows_p6_repair:
            verified = proc.stderr.splitlines()[:1] == [STANDARD_USER_PROOF]
            if verified:
                self.last_app_tail = [STANDARD_USER_PROOF.decode('ascii')]
            if proc.returncode in (124, 125):
                raise WindowsLauncherError(proc.returncode, proc.stderr)
        elif not self.args.linux_p6_repair:
            self.last_app_tail = sanitized_tail_bytes(raw_combined)
        combined = raw_combined.decode('utf-8', 'replace')
        if self._repair:
            # The shared parser extracts lowercase prefixes. Reject malformed
            # status tokens before retaining only the gate signals.
            require(not re.search(r'integrity check failed: (?![a-z_]+(?:\s|$))|'
                                  r'Shorebird (?:integrity check failed|installed policy refused) \((?![a-z_]+\))',
                                  combined), f'{label}: invalid desktop refusal code')
        integrity = parse_integrity(combined)
        if self.args.linux_p6_repair:
            integrity['linux_process_proof'] = proof
            if expect_tampered:
                # A writable copy lacks the protected base available during in-place repair.
                require('P4_LIVE' not in combined and not _dart_started(entry, nonce),
                        f'{label}: unprotected Linux copy unexpectedly entered Dart')
            else:
                require(combined.count('P4_LIVE') == 1 and _dart_started(entry, nonce),
                        f'{label}: expected a Linux Dart entry and one app observation')
                integrity['dart_started'] = True
                integrity['nonce'] = nonce
                integrity['lines'] = [match.group(0) for match in MOBILE_GATE_SIGNAL.finditer(combined)]
        if self.args.windows_p6_repair:
            require(verified and proc.returncode == (1 if expect_tampered else 0),
                    f'{label}: unverified Windows launch or unexpected exit ({proc.returncode})')
            require(combined.count('P4_LIVE') == (0 if expect_tampered else 1),
                    f'{label}: unexpected desktop app observation count')
            integrity['dart_started'] = _dart_started(entry, nonce)
            require(integrity['dart_started'] is (not expect_tampered), f'{label}: unexpected Dart entry state')
            integrity['nonce'] = nonce
            integrity['lines'] = [match.group(0) for match in MOBILE_GATE_SIGNAL.finditer(combined)]
        if expect_tampered:
            return None, integrity, traffic
        obs = extract_p4_observation(combined, nonce)
        require(obs is not None, f'Desktop app launch {label} did not emit P4_LIVE observation')
        validate_app_observation(obs, nonce, expected_content=expected_content)
        if expected_running is not None:
            require(obs['running'] == expected_running,
                    f'{label}: expected running patch {expected_running}, got {obs["running"]}')
        if self.data_marker is None:
            self.data_marker = obs['data_marker']
        else:
            require(obs['data_marker'] == self.data_marker, f'{label}: persisted app data marker changed')
        return obs, integrity, traffic

    def _rotate_online_signer(self) -> None:
        old_key_id = self.online_key[0]['key_id']
        self.online_key = make_ephemeral_ed25519(self.work, 'online-selection')
        write_json(self.role_policy_path, self._policy_doc(revoked=(old_key_id,)))
        req_dir = self.work / f'rotate-{uuid.uuid4().hex}'
        req_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Prepare a rotation request reusing the already verified target vector.
        prior_resp = self.api.send('GET', self.release_route + '/update-authority')
        policy = json.loads(self.role_policy_path.read_text(encoding='utf-8'))
        write_json(req_dir / 'trust.json', self.store.bundle())
        write_json(req_dir / 'prior.json', prior_resp)
        write_json(req_dir / 'preconditions.json', {
            'expected_generation': self.authority.generation,
            'expected_delegation_sha256': self.authority.signed.digest,
        })
        write_json(req_dir / 'evidence.json', {})
        write_json(req_dir / 'request.json', {
            'release': self.authority.signed.payload['release'],
            'issued_at': str(int(time.time())),
            'expires_at': policy['expires_at'],
            'targets': [self.target],
            'roles': policy['roles'],
            'revoked_key_ids': sorted({*self.authority.revoked, *policy['revoked_key_ids']}),
        })
        env_path = self.work / f'rotated-authority-{uuid.uuid4().hex}.json'
        envelope = self._authority_sign(req_dir, env_path, draft=False)
        self.api.send('PUT', self.release_route + '/update-authority', {
            'expected_generation': self.authority.generation,
            'expected_delegation_sha256': self.authority.signed.digest,
            'trust': self.store.bundle(),
            'delegation': envelope,
            'packages': [],
        }, expected=(200, 201))
        write_json(self.v3_cfg_path, self._service_config(self.app_id))
        self._start_server()
        self._read_authority(previous=self.authority)

    def _sync_grant_from_traffic(self, traffic: DeviceTraffic) -> dict:
        require(traffic.query is not None and traffic.selection is not None, 'Expected live signed check response')
        sel_payload = wire.verify_selection(
            traffic.selection['selection'], traffic.selection['statement'],
            self.authority, traffic.query['request'], int(time.time()),
        )[0].payload
        self.current_grant = (sel_payload['grant'], sel_payload['grant_sha256'])
        return sel_payload

    def execute(self) -> None:
        self.prepare()
        with staged_artifact_origin(self.mirror_root) as (artifact_origin, _):
            self.bootstrap_service(artifact_origin)
            self.prepare_app()
            self.release_and_finalize()

            # 1. Clean installed BASE boot + initial signed check
            obs, integrity, traffic = self._launch_app('clean-base', 'update', expected_content='base', expected_running=0)
            require(integrity['outcome'] == 'passed', 'Initial BASE admission did not log Integrity check passed')
            require(traffic.query is not None and traffic.selection is not None, 'Initial BASE check missing')
            self.installation = traffic.query['request']['client_id_hash']
            self._sync_grant_from_traffic(traffic)
            self.stage('clean-installed-base', {'integrity_us': integrity['micros']})

            # 2. Publish real pro & enterprise patches (verifying native runner/engine unchanged)
            self.publish_patch('pro')
            self.publish_patch('enterprise')
            pro_num = self.patches['pro']['patch_number']
            ent_num = self.patches['enterprise']['patch_number']

            # 3. Paid assignment BEFORE enrollment must fail with 403 entitlement_denied
            self._assign('pro', denied=True)
            self.stage('paid-assignment-before-enrollment', True)

            # 4. Real P-256 installation enrollment + proof replay rejection
            obs_en, _, traffic_en = self._launch_app('enroll', 'enroll', expected_content='base',
                                                     expected_running=0, mutation='capture-enrollment')
            detail = f"step={obs_en.get('enroll_step')} bound={self.binding is not None}"
            if self.last_bind_error:
                detail += f" bind_error={self.last_bind_error}"
            require(obs_en['result'] is True and self.binding is not None,
                    f'P-256 installation enrollment failed ({detail})')
            if traffic_en.redemption is not None:
                replay = self.api.send('POST', REDEEM, traffic_en.redemption, expected=(403,), authenticated=False)
                require(replay.get('code') == 'challenge_invalid', 'Enrollment proof replay was not rejected')
            self.stage('account-binding-and-enrollment', {
                'installation_key_id': self.binding['installation_key_id'],
            })

            # 5. Wrong-signer & downgrade refusals with zero provisioning attempts
            for fault in ('wrong-signer', 'downgrade'):
                obs_f, _, tr_f = self._launch_app(f'refusal-{fault}', 'refused-update', expected_content='base',
                                                  expected_running=0, mutation=fault)
                require(obs_f['result'] == -1 and obs_f['next'] == 0, f'Fault {fault} was not refused')
                require({'challenge', 'redeem', 'delivery'}.isdisjoint(tr_f.attempts),
                        f'Fault {fault} reached provisioning endpoints')
            self.stage('invalid-selection-refusal', True)

            # 6. Paid pro activation + offline cold boot with real services stopped
            self._assign('pro')
            obs_p, _, tr_p = self._launch_app('online-pro', 'update', expected_content='base', expected_running=0)
            require(obs_p['next'] == pro_num and ('redeem', 200) in tr_p.operations and ('delivery', 200) in tr_p.operations,
                    'Paid pro patch was not provisioned')
            self._launch_app('cold-pro-online', 'probe', expected_content='pro', expected_running=pro_num)
            self._stop_online_services()
            self._launch_app('cold-pro-offline', 'probe', expected_content='pro', expected_running=pro_num, offline=True)
            self.stage('paid-pro-activation-and-offline', {'patch_number': pro_num})

            # 7. Restart online services: switch pro -> enterprise -> pro (lower patch number!)
            self._start_proxy(port=self.port)
            self._start_server()
            self._assign('enterprise')
            obs_e, _, _ = self._launch_app('online-ent', 'update', expected_content='pro', expected_running=pro_num)
            require(obs_e['next'] == ent_num, 'Enterprise patch not staged')
            self._launch_app('cold-ent', 'probe', expected_content='enterprise', expected_running=ent_num)
            self._assign('pro')
            obs_back, _, _ = self._launch_app('online-lower-pro', 'update', expected_content='enterprise', expected_running=ent_num)
            require(obs_back['next'] == pro_num, 'Authorized lower patch pro was not staged')
            self._launch_app('cold-lower-pro', 'probe', expected_content='pro', expected_running=pro_num)
            self.stage('variant-switch-enterprise-and-lower-patch', {'pro': pro_num, 'enterprise': ent_num})

            # 8. Stock rollback & rollforward
            self.run_cmd('stock-rollback', [
                str(self.cli_bin), '--json', 'patches', 'rollback',
                '--app-id', self.app_id, '--release-version', VERSION, '--patch-number', str(pro_num),
            ], cwd=self.project, env=self.cli_env)
            obs_rb, _, tr_rb = self._launch_app('after-rollback', 'update', expected_content='pro', expected_running=pro_num)
            require(obs_rb['next'] == 0, 'Rollback did not select base')
            self._sync_grant_from_traffic(tr_rb)
            self._launch_app('cold-after-rollback', 'probe', expected_content='base', expected_running=0)
            self.run_cmd('stock-rollforward', [
                str(self.cli_bin), '--json', 'patches', 'rollforward',
                '--app-id', self.app_id, '--release-version', VERSION, '--patch-number', str(pro_num),
            ], cwd=self.project, env=self.cli_env)
            self._assign('pro')
            obs_rf, _, tr_rf = self._launch_app('after-rollforward', 'update', expected_content='base', expected_running=0)
            require(obs_rf['next'] == pro_num, 'Rollforward did not re-stage pro')
            self._sync_grant_from_traffic(tr_rf)
            self._launch_app('cold-after-rollforward', 'probe', expected_content='pro', expected_running=pro_num)
            self.stage('stock-rollback-and-rollforward', True)

            # 9. Bounded offline lease expiry
            deadline = int(time.time()) + 8
            self._assign('pro', until=deadline)
            _, _, tr_lease = self._launch_app('leased-pro-update', 'update', expected_content='pro', expected_running=pro_num)
            self._sync_grant_from_traffic(tr_lease)
            self._stop_online_services()
            wait_s = max(0.0, deadline - time.time() + 2.0)
            if wait_s:
                time.sleep(wait_s)
            obs_exp, _, _ = self._launch_app('offline-expired', 'probe', expected_content='base', expected_running=0, offline=True)
            require(obs_exp['selection']['next_reason'] == 'expired', 'Offline expired lease did not report expired')
            self._start_proxy(port=self.port)
            self._start_server()
            _, _, tr_post_exp = self._launch_app('post-expiry-check', 'update', expected_content='base', expected_running=0)
            self._sync_grant_from_traffic(tr_post_exp)
            self._assign('pro')
            _, _, tr_rec = self._launch_app('post-expiry-recover', 'update', expected_content='base', expected_running=0)
            self._sync_grant_from_traffic(tr_rec)
            self._launch_app('post-expiry-cold-pro', 'probe', expected_content='pro', expected_running=pro_num)
            self.stage('bounded-offline-lease-expiry', {'deadline': deadline})

            # 10. Online signer revocation & recovery (generation + 1)
            old_gen = self.authority.generation
            self._rotate_online_signer()
            obs_rot, rotation_gate, tr_rot = self._launch_app(
                'post-rotation-update', 'update', expected_content='pro', expected_running=pro_num)
            require(obs_rot['selection']['generation'] == self.authority.generation,
                    'App did not adopt rotated authority generation')
            if self._repair:
                self._sync_grant_from_traffic(tr_rot)
                require(tr_rot.query['request']['client_id_hash'] == self.installation,
                        'Post-rotation check belongs to another installation')
                repair = p6_linux_repair if self.args.linux_p6_repair else p6_windows_repair
                repair.check_paid(self, obs_rot)
            self.stage('online-signer-revocation-and-recovery', {
                'prior_generation': old_gen, 'new_generation': self.authority.generation,
            })

            # 11. Tampered shorebird.yaml refusal & intact bundle verification
            tamper_dir = self.work / 'tampered-copy'
            self._copy_launch_bundle(self.distribution, tamper_dir)
            cfg_path = tamper_dir / 'data/flutter_assets/shorebird.yaml'
            cfg_path.write_bytes(tamper_config(cfg_path.read_bytes()))
            tamper_exe = tamper_dir / (f'{PROJECT_NAME}.exe' if self.platform == 'windows' else PROJECT_NAME)
            _, tamper_integrity, _ = self._launch_app('tampered-config', 'probe', app_exe=tamper_exe, expect_tampered=True)
            require(tamper_integrity['outcome'] == 'refused' and tamper_integrity['code'] == 'config_digest_mismatch',
                    f'Tampered config was not refused with config_digest_mismatch: {tamper_integrity}')
            self._launch_app('post-tamper-intact', 'probe', expected_content='pro', expected_running=pro_num)
            self.stage('tampered-config-refusal-and-repair', {'tamper_code': tamper_integrity['code']})

            # 12. Released bundle unchanged
            require(tree_hashes(self.distribution) == self.bundle_hashes, 'Released desktop bundle was mutated')
            self.stage('released-bundle-unchanged', True)
        if self._repair:
            require(tuple(row['name'] for row in self.manifest['stages']) == REQUIRED_STAGES,
                    'Incomplete desktop P4 stages before repair')
            self._stop_online_services()
            if self.args.linux_p6_repair:
                self.p6_receipt = p6_linux_repair.exercise(self, obs_rot, rotation_gate, old_gen)
            else:
                self.p6_receipt = p6_windows_repair.exercise(self, obs_rot, old_gen, tree_hashes)
        self.manifest['runtime_acceptance'] = True
        self.manifest['result'] = 'passed'

    def _cleanup_windows_repair(self) -> None:
        # Attempt all owned resources even if an earlier removal fails.
        with ExitStack() as cleanup:
            if self.work_owned:
                cleanup.callback(_remove_owned_tree, self.work)
            cleanup.callback(self._cleanup_windows_authenticode_cert)
            if self.app_cache is not None:
                def remove_cache():
                    self._check_windows_cache()
                    _remove_owned_tree(self.app_cache)
                cleanup.callback(remove_cache)
                cleanup.callback(self._cleanup_windows_installation)
            for handle in self.logs:
                cleanup.callback(handle.close)
            for proc in self.processes:
                cleanup.callback(self.stop_proc, proc)
            cleanup.callback(self._stop_online_services)
        require(not self.processes and self.proxy is None and self.server is None and self.proxy_thread is None,
                'Owned Windows fixture processes still running')

    def cleanup(self) -> None:
        if self.args.windows_p6_repair:
            self._cleanup_windows_repair()
            return
        if self.args.linux_p6_repair:
            def remove(path):
                require(path.resolve(strict=True) == path and path.is_dir(), 'Unexpected Linux cleanup path')
                shutil.rmtree(path)
                require(not os.path.lexists(path), 'Linux fixture directory still exists after cleanup')

            with ExitStack() as cleanup:
                if self.work_owned:
                    cleanup.callback(remove, self.work)
                if self.linux_xdg_root is not None:
                    cleanup.callback(remove, self.linux_xdg_root)
                cleanup.callback(self._cleanup_linux_protected)
                for handle in self.logs:
                    cleanup.callback(handle.close)
                for proc in self.processes:
                    cleanup.callback(self.stop_proc, proc)
                cleanup.callback(self._stop_online_services)
            require(not self.processes and self.proxy is None and self.server is None and self.proxy_thread is None,
                    'Owned Linux fixture processes still running')
            return
        self._stop_online_services()
        for proc in list(self.processes):
            self.stop_proc(proc)
        for handle in self.logs:
            try:
                handle.close()
            except Exception:
                pass
        self.logs.clear()
        if self.platform == 'linux':
            self._cleanup_linux_protected()
            if self.linux_xdg_root is not None and self.linux_xdg_root.exists():
                _rmtree_safe(self.linux_xdg_root)
                self.linux_xdg_root = None
        else:
            self._cleanup_windows_authenticode_cert()
            if getattr(self, 'app_id', None):
                local_app_data = os.environ.get('LOCALAPPDATA')
                if local_app_data:
                    updater_cache = Path(local_app_data) / 'shorebird_updater' / self.app_id
                    if updater_cache.exists():
                        _rmtree_safe(updater_cache)
        if self.work_owned and self.work.exists():
            _rmtree_safe(self.work)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('phase', choices=('plan', 'run'), nargs='?', default='plan')
    p.add_argument('--execute', action='store_true')
    p.add_argument('--platform', choices=('linux', 'windows'), required=True)
    p.add_argument('--arch', choices=('x64', 'arm64'), default='x64')
    p.add_argument('--work', type=Path)
    p.add_argument('--results', type=Path)
    p.add_argument('--engine-src', type=Path, default=ROOT / 'flutter/engine/src')
    p.add_argument('--host-engine')
    p.add_argument('--target-engine')
    p.add_argument('--tooling-dart', type=Path)
    p.add_argument('--patch-tool', type=Path)
    p.add_argument('--pub-cache', type=Path)
    p.add_argument('--trust-dir', type=Path, help='Disposable production-shaped 2-of-2 trust dir')
    p.add_argument('--toolchain-security', type=Path, help='Path to hardened toolchain_security.json')
    p.add_argument('--runtime-timeout', type=int, default=120)
    p.add_argument('--build-timeout', type=int, default=1800)
    p.add_argument('--windows-p6-repair', action='store_true',
                   help='Run offline in-place repair on the signed Windows P4 installation')
    p.add_argument('--linux-p6-repair', action='store_true',
                   help='Run offline repair of the protected P4 installation on a GitHub-hosted Linux VM')
    p.add_argument('--standard-user-launcher', type=Path, help='Native Windows launcher for all P4 and P6 app starts')
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.linux_p6_repair and (args.platform != 'linux' or args.windows_p6_repair or args.standard_user_launcher):
        raise SystemExit('--linux-p6-repair requires Linux and cannot be combined with Windows launcher options')
    if args.windows_p6_repair != (args.standard_user_launcher is not None) or (
            args.windows_p6_repair and args.platform != 'windows'):
        raise SystemExit('--windows-p6-repair and --standard-user-launcher must be used together on Windows')
    if args.windows_p6_repair:
        args.standard_user_launcher = args.standard_user_launcher.resolve()
    if args.phase == 'plan':
        print(json.dumps({
            'schema': SCHEMA,
            'read_only': True,
            'host': platform.system(),
            'platform': args.platform,
            'target_arch': args.arch,
            'runtime_arch': runtime_arch(args.arch),
            'protocol': 3,
            'deployment_trust': 'linux-protected-deployment' if args.platform == 'linux' else 'windows-authenticode-engine',
            'required_stages': list(REQUIRED_STAGES),
            **({'windows_p6_repair': True} if args.windows_p6_repair else {}),
            **({'linux_p6_repair': True} if args.linux_p6_repair else {}),
        }, indent=2))
        return 0
    if not args.execute:
        raise SystemExit('run requires --execute')
    for req in ('work', 'results', 'host_engine', 'tooling_dart', 'patch_tool', 'pub_cache', 'trust_dir', 'toolchain_security'):
        if getattr(args, req) is None:
            raise SystemExit(f'run requires --{req.replace("_", "-")}')
    if args.linux_p6_repair:
        try:
            p6_linux_repair.require_hosted(args.arch)
        except (ValueError, p6_linux_repair.RepairError) as error:
            raise SystemExit(str(error)) from None
        if (any(path.absolute() != path.resolve() for path in (args.work, args.results)) or
                args.work.resolve().is_relative_to(args.results.resolve()) or
                args.results.resolve().is_relative_to(args.work.resolve())):
            raise SystemExit('Linux repair requires distinct, non-overlapping work and results paths without links')
    for attr in ('work', 'results', 'engine_src', 'tooling_dart', 'patch_tool', 'pub_cache', 'trust_dir', 'toolchain_security'):
        setattr(args, attr, getattr(args, attr).resolve())
    if args.work.exists() or args.results.exists():
        raise SystemExit('Use separate new --work and --results directories')
    args.results.mkdir(mode=0o700, parents=True)

    driver = DesktopP4Lifecycle(args)
    try:
        driver.manifest['binary_architectures'] = driver.preflight()
        driver.execute()
    except Exception as error:
        tb = traceback.extract_tb(error.__traceback__)
        loc = f' at {Path(tb[-1].filename).name}:{tb[-1].lineno}' if tb else ''
        known = (FixtureError, p6_windows_repair.RepairError, p6_linux_repair.RepairError)
        reason = str(error) if isinstance(error, known) else f'{type(error).__name__}{loc}'
        if driver._repair and not isinstance(error, WindowsLauncherError):
            reason = ' '.join(sanitized_tail_bytes(reason.encode()))
        driver.manifest['failure'] = {
            'type': type(error).__name__,
            'after_stage': driver.manifest['stages'][-1]['name'] if driver.manifest['stages'] else 'preflight',
            'reason': reason[:240],
        }
        print(f'[desktop-p4] FAILED: {driver.manifest["failure"]}', flush=True)
        if 'command_failure' in driver.manifest:
            for line in driver.manifest['command_failure'].get('tail', []):
                print('[desktop-p4] tail: ' + line, flush=True)
        elif driver.last_app_tail:
            driver.manifest['app_tail'] = driver.last_app_tail
            for line in driver.last_app_tail:
                print('[desktop-p4] app_tail: ' + line, flush=True)
    finally:
        try:
            driver.cleanup()
            driver.manifest['cleanup'] = CLEANUP_OK
        except Exception as cleanup_err:
            driver.manifest['cleanup'] = f'failed: {type(cleanup_err).__name__}'
            driver.manifest['result'] = 'failed'
            if args.linux_p6_repair:
                driver.manifest['runtime_acceptance'] = False
        write_private(args.results / 'results.json', (json.dumps(driver.manifest, indent=2) + '\n').encode('utf-8'))
    if driver.manifest['result'] == 'passed' and driver._repair:
        require(driver.p6_receipt is not None and driver.p6_receipt.get('accepted') is True,
                'No accepted desktop repair receipt')
        write_json(args.results / 'p6-lifecycle.json', {**driver.p6_receipt, 'cleanup': 'complete'})
    return 0 if driver.manifest['result'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
