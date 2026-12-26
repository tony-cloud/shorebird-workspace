"""Independent operator pins for local native Darwin arm64 P4 producers."""

from __future__ import annotations

import base64
import hashlib
import os
import platform
import re
import stat
import subprocess
import sys
from pathlib import Path

from apple_boot_data import BootVolumes
from artifact_catalog import canonical_json, route_platform, strict_loads
from artifact_routes import (APPLE_INTERPRETER_ROUTE, BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, ENGINE_PREFIX,
                             IOS_RELEASE_ROUTE, MATERIAL_FONTS_ROUTE, MAVEN_EXTENSIONS, MAVEN_MODULES, maven_route, safe_https_base,
                             sdk_route)
from validate_hardening_contracts import toolchain_id

SCHEMA = 'open-shorebird.p4-local-producer-scope'
HOST = 'darwin-arm64'
TARGET = 'android-arm64'
SCOPE = 'darwin-arm64-android-arm64-native-runtime'
APPLE_SCOPE = 'darwin-arm64-macos-arm64-interpreter-full'
APPLE_ROUTE = APPLE_INTERPRETER_ROUTE
IOS_SCOPE = 'darwin-arm64-ios-arm64-aot-link'
IOS_ROUTE = IOS_RELEASE_ROUTE
APPLE_SCOPES = (APPLE_SCOPE, IOS_SCOPE)
SCOPES = (SCOPE, *APPLE_SCOPES)
SCOPE_PATH = '.shorebird-install/local-scope.json'
RECORD_FILE = 'p4-local-producer-record.json'
RECORD_PATH = f'.shorebird-install/{RECORD_FILE}'
PROVENANCE = 'locally-controlled-build'
MAX_SCOPE = 16 * 1024
MAX_RECORD = 256 * 1024
DIGEST = re.compile(r'[0-9a-f]{64}')

PLATFORM_DILLS = tuple(ENGINE_PREFIX + name for name in (
    'flutter_patched_sdk.zip', 'flutter_patched_sdk_product.zip'))
SNAPSHOTTERS = tuple(ENGINE_PREFIX + f'android-{arch}-release/darwin-x64.zip'
                     for arch in ('arm', 'arm64', 'x64'))
_COMMON = {
    sdk_route(HOST): (HOST, HOST),
    f'tools/patch-{HOST}.zip': (HOST, HOST),
    ENGINE_PREFIX + f'{HOST}/artifacts.zip': (HOST, HOST),
    ENGINE_PREFIX + f'{HOST}/font-subset.zip': (HOST, HOST),
    **dict.fromkeys((BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES, *PLATFORM_DILLS), ('any', 'any')),
}
CUSTOM = {
    **_COMMON,
    **{route: ('any', route_platform(route)) for route in SNAPSHOTTERS},
    **{route: ('any', route_platform(route)) for route in (
        maven_route(name, ext, custom=True) for name in MAVEN_MODULES for ext in MAVEN_EXTENSIONS)},
}
OFFICIAL = tuple(ENGINE_PREFIX + f'darwin-x64/{name}.zip' for name in ('framework', 'gen_snapshot'))
APPLE_CUSTOM = {**_COMMON, APPLE_ROUTE: (HOST, HOST)}
IOS_CUSTOM = {**_COMMON, IOS_ROUTE: ('any', 'ios-arm64')}
APPLE_OFFICIAL = tuple(ENGINE_PREFIX + f'{name}.zip' for name in ('sky_engine', 'flutter_gpu'))
MATERIAL_FONTS_VERSION = 'bin/internal/material_fonts.version'
MAX_OFFICIAL_ARCHIVE = 1024 * 1024 * 1024
_FIXED = {
    'schema': SCHEMA, 'contract_version': 1, 'scope': SCOPE, 'provenance': PROVENANCE,
    'host': HOST, 'target': TARGET, 'execution': 'native', 'security_profile': 'hardened',
    'diversification_profile_id': None,
}
_DIGEST_FIELDS = ('catalog_sha256', 'selection_sha256', 'signer_policy_sha256',
                  'release_trust_sha256', 'producer_record_sha256')


def _fixed(scope: str) -> dict:
    if scope == SCOPE:
        return _FIXED
    if scope == APPLE_SCOPE:
        return {**_FIXED, 'contract_version': 2, 'scope': APPLE_SCOPE, 'target': 'macos-arm64'}
    if scope == IOS_SCOPE:
        return {**_FIXED, 'contract_version': 2, 'scope': IOS_SCOPE, 'target': 'ios-arm64'}
    raise ScopeError('unknown local P4 producer scope')


def artifact_routes(scope: str) -> tuple[dict, tuple[str, ...]]:
    _fixed(scope)
    if scope == IOS_SCOPE:
        return IOS_CUSTOM, APPLE_OFFICIAL
    return (APPLE_CUSTOM, APPLE_OFFICIAL) if scope == APPLE_SCOPE else (CUSTOM, OFFICIAL)


class ScopeError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require_host(host: str) -> None:
    if host != HOST or sys.platform != 'darwin' or platform.machine() != 'arm64':
        raise ScopeError(f'the local P4 producer scope requires a native {HOST} process and install host')


def parse_scope(data: bytes) -> dict:
    if len(data) > MAX_SCOPE:
        raise ScopeError('local P4 producer scope is oversized')
    scope = strict_loads(data)
    fixed = _fixed(scope.get('scope')) if isinstance(scope, dict) else _FIXED
    if (not isinstance(scope, dict) or set(scope) != {*fixed, *_DIGEST_FIELDS, 'toolchain_id'}
        or type(scope['contract_version']) is not int
        or any(scope[key] != value for key, value in fixed.items())
        or not isinstance(scope['toolchain_id'], str)
        or re.fullmatch(r'sha256:[0-9a-f]{64}', scope['toolchain_id']) is None
        or any(not isinstance(scope[key], str) or DIGEST.fullmatch(scope[key]) is None
               for key in _DIGEST_FIELDS)
        or canonical_json(scope) != data):
        raise ScopeError('invalid canonical local P4 producer scope')
    return scope


def read_scope(path: Path) -> dict:
    with path.open('rb') as stream:
        return parse_scope(stream.read(MAX_SCOPE + 1))


def read_apple_authority(path: Path, maximum: int, *, volumes: BootVolumes, transfer: Path,
                         managed_root: Path) -> bytes:
    absolute = path.absolute()
    expected = volumes.require_path(absolute, directory=False)
    if any(volumes.is_at_or_below(absolute, root) for root in (transfer, managed_root)):
        raise ScopeError('independent Apple authority must be outside the transfer and installation trees')
    for parent in absolute.parents:
        info = parent.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            raise ScopeError(f'unprotected ancestor of independent Apple authority: {parent}')
    _check_authority_acl(absolute)
    with volumes.open_file(absolute, expected) as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ScopeError(f'independent Apple authority exceeds the allowed size: {absolute}')
    return data


def _check_authority_acl(path: Path) -> None:
    if sys.platform == 'darwin':
        acl = subprocess.check_output(['/bin/ls', '-lde', str(path), *map(str, path.parents)], text=True)
        if any(re.search(r'\ballow\b.*\b(?:write\w*|append|delete\w*|add_file|add_subdirectory|chown)\b', row)
               for row in acl.splitlines() if re.match(r'^\s+\d+: ', row)):
            raise ScopeError('an ACL grants write or replacement authority over independent operator input')


def read_independent_scope(path: Path, *, transfer: Path, managed_root: Path, installer_uid: int,
                           volumes: BootVolumes | None = None) -> bytes:
    if volumes is not None:
        data = read_apple_authority(path, MAX_SCOPE, volumes=volumes, transfer=transfer, managed_root=managed_root)
        parse_scope(data)
        return data
    absolute = Path(os.path.abspath(path))
    if absolute.resolve(strict=True) != absolute:
        raise ScopeError('the independent local P4 scope path must contain only real directories and files')
    if any(absolute.is_relative_to(root.resolve()) for root in (transfer, managed_root)):
        raise ScopeError('the independent local P4 scope must be outside the transfer and installation trees')
    owners = {0, installer_uid}
    for parent in absolute.parents:
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners
            or info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
            raise ScopeError(f'unprotected ancestor of the independent local P4 scope: {parent}')
    _check_authority_acl(absolute)
    descriptor = os.open(absolute, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in owners or info.st_mode & 0o022:
            raise ScopeError('the independent local P4 scope must be an installer-controlled regular file')
        data = stream.read(MAX_SCOPE + 1)
    parse_scope(data)
    return data


def validate_scope_binding(scope: dict, selection: dict, signer_trust: bytes, release_trust: bytes) -> None:
    expected = {
        'selection_sha256': sha256(canonical_json(selection)),
        'signer_policy_sha256': sha256(signer_trust),
        'release_trust_sha256': sha256(release_trust),
        **{key: selection[key] for key in (
            'toolchain_id', 'catalog_sha256', 'security_profile', 'diversification_profile_id')},
    }
    if any(scope[key] != value for key, value in expected.items()):
        raise ScopeError('local P4 scope differs from the selected catalog, release root or signer policy')


def create_scope(selection: dict, signer_trust: bytes, release_trust: bytes, record: bytes, *, kind: str = SCOPE) -> dict:
    scope = {**_fixed(kind), 'toolchain_id': selection['toolchain_id'], 'catalog_sha256': selection['catalog_sha256'],
             'selection_sha256': sha256(canonical_json(selection)), 'signer_policy_sha256': sha256(signer_trust),
             'release_trust_sha256': sha256(release_trust), 'producer_record_sha256': sha256(record)}
    validate_scope_binding(parse_scope(canonical_json(scope)), selection, signer_trust, release_trust)
    return scope


def validate_catalog(catalog: dict, scope: dict | None = None) -> None:
    if (catalog['contract_version'] != 4 or catalog['security_profile'] != 'hardened'
        or catalog['diversification_profile_id'] is not None):
        raise ScopeError('local P4 scope requires a canonical hardened catalog v4')
    artifacts = {row['path']: row for row in catalog['artifacts']}
    custom, official = artifact_routes(scope['scope'] if scope is not None else SCOPE)
    if set(artifacts) != {*custom, *official}:
        raise ScopeError('catalog routes differ from the local P4 build closure')
    for route, (host, target) in custom.items():
        row = artifacts[route]
        if ((row['host'], row['platform']) != (host, target) or row['class'] != 'custom-toolchain'
            or not row['required'] or row['revision'] != catalog['engine_revision']):
            raise ScopeError(f'{route}: a required local P4 artifact has the wrong host, target or revision')
    for route in official:
        row = artifacts[route]
        if (row['class'] != 'official-unchanged' or row['origin'] != 'flutter-official'
            or row['host'] != 'any' or row['platform'] != route_platform(route)
            or row['revision'] != catalog['upstream_engine_revision'] or not row['required']):
            raise ScopeError(f'{route}: a shared cache companion must be pinned at the upstream revision')


def _record_fixed(kind: str) -> dict:
    fixed = _fixed(kind)
    fields = ('contract_version', 'scope', 'provenance', 'host')
    if kind in APPLE_SCOPES:
        fields += ('target', 'execution', 'security_profile', 'diversification_profile_id')
    return {'schema': 'open-shorebird.p4-local-producer-record', **{key: fixed[key] for key in fields}}


def material_fonts_route(data: bytes) -> str:
    try:
        route = data.decode('ascii').strip()
    except UnicodeDecodeError:
        route = ''
    if MATERIAL_FONTS_ROUTE.fullmatch(route) is None:
        raise ScopeError('the frozen Material Fonts version is not an official fonts archive route')
    return route


def _check_material_fonts_pin(pin: object) -> None:
    if (not isinstance(pin, dict) or set(pin) != {'route', 'sha256', 'size'}
        or not isinstance(pin['route'], str) or MATERIAL_FONTS_ROUTE.fullmatch(pin['route']) is None
        or not isinstance(pin['sha256'], str) or DIGEST.fullmatch(pin['sha256']) is None
        or type(pin['size']) is not int or not 0 < pin['size'] <= MAX_OFFICIAL_ARCHIVE):
        raise ScopeError('invalid Material Fonts archive pin in the Apple producer record')


def make_record(build: dict, artifacts: list[dict], *, kind: str = SCOPE,
                material_fonts: dict | None = None) -> bytes:
    extra = {}
    if kind in APPLE_SCOPES:
        _check_material_fonts_pin(material_fonts)
        extra['material_fonts'] = material_fonts
    elif material_fonts is not None:
        raise ScopeError('Material Fonts archive pins apply to the Apple producer scope')
    return canonical_json({
        **_record_fixed(kind), **extra, 'build': build,
        'artifacts': sorted(artifacts, key=lambda item: item['path']),
    })


def validate_record(data: bytes, selection: dict, catalog: dict, scope: dict) -> None:
    import artifact_producer as producer

    if len(data) > MAX_RECORD or sha256(data) != scope['producer_record_sha256']:
        raise ScopeError('local P4 producer record differs from its independent digest')
    record = strict_loads(data)
    fixed = _record_fixed(scope['scope'])
    fields = {*fixed, 'build', 'artifacts'}
    if scope['scope'] in APPLE_SCOPES:
        fields.add('material_fonts')
    if (not isinstance(record, dict) or set(record) != fields
        or type(record['contract_version']) is not int or canonical_json(record) != data
        or any(record[field] != value for field, value in fixed.items())):
        raise ScopeError('invalid canonical local P4 producer record')
    if scope['scope'] in APPLE_SCOPES:
        _check_material_fonts_pin(record['material_fonts'])
    build = record['build']
    expected = {key: selection[key] for key in ('toolchain_id', 'security_profile', 'diversification_profile_id',
                'engine_revision', 'upstream_engine_revision', 'dart_sdk_revision', 'min_delegations_version')}
    expected['release_root_sha256'] = 'sha256:' + sha256(base64.b64decode(selection['release_root'], validate=True))
    if (not isinstance(build, dict) or set(build) != {*expected, 'fork'} or not isinstance(build['fork'], dict)
        or type(build['min_delegations_version']) is not int
        or any(build[field] != value for field, value in expected.items())):
        raise ScopeError('local P4 producer record is for another selected build')
    fork = build['fork']
    required = {'workspace', 'flutter', 'dart_sdk', 'updater', 'shorebird_cli'}
    if (not required <= fork.keys() or fork.keys() - required - {'shorebird_server'}
        or any(not isinstance(pin, dict) or set(pin) != {'revision', 'repository'}
               or not isinstance(pin['revision'], str) or re.fullmatch(r'[0-9a-f]{40}', pin['revision']) is None
               or not isinstance(pin['repository'], str) or not safe_https_base(pin['repository'])
               for pin in fork.values())):
        raise ScopeError('invalid frozen Git sources in the local P4 producer record')
    identity = {'contract_version': 1, 'security_profile': 'hardened', 'diversification_profile_id': None,
                'toolchain': {'engine_revision': selection['engine_revision']}, 'fork': fork}
    if toolchain_id(identity) != selection['toolchain_id']:
        raise ScopeError('the recorded workspace sources do not compute the selected toolchain ID')
    for name, revision in (('flutter', selection['flutter_revision']), ('shorebird_cli', selection['cli_revision']),
                           ('dart_sdk', selection['dart_sdk_revision'])):
        if not isinstance(fork.get(name), dict) or fork[name].get('revision') != revision:
            raise ScopeError(f'{name}: local P4 producer source differs from the selection')
    description = {'security_profile': 'hardened', 'gn': {
        'shorebird_security_profile': 'hardened', 'shorebird_toolchain_id': selection['toolchain_id'],
        'shorebird_release_root': selection['release_root'],
        'shorebird_release_min_delegations_version': selection['min_delegations_version'],
    }}
    artifacts = record['artifacts']
    if (not isinstance(artifacts, list) or any(not isinstance(row, dict) or set(row) != producer._ARTIFACT_FIELDS
                                              or not isinstance(row['path'], str) for row in artifacts)
        or [row['path'] for row in artifacts] != sorted(artifact_routes(scope['scope'])[0])):
        raise ScopeError('local P4 producer record is missing required measured routes')
    entries = {row['path']: row for row in catalog['artifacts']}
    release_args = {}
    for row in artifacts:
        route = row['path']
        pin = entries[route]
        if (any(row[field] != pin[field] for field in ('host', 'platform', 'sha256', 'size'))
            or type(row['size']) is not int or row['configuration'] != producer.configuration(route)):
            raise ScopeError(f'{route}: local record differs from the signed artifact')
        components = row['component_args']
        targets = {HOST} if route in PLATFORM_DILLS else producer.component_targets(route, row['platform'])
        if not isinstance(components, dict) or set(components) != targets:
            raise ScopeError(f'{route}: local record is missing its actual GN target')
        for target, evidence in components.items():
            producer._validate_gn_evidence(evidence, description, route, target, build)
        if route in (APPLE_ROUTE, PLATFORM_DILLS[1]):
            release_args[route] = components[HOST]['raw_sha256']
        producer._validate_tooling_proof(route, row['tooling_proof'], build)
        producer._validate_component_binaries(row, fixture=False)
        producer._validate_analyzer_execution(row, fixture=False)
    if scope['scope'] == APPLE_SCOPE and release_args[APPLE_ROUTE] != release_args[PLATFORM_DILLS[1]]:
        raise ScopeError('the macOS interpreter engine and PRODUCT platform dill require the same measured GN inputs')
    proofs = {row['path']: row['tooling_proof'] for row in artifacts}
    sources, packages = proofs[BOOTSTRAP_SOURCES], proofs[BOOTSTRAP_PACKAGES]
    if (packages['sdk_host'] != HOST or packages['sdk_sha256'] != entries[sdk_route(HOST)]['sha256']
        or sources['cli_lock_sha256'] != packages['cli_lock_sha256']):
        raise ScopeError('the bootstrap resolver did not use the selected local SDK and source lock')
