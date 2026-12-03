#!/usr/bin/env python3
"""Read, write and check the custom Dart SDK bootstrap lock.

`flutter/bin/internal/shorebird_dart_sdk.pins` is the bootstrap trust path of
docs/HARDENING_CONTRACTS.md section 8. `update_dart_sdk.sh` and
`update_dart_sdk.ps1` read it before any SDK runs, so it is a line format that
both shells parse without a JSON tool:

    schema open-shorebird.dart-sdk-lock
    contract_version 1
    engine_revision <40 hex>        # must equal bin/internal/engine.version
    dart_sdk_revision <40 hex>      # must equal DEPS dart_sdk_revision
    base_url <https URL>            # immutable release; only with assets
    asset <zip name> <sha256> <size>

A lock with no `base_url` and no `asset` lines is *unpublished*: the identity is
pinned but no verified archive exists yet, so the default bootstrap stops with
a precise error instead of fetching anything.

Version 2 is the hardened distribution lock. It adds the full toolchain ID,
profile, lineage ID (or `none`), upstream revision, catalog digest and the
member index digest/size for each archive. Its flat release base URL is optional.
The hardened producer emits it from the verified, staged catalog.

Version 3 binds one native Darwin arm64 SDK to an explicitly authorized
local P4 scope. The producer and offline managed installer are its writers.

Usage:
  dart_sdk_lock.py check FLUTTER_ROOT
  dart_sdk_lock.py write-unpublished FLUTTER_ROOT
  dart_sdk_lock.py write-published FLUTTER_ROOT --base-url URL --assets-dir DIR [--output FILE]
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import sys

from artifact_catalog import strict_loads
from artifact_routes import HOSTS, safe_https_base, sdk_route
import p4_local_scope as local

SCHEMA = 'open-shorebird.dart-sdk-lock'
LOCK_PATH = Path('bin') / 'internal' / 'shorebird_dart_sdk.pins'
ASSETS = tuple(f'dart-sdk-{host}.zip' for host in HOSTS)
_REVISION = re.compile(r'^[0-9a-f]{40}$')
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_SIZE = re.compile(r'[1-9][0-9]{0,18}')
IDENTITY_FIELDS = ('toolchain_id', 'security_profile', 'diversification_profile_id',
                   'upstream_engine_revision', 'catalog_sha256')
SCOPE_FIELDS = ('local_scope', 'local_scope_sha256')
HEADER = (
    '# Open Shorebird custom Dart SDK bootstrap lock.\n'
    '# Read by update_dart_sdk.{sh,ps1} before the SDK runs. Written by\n'
    '# shorebird-workspace scripts/dart_sdk_lock.py; do not edit by hand.\n'
)


class LockError(ValueError):
    pass


def parse(text: str, *, local_scope_sha256: str | None = None, local_scope_kind: str | None = None) -> dict:
    lock: dict = {'assets': {}}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        fields = line.split()
        key = fields[0]
        if key == 'asset':
            if len(fields) not in (4, 6):
                raise LockError(f'line {number}: asset takes <name> <sha256> <size> [<members-sha256> <members-size>]')
            name, digest, size, *index = fields[1:]
            if name not in ASSETS:
                raise LockError(f'line {number}: unknown asset {name}')
            if name in lock['assets']:
                raise LockError(f'line {number}: duplicate asset {name}')
            if not _SHA256.fullmatch(digest) or not _SIZE.fullmatch(size) or int(size) >= 1 << 63:
                raise LockError(f'line {number}: asset needs a lowercase sha256 and a positive size')
            asset = {'sha256': digest, 'size': int(size)}
            if index:
                index_digest, index_size = index
                if (not _SHA256.fullmatch(index_digest) or not _SIZE.fullmatch(index_size)
                        or int(index_size) >= 1 << 63):
                    raise LockError(f'line {number}: member index needs a lowercase sha256 and a positive size')
                asset['members'] = {'sha256': index_digest, 'size': int(index_size)}
            lock['assets'][name] = asset
            continue
        if len(fields) != 2:
            raise LockError(f'line {number}: {key} takes exactly one value')
        if key in lock:
            raise LockError(f'line {number}: duplicate {key}')
        if key not in ('schema', 'contract_version', 'engine_revision', 'dart_sdk_revision', 'base_url',
                       *IDENTITY_FIELDS, *SCOPE_FIELDS):
            raise LockError(f'line {number}: unknown field {key}')
        lock[key] = fields[1]
    version = lock.get('contract_version')
    if lock.get('schema') != SCHEMA or version not in ('1', '2', '3'):
        raise LockError(f'lock must declare schema {SCHEMA} and contract_version 1, 2 or 3')
    for key in ('engine_revision', 'dart_sdk_revision'):
        if not _REVISION.fullmatch(lock.get(key, '')):
            raise LockError(f'{key} must be a full 40-hex revision')
    base_url = lock.get('base_url')
    if base_url is not None:
        if not safe_https_base(base_url) or '/' not in base_url.removeprefix('https://'):
            raise LockError('base_url must be an https URL without query, fragment or trailing slash')
        if 'latest' in base_url.lower().split('/'):
            raise LockError('base_url must name an immutable release, never a mutable "latest" alias')
    if version != '3' and any(field in lock for field in SCOPE_FIELDS):
        raise LockError('local scope fields require SDK lock contract_version 3')
    if version == '1':
        if (base_url is None) != (not lock['assets']):
            raise LockError('base_url and asset lines appear together (published) or not at all (unpublished)')
        if any(field in lock for field in IDENTITY_FIELDS) or any('members' in a for a in lock['assets'].values()):
            raise LockError('distribution identity and member indexes require contract_version 2')
    elif version == '2':
        _check_v2(lock)
    else:
        _check_hardened(lock)
        expected_scope = local.SCOPE if local_scope_kind is None else local_scope_kind
        if (local_scope_sha256 is None or _SHA256.fullmatch(local_scope_sha256) is None
            or expected_scope not in local.SCOPES or lock.get('local_scope') != expected_scope
            or lock.get('local_scope_sha256') != local_scope_sha256
            or lock['security_profile'] != 'hardened' or 'base_url' in lock
            or set(lock['assets']) != {f'dart-sdk-{local.HOST}.zip'}
            or any('members' not in row for row in lock['assets'].values())):
            raise LockError('SDK lock v3 needs a matching protected local P4 scope and exactly one indexed Darwin arm64 SDK')
    return lock


def _check_hardened(lock: dict) -> None:
    for field in IDENTITY_FIELDS:
        if field not in lock:
            raise LockError(f'hardened SDK lock needs {field}')
    if not _REVISION.fullmatch(lock['upstream_engine_revision']):
        raise LockError('upstream_engine_revision must be a full 40-hex revision')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', lock['toolchain_id']):
        raise LockError('toolchain_id must be a full sha256: identifier')
    if not _SHA256.fullmatch(lock['catalog_sha256']):
        raise LockError('catalog_sha256 must be a lowercase sha256 digest')
    profile, lineage = lock['security_profile'], lock['diversification_profile_id']
    if profile not in ('hardened', 'hardened-diversified'):
        raise LockError('SDK lock needs a hardened security profile')
    if profile == 'hardened' and lineage != 'none' or (
            profile == 'hardened-diversified' and not re.fullmatch(r'sha256:[0-9a-f]{64}', lineage)):
        raise LockError('diversification_profile_id disagrees with security_profile')


def _check_v2(lock: dict) -> None:
    _check_hardened(lock)
    if set(lock['assets']) != set(ASSETS) or any('members' not in a for a in lock['assets'].values()):
        raise LockError('contract_version 2 needs one indexed SDK archive for each supported host')


def render(lock: dict) -> str:
    version = lock.get('contract_version', '1')
    lines = [HEADER.rstrip('\n'),
             f'schema {SCHEMA}',
             f'contract_version {version}',
             f'engine_revision {lock["engine_revision"]}',
             f'dart_sdk_revision {lock["dart_sdk_revision"]}']
    if version in ('2', '3'):
        lines.extend(f'{field} {lock[field]}' for field in IDENTITY_FIELDS)
    if version == '3':
        lines.extend(f'{field} {lock[field]}' for field in SCOPE_FIELDS)
    if lock.get('base_url'):
        lines.append(f'base_url {lock["base_url"]}')
    for name, asset in sorted(lock['assets'].items()):
        row = f'asset {name} {asset["sha256"]} {asset["size"]}'
        if version in ('2', '3'):
            row += f' {asset["members"]["sha256"]} {asset["members"]["size"]}'
        lines.append(row)
    text = '\n'.join(lines) + '\n'
    parse(text, local_scope_sha256=lock.get('local_scope_sha256'), local_scope_kind=lock.get('local_scope'))
    return text


def from_verified_catalog(catalog: dict, catalog_sha256: str, dart_revision: str,
                          *, base_url: str | None = None) -> dict:
    lock = _catalog_pins(catalog, catalog_sha256, dart_revision, HOSTS)
    lock['contract_version'] = '2'
    if base_url is not None:
        lock['base_url'] = base_url
    render(lock)
    return lock


def from_verified_local_catalog(catalog: dict, catalog_sha256: str, dart_revision: str, scope: bytes) -> dict:
    selection = local.parse_scope(scope)
    local.validate_catalog(catalog, selection)
    if (selection['toolchain_id'] != catalog['toolchain_id']
        or selection['catalog_sha256'] != catalog_sha256):
        raise LockError('local P4 scope does not select this signed catalog')
    lock = _catalog_pins(catalog, catalog_sha256, dart_revision, (local.HOST,))
    lock.update(contract_version='3', local_scope=selection['scope'], local_scope_sha256=local.sha256(scope))
    render(lock)
    return lock


def _catalog_pins(catalog: dict, catalog_sha256: str, dart_revision: str, hosts: tuple[str, ...]) -> dict:
    if catalog['contract_version'] != 4:
        raise LockError('a hardened lock requires a verified catalog v4')
    routes = {entry['path']: entry for entry in catalog['artifacts']}
    assets = {}
    for host in hosts:
        entry = routes.get(sdk_route(host))
        if not entry or entry['class'] != 'custom-toolchain' or not entry['required'] or not entry['members']:
            raise LockError(f'no required custom SDK archive and member index for {host}')
        assets[f'dart-sdk-{host}.zip'] = {field: entry[field] for field in ('sha256', 'size', 'members')}
    lock = {field: catalog[field] for field in ('engine_revision', *IDENTITY_FIELDS[:-1])}
    lock['diversification_profile_id'] = lock['diversification_profile_id'] or 'none'
    lock.update(catalog_sha256=catalog_sha256, dart_sdk_revision=dart_revision, assets=assets)
    return lock


def checkout_identity(flutter_root: Path) -> tuple[str, str]:
    engine = (flutter_root / 'bin' / 'internal' / 'engine.version').read_text(encoding='utf-8').strip()
    deps = (flutter_root / 'DEPS').read_text(encoding='utf-8')
    match = re.search(r'"dart_sdk_revision":\s*"([0-9a-f]{40})"', deps)
    if match is None:
        raise LockError(f'{flutter_root}/DEPS has no dart_sdk_revision pin')
    return engine, match.group(1)


def check(flutter_root: Path) -> dict:
    lock = parse((flutter_root / LOCK_PATH).read_text(encoding='utf-8'))
    engine, dart = checkout_identity(flutter_root)
    if lock['engine_revision'] != engine:
        raise LockError(f'lock engine_revision {lock["engine_revision"]} != engine.version {engine}')
    if lock['dart_sdk_revision'] != dart:
        raise LockError(f'lock dart_sdk_revision {lock["dart_sdk_revision"]} != DEPS dart_sdk_revision {dart}')
    if lock['contract_version'] == '2':
        descriptor = strict_loads((flutter_root / LOCK_PATH.with_name('toolchain_security.json')).read_bytes())
        if not isinstance(descriptor, dict) or descriptor.get('schema') != 'open-shorebird.toolchain-security':
            raise LockError('expected a toolchain security descriptor')
        for field in IDENTITY_FIELDS[:3]:
            expected = descriptor.get(field) or 'none'
            if lock[field] != expected:
                raise LockError(f'lock {field} differs from toolchain_security.json')
    return lock


def _digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest(), path.stat().st_size


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    sub = parser.add_subparsers(dest='command', required=True)
    check_parser = sub.add_parser('check')
    check_parser.add_argument('flutter_root', type=Path)
    unpublished = sub.add_parser('write-unpublished')
    unpublished.add_argument('flutter_root', type=Path)
    published = sub.add_parser('write-published')
    published.add_argument('flutter_root', type=Path)
    published.add_argument('--base-url', required=True)
    published.add_argument('--assets-dir', type=Path, required=True)
    published.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == 'check':
            lock = check(args.flutter_root)
            state = f'published ({len(lock["assets"])} assets)' if lock['assets'] else 'unpublished'
            print(f'{args.flutter_root / LOCK_PATH}: {state}, matches engine.version and DEPS')
            return 0
        engine, dart = checkout_identity(args.flutter_root)
        lock = {'engine_revision': engine, 'dart_sdk_revision': dart, 'assets': {}}
        if args.command == 'write-published':
            lock['base_url'] = args.base_url.rstrip('/')
            for name in ASSETS:
                path = args.assets_dir / name
                if path.is_file():
                    digest, size = _digest(path)
                    lock['assets'][name] = {'sha256': digest, 'size': size}
            if not lock['assets']:
                raise LockError(f'no dart-sdk-*.zip assets in {args.assets_dir}')
        output = getattr(args, "output", None) or args.flutter_root / LOCK_PATH
        output.write_text(render(lock), encoding='utf-8')
        print(f'{output}: wrote {"published" if lock["assets"] else "unpublished"} lock')
    except (ValueError, OSError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
