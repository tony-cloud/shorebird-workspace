#!/usr/bin/env python3
"""Install an authenticated P2 toolchain into an installer-owned directory."""

from __future__ import annotations

import argparse
import base64
import ctypes
import errno
import hashlib
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

import apple_boot_data as apple_fs
from apple_boot_data import AppleVolumeError, BootVolumes
import artifact_catalog as catalog_tools
import artifact_members as member_tools
import dart_sdk_lock as sdk_lock
import p4_local_scope as local_p4
import release_trust
from artifact_producer import _FIXTURE_KEY_IDS, _checked_members, _destination_lock, _validate_ios_members
from artifact_routes import ENGINE_PREFIX, materialize_route, sdk_route, toolchain_base
from signed_ios_launcher import Deployment, IOS, MACOS


class InstallError(ValueError):
    """The selection, downloaded bytes or installation could not be trusted."""


CATALOG = 'artifact-catalog.v4.json'
SOURCES = 'tools/bootstrap-sources.zip'
PACKAGES = 'tools/bootstrap-packages.zip'
MANIFEST = '.shorebird-install/members.tsv'
GRADLE_MAPPING = 'flutter/packages/flutter_tools/gradle/.gradle'
GRADLE_STATE = '.shorebird-install/gradle-state.json'
CACHE_AUTHORITY = '.shorebird-install/cache-authority.json'
APPLE_LAYOUT = 'shorebird-apple-immutable-v1'
SIGNED_IOS_LAYOUT, SIGNED_IOS_RECORD = IOS.layout, IOS.record
SIGNED_MACOS_LAYOUT, SIGNED_MACOS_RECORD = MACOS.layout, MACOS.record
SIGNED_APPLE_OPTIONS = ('apple_signing_identity', 'apple_bootstrap_sources_sha256',
                        'apple_state', 'apple_mount', 'apple_scope_sha256')
APPLE_STATE = 'flutter/bin/cache/shorebird/state'
APPLE_MUTABLE = (APPLE_STATE,)
MUTABLE = (
    'bin/cache',
    'flutter/bin/cache/artifacts',
    'flutter/bin/cache/downloads',
    'flutter/bin/cache/shorebird',
)
MAPPINGS = {
    'flutter/bin/cache/pkg': 'shorebird/working/pkg',
    'flutter/bin/cache/flutter_web_sdk': 'shorebird/working/flutter_web_sdk',
}
WRITABLE = (
    *MUTABLE,
    'flutter/bin/cache/shorebird/state',
    'flutter/bin/cache/shorebird/working',
    *(f'flutter/bin/cache/{path}' for path in MAPPINGS.values()),
)
IDENTITY = (
    'toolchain_id', 'security_profile', 'diversification_profile_id',
    'engine_revision', 'upstream_engine_revision', 'dart_sdk_revision',
    'catalog_sha256', 'flutter_revision', 'cli_revision', 'flutter_version_metadata',
    'release_root', 'min_delegations_version',
)
OVERLAY = {
    'toolchain_security.json', 'shorebird_dart_sdk.pins', 'shorebird_artifact_trust.json',
    'shorebird_release_trust.json', CATALOG, f'{CATALOG}.sig', 'shorebird_install.tsv',
    'flutter.version', 'shorebird.version',
}
CONFIGS = {
    'cli': '.dart_tool/package_config.json',
    'flutter': 'flutter/packages/flutter_tools/.dart_tool/package_config.json',
}
PACKAGE_LOCKS = {
    'cli': 'pubspec.lock',
    'flutter': 'flutter/packages/flutter_tools/pubspec.lock',
}
REQUIRED_SOURCE = {
    'bin/shorebird', 'bin/shorebird.bat', 'bin/shorebird.ps1',
    'bin/internal/shorebird_bootstrap.sh', 'bin/internal/shorebird_bootstrap.ps1',
    'bin/internal/shorebird_sdk_members.pl', 'third_party/flutter/bin/internal/shared.sh',
    'packages/shorebird_cli/bin/shorebird.dart', 'pubspec.lock',
    'flutter/DEPS', 'flutter/bin/internal/engine.version',
    'flutter/bin/flutter', 'flutter/bin/flutter.bat', 'flutter/bin/dart', 'flutter/bin/dart.bat',
    'flutter/bin/internal/shared.sh', 'flutter/bin/internal/shared.bat',
    'flutter/bin/internal/shorebird_bootstrap.sh', 'flutter/bin/internal/shorebird_bootstrap.ps1',
    'flutter/bin/internal/shorebird_flutter_bootstrap.ps1', 'flutter/bin/internal/shorebird_sdk_members.pl',
    'flutter/packages/flutter_tools/bin/flutter_tools.dart',
    'flutter/packages/flutter_tools/gradle/build.gradle.kts', 'flutter/pubspec.lock',
}
REQUIRED_DEPS = {*CONFIGS.values(), 'flutter/packages/flutter_tools/pubspec.lock'}
EXECUTABLES = {'bin/shorebird', 'flutter/bin/flutter', 'flutter/bin/dart'}


def _read(path: Path, maximum: int) -> bytes:
    with path.open('rb') as source:
        data = source.read(maximum + 1)
    if len(data) > maximum:
        raise InstallError(f'{path}: exceeds the allowed size')
    return data


def _selection(path: Path) -> dict:
    return parse_selection(_read(path, 64 * 1024))


def parse_selection(raw: bytes) -> dict:
    data = catalog_tools.strict_loads(raw)
    if not isinstance(data, dict) or set(data) != set(IDENTITY):
        raise InstallError('the independently supplied selection is incomplete or has unknown fields')
    def matches(key, pattern):
        return isinstance(data[key], str) and re.fullmatch(pattern, data[key]) is not None
    for key in ('engine_revision', 'upstream_engine_revision', 'dart_sdk_revision', 'flutter_revision', 'cli_revision'):
        if not matches(key, r'[0-9a-f]{40}'):
            raise InstallError(f'invalid {key} in installer selection')
    if not matches('toolchain_id', r'sha256:[0-9a-f]{64}') or not matches('catalog_sha256', r'[0-9a-f]{64}'):
        raise InstallError('invalid toolchain or catalog digest in installer selection')
    profile = data['security_profile']
    if (profile not in ('hardened', 'hardened-diversified')
        or (profile == 'hardened' and data['diversification_profile_id'] is not None)
        or (profile == 'hardened-diversified' and not matches('diversification_profile_id', r'sha256:[0-9a-f]{64}'))):
        raise InstallError('invalid installer security profile or lineage')
    if (type(data['min_delegations_version']) is not int or data['min_delegations_version'] < 1
        or not matches('release_root', r'[A-Za-z0-9+/]+={0,2}')):
        raise InstallError('invalid independently pinned release root or delegation floor')
    versions = data['flutter_version_metadata']
    if (not isinstance(versions, dict) or versions.get('frameworkRevision') != data['flutter_revision']
        or versions.get('engineRevision') != data['engine_revision']
        or any(not isinstance(versions.get(key), str) or not versions[key] for key in
               ('frameworkVersion', 'flutterVersion', 'frameworkCommitDate', 'channel', 'repositoryUrl',
                'dartSdkVersion', 'devToolsVersion'))):
        raise InstallError('Flutter version metadata disagrees with the selected revisions')
    return data


def _real_directory(path: Path) -> os.stat_result:
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode)
        or getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)):
        raise InstallError(f'expected a real directory at {path}')
    return info


def _protect_parent(path: Path, *, verify_windows_acl: bool, additional_owner: str | None = None) -> None:
    """The installer principal must control all replaceable parent entries."""
    for current in (path, *path.parents):
        info = _real_directory(current)
        if os.name != 'nt' and (
            info.st_uid not in (0, os.geteuid(), int(additional_owner) if additional_owner is not None else -1)
            or (info.st_mode & 0o022 and (current == path or not info.st_mode & stat.S_ISVTX))
        ):
            raise InstallError(f'installer does not control deployment path {current}')
    if os.name == 'nt' and verify_windows_acl:
        _windows_protect_parents(path, gradle_owner=additional_owner)
    elif sys.platform == 'darwin':
        acl = _mac_acl([path, *path.parents])
        for entry in acl:
            if re.search(r'\ballow\b.*\b(?:write\w*|append|delete\w*|add_file|add_subdirectory|chown)\b', entry):
                raise InstallError('deployment ancestors grant write or replacement authority through an ACL')
            if re.search(r'\bdeny\b.*\b(?:search|execute)\b', entry):
                raise InstallError('deployment ancestor ACLs prevent traversal by the runtime accounts')
    elif sys.platform.startswith('linux'):
        _linux_local_filesystem(path)
        _assert_no_posix_acl([path, *path.parents])


def _long_path(path: Path) -> Path:
    if os.name != 'nt':
        return Path(os.path.abspath(path))
    raw = os.path.abspath(path)
    if raw.startswith('\\\\?\\'):
        return Path(raw)
    if raw.startswith('\\\\'):
        return Path('\\\\?\\UNC\\' + raw[2:])
    return Path('\\\\?\\' + raw)


def _network_base(value: str, loopback: bool) -> str:
    url = urllib.parse.urlsplit(value)
    if (url.scheme != 'https' and not (loopback and url.scheme == 'http' and url.hostname in
                                      ('localhost', '127.0.0.1', '::1'))) or (
        not url.hostname or url.username or url.password or url.query or url.fragment
    ):
        raise InstallError('the store must use HTTPS or an explicitly selected loopback fixture origin')
    return value.rstrip('/')


class _Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        destination = urllib.parse.urlsplit(newurl)
        if destination.scheme != 'https' or not destination.hostname or destination.username or destination.password:
            raise InstallError('the installer accepts only HTTPS redirects without embedded credentials')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Store:
    def __init__(self, local: Path | None, url: str | None, selection: dict, *, offline: bool, loopback: bool,
                 untrusted_transfer: bool = False):
        prefix = toolchain_base(selection['toolchain_id'])
        self.local_root = _long_path(local) if local else None
        self.local = self.local_root / prefix if self.local_root else None
        self.remote = f'{_network_base(url, loopback)}/{prefix}' if url else None
        self.offline = offline
        self.untrusted_transfer = untrusted_transfer
        self.opener = urllib.request.build_opener(_Redirect())

    def obtain(self, relative: str, destination: Path, *, maximum: int,
               expected_sha: str | None = None, expected_size: int | None = None,
               official: bool = False) -> None:
        base = self.local_root if official else self.local
        local = base / relative if base else None
        if local is not None and (self.untrusted_transfer or official):
            fd = os.open(local, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            stream = os.fdopen(fd, 'rb')
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                stream.close()
                raise InstallError(f'{relative}: transfer input must be a regular file')
        elif local is not None and local.is_file():
            stream = local.open('rb')
        elif official or self.offline or not self.remote:
            raise InstallError(f'missing local transfer input {relative}')
        else:
            url = f'{self.remote}/{urllib.parse.quote(relative, safe="/")}'
            stream = self.opener.open(url, timeout=30)
        digest = hashlib.sha256()
        size = 0
        with stream, destination.open('xb') as out:
            while block := stream.read(min(1024 * 1024, maximum - size + 1)):
                size += len(block)
                if size > maximum:
                    raise InstallError(f'{relative}: exceeds its bounded transfer size')
                digest.update(block)
                out.write(block)
        if (expected_size is not None and size != expected_size
            or expected_sha is not None and digest.hexdigest() != expected_sha):
            raise InstallError(f'{relative}: transfer differs from the authenticated pin')


def _write(root: Path, name: str, data: bytes, *, expected: dict | None = None) -> None:
    output = root / name
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as stream:
        stream.write(data)
    if os.name != 'nt':
        output.chmod(0o644)
    if expected is not None:
        expected[name] = member_tools.Member('F', len(data), local_p4.sha256(data))


def _paths(source: dict, deps: dict) -> None:
    if set(source) & set(deps):
        raise InstallError('bootstrap source and dependency archives overlap')
    if not REQUIRED_SOURCE <= set(source) or not REQUIRED_DEPS <= set(deps):
        missing = (REQUIRED_SOURCE - source.keys()) | (REQUIRED_DEPS - deps.keys())
        raise InstallError(f'missing installed tool input: {min(missing)}')
    for name in (*source, *deps):
        if (name.lower() in ('flutter/version', GRADLE_MAPPING)
            or name.lower().startswith(('flutter/bin/internal/members/', GRADLE_MAPPING + '/'))):
            raise InstallError(f'bootstrap archive claims installer-owned path {name}')
        if ('.git' in name.lower().split('/') or name.lower().startswith(('.shorebird-install/', 'bin/cache/', 'flutter/bin/cache/'))
            or name.lower() in ('.shorebird-install', 'bin/cache', 'flutter/bin/cache')
            or any(name.lower() == prefix + overlay.lower() for prefix in ('bin/internal/', 'flutter/bin/internal/')
                   for overlay in OVERLAY)):
            raise InstallError(f'bootstrap archive claims installer-owned path {name}')
    if any(member.kind != 'F' for member in (source | deps).values()):
        raise InstallError('host-independent source and dependency archives need regular portable files')
    member_tools._namespace({name: member.kind for name, member in (source | deps).items()})
    for name in deps:
        if name not in REQUIRED_DEPS and not name.startswith(('tool-packages/cli/', 'tool-packages/flutter/')):
            raise InstallError(f'dependency archive claims unrelated path {name}')
    for name in REQUIRED_SOURCE:
        if source[name].kind != 'F':
            raise InstallError(f'missing regular tool input {name}')
    for name in REQUIRED_DEPS:
        if deps[name].kind != 'F':
            raise InstallError(f'missing regular dependency input {name}')
    for name in EXECUTABLES:
        if not source[name].executable:
            raise InstallError(f'public launcher is not executable: {name}')


def _archive(store: Store, private: Path, route: str, relative: str, pin: dict, host: str | None = None):
    index_pin = pin['members']
    if not index_pin:
        raise InstallError(f'{relative} has no signed member index')
    digest = index_pin['sha256']
    index_path = private / f'{digest}.tsv'
    if not index_path.exists():
        store.obtain(f'members/{digest}.tsv', index_path, maximum=index_pin['size'],
                     expected_sha=digest, expected_size=index_pin['size'])
    index = _read(index_path, index_pin['size'])
    if len(index) != index_pin['size']:
        raise InstallError(f'{relative}: member index differs from the authenticated size')
    indexed = member_tools.parse(index)
    archive = private / Path(relative).name
    store.obtain(relative, archive, maximum=pin['size'],
                 expected_sha=pin['sha256'], expected_size=pin['size'])
    actual = _checked_members(archive, route, host) if host else member_tools.measure_zip(archive)
    if host and ('LICENSE.dart_sdk_archive.md' in actual and actual['LICENSE.dart_sdk_archive.md'].kind != 'F'):
        raise InstallError('SDK archive license must be a regular file')
    if member_tools.render(actual) != index or set(indexed) != set(actual):
        raise InstallError(f'{relative}: ZIP members differ from the authenticated index')
    return archive, actual, (digest, index)


def _extract(root: Path, archive: Path, members: dict, prefix: str = '') -> None:
    # No links exist in any output parent while regular files are written.
    with zipfile.ZipFile(archive) as source:
        for name, member in members.items():
            if member.kind != 'F':
                continue
            target = root / (prefix + name)
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open(name) as stream, target.open('xb') as output:
                shutil.copyfileobj(stream, output, length=1024 * 1024)
            if member.executable:
                target.chmod(0o755)
        for name, member in members.items():
            if member.kind != 'L':
                continue
            if os.name == 'nt':
                raise InstallError(f'Windows promotion does not support archive link {name}')
            target = root / (prefix + name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(member.link)


def _resolve_uri(base: str, relative: str, what: str) -> str:
    if not isinstance(relative, str) or not relative:
        raise InstallError(f'missing relocatable {what}')
    parsed = urllib.parse.urlsplit(relative)
    value = urllib.parse.unquote(parsed.path, errors='strict')
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or value.startswith('/') or '\\' in value:
        raise InstallError(f'{what} refers outside the installed tree')
    resolved = posixpath.normpath(posixpath.join(base, value))
    if resolved == '..' or resolved.startswith('../'):
        raise InstallError(f'{what} escapes the installed tree')
    return resolved


def _package_name(path: Path) -> str | None:
    manifest = _read(path, 1024 * 1024).decode()
    names = re.findall(
        r'''^name:[ \t]*(?:'([A-Za-z_][A-Za-z_0-9]*)'|"([A-Za-z_][A-Za-z_0-9]*)"
               |([A-Za-z_][A-Za-z_0-9]*))[ \t]*(?:\#[^\r\n]*)?\r?$''',
        manifest, re.MULTILINE | re.VERBOSE)
    return next((value for value in names[0] if value), None) if len(names) == 1 else None


def _locked_packages(path: Path) -> dict[str, str]:
    lines = _read(path, 4 * 1024 * 1024).decode().splitlines()
    start = [index for index, line in enumerate(lines) if line in ('packages:', 'packages: {}')]
    if len(start) != 1:
        raise InstallError(f'invalid package lock {path}')
    if lines[start[0]] == 'packages: {}':
        return {}
    packages = {}
    current = None
    for line in lines[start[0] + 1:]:
        if not line or line.startswith('#'):
            continue
        if not line.startswith(' '):
            break
        if match := re.fullmatch(r'  ([A-Za-z_][A-Za-z_0-9]*):', line):
            current = match[1]
            if current in packages:
                raise InstallError(f'duplicate locked package {current}')
            packages[current] = None
        elif match := re.fullmatch(r'    source: (hosted|git|path|sdk)', line):
            if current is None or packages[current] is not None:
                raise InstallError(f'duplicate or missing package source in {path}')
            packages[current] = match[1]
    if any(source is None for source in packages.values()):
        raise InstallError(f'incomplete package lock {path}')
    return packages


def _configs(stage: Path, source: dict, deps: dict, sdk: dict) -> None:
    sdk_files = {f'flutter/bin/cache/{name}' for name in sdk}
    for tool, name in CONFIGS.items():
        config = catalog_tools.strict_loads(_read(stage / name, 4 * 1024 * 1024))
        if (not isinstance(config, dict) or config.get('configVersion') != 2
            or not isinstance(config.get('packages'), list) or not config['packages']):
            raise InstallError(f'invalid installed package map {name}')
        locked = _locked_packages(stage / PACKAGE_LOCKS[tool])
        external = {path.split('/')[2] for path in deps if path.startswith(f'tool-packages/{tool}/')}
        referenced = set()
        seen = set()
        for package in config['packages']:
            package_name = package.get('name') if isinstance(package, dict) else None
            if not isinstance(package_name, str) or not re.fullmatch(r'[a-zA-Z_][a-zA-Z_0-9]*', package_name) or package_name in seen:
                raise InstallError(f'invalid or duplicate package name in {name}')
            seen.add(package_name)
            root_uri = _resolve_uri(posixpath.dirname(name), package.get('rootUri'), package_name)
            uri = _resolve_uri(root_uri, package.get('packageUri', ''), package_name)
            if root_uri != '.' and uri != root_uri and not uri.startswith(root_uri + '/'):
                raise InstallError(f'package URI escapes installed root for {package_name}')
            pubspec = posixpath.join(root_uri, 'pubspec.yaml').removeprefix('./')
            origin = locked.get(package_name)
            if root_uri.startswith('tool-packages/'):
                if (root_uri != f'tool-packages/{tool}/{package_name}'
                    or pubspec not in deps or origin not in ('hosted', 'git')):
                    raise InstallError(f'unaccounted external package root {root_uri}')
                referenced.add(package_name)
            elif root_uri.startswith('flutter/bin/cache/dart-sdk/'):
                if pubspec not in sdk_files or origin != 'sdk':
                    raise InstallError(f'unaccounted SDK package root {root_uri}')
            elif pubspec not in source or origin not in (None, 'path', 'sdk'):
                raise InstallError(f'unaccounted workspace package root {root_uri}')
            if _package_name(stage / pubspec) != package_name:
                raise InstallError(f'installed package name disagrees with {package_name} at {root_uri}')
        entry_package = 'shorebird_cli' if tool == 'cli' else 'flutter_tools'
        if external != referenced or entry_package not in seen or not locked.keys() <= seen:
            raise InstallError(f'{name}: incomplete installed package graph')


def _member_row(root: Path, name: str) -> str:
    path = root / name
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(path)
        if os.name == 'nt':
            if target.startswith('\\\\?\\UNC\\'):
                target = '\\\\' + target[8:]
            else:
                target = target.removeprefix('\\\\?\\')
            target = target.replace('\\', '/')
        payload = target.encode()
        size, digest, kind = len(payload), hashlib.sha256(payload).hexdigest(), 'L'
    elif stat.S_ISREG(info.st_mode):
        digest, size = catalog_tools._sha256_file(path)
        kind = 'X' if info.st_mode & 0o111 and os.name != 'nt' else 'F'
    else:
        raise InstallError(f'special installed member {name}')
    return f'{kind}\t{size}\t{digest}\t{name}\n'


def _fixed_paths(root: Path, *, mutable=MUTABLE, volumes: BootVolumes | None = None):
    def fail(error):
        raise error

    if volumes is not None:
        volumes.require_path(root, directory=True)
    yield '', root, True
    for parent, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        directory = Path(parent)
        for child in sorted(dirs + files):
            path = directory / child
            name = path.relative_to(root).as_posix()
            info = path.lstat()
            if volumes is not None:
                volumes.require_entry(path, info)
            if name in mutable:
                _real_directory(path)
                if child in dirs:
                    dirs.remove(child)
                yield name, path, True
            elif stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                if child in dirs:
                    dirs.remove(child)
                yield name, path, False
            else:
                _real_directory(path)
                yield name, path, True


def _inventory(root: Path, *, mutable=MUTABLE, volumes: BootVolumes | None = None):
    return (name for name, _, directory in _fixed_paths(root, mutable=mutable, volumes=volumes)
            if not directory and name != MANIFEST)


def _manifest(root: Path, names: set[str], *, mutable=MUTABLE, volumes: BootVolumes | None = None) -> bytes:
    fixed = list(_fixed_paths(root, mutable=mutable, volumes=volumes))
    actual = {name for name, _, directory in fixed if not directory and name != MANIFEST}
    if actual != names:
        raise InstallError(f'installed member inventory differs: {min(actual ^ names)}')
    expected_dirs = {'', *mutable}
    for member in (*names, MANIFEST, *mutable):
        for directory in Path(member).parents:
            if directory != Path('.'):
                expected_dirs.add(directory.as_posix())
    listed = {name for name, _, directory in fixed if directory}
    if listed != expected_dirs:
        raise InstallError(f'installed directory inventory differs: {min(listed ^ expected_dirs)}')
    return ''.join(_member_row(root, name) for name in sorted(names)).encode()


def _install_overlay(stage, selection, host, catalog_bytes, signature, signer, delegation, lock, indices,
                     *, apple=False, signed_state=None, signed_profile=IOS, expected=None):
    def put(name, data):
        _write(stage, name, data, expected=expected)

    descriptor = {
        'schema': 'open-shorebird.toolchain-security',
        'contract_version': 3 if selection['diversification_profile_id'] else 2,
        'security_profile': selection['security_profile'],
        'toolchain_id': selection['toolchain_id'],
        'development_exceptions': False,
        'release_root': selection['release_root'],
        'min_delegations_version': selection['min_delegations_version'],
    }
    if selection['diversification_profile_id']:
        descriptor['diversification_profile_id'] = selection['diversification_profile_id']
    for prefix in ('bin/internal/', 'flutter/bin/internal/'):
        overlay = {
            'toolchain_security.json': catalog_tools.canonical_json(descriptor),
            'shorebird_dart_sdk.pins': sdk_lock.render(lock).encode(),
            'shorebird_artifact_trust.json': signer,
            'shorebird_release_trust.json': delegation,
            CATALOG: catalog_bytes,
            f'{CATALOG}.sig': signature,
            'shorebird_install.tsv': f"{selection['toolchain_id']}\t{host}\n".encode(),
        }
        for name, value in overlay.items():
            put(prefix + name, value)
    put('bin/internal/flutter.version', (selection['flutter_revision'] + '\n').encode())
    put('bin/internal/shorebird.version', (selection['cli_revision'] + '\n').encode())
    put('flutter/bin/cache/engine.stamp', (selection['engine_revision'] + '\n').encode())
    put('flutter/bin/cache/engine.realm', b'\n')
    versions = selection['flutter_version_metadata']
    put('flutter/bin/cache/flutter.version.json', catalog_tools.canonical_json(versions))
    put('flutter/version', (versions['frameworkVersion'] + '\n').encode())
    engine_metadata = {
        'git_revision': selection['engine_revision'],
        'git_revision_date': versions.get('engineCommitDate', versions['frameworkCommitDate']),
        'build_date': versions.get('engineBuildDate', versions['frameworkCommitDate']),
        'content_hash': versions.get('engineContentHash', selection['engine_revision']),
        'build_time_ms': versions.get('engineBuildTimeMs', 0),
    }
    put('flutter/bin/cache/engine_stamp.json', catalog_tools.canonical_json(engine_metadata))
    for digest, index in indices:
        path = stage / f'.shorebird-install/indices/{digest}.tsv'
        if not path.exists():
            put(path.relative_to(stage).as_posix(), index)
    for digest, index in indices[2:]:
        path = stage / f'flutter/bin/internal/members/{digest}.tsv'
        if not path.exists():
            put(path.relative_to(stage).as_posix(), index)
    put('.shorebird-install/selection.json', catalog_tools.canonical_json(selection))
    if apple:
        # The launcher derives protected directories from manifest file rows.
        (stage / APPLE_STATE).parent.mkdir()
        layout = signed_profile.layout if signed_state is not None else APPLE_LAYOUT
        put('flutter/bin/cache/shorebird/layout', (layout + '\n').encode())
        if signed_state is None:
            (stage / APPLE_STATE).mkdir(mode=0o700)
        else:
            (stage / APPLE_STATE).symlink_to(signed_state, target_is_directory=True)
            target = os.fsencode(signed_state)
            expected[APPLE_STATE] = member_tools.Member('L', len(target), local_p4.sha256(target))
        return
    for relative in MUTABLE:
        (stage / relative).mkdir(parents=True)
    (stage / APPLE_STATE).mkdir()
    for name, target in MAPPINGS.items():
        mapping = stage / name
        (mapping.parent / target).mkdir(parents=True)
        mapping.symlink_to(target, target_is_directory=True)


def _windows_owners() -> set[str]:
    principal = subprocess.check_output(['whoami', '/user', '/fo', 'csv', '/nh'], text=True)
    return set(re.findall(r'S-1-[0-9]+(?:-[0-9]+)+', principal)) | {'S-1-5-18', 'S-1-5-32-544'}


def _windows_protect_parents(path: Path, *, gradle_owner: str | None = None) -> None:
    import json
    script = '''
$ErrorActionPreference = 'Stop'
$inputs = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
$sid = [Security.Principal.SecurityIdentifier]
$owners = $inputs.owners
foreach ($path in $inputs.paths) {
    $acl = ([IO.DirectoryInfo]::new($path)).GetAccessControl()
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $descriptor.DiscretionaryAcl) {
        throw "An unrestricted DACL controls $path."
    }
    $owner = $acl.GetOwner($sid).Value
    $target = $path -ceq $inputs.paths[0]
    $gradleTarget = $inputs.gradleOwner -and $target
    if ($owner -notin $owners -or ($gradleTarget -and $owner -ne $inputs.gradleOwner)) {
        throw "An untrusted owner controls $path."
    }
    foreach ($ace in $acl.GetAccessRules($true, $true, $sid)) {
        $inheritsOnly = $ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly
        $passesToChildren = $ace.InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]::None
        $mask = if ($target) { 0x500d0156 } else { 0x100d0040 }
        $replacementRights = $ace.FileSystemRights -band $mask
        if ((!$inheritsOnly -or ($target -and $passesToChildren)) -and $ace.AccessControlType -eq 'Allow' -and
            $replacementRights -and $ace.IdentityReference.Value -notin $owners) {
            throw "An untrusted account can replace $path or its entries."
        }
    }
}
'''
    owners = _windows_owners() | {'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'}
    if gradle_owner:
        owners.add(gradle_owner)
    request = json.dumps({'paths': [str(item) for item in (path, *path.parents)],
                          'owners': sorted(owners), 'gradleOwner': gradle_owner})
    process = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                             input=request, text=True, capture_output=True)
    if process.returncode != 0:
        raise InstallError(f'unprotected Windows deployment ancestors: {process.stderr.strip()}')


def _windows_runtime_readers(writer: str | None, gradle_user: str | None, owners: set[str]) -> tuple[str, ...]:
    values = (account for account in (writer, gradle_user) if account is not None)
    readers = tuple(account for account in values if account not in owners)
    if writer is not None and (not re.fullmatch(r'S-1-[0-9]+(?:-[0-9]+)+', writer) or writer in owners):
        raise InstallError('Windows cache writer must be an existing SID distinct from the installer principals')
    if gradle_user is not None and (
        not re.fullmatch(r'S-1-[0-9]+(?:-[0-9]+)+', gradle_user) or gradle_user == writer
    ):
        raise InstallError('Windows Gradle caller must have a SID distinct from the artifact cache writer')
    return readers


def _windows_icacls(*args) -> None:
    subprocess.run(['icacls', *map(str, args)], check=True, stdout=subprocess.DEVNULL)


def _windows_permissions(stage: Path, writer: str | None, gradle_user: str | None) -> None:
    owners = _windows_owners()
    readers = _windows_runtime_readers(writer, gradle_user, owners)
    # Both runtime accounts can traverse the protected tree. The Gradle
    # caller also materializes Maven artifacts and updates cache bookkeeping.
    _windows_icacls(stage, '/inheritancelevel:r', '/grant:r',
                    *(f'*{owner}:(OI)(CI)(F)' for owner in sorted(owners)),
                    *(f'*{reader}:(OI)(CI)(RX)' for reader in readers))
    if not readers:
        return
    for name in WRITABLE:
        # Grant directory creation without DELETE on the mapped root itself.
        _windows_icacls(
            stage / name, '/grant',
            *(grant for reader in readers
              for grant in (f'*{reader}:(WD,AD,REA,WEA,WA)', f'*{reader}:(OI)(CI)(IO)(M)')))


def _windows_private_directory(path: Path) -> None:
    from ctypes import wintypes as win
    security = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    pointer = ctypes.c_void_p
    descriptor = pointer()
    dacl = pointer()
    present = win.BOOL()
    defaulted = win.BOOL()
    security.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
        win.LPCWSTR, win.DWORD, ctypes.POINTER(pointer), ctypes.c_void_p)
    security.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = win.BOOL
    security.GetSecurityDescriptorDacl.argtypes = (
        pointer, ctypes.POINTER(win.BOOL), ctypes.POINTER(pointer), ctypes.POINTER(win.BOOL))
    security.GetSecurityDescriptorDacl.restype = win.BOOL
    security.SetNamedSecurityInfoW.argtypes = (
        win.LPCWSTR, win.DWORD, win.DWORD, pointer, pointer, pointer, pointer)
    security.SetNamedSecurityInfoW.restype = win.DWORD
    kernel.LocalFree.argtypes = (pointer,)

    # A protected DACL with no inherited ACEs. Set it explicitly because older
    # Python versions ignore the 0700 mode when creating a Windows directory.
    sddl = 'D:P' + ''.join(f'(A;OICI;FA;;;{owner})' for owner in sorted(_windows_owners()))
    if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not security.GetSecurityDescriptorDacl(
                descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)) or not present or not dacl:
            raise InstallError('could not establish an installer-only Windows staging ACL')
        file_object = 1
        protected_dacl = 0x80000004
        result = security.SetNamedSecurityInfoW(str(path), file_object, protected_dacl, None, None, dacl, None)
        if result:
            raise ctypes.WinError(result)
    finally:
        kernel.LocalFree(descriptor)


def _protect_private_stage(path: Path) -> None:
    if os.name == 'nt':
        _windows_private_directory(path)
    elif sys.platform == 'darwin':
        subprocess.run(['/bin/chmod', '-N', str(path)], check=True)
    elif sys.platform.startswith('linux'):
        for attribute in ('system.posix_acl_access', 'system.posix_acl_default'):
            _acl_attribute(path, attribute, remove=True)


def _mac_acl(paths: list[Path]) -> list[str]:
    entries = []
    for index in range(0, len(paths), 128):
        batch = paths[index:index + 128]
        output = subprocess.check_output(['/bin/ls', '-lde', *map(str, batch)], text=True)
        entries.extend(line for line in output.splitlines() if re.match(r'^\s+\d+: ', line))
    return entries


def _assert_apple_permissions(root: Path, installer_uid: int, build_uid: int,
                              *, volumes: BootVolumes | None = None) -> None:
    if volumes is None:
        volumes = BootVolumes.live()
    paths = []
    state_seen = False
    for name, path, directory in _fixed_paths(root, mutable=APPLE_MUTABLE, volumes=volumes):
        info = path.lstat()
        state = name == APPLE_STATE
        state_seen |= state
        expected_uid = build_uid if state else installer_uid
        if info.st_uid != expected_uid:
            raise InstallError(f'Apple installation has the wrong owner at {path}')
        paths.append(path)
        if stat.S_ISLNK(info.st_mode):
            continue
        if not directory and not stat.S_ISREG(info.st_mode):
            raise InstallError(f'Apple installation contains a special file at {path}')
        mode = 0o700 if state else 0o755 if directory or info.st_mode & 0o111 else 0o644
        if stat.S_IMODE(info.st_mode) != mode:
            raise InstallError(f'Apple installation requires mode {mode:o} at {path}')
    if not state_seen:
        raise InstallError('Apple installation is missing its enrolled runtime state directory')
    if _mac_acl(paths):
        raise InstallError('Apple installation has an extended ACL')


def _apple_permissions(stage: Path, build_uid: int, volumes: BootVolumes) -> None:
    fixed = list(_fixed_paths(stage, mutable=APPLE_MUTABLE, volumes=volumes))
    regular = [path for _, path, _ in fixed if not path.is_symlink()]
    for index in range(0, len(regular), 128):
        subprocess.run(['/bin/chmod', '-N', *map(str, regular[index:index + 128])], check=True)
    for name, path, directory in fixed:
        if name == APPLE_STATE:
            os.chown(path, build_uid, -1)
            path.chmod(0o700)
        elif not path.is_symlink():
            path.chmod(0o755 if directory or path.stat().st_mode & 0o111 else 0o644)
    _assert_apple_permissions(stage, 0, build_uid, volumes=volumes)


def _linux_local_filesystem(path: Path) -> None:
    filesystems = {'ext2', 'ext3', 'ext4', 'btrfs', 'xfs', 'tmpfs', 'overlay'}
    mounts = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        fields, info = line.split(' - ', 1)
        encoded = fields.split()[4]
        point = Path(re.sub(r'\\([0-7]{3})', lambda value: chr(int(value[1], 8)), encoded))
        if path.is_relative_to(point):
            mounts.append((len(point.parts), info.split()[0]))
    if not mounts or max(mounts)[1] not in filesystems:
        raise InstallError(f'cannot establish POSIX ACL semantics for deployment at {path}')


def _acl_attribute(path: Path, name: str, *, remove: bool = False):
    try:
        if remove:
            os.removexattr(path, name, follow_symlinks=False)
        else:
            return os.getxattr(path, name, follow_symlinks=False)
    except OSError as error:
        if error.errno not in (errno.ENODATA, errno.ENOTSUP):
            raise
    return None


def _assert_no_posix_acl(paths: list[Path]) -> None:
    attributes = ('system.posix_acl_access', 'system.posix_acl_default', 'system.nfs4_acl', 'system.richacl')
    for path in paths:
        if any(_acl_attribute(path, attribute) is not None for attribute in attributes):
            raise InstallError(f'extended ACL changes deployment authority at {path}')


def _fixed_permission_paths(root: Path) -> dict[str, Path]:
    paths = {name: path for name, path, _ in _fixed_paths(root)}
    for name in WRITABLE:
        path = root / name
        _real_directory(path)
        paths[name] = path
    return paths


def _permissions(stage: Path, cache_writer: str | None, gradle_user: str | None) -> None:
    if os.name == 'nt':
        _windows_permissions(stage, cache_writer, gradle_user)
        return
    group = int(cache_writer) if cache_writer is not None else None
    if group is not None and group < 0:
        raise InstallError('cache-writer group ID must be nonnegative')
    fixed = list(_fixed_permission_paths(stage).values())
    regular = [path for path in fixed if not path.is_symlink()]
    if sys.platform == 'darwin':
        for index in range(0, len(regular), 128):
            subprocess.run(['/bin/chmod', '-N', *map(str, regular[index:index + 128])], check=True)
        if _mac_acl(fixed):
            raise InstallError('cannot clear inherited installation ACLs')
    elif sys.platform.startswith('linux'):
        for path in regular:
            for attribute in ('system.posix_acl_access', 'system.posix_acl_default'):
                _acl_attribute(path, attribute, remove=True)
        _assert_no_posix_acl(fixed)
    for parent, dirs, files in os.walk(stage, followlinks=False):
        directory = Path(parent)
        directory.chmod(0o755)
        for child in files:
            path = directory / child
            if not path.is_symlink():
                path.chmod(0o755 if path.stat().st_mode & 0o111 else 0o644)
    if group is not None:
        for relative in WRITABLE:
            directory = stage / relative
            os.chown(directory, -1, group)
            directory.chmod(0o2775)


def _windows_acl_reader():
    from ctypes import wintypes as win
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    security = ctypes.WinDLL('advapi32', use_last_error=True)
    descriptor_t = ctypes.c_void_p
    kernel.CreateFileW.argtypes = (win.LPCWSTR, win.DWORD, win.DWORD, ctypes.c_void_p,
                                   win.DWORD, win.DWORD, win.HANDLE)
    kernel.CreateFileW.restype = win.HANDLE
    kernel.CloseHandle.argtypes = (win.HANDLE,)
    kernel.LocalFree.argtypes = (ctypes.c_void_p,)
    security.GetSecurityInfo.argtypes = (win.HANDLE, win.DWORD, win.DWORD,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(descriptor_t))
    security.GetSecurityInfo.restype = win.DWORD
    security.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = (
        descriptor_t, win.DWORD, win.DWORD, ctypes.POINTER(ctypes.c_wchar_p), ctypes.c_void_p)

    def read(path: Path) -> str:
        # Open the entry itself even when it is a directory cache mapping.
        handle = kernel.CreateFileW(str(path), 0x00020000, 7, None, 3, 0x02200000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        descriptor = descriptor_t()
        text = ctypes.c_wchar_p()
        try:
            result = security.GetSecurityInfo(handle, 1, 5, None, None, None, None, ctypes.byref(descriptor))
            if result:
                raise ctypes.WinError(result)
            if not security.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor, 1, 5, ctypes.byref(text), None):
                raise ctypes.WinError(ctypes.get_last_error())
            return text.value
        finally:
            if text:
                kernel.LocalFree(text)
            if descriptor:
                kernel.LocalFree(descriptor)
            kernel.CloseHandle(handle)
    return read


def _same_permissions(stage: Path, destination: Path) -> bool:
    fresh = _fixed_permission_paths(stage)
    old = _fixed_permission_paths(destination)
    if fresh.keys() != old.keys():
        return False
    if os.name == 'nt':
        read = _windows_acl_reader()
        return all(read(fresh[name]) == read(old[name]) for name in fresh)
    if sys.platform == 'darwin' and _mac_acl(list(old.values())):
        return False
    if sys.platform.startswith('linux'):
        _assert_no_posix_acl(list(old.values()))
    def access(path):
        info = path.lstat()
        return (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
    return all(access(fresh[name]) == access(old[name]) for name in fresh)


def _gradle_state(args, selection: dict, root: Path) -> dict | None:
    if args.gradle_state_root is None and args.gradle_user is None and args.fixture:
        return None
    if args.gradle_state_root is None or args.gradle_user is None:
        raise InstallError('provide a preprovisioned Gradle state root and its trusted caller account')
    owner = args.gradle_user
    if os.name == 'nt':
        if not re.fullmatch(r'S-1-[0-9]+(?:-[0-9]+)+', owner) or owner == args.cache_writer:
            raise InstallError('the Gradle caller SID must differ from the artifact cache writer')
    elif not re.fullmatch(r'[0-9]+', owner) or int(owner) == args.cache_writer_uid:
        raise InstallError('the Gradle caller UID must differ from the artifact cache writer')
    state = _long_path(args.gradle_state_root) / selection['toolchain_id'][7:] / args.host
    if state.is_relative_to(root) or root.is_relative_to(state):
        raise InstallError('Gradle state must be separate from the toolchain installation and artifact caches')
    _protect_parent(state, verify_windows_acl=not args.fixture, additional_owner=owner)
    if os.name != 'nt':
        info = state.stat()
        if info.st_uid != int(owner) or info.st_mode & 0o722 != 0o700:
            raise InstallError('the Gradle state directory must be owned and writable only by the trusted caller')
    return {'owner': owner, 'path': str(state)}


def _configure_gradle_state(stage: Path, state: dict | None) -> None:
    if state is not None:
        (stage / GRADLE_MAPPING).symlink_to(state['path'], target_is_directory=True)
        _write(stage, GRADLE_STATE, catalog_tools.canonical_json(state))


def _posix_runtime_groups(uid: int, group: int, label: str) -> set[int]:
    import pwd
    try:
        account = pwd.getpwuid(uid)
    except KeyError as error:
        raise InstallError(f'{label} UID {uid} does not name an existing account') from error
    groups = set(os.getgrouplist(account.pw_name, account.pw_gid))
    if group not in groups:
        raise InstallError(f'{label} UID {uid} must belong to cache group {group}')
    return groups


def _posix_runtime_traversal(path: Path, uid: int, groups: set[int], label: str) -> None:
    for parent in (path, *path.parents):
        info = parent.stat()
        mask = stat.S_IXOTH
        if info.st_uid == uid:
            mask = stat.S_IXUSR
        elif info.st_gid in groups:
            mask = stat.S_IXGRP
        if not info.st_mode & mask:
            raise InstallError(f'{label} UID {uid} cannot traverse {parent}; grant traversal to the runtime account')


def _runtime_access(args, identity: Path) -> dict:
    if os.name == 'nt':
        _windows_runtime_readers(args.cache_writer, args.gradle_user, _windows_owners())
        return {'windows': True, 'writer_sid': args.cache_writer, 'gradle_sid': args.gradle_user}
    group = int(args.cache_writer) if args.cache_writer is not None else None
    writer = args.cache_writer_uid
    gradle = int(args.gradle_user) if args.gradle_user is not None else None
    if group is not None:
        for uid, label in ((writer, 'artifact cache writer'), (gradle, 'Gradle caller')):
            if uid is None:
                continue
            groups = _posix_runtime_groups(uid, group, label)
            if not args.fixture:
                _posix_runtime_traversal(identity, uid, groups, label)
    return {'windows': False, 'cache_gid': group, 'writer_uid': writer, 'gradle_uid': gradle}


def _swap(stage: Path, destination: Path) -> None:
    platform = sys.platform
    libc = ctypes.CDLL(None, use_errno=True)
    if platform == 'darwin':
        status = libc.renamex_np(os.fsencode(stage), os.fsencode(destination), 2)
    elif platform.startswith('linux') and hasattr(libc, 'renameat2'):
        status = libc.renameat2(-100, os.fsencode(stage), -100, os.fsencode(destination), 2)
    else:
        raise InstallError('atomic repair is unavailable on this host; install into another protected root')
    if status:
        raise OSError(ctypes.get_errno(), 'atomic toolchain repair failed')


def _local_inputs(args, selection: dict, *, volumes: BootVolumes | None = None) -> tuple[bytes, bytes, bytes, dict] | None:
    scope_path = getattr(args, 'local_scope', None)
    if scope_path is None:
        return None
    local_p4.require_host(args.host)
    if args.fixture or not args.offline or args.bundle is None or args.base_url is not None:
        raise InstallError('a local P4 scope requires an offline non-fixture installation from a transfer store')
    scope_bytes = local_p4.read_independent_scope(scope_path, transfer=args.bundle, managed_root=args.managed_root,
                                                  installer_uid=os.geteuid(), volumes=volumes)
    scope = local_p4.parse_scope(scope_bytes)
    if volumes is None:
        if scope['scope'] in local_p4.APPLE_SCOPES:
            raise InstallError('the Apple local producer scope requires --apple-build-uid')
        signer = _read(args.signer_trust, 64 * 1024)
        release = _read(args.release_trust, 32 * 1024)
    else:
        if scope['scope'] not in local_p4.APPLE_SCOPES:
            raise InstallError('--apple-build-uid requires the Apple local producer scope')
        signer = local_p4.read_apple_authority(args.signer_trust, 64 * 1024, volumes=volumes,
                                               transfer=args.bundle, managed_root=args.managed_root)
        release = local_p4.read_apple_authority(args.release_trust, 32 * 1024, volumes=volumes,
                                                transfer=args.bundle, managed_root=args.managed_root)
    local_p4.validate_scope_binding(scope, selection, signer, release)
    return scope_bytes, signer, release, scope


def _local_transfer(store: Store, private: Path, catalog: dict, selection: dict, scope: dict) -> bytes:
    local_p4.validate_catalog(catalog, scope)
    record_path = private / local_p4.RECORD_FILE
    store.obtain(local_p4.RECORD_FILE, record_path, maximum=local_p4.MAX_RECORD,
                 expected_sha=scope['producer_record_sha256'])
    record = record_path.read_bytes()
    local_p4.validate_record(record, selection, catalog, scope)
    if scope['scope'] in local_p4.APPLE_SCOPES:
        # The Apple installer authenticates each object as it copies it into
        # private staging. Only those copies are opened to measure or extract.
        return record
    for row in catalog['artifacts']:
        if row['class'] != 'custom-toolchain':
            continue
        relative = materialize_route(row['path'], row['revision'], selection['toolchain_id'])
        paths = [(relative, row)]
        if pin := row['members']:
            paths.append((f'members/{pin["sha256"]}.tsv', pin))
        for name, expected in paths:
            path = store.local / name
            if not path.is_file() or path.stat().st_size != expected['size'] or (
                    catalog_tools._sha256_file(path) != (expected['sha256'], expected['size'])):
                raise InstallError(f'{name}: local transfer differs from the signed catalog')
    return record


def _apple_package_payloads(route: str, copied: Path, members: dict, prefix: str, index) -> list:
    # The producer stages official packages as numbered ZIPs before building.
    package = Path(route).stem
    if route in local_p4.APPLE_OFFICIAL:
        pubspec = members.get(f'{package}/pubspec.yaml')
        if pubspec is None or pubspec.kind != 'F' or pubspec.size == 0:
            raise InstallError(f'{route}: expected the complete {package} package')
        notice = 'LICENSE.zip_old_location.md'
    elif route in local_p4.PLATFORM_DILLS:
        notice = 'LICENSE.flutter_patched_sdk.md'
    else:
        raise InstallError(f'{route}: unexpected Apple package route')
    # Measurement omits directory entries, including a directory posing as the notice.
    with zipfile.ZipFile(copied) as archive:
        for name in archive.namelist():
            if name != notice and not name.startswith(f'{package}/'):
                raise InstallError(f'{route}: unexpected member outside {package}/: {name}')
    if notice not in members:
        return [(copied, members, prefix, index)]
    license_file = members[notice]
    if license_file.kind != 'F' or not license_file.size or license_file.executable:
        raise InstallError(f'{route}: expected a non-empty, non-executable regular file for {notice}')
    retained = {name: member for name, member in members.items() if name != notice}
    tree = member_tools._namespace({name: member.kind for name, member in retained.items()})
    member_tools._verify_links(tree, retained, confined=False)
    # The authenticated index covers the entire ZIP and is installed once.
    return [(copied, retained, prefix, index),
            (copied, {notice: license_file}, f'.shorebird-install/licenses/{package}/', None)]


def _apple_payloads(store: Store, private: Path, routes: dict, selection: dict, material_fonts: dict):
    cache = 'flutter/bin/cache/'
    engine = cache + 'artifacts/engine/'
    projections = {
        **dict.fromkeys(local_p4.PLATFORM_DILLS, engine + 'common/'),
        ENGINE_PREFIX + f'{local_p4.HOST}/artifacts.zip': engine + 'darwin-x64/',
        ENGINE_PREFIX + f'{local_p4.HOST}/font-subset.zip': engine + 'darwin-x64/',
        f'tools/patch-{local_p4.HOST}.zip': 'bin/internal/tools/patch/',
    }
    if local_p4.IOS_ROUTE in routes:
        projections[local_p4.IOS_ROUTE] = engine + 'ios-release/'
    else:
        projections[local_p4.APPLE_ROUTE] = engine + 'darwin-x64-release/'
    payloads = []
    for route, prefix in projections.items():
        pin = routes[route]
        relative = materialize_route(route, pin['revision'], selection['toolchain_id'])
        # Both the host and the iOS engine are delivered as artifacts.zip.
        staging = private
        if route == local_p4.IOS_ROUTE:
            staging = private / 'ios-release'
            staging.mkdir()
        copied, members, index = _archive(store, staging, route, relative, pin, pin['host'])
        if route == local_p4.IOS_ROUTE:
            _validate_ios_members(copied, members)
        if route in local_p4.PLATFORM_DILLS:
            payloads.extend(_apple_package_payloads(route, copied, members, prefix, index))
        else:
            payloads.append((copied, members, prefix, index))
    for route in (*local_p4.APPLE_OFFICIAL, material_fonts['route']):
        if route in local_p4.APPLE_OFFICIAL:
            pin = routes[route]
            relative = materialize_route(route, pin['revision'], selection['toolchain_id'])
        else:
            pin, relative = material_fonts, route
        copied = private / Path(relative).name
        store.obtain(relative, copied, maximum=pin['size'], expected_size=pin['size'], expected_sha=pin['sha256'],
                     official=True)
        members = member_tools.measure_zip(copied)
        if route in local_p4.APPLE_OFFICIAL:
            payloads.extend(_apple_package_payloads(route, copied, members, cache + 'pkg/', None))
        else:
            payloads.append((copied, members, cache + 'artifacts/material_fonts/', None))
    return payloads


def _apple_material_fonts_pin(stage: Path, record: bytes) -> dict:
    pin = catalog_tools.strict_loads(record)['material_fonts']
    source = stage / 'flutter' / local_p4.MATERIAL_FONTS_VERSION
    if local_p4.material_fonts_route(_read(source, 4096)) != pin['route']:
        raise InstallError('staged Flutter Material Fonts version differs from the Apple producer record')
    return pin


def _bootstrap_members(source: dict, deps: dict, sdk_members: dict) -> dict:
    return source | deps | {f'flutter/bin/cache/{name}': member for name, member in sdk_members.items()}


def _apple_projection_members(payloads: list, installed: dict) -> dict:
    projected = dict(installed)
    for _, members, prefix, _ in payloads:
        for relative, member in members.items():
            name = prefix + relative
            if name in projected:
                raise InstallError(f'Apple payload projections overlap at {name}')
            projected[name] = member
    member_tools._namespace({name: member.kind for name, member in projected.items()})
    return projected


def _apple_runtime_access(args, identity: Path) -> dict:
    import pwd

    if any(getattr(args, name, None) is not None for name in
           ('cache_writer', 'cache_writer_uid', 'gradle_state_root', 'gradle_user')):
        raise InstallError('the Apple installer uses --apple-build-uid and rejects cache-writer and Gradle options')
    uid = getattr(args, 'apple_build_uid', None)
    if type(uid) is not int or not 0 < uid < 0xffffffff:
        raise InstallError('provide an existing non-root account with --apple-build-uid')
    if os.geteuid() != 0:
        raise InstallError('the Apple installation requires a root installer to enroll the build account')
    try:
        account = pwd.getpwuid(uid)
    except KeyError as error:
        raise InstallError(f'Apple build UID {uid} does not name an existing account') from error
    groups = set(os.getgrouplist(account.pw_name, account.pw_gid))
    _posix_runtime_traversal(identity, uid, groups, 'Apple build account')
    return {'schema_version': 1, 'layout': APPLE_LAYOUT, 'build_uid': uid}


def _apple_repair_identity(destination: Path, authority: bytes, scope: bytes, volumes: BootVolumes) -> None:
    volumes.require_path(destination / '.shorebird-install', directory=True)
    _protect_parent(destination / '.shorebird-install', verify_windows_acl=False)
    for relative, expected in ((CACHE_AUTHORITY, authority), (local_p4.SCOPE_PATH, scope)):
        path = destination / relative
        info = volumes.require_path(path, directory=False)
        if _mac_acl([path]):
            raise InstallError('Apple repair requires the same protected build UID and producer scope')
        with volumes.open_file(path, info) as source:
            if source.read(len(expected) + 1) != expected:
                raise InstallError('Apple repair requires the same protected build UID and producer scope')


def _check_apple_cleanup_tree(root: Path, volumes: BootVolumes) -> None:
    for _ in _fixed_paths(root, mutable=(), volumes=volumes):
        pass


def _signed_profile(args) -> Deployment | None:
    ios = getattr(args, 'apple_signed_ios', False)
    macos = getattr(args, 'apple_signed_macos', False)
    if ios and macos:
        raise InstallError('choose only one signed Apple target')
    return IOS if ios else MACOS if macos else None


def _signed_apple_mode(args) -> Deployment | None:
    signed = _signed_profile(args)
    supplied = {key for key in SIGNED_APPLE_OPTIONS if getattr(args, key, None) is not None}
    if not signed:
        if supplied:
            raise InstallError('signed Apple options require --apple-signed-ios or --apple-signed-macos')
        return None
    if supplied != set(SIGNED_APPLE_OPTIONS) or getattr(args, 'local_scope', None) is None:
        raise InstallError('provide the signing identity, pinned scope and bootstrap sources, state and mount')
    if (args.fixture or not args.offline or args.bundle is None or args.base_url is not None
        or args.repair or args.quiesced or any(getattr(args, key, None) is not None for key in
            ('apple_build_uid', 'cache_writer', 'cache_writer_uid', 'gradle_user', 'gradle_state_root'))):
        raise InstallError('use an offline non-fixture install without repair or other layouts')
    if (not re.fullmatch(r'[A-F0-9]{40}', args.apple_signing_identity)
        or not local_p4.DIGEST.fullmatch(args.apple_scope_sha256)
        or not local_p4.DIGEST.fullmatch(args.apple_bootstrap_sources_sha256)):
        raise InstallError('use uppercase certificate SHA-1 and lowercase SHA-256 digests')
    local_p4.require_host(args.host)
    if not os.geteuid() or os.getuid() != os.geteuid():
        raise InstallError('a signed Apple installation requires an unprivileged native build account')
    return signed


def signed_apple_volume(path: Path) -> tuple[int, int]:
    """Return the mount identity for writable signed-deployment directories."""
    mount = apple_fs._mount(path)
    volume = Path(os.fsdecode(mount.mounted_at))
    if (mount.type_name != b'apfs' or not mount.flags & apple_fs.MNT_LOCAL
        or mount.flags & (apple_fs.MNT_RDONLY | apple_fs.MNT_ROOTFS | apple_fs.MNT_IGNORE_OWNERSHIP)
        or mount.extended_flags & apple_fs.MNT_EXT_ROOT_DATA_VOL
        or volume.parent != Path('/Volumes') or not path.is_relative_to(volume)
        or apple_fs._mount_id(mount) == (0, 0)):
        raise InstallError(f'{path}: use a writable ownership-enforcing external APFS volume')
    return apple_fs._mount_id(mount)


def _signed_apple_paths(args) -> None:
    output, state, mount = args.managed_root, args.apple_state, args.apple_mount
    if any(not path.is_absolute() or path.resolve() != path or any(c in str(path) for c in '\t\r\n')
           for path in (output, state, mount)):
        raise InstallError('use canonical absolute output, state and mount paths')
    if any(a.is_relative_to(b) or b.is_relative_to(a)
           for a, b in ((output, state), (state, mount), (mount, output))):
        raise InstallError('signed Apple output, state and mount paths must be disjoint')
    for directory in (output, state):
        info = _real_directory(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or _mac_acl([directory]):
            raise InstallError(f'{directory}: expected a private mode 0700 directory owned by the build account')
    parent = mount.parent
    if os.path.lexists(mount):
        _real_directory(mount)
        if any(mount.iterdir()) or mount.stat().st_dev != parent.stat().st_dev:
            raise InstallError('provide an absent or empty, unmounted mountpoint')
        parent = mount
    for directory in (output, state, parent):
        _protect_parent(directory, verify_windows_acl=False)
    if len({signed_apple_volume(directory) for directory in (output, state, parent)}) != 1:
        raise InstallError('signed Apple output, state and mount must share an external APFS volume')


def _signed_apple_inputs(args, selection: dict) -> tuple[bytes, bytes, bytes, dict]:
    data = local_p4.read_independent_scope(args.local_scope, transfer=args.bundle,
                                           managed_root=args.managed_root, installer_uid=os.geteuid())
    if local_p4.sha256(data) != args.apple_scope_sha256:
        raise InstallError('signed Apple scope differs from the independent SHA-256 pin')
    scope = local_p4.parse_scope(data)
    profile = _signed_profile(args)
    if profile is None:
        raise InstallError('select a signed Apple installation target')
    if scope['scope'] != profile.scope:
        raise InstallError(f'signed {profile.platform} requires the hardened native {profile.scope} local scope')
    signer = _read(args.signer_trust, 64 * 1024)
    release = _read(args.release_trust, 32 * 1024)
    local_p4.validate_scope_binding(scope, selection, signer, release)
    return data, signer, release, scope


def _signed_apple_sources(routes: dict, approved_sha256: str) -> None:
    if routes.get(SOURCES, {}).get('sha256') != approved_sha256:
        raise InstallError('signed Apple bootstrap sources differ from the independently approved archive')


def _signed_apple_overlay(args, stage: Path, selection: dict, installed: dict, sdk_index: str,
                          source_archive: Path, catalog: dict) -> bytes:
    import signed_ios_overlay

    profile = _signed_profile(args)
    if profile == MACOS and signed_ios_overlay.binding_schema(args.apple_bootstrap_sources_sha256) != (2, 'identity-only'):
        raise InstallError('the frozen iOS compatibility archive cannot authorize a macOS deployment')
    audit = signed_ios_overlay.apply(stage, source_archive, args.apple_bootstrap_sources_sha256,
                                     selection, catalog, args.apple_signing_identity)
    if set(signed_ios_overlay.binding_files(args.apple_bootstrap_sources_sha256)) != audit['files'].keys():
        raise InstallError('signed Apple source binding differs from the approved archive')
    for name, change in audit['files'].items():
        original = installed[name]
        path = stage / name
        if (original.kind != 'F' or original.sha256 != change['old_sha256']
            or not stat.S_ISREG(path.lstat().st_mode)):
            raise InstallError(f'signed Apple binding source differs at {name}')
        digest, size = catalog_tools._sha256_file(path)
        if digest != change['new_sha256']:
            raise InstallError(f'signed Apple binding result differs at {name}')
        installed[name] = member_tools.Member('F', size, digest, original.executable)
    return catalog_tools.canonical_json({
        'schema_version': 1, 'layout': profile.layout, 'toolchain_id': selection['toolchain_id'],
        'scope': profile.scope, 'scope_sha256': args.apple_scope_sha256,
        'selection_sha256': local_p4.sha256(catalog_tools.canonical_json(selection)),
        'catalog_sha256': selection['catalog_sha256'], 'sdk_members_sha256': sdk_index,
        'overlay_sha256': local_p4.sha256(catalog_tools.canonical_json(audit)), 'overlay': audit, 'state': str(args.apple_state),
        'signing_identity': args.apple_signing_identity, 'build_uid': os.geteuid(),
    })


def _publish_signed_apple(args, stage: Path, selection: dict, expected: dict) -> Path:
    import signed_ios_launcher

    # Derive the inventory from verified inputs. A second scan must never bless an extra or changed file.
    data = ''.join(f'{"X" if member.executable else member.kind}\t{member.size}\t{member.sha256}\t{name}\n'
                   for name, member in sorted(expected.items())).encode()
    _write(stage, MANIFEST, data)
    directories = []
    try:
        device = stage.lstat().st_dev
        for name, path, directory in _fixed_paths(stage, mutable=()):
            info = path.lstat()
            if info.st_dev != device or info.st_uid != os.geteuid():
                raise InstallError(f'foreign signed Apple stage member at {path}')
            if directory:
                directories.append(path)
                path.chmod(0o555)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                path.chmod(0o555 if info.st_mode & 0o111 else 0o444)
            elif not stat.S_ISLNK(info.st_mode):
                raise InstallError(f'unsafe signed Apple stage member at {path}')
        if (_read(stage / MANIFEST, len(data)) != data
            or _manifest(stage, set(expected), mutable=()) != data):
            raise InstallError('signed Apple installation differs from the authenticated member inventory')
        _signed_apple_paths(args)
        return signed_ios_launcher.publish(stage, identity=args.apple_signing_identity, mount=args.apple_mount,
                                           toolchain_id=selection['toolchain_id'], output=args.managed_root,
                                           scope=_signed_profile(args).scope)
    finally:
        # The publisher restores the staged tree after packaging. Make it removable by this account.
        for path in directories:
            path.chmod(0o700)


def install(args) -> Path:
    signed = _signed_apple_mode(args)
    apple = signed is not None or getattr(args, 'apple_build_uid', None) is not None
    volumes = None
    if signed:
        _signed_apple_paths(args)
        root = args.managed_root
        selection = _selection(args.selection)
    elif apple:
        local_p4.require_host(args.host)
        if os.geteuid() != 0:
            raise InstallError('the Apple installation requires a root installer to enroll the build account')
        if getattr(args, 'local_scope', None) is None:
            raise InstallError('--apple-build-uid requires the Apple local producer scope')
        if args.fixture or not args.offline or args.bundle is None or args.base_url is not None:
            raise InstallError('a local P4 scope requires an offline non-fixture installation from a transfer store')
        volumes = BootVolumes.live()
        root = args.managed_root.absolute()
        volumes.require_path(root, directory=True)
        _protect_parent(root, verify_windows_acl=False)
        selection = parse_selection(local_p4.read_apple_authority(
            args.selection, 64 * 1024, volumes=volumes, transfer=args.bundle, managed_root=root))
    else:
        root = _long_path(args.managed_root)
        selection = _selection(args.selection)
    local_inputs = (_signed_apple_inputs(args, selection) if signed else
                    _local_inputs(args, selection, volumes=volumes))
    if not apple:
        if not args.fixture and args.cache_writer is None:
            raise InstallError('provide a distinct cache-writer group ID (POSIX) or SID (Windows)')
        if not args.fixture and os.name != 'nt':
            writer = args.cache_writer_uid
            if writer is None or writer <= 0 or writer == os.geteuid():
                raise InstallError('provide a non-root cache-writer UID distinct from the installer')
    if args.repair and not args.quiesced:
        raise InstallError('stop all readers of the installation before requesting atomic repair')
    if not apple:
        _protect_parent(root, verify_windows_acl=not args.fixture)
    identity = root if signed else root / selection['toolchain_id'][7:]
    if volumes is not None:
        try:
            identity.mkdir()
        except FileExistsError:
            pass
        volumes.require_path(identity, directory=True)
    else:
        identity.mkdir(exist_ok=True)
    _protect_parent(identity, verify_windows_acl=not args.fixture)
    destination = identity / args.host
    if signed:
        authority = {'schema_version': 1, 'layout': signed.layout, 'build_uid': os.geteuid()}
        gradle_state = None
    elif apple:
        authority = _apple_runtime_access(args, identity)
        gradle_state = None
    else:
        gradle_state = _gradle_state(args, selection, root)
        authority = _runtime_access(args, identity)
    authority_bytes = catalog_tools.canonical_json(authority)
    mutable = APPLE_MUTABLE if apple else MUTABLE
    store = Store(args.bundle, args.base_url, selection, offline=args.offline, loopback=args.fixture,
                  untrusted_transfer=apple)
    label = signed.label if signed else args.host
    lock_file = identity / f'.{label}.install.lock'
    try:
        fd = os.open(lock_file, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    lock = lock_file.lstat()
    if volumes is not None:
        volumes.require_path(lock_file, directory=False)
    if (not stat.S_ISREG(lock.st_mode)
        or getattr(lock, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
        or os.name != 'nt' and (lock.st_uid != os.geteuid() or lock.st_mode & 0o077)):
        raise InstallError('the installer lock is not owned and controlled by the installer')
    if sys.platform == 'darwin' and _mac_acl([lock_file]):
        raise InstallError('the installer lock has an extended ACL')
    if sys.platform.startswith('linux'):
        _assert_no_posix_acl([lock_file])
    with _destination_lock(lock_file):
        if volumes is not None and os.path.lexists(destination):
            volumes.require_path(destination, directory=True)
        if signed and any(os.path.lexists(root / name) for name in (f'{label}.dmg', f'{label}-receipt.json')):
            raise InstallError('signed Apple output already exists, use a fresh deployment directory')
        for abandoned in (() if signed else identity.glob(f'.{args.host}.stage-*')):
            _real_directory(abandoned)
            if volumes is not None:
                volumes.require_path(abandoned, directory=True)
                _protect_parent(abandoned, verify_windows_acl=False)
                _check_apple_cleanup_tree(abandoned, volumes)
            shutil.rmtree(abandoned)
        with tempfile.TemporaryDirectory(prefix=f'.{label}.stage-', dir=identity) as temp:
            private = Path(temp)
            if volumes is not None:
                volumes.require_path(private, directory=True)
            _protect_private_stage(private)
            stage = private / 'install'
            stage.mkdir()
            if volumes is not None:
                volumes.require_path(stage, directory=True)
            catalog_path, sig_path = private / CATALOG, private / f'{CATALOG}.sig'
            store.obtain(CATALOG, catalog_path, maximum=8 * 1024 * 1024, expected_sha=selection['catalog_sha256'])
            store.obtain(f'{CATALOG}.sig', sig_path, maximum=16 * 1024)
            catalog_bytes, signature = catalog_path.read_bytes(), sig_path.read_bytes()
            if local_inputs is None:
                signer = _read(args.signer_trust, 64 * 1024)
                delegation = _read(args.release_trust, 32 * 1024)
            else:
                scope_bytes, signer, delegation, scope = local_inputs
            release = release_trust.verify_bundle(delegation, base64.b64decode(selection['release_root'], validate=True),
                selection['min_delegations_version'], at=release_trust.now_text(), production=True,
                strict_history=local_inputs is not None)
            trust = catalog_tools.strict_loads(signer)
            catalog, _ = catalog_tools.verify_catalog(catalog_bytes, signature, trust, release_trust=release,
                profile=selection['security_profile'], engine_revision=selection['engine_revision'],
                toolchain_id=selection['toolchain_id'], catalog_sha256=selection['catalog_sha256'],
                upstream_engine_revision=selection['upstream_engine_revision'],
                diversification_profile_id=selection['diversification_profile_id'])
            if not args.fixture:
                keys = {key['key_id'] for key in trust['keys']}
                delegates = {key['key_id'] for role in release.delegations['roles'].values() for key in role}
                if _FIXTURE_KEY_IDS & (keys | release.chain_root_key_ids | delegates):
                    raise InstallError('production installation rejects known P2 fixture keys')
            if local_inputs is None:
                if any(row['path'] == local_p4.APPLE_ROUTE for row in catalog['artifacts']):
                    raise InstallError('the macOS full interpreter archive requires a protected local P4 scope')
                lock = sdk_lock.from_verified_catalog(catalog, selection['catalog_sha256'], selection['dart_sdk_revision'])
            else:
                local_record = _local_transfer(store, private, catalog, selection, scope)
                lock = sdk_lock.from_verified_local_catalog(catalog, selection['catalog_sha256'],
                                                            selection['dart_sdk_revision'], scope_bytes)
            routes = {item['path']: item for item in catalog['artifacts']}
            if signed:
                _signed_apple_sources(routes, args.apple_bootstrap_sources_sha256)
            sdk = sdk_route(args.host)
            collected = []
            for route, expected_host in ((SOURCES, 'any'), (PACKAGES, 'any'), (sdk, args.host)):
                item = routes.get(route)
                if not item or not item['required'] or item['class'] != 'custom-toolchain' or item['host'] != expected_host:
                    raise InstallError(f'missing correctly scoped required bootstrap input {route}')
                if expected_host == 'any' and item['platform'] != 'any':
                    raise InstallError(f'{route} must be host and platform independent')
                relative = route.replace('$engine', selection['engine_revision'])
                collected.append(_archive(store, private, route, relative, item,
                                          None if expected_host == 'any' else args.host))
            (source_archive, source, source_index), (deps_archive, deps, deps_index), (sdk_archive, sdk_members, sdk_index) = collected
            _paths(source, deps)
            _extract(stage, source_archive, source)
            _extract(stage, deps_archive, deps)
            _extract(stage, sdk_archive, sdk_members, 'flutter/bin/cache/')
            if sdk_lock.checkout_identity(stage / 'flutter') != (selection['engine_revision'], selection['dart_sdk_revision']):
                raise InstallError('installed Flutter source revisions disagree with the selection')
            _configs(stage, source, deps, sdk_members)
            installed = _bootstrap_members(source, deps, sdk_members)
            indices = [source_index, deps_index, sdk_index]
            if apple:
                payloads = _apple_payloads(store, private, routes, selection,
                                           _apple_material_fonts_pin(stage, local_record))
                installed = _apple_projection_members(payloads, installed)
                for copied, members, prefix, _ in payloads:
                    _extract(stage, copied, members, prefix)
                indices.extend(index for _, _, _, index in payloads if index is not None)
            for name, expected in installed.items():
                kind, size, digest, _ = _member_row(stage, name).split('\t', 3)
                expected_kind = 'X' if apple and expected.executable else expected.kind
                if not apple and kind == 'X':
                    kind = 'F'
                if (kind, int(size), digest) != (expected_kind, expected.size, expected.sha256):
                    raise InstallError(f'extracted bytes changed at {name}')
            expected = installed if signed else None
            if signed:
                record = _signed_apple_overlay(args, stage, selection, installed, sdk_index[0], source_archive, catalog)
                _write(stage, signed.record, record, expected=expected)
            _install_overlay(stage, selection, args.host, catalog_bytes, signature, signer, delegation, lock, indices,
                             apple=apple, signed_state=args.apple_state if signed else None,
                             signed_profile=signed, expected=expected)
            _configure_gradle_state(stage, gradle_state)
            _write(stage, CACHE_AUTHORITY, authority_bytes, expected=expected)
            if local_inputs is not None:
                _write(stage, local_p4.SCOPE_PATH, scope_bytes, expected=expected)
                _write(stage, local_p4.RECORD_PATH, local_record, expected=expected)
            if signed:
                return _publish_signed_apple(args, stage, selection, installed)
            names = set(installed) | set(_inventory(stage, mutable=mutable, volumes=volumes))
            data = _manifest(stage, names, mutable=mutable, volumes=volumes)
            _write(stage, MANIFEST, data)
            if apple:
                _apple_permissions(stage, authority['build_uid'], volumes)
            else:
                _permissions(stage, args.cache_writer, args.gradle_user)
            staged_manifest = (volumes.read_file(stage / MANIFEST, len(data) + 1) if volumes is not None else
                               _read(stage / MANIFEST, len(data)))
            if (staged_manifest != data or
                _manifest(stage, names, mutable=mutable, volumes=volumes) != data):
                raise InstallError('the staged toolchain changed while applying the deployment permissions')
            if not os.path.lexists(destination):
                stage.rename(destination)
            else:
                _real_directory(destination)
                try:
                    if apple:
                        _assert_apple_permissions(destination, 0, authority['build_uid'], volumes=volumes)
                    published_manifest = (volumes.read_file(destination / MANIFEST, len(data) + 1)
                                          if volumes is not None else _read(destination / MANIFEST, len(data)))
                    valid = (published_manifest == data
                             and _manifest(destination, names, mutable=mutable, volumes=volumes) == data
                             and (apple or _same_permissions(stage, destination)))
                except (AppleVolumeError, InstallError, OSError):
                    valid = False
                if not valid:
                    if not args.repair:
                        raise InstallError('published installation differs from verified inputs; repair with the installer')
                    if apple:
                        _check_apple_cleanup_tree(destination, volumes)
                        _apple_repair_identity(destination, authority_bytes, scope_bytes, volumes)
                        _swap(stage, destination)
                        return destination
                    previous = destination / '.shorebird-install/selection.json'
                    try:
                        prior = catalog_tools.strict_loads(_read(previous, 64 * 1024))
                    except (OSError, ValueError):
                        prior = None
                    if isinstance(prior, dict) and prior.get('catalog_sha256') not in (None, selection['catalog_sha256']):
                        raise InstallError('an immutable identity cannot be repaired from another catalog')
                    if (_read(destination / CACHE_AUTHORITY, 16 * 1024) !=
                        _read(stage / CACHE_AUTHORITY, 16 * 1024)):
                        raise InstallError('repair requires the same runtime accounts and artifact cache group')
                    previous_gradle = destination / GRADLE_STATE
                    staged_gradle = stage / GRADLE_STATE
                    if (previous_gradle.exists() != staged_gradle.exists() or
                        (previous_gradle.exists() and _read(previous_gradle, 16 * 1024) != _read(staged_gradle, 16 * 1024))):
                        raise InstallError('repair requires the same trusted Gradle state path and caller')
                    _swap(stage, destination)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('managed-root', 'selection', 'signer-trust', 'release-trust'):
        parser.add_argument(f'--{option}', type=Path, required=True)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--local-scope', type=Path, help='independent pin for a local Darwin arm64 P4 transfer')
    parser.add_argument('--base-url')
    parser.add_argument('--host', choices=sdk_lock.HOSTS, required=True)
    parser.add_argument('--cache-writer', help='existing POSIX group ID or Windows SID')
    parser.add_argument('--cache-writer-uid', type=int, help='existing distinct POSIX cache-writer account')
    apple = parser.add_mutually_exclusive_group()
    apple.add_argument('--apple-build-uid', type=int, help='existing non-root build account for the Apple local scope')
    apple.add_argument('--apple-signed-ios', action='store_true', help='sign and mount an offline iOS deployment')
    apple.add_argument('--apple-signed-macos', action='store_true', help='sign and mount an offline macOS interpreter deployment')
    parser.add_argument('--apple-signing-identity', help='Developer ID Application certificate SHA-1')
    parser.add_argument('--apple-bootstrap-sources-sha256', help='approved SHA-256 of tools/bootstrap-sources.zip')
    parser.add_argument('--apple-scope-sha256', help='independent SHA-256 of the authorized local scope')
    parser.add_argument('--apple-state', type=Path, help='private runtime state directory outside the mount')
    parser.add_argument('--apple-mount', type=Path, help='absolute mountpoint for the read-only signed image')
    parser.add_argument('--gradle-state-root', type=Path, help='protected root for the caller-owned per-identity Gradle state')
    parser.add_argument('--gradle-user', help='trusted Gradle caller UID (POSIX) or SID (Windows)')
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--fixture', action='store_true', help='allow local disposable same-owner fixture installation')
    parser.add_argument('--repair', action='store_true')
    parser.add_argument('--quiesced', action='store_true', help='assert all readers have been stopped for repair')
    args = parser.parse_args()
    try:
        print(install(args))
    except (ValueError, OSError, KeyError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        parser.exit(2, f'Shorebird installer: {error}\n')


if __name__ == '__main__':
    main()
