#!/usr/bin/env python3
"""Build the authenticated source and dependency archives before catalog signing."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
import hashlib
from http.client import HTTPException
import io
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import BinaryIO
from urllib.error import HTTPError
from urllib.parse import quote, unquote, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile

import artifact_catalog as ac
import artifact_members as am
import artifact_producer as producer
from artifact_routes import BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, safe_https_base
import dart_sdk_lock as sdk_lock
from validate_hardening_contracts import canonical_json


class BundleError(ValueError):
    pass


# Review these roots when a shipped launcher, package, or build integration
# begins loading new source. Both ordinary project builds and direct Gradle
# include-build, Flutter templates, and CocoaPods use the Flutter packages.
CLI_ROOTS = (
    'AUTHORS', 'COPYRIGHT', 'LICENSE-APACHE', 'LICENSE-MIT', 'README.md',
    'analysis_options.yaml', 'bin', 'packages', 'pubspec.lock', 'pubspec.yaml', 'third_party',
)
FLUTTER_ROOTS = (
    'AUTHORS', 'DEPS', 'LICENSE', 'PATENT_GRANT', 'README.md', 'analysis_options.yaml',
    'bin', 'flutter_console.bat', 'packages', 'pubspec.lock', 'pubspec.yaml',
)
CLI_REQUIRED = (
    'bin/shorebird', 'bin/shorebird.bat', 'bin/shorebird.ps1',
    'bin/internal/shorebird_bootstrap.sh', 'bin/internal/shorebird_bootstrap.ps1',
    'bin/internal/shorebird_sdk_members.pl', 'third_party/flutter/bin/internal/shared.sh',
    'packages/shorebird_cli/bin/shorebird.dart', 'pubspec.lock', 'pubspec.yaml',
)
FLUTTER_REQUIRED = (
    'DEPS', 'bin/dart', 'bin/dart.bat', 'bin/flutter', 'bin/flutter.bat',
    'bin/internal/engine.version', 'bin/internal/shared.sh', 'bin/internal/shared.bat',
    'bin/internal/shorebird_bootstrap.sh', 'bin/internal/shorebird_bootstrap.ps1',
    'bin/internal/shorebird_flutter_bootstrap.ps1', 'bin/internal/shorebird_sdk_members.pl',
    'packages/flutter/lib/widgets.dart', 'packages/flutter_tools/bin/flutter_tools.dart',
    'packages/flutter_tools/bin/podhelper.rb', 'packages/flutter_tools/bin/xcode_backend.sh',
    'packages/flutter_tools/gradle/build.gradle.kts', 'packages/flutter_tools/pubspec.yaml',
    'packages/flutter_tools/templates/app/pubspec.yaml.tmpl', 'pubspec.lock',
)
OVERLAY = {
    'toolchain_security.json', 'shorebird_dart_sdk.pins', 'shorebird_artifact_trust.json',
    'shorebird_release_trust.json', 'artifact-catalog.v4.json', 'artifact-catalog.v4.json.sig',
    'shorebird_install.tsv', 'shorebird_flutter.pubspec.lock', 'flutter.version', 'shorebird.version',
}
FLUTTER_TOOL = 'flutter/packages/flutter_tools'
DART_SDK = 'flutter/bin/cache/dart-sdk'
_CONFIG = '.dart_tool/package_config.json'
_GENERATED = {'.git', '.dart_tool', '.gradle', '.pub-cache', '.pub-preload-cache', '.shorebird-install'}
_REVISION = re.compile(r'[0-9a-f]{40}')
_SHA256 = re.compile(r'[0-9a-f]{64}')
_NAME = re.compile(r'[a-z_][a-z0-9_]*')
_VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?')
_CHUNK = 1024 * 1024
_MAX_METADATA = 16 * _CHUNK
_MAX_FILE = 128 * _CHUNK
_MAX_PACKAGE = 512 * _CHUNK
_MAX_SDK = 2 * 1024 * _CHUNK


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root + '/')


def _source_path(path: str, roots: tuple[str, ...], *, flutter: bool) -> bool:
    if not any(_within(path, root) for root in roots):
        return False
    lower = path.lower()
    parts = lower.split('/')
    if any(part in _GENERATED for part in parts) or _within(lower, 'bin/cache'):
        return False
    if len(parts) >= 3 and parts[0] == 'packages' and parts[2] in ('test', 'test_driver'):
        return False
    if lower in {'bin/internal/' + name for name in OVERLAY}:
        return False
    return not flutter or lower != 'packages/flutter_tools/pubspec.lock'


def _https_url(value: str) -> str:
    if not isinstance(value, str) or any(ord(char) <= 32 or ord(char) >= 127 for char in value):
        raise BundleError('expected a printable HTTPS URL')
    url = urlsplit(value)
    if (url.scheme != 'https' or not url.hostname or url.username is not None or url.password is not None
            or url.fragment or '\\' in value or url.port == 0):
        raise BundleError('expected an HTTPS URL without credentials or a fragment')
    return value


def _https_base(value: str) -> str:
    if not isinstance(value, str) or not safe_https_base(value):
        raise BundleError('expected a canonical HTTPS repository URL')
    return value


def _git_environment(home: Path, *, local: bool = False) -> dict[str, str]:
    return {
        'PATH': os.defpath if 'PATH' not in os.environ else os.environ['PATH'],
        'HOME': str(home),
        'XDG_CONFIG_HOME': str(home),
        'LC_ALL': 'C',
        'GIT_ATTR_NOSYSTEM': '1',
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_NO_REPLACE_OBJECTS': '1',
        'GIT_TERMINAL_PROMPT': '0',
        'GIT_ALLOW_PROTOCOL': 'https:file' if local else 'https',
    }


def _run(command: list[str], *, env: dict[str, str], cwd: Path | None = None,
         timeout: int = 300, input_bytes: bytes | None = None) -> bytes:
    result = subprocess.run(command, env=env, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, input=input_bytes)
    if result.returncode:
        diagnostic = (result.stderr or result.stdout).decode('utf-8', errors='replace').strip()
        raise BundleError(f'{command[0]} exited {result.returncode}: {diagnostic}')
    return result.stdout


@dataclass(frozen=True)
class TreeEntry:
    mode: str
    object_id: str
    path: str


class VerifiedRepository:
    def __init__(self, directory: Path, url: str, env: dict[str, str]):
        self.directory = directory
        self.url = url
        self.env = env
        directory.mkdir(parents=True)
        self.git('init', '--bare', '--object-format=sha1', '--template=')

    def git(self, *arguments: str) -> bytes:
        return _run(['git', '-C', str(self.directory), *arguments], env=self.env)

    def verify(self, revision: str) -> None:
        if not _REVISION.fullmatch(revision):
            raise BundleError('expected a full lowercase SHA-1 Git commit')
        if self.git('cat-file', '-t', revision) != b'commit\n':
            raise BundleError(f'{revision}: selected Git object is not a commit')
        # The shallow boundary omits history, while every selected commit,
        # tree, and blob is present and rehashed in this private object store.
        self.git('fsck', '--full', '--strict', '--no-reflogs', revision)

    def fetch(self, revision: str, *, local_transport: Path | None = None) -> None:
        if not _REVISION.fullmatch(revision):
            raise BundleError('expected a full lowercase SHA-1 Git commit')
        ref = f'refs/pinned/{revision}'
        arguments = ['-c', 'http.followRedirects=false', 'fetch', '--no-tags', '--depth=1',
                     '--no-recurse-submodules']
        if local_transport is None:
            self.git(*arguments, self.url, f'{revision}:{ref}')
        else:
            # Transfer only the pinned object. The canonical URL still resolves
            # nested gitlinks and remains part of the build identity.
            _run(['git', '-C', str(self.directory), *arguments, local_transport.resolve(strict=True).as_uri(),
                  f'{revision}:{ref}'], env={**self.env, 'GIT_ALLOW_PROTOCOL': 'file'})
        if self.git('rev-parse', '--verify', ref).strip().decode('ascii') != revision:
            raise BundleError(f'{self.url}: fetched Git commit differs from its pin')
        self.verify(revision)

    def tree(self, revision: str, *paths: str, recursive: bool = True) -> Iterator[TreeEntry]:
        options = ['-r'] if recursive else []
        data = self.git('--literal-pathspecs', 'ls-tree', '-z', '--full-tree', *options, revision, '--', *paths)
        for record in filter(None, data.split(b'\0')):
            metadata, path = record.split(b'\t', 1)
            mode, _, object_id = metadata.decode('ascii').split(' ')
            yield TreeEntry(mode, object_id, path.decode('utf-8'))

    def submodules(self, revision: str) -> dict[str, str]:
        modules = list(self.tree(revision, '.gitmodules', recursive=False))
        if len(modules) != 1 or modules[0].mode != '100644':
            raise BundleError(f'{self.url}: a gitlink requires a tracked .gitmodules file')
        raw = self.git('config', '--no-includes', '-z', '--blob', modules[0].object_id,
                       '--get-regexp', r'^submodule\..*\.(path|url)$')
        sections: dict[str, dict[str, str]] = {}
        for row in filter(None, raw.decode('utf-8').split('\0')):
            key, value = row.split('\n', 1)
            section, field = key.rsplit('.', 1)
            props = sections.setdefault(section, {})
            if field in props:
                raise BundleError('duplicate submodule path or URL')
            props[field] = value
        result = {}
        for props in sections.values():
            if set(props) != {'path', 'url'} or props['path'] in result:
                raise BundleError('incomplete or duplicate submodule mapping')
            am._safe_name(props['path'])
            result[props['path']] = props['url']
        return result

    def check_worktree(self, revision: str, checkout: Path) -> None:
        """Verify the bytes a local compiler reads against the verified Git tree."""
        directories = {checkout}
        transformed = []
        for entry in self.tree(revision):
            if entry.mode == '160000':
                continue
            path = checkout / entry.path
            parents = []
            for parent in path.parents:
                if parent in directories:
                    break
                parents.append(parent)
            for parent in reversed(parents):
                if not stat.S_ISDIR(parent.lstat().st_mode):
                    raise BundleError(f'{parent}: tracked source parent must be a real directory')
                directories.add(parent)
            info = path.lstat()
            digest = hashlib.sha1(f'blob {info.st_size}\0'.encode('ascii'))
            if entry.mode == '120000' and stat.S_ISLNK(info.st_mode):
                digest.update(os.readlink(os.fsencode(path)))
            elif (entry.mode in ('100644', '100755') and stat.S_ISREG(info.st_mode)
                  and bool(info.st_mode & stat.S_IXUSR) == (entry.mode == '100755')):
                with path.open('rb') as source:
                    while block := source.read(_CHUNK):
                        digest.update(block)
            else:
                raise BundleError(f'{path}: worktree mode differs from the verified source tree')
            if digest.hexdigest() != entry.object_id:
                if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_FILE:
                    raise BundleError(f'{path}: worktree bytes differ from the verified source tree')
                transformed.append(entry)
        if not transformed:
            return
        # Some Windows launchers have an explicit checkout transform in the
        # frozen attributes. Validate that transform without invoking filters.
        attrs = _run(['git', '-C', str(self.directory), 'check-attr', f'--source={revision}',
                      '-z', '--stdin', 'eol'], env=self.env,
                     input_bytes=b''.join(entry.path.encode() + b'\0' for entry in transformed))
        records = attrs.split(b'\0')[:-1]
        crlf = set()
        for index in range(0, len(records), 3):
            name, key, value = records[index:index + 3]
            if key == b'eol' and value == b'crlf':
                crlf.add(name.decode('utf-8'))
        for entry in transformed:
            path = checkout / entry.path
            if entry.path in crlf:
                content = path.read_bytes()
                canonical = content.replace(b'\r\n', b'\n')
                blob = hashlib.sha1(f'blob {len(canonical)}\0'.encode('ascii') + canonical).hexdigest()
                if blob == entry.object_id and canonical.replace(b'\n', b'\r\n') == content:
                    continue
            raise BundleError(f'{path}: worktree bytes differ from the verified source tree')

    @contextmanager
    def blobs(self):
        process = subprocess.Popen(['git', '-C', str(self.directory), 'cat-file', '--batch'],
                                   env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            yield process
        except BaseException:
            process.kill()
            raise
        finally:
            process.stdin.close()
            process.stdout.close()
            process.wait()
        if process.returncode:
            raise BundleError(f'{self.url}: could not stream verified Git blobs')

    def export(self, revision: str, destination: Path, nested: Path, *,
               include: Callable[[str], bool], subdirectory: str = '.',
               depth: int = 0, fetch_git: Callable[[VerifiedRepository, str], None] | None = None) -> None:
        if depth > 12:
            raise BundleError('too many levels of Git submodules')
        entries = []
        for entry in self.tree(revision, *(() if subdirectory == '.' else (subdirectory,))):
            relative = entry.path if subdirectory == '.' else entry.path.removeprefix(subdirectory + '/')
            if subdirectory != '.' and relative == entry.path:
                raise BundleError(f'{subdirectory}: the locked Git package path is not a real directory')
            if include(relative):
                entries.append((entry, relative))
        if not entries:
            raise BundleError(f'{self.url}: no tracked members for the selected export')
        am._namespace({name: 'D' if entry.mode == '160000' else 'F' for entry, name in entries})
        children = [(entry, name) for entry, name in entries if entry.mode == '160000']
        with self.blobs() as process:
            for entry, name in entries:
                if entry.mode == '160000':
                    continue
                if entry.mode not in ('100644', '100755'):
                    raise BundleError(f'{name}: unsupported Git mode {entry.mode} in a portable tooling bundle')
                process.stdin.write(entry.object_id.encode('ascii') + b'\n')
                process.stdin.flush()
                header = process.stdout.readline(1024).split()
                if (len(header) != 3 or header[:2] != [entry.object_id.encode('ascii'), b'blob']
                        or not header[2].isdigit() or int(header[2]) > _MAX_FILE):
                    raise BundleError(f'{name}: invalid or oversized Git blob')
                size = int(header[2])
                digest = hashlib.sha1(b'blob ' + header[2] + b'\0')
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open('xb') as output:
                    _copy_exact(process.stdout, output, size, digest)
                if process.stdout.read(1) != b'\n' or digest.hexdigest() != entry.object_id:
                    raise BundleError(f'{name}: Git blob differs from the verified tree')
                target.chmod(int(entry.mode, 8) & 0o777)
        if children:
            urls = self.submodules(revision)
            for entry, name in children:
                url = urls.get(entry.path)
                if url is None:
                    raise BundleError(f'{entry.path}: pinned gitlink has no URL')
                if url.startswith(('../', './')):
                    url = urljoin(self.url + '/', url)
                repository = VerifiedRepository(nested / f'{len(list(nested.iterdir()))}.git',
                                                _https_base(url), self.env)
                if fetch_git is None:
                    repository.fetch(entry.object_id)
                else:
                    fetch_git(repository, entry.object_id)
                repository.export(entry.object_id, destination / name, nested,
                                  include=lambda path: include(f'{name}/{path}'), depth=depth + 1, fetch_git=fetch_git)


def _copy_exact(source: BinaryIO, output: BinaryIO, size: int, digest=None) -> None:
    remaining = size
    while remaining:
        block = source.read(min(remaining, _CHUNK))
        if not block:
            raise BundleError('truncated input')
        output.write(block)
        if digest is not None:
            digest.update(block)
        remaining -= len(block)


def _copy_bounded(source: BinaryIO, output: BinaryIO, limit: int, *, deadline: float | None = None) -> str:
    digest = hashlib.sha256()
    size = 0
    read = getattr(source, 'read1', source.read)
    while block := read(_CHUNK):
        size += len(block)
        if size > limit or deadline is not None and time.monotonic() > deadline:
            raise BundleError('input exceeded its size or transfer time limit')
        digest.update(block)
        output.write(block)
    return digest.hexdigest()


def _pinned_file(source: Path, destination: Path, expected: str, limit: int) -> str:
    if not _SHA256.fullmatch(expected):
        raise BundleError(f'{source}: expected a lowercase SHA-256 pin')
    with source.open('rb') as handle, destination.open('xb') as staged:
        digest = _copy_bounded(handle, staged, limit)
    if digest != expected:
        raise BundleError(f'{source}: bytes differ from the independently supplied SHA-256')
    return digest


def _verified_sources(selection: dict, install: Path, work: Path, env: dict[str, str], *,
                      local_workspace: Path | None = None) -> dict:
    fork = selection['fork']
    workspace = VerifiedRepository(work / 'workspace.git', _https_base(fork['workspace']['repository']), env)
    workspace_revision = fork['workspace']['revision']
    workspace.fetch(workspace_revision, local_transport=local_workspace)
    modules = workspace.submodules(workspace_revision)
    nested = work / 'submodules'
    nested.mkdir()
    for name, repository_id, roots, destination, required in (
        ('shorebird', 'shorebird_cli', CLI_ROOTS, install, CLI_REQUIRED),
        ('flutter', 'flutter', FLUTTER_ROOTS, install / 'flutter', FLUTTER_REQUIRED),
    ):
        pinned = fork[repository_id]
        expected = [TreeEntry('160000', pinned['revision'], name)]
        if modules.get(name) != pinned['repository'] or list(
                workspace.tree(workspace_revision, name, recursive=False)) != expected:
            raise BundleError(f'{name}: source selection differs from the verified workspace gitlink')
        repository = VerifiedRepository(work / f'{name}.git', _https_base(pinned['repository']), env)
        repository.fetch(pinned['revision'], local_transport=None if local_workspace is None else local_workspace / name)
        repository.export(pinned['revision'], destination, nested,
                          include=lambda path: _source_path(path, roots, flutter=name == 'flutter'))
        for path in required:
            if not (destination / path).is_file():
                raise BundleError(f'{name}: missing required shipping source {path}')
    if sdk_lock.checkout_identity(install / 'flutter') != (selection['engine_revision'],
                                                          selection['dart_sdk_revision']):
        raise BundleError('verified Flutter source has a different engine or Dart revision')
    return {
        'cli_revision': fork['shorebird_cli']['revision'],
        'flutter_revision': fork['flutter']['revision'],
        'cli_lock_sha256': ac._sha256_file(install / 'pubspec.lock')[0],
    }


class _HttpsRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, _https_url(newurl))


def _download(url: str, output: BinaryIO, limit: int, accept: str) -> str:
    request = Request(_https_url(url), headers={'Accept': accept, 'Accept-Encoding': 'identity'})
    deadline = time.monotonic() + 180
    with build_opener(_HttpsRedirect).open(request, timeout=30) as response:
        if response.status != 200 or response.headers.get('Content-Encoding', 'identity') != 'identity':
            raise BundleError('expected an unencoded, complete HTTPS response')
        length = response.headers.get('Content-Length')
        if length is not None and (not length.isdecimal() or int(length) > limit):
            raise BundleError('HTTPS response exceeds the transfer limit')
        return _copy_bounded(response, output, limit, deadline=deadline)


def _pub_version(name: str, row: object) -> dict:
    if (not isinstance(row, dict) or not isinstance(row.get('version'), str)
            or not _VERSION.fullmatch(row['version']) or not isinstance(row.get('pubspec'), dict)
            or 'retracted' in row and type(row['retracted']) is not bool
            or 'archive_sha256' in row and (not isinstance(row['archive_sha256'], str)
                                            or not _SHA256.fullmatch(row['archive_sha256']))):
        raise BundleError(f'{name}: invalid version in Pub repository response')
    try:
        _https_url(row.get('archive_url'))
    except ValueError as error:
        raise BundleError(f'{name}: invalid archive URL in Pub repository response: {error}') from None
    return row


def _pub_listing(name: str, listing: object) -> dict[str, dict]:
    if (not isinstance(listing, dict) or listing.get('name') != name
            or not isinstance(listing.get('versions'), list)
            or 'isDiscontinued' in listing and type(listing['isDiscontinued']) is not bool
            or 'replacedBy' in listing and (not isinstance(listing['replacedBy'], str)
                                           or not _NAME.fullmatch(listing['replacedBy']))):
        raise BundleError(f'{name}: invalid Pub repository response')
    if 'advisoriesUpdated' in listing:
        value = listing['advisoriesUpdated']
        try:
            if not isinstance(value, str):
                raise ValueError
            timestamp = value[:-1] + '+00:00' if value.endswith('Z') else value
            if datetime.fromisoformat(timestamp).tzinfo is None:
                raise ValueError
        except ValueError:
            raise BundleError(f'{name}: invalid advisory timestamp in Pub repository response') from None
    latest = _pub_version(name, listing.get('latest'))
    versions = {}
    for row in listing['versions']:
        row = _pub_version(name, row)
        version = row['version']
        if version in versions:
            raise BundleError(f'{name}: duplicate version {version} in Pub repository response')
        versions[version] = row
    if latest['version'] not in versions:
        raise BundleError(f'{name}: latest Pub version is absent from the version list')
    return versions


def _fetch_hosted(name: str, version: str, url: str, digest: str, archive: Path) -> None:
    metadata = io.BytesIO()
    _download(f'{url}/api/packages/{name}', metadata, _MAX_METADATA, 'application/vnd.pub.v2+json')
    locked = _pub_listing(name, ac.strict_loads(metadata.getvalue())).get(version)
    if locked is None:
        raise BundleError(f'{name}: repository does not list its unique locked version {version}')
    if locked.get('archive_sha256', digest) != digest:
        raise BundleError(f'{name}: repository metadata disagrees with the locked archive hash')
    with archive.open('xb') as output:
        actual = _download(locked['archive_url'], output, _MAX_FILE, 'application/octet-stream')
    if actual != digest:
        raise BundleError(f'{name}: downloaded archive differs from the locked SHA-256')


def _portable_package_file(path: str) -> bool:
    # Published packages can contain tests with their own package configuration.
    # Their paths remain below the package root and do not configure either tool.
    return '.git' not in path.lower().split('/')


def _extract_hosted(archive: Path, destination: Path) -> None:
    nodes = {}
    total = 0
    destination.mkdir(parents=True)
    with tarfile.open(archive, mode='r|gz') as tar:
        for member in tar:
            name = member.name.removeprefix('./')
            if name in ('', '.') and member.isdir() and not member.size:
                continue
            am._safe_name(name)
            if (name in nodes or not _portable_package_file(name) or len(nodes) >= 50000
                    or member.issparse() or member.size < 0):
                raise BundleError(f'{name}: unsafe or duplicate Pub archive member')
            target = destination / name
            if member.isdir() and not member.size:
                nodes[name] = 'D'
                target.mkdir(parents=True, exist_ok=True)
                continue
            total += member.size
            if not member.isfile() or member.size > _MAX_FILE or total > _MAX_PACKAGE:
                raise BundleError(f'{name}: unsupported Pub archive node or size')
            nodes[name] = 'F'
            target.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as source, target.open('xb') as output:
                _copy_exact(source, output, member.size)
            target.chmod(0o755 if member.mode & 0o111 else 0o644)
    am._namespace(nodes)
    if nodes.get('pubspec.yaml') != 'F':
        raise BundleError('Pub archive has no root pubspec.yaml')


def _yaml_mapping(path: Path) -> dict:
    try:
        import yaml
    except ImportError:
        raise BundleError('PyYAML is required on the tooling bundle producer') from None

    class StrictLoader(yaml.BaseLoader):
        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise BundleError(f'{path}: YAML aliases are not supported in tooling metadata')
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            mapping = {}
            for key, value in node.value:
                text = self.construct_object(key, deep=deep)
                if not isinstance(text, str) or text in mapping:
                    raise BundleError(f'{path}: invalid or duplicate YAML key {text!r}')
                mapping[text] = self.construct_object(value, deep=deep)
            return mapping

    if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_METADATA:
        raise BundleError(f'{path}: missing or oversized regular YAML metadata')
    try:
        result = yaml.load(path.read_bytes(), Loader=StrictLoader)
    except (yaml.YAMLError, RecursionError) as error:
        raise BundleError(f'{path}: invalid YAML: {error}') from None
    if not isinstance(result, dict):
        raise BundleError(f'{path}: expected a YAML mapping')
    return result


def _workspace_packages(root: Path) -> dict[str, Path]:
    packages = {}

    def read(directory: Path) -> None:
        spec = _yaml_mapping(directory / 'pubspec.yaml')
        name = spec.get('name')
        if not isinstance(name, str) or not _NAME.fullmatch(name) or name in packages:
            raise BundleError(f'{directory}: invalid or duplicate workspace package name')
        packages[name] = directory
        children = spec.get('workspace', [])
        if not isinstance(children, list):
            raise BundleError(f'{directory}: unsupported workspace declaration')
        for child in children:
            if not isinstance(child, str):
                raise BundleError(f'{directory}: expected workspace paths')
            am._safe_name(child)
            path = directory / child
            if path.resolve(strict=True) != path:
                raise BundleError(f'{directory}: workspace follows a link')
            read(path)

    read(root)
    return packages


def _locked_packages(lock: Path) -> dict:
    contents = _yaml_mapping(lock)
    packages = contents.get('packages')
    if (set(contents) != {'packages', 'sdks'} or not isinstance(packages, dict)
            or not isinstance(contents['sdks'], dict) or not contents['sdks'].get('dart')):
        raise BundleError(f'{lock}: expected packages and a Dart SDK constraint')
    for name, entry in packages.items():
        if (not _NAME.fullmatch(name) or not isinstance(entry, dict)
                or set(entry) != {'dependency', 'description', 'source', 'version'}
                or not isinstance(entry['version'], str) or not _VERSION.fullmatch(entry['version'])):
            raise BundleError(f'{lock}: invalid package entry {name}')
    return packages


def _cache_host(url: str) -> str:
    # Pub strips the HTTPS scheme and escapes these bytes as decimal code points.
    return re.sub(r'[<>:"\\/|?*%]', lambda match: f'%{ord(match[0])}', url.removeprefix('https://'))


@dataclass(frozen=True)
class PackageRoot:
    resolved: Path
    installed: Path
    copy: bool = False


def _local_path(raw: str, base: Path, boundary: Path, *, allow_parent: bool) -> Path:
    if not isinstance(raw, str):
        raise BundleError('expected a relative package path')
    parts = raw.split('/')
    if any(part in ('', '.') for part in parts) or not allow_parent and '..' in parts:
        raise BundleError(f'unsafe package path {raw!r}')
    for part in parts:
        if part != '..':
            am._safe_name(part)
    candidate = Path(os.path.abspath(base / raw))
    if not candidate.is_relative_to(boundary) or candidate.resolve(strict=True) != candidate:
        raise BundleError(f'package path escapes its verified source root: {raw!r}')
    return candidate


def _hosted_pin(name: str, entry: dict, mirrors: dict[str, str]) -> tuple[str, str, str, str]:
    description = entry['description']
    if (not isinstance(description, dict) or set(description) != {'name', 'url', 'sha256'}
            or description['name'] != name or not isinstance(description['sha256'], str)
            or not _SHA256.fullmatch(description['sha256'])):
        raise BundleError(f'{name}: hosted dependency requires its locked name, URL, and archive SHA-256')
    url = _https_base(description['url'])
    return name, entry['version'], mirrors.get(url, url), description['sha256']


def _git_pin(name: str, description: dict) -> tuple[str, str, str]:
    if (not isinstance(description, dict) or set(description) != {'url', 'path', 'ref', 'resolved-ref'}
            or not isinstance(description['ref'], str)
            or not isinstance(description['resolved-ref'], str)
            or not _REVISION.fullmatch(description['resolved-ref'])):
        raise BundleError(f'{name}: Git dependency requires a locked URL, subdirectory and full resolved commit')
    ref = description['ref']
    if re.fullmatch(r'[0-9a-fA-F]{40}', ref) and ref.lower() != description['resolved-ref']:
        raise BundleError(f'{name}: explicit Git commit ref disagrees with resolved-ref')
    subdirectory = description['path']
    if not isinstance(subdirectory, str):
        raise BundleError(f'{name}: invalid Git dependency subdirectory')
    if subdirectory != '.':
        am._safe_name(subdirectory)
        if not _portable_package_file(subdirectory):
            raise BundleError(f'{name}: Git dependency subdirectory is reserved')
    return _https_base(description['url']), description['resolved-ref'], subdirectory


def _check_package(directory: Path, name: str, version: str) -> None:
    metadata = _yaml_mapping(directory / 'pubspec.yaml')
    if metadata.get('name') != name or metadata.get('version', '0.0.0') != version:
        raise BundleError(f'{name}: package metadata differs from the locked name and version {version}')


@dataclass(frozen=True)
class PrefetchedPackages:
    hosted: dict[tuple[str, str, str, str], Path]
    git: dict[tuple[str, str], Path]

    def fetch_git(self, repository: VerifiedRepository, revision: str) -> None:
        source = self.git.get((repository.url, revision))
        if source is None:
            raise BundleError(f'{repository.url}: Git commit {revision} was not prefetched')
        repository.fetch(revision, local_transport=source)


def prefetch_packages(work: Path, locks: tuple[bytes, ...], mirrors: dict[str, str]) -> PrefetchedPackages:
    home = work / 'home'
    home.mkdir(parents=True)
    env = _git_environment(home)
    inputs = PrefetchedPackages({}, {})
    nested = work / 'submodules'
    nested.mkdir()

    def fetch_git(repository: VerifiedRepository, revision: str) -> None:
        key = (repository.url, revision)
        if key in inputs.git:
            inputs.fetch_git(repository, revision)
        else:
            try:
                repository.fetch(revision)
            except (BundleError, OSError, subprocess.SubprocessError):
                raise BundleError(f'{repository.url}: failed to fetch or verify Git commit {revision}') from None
            inputs.git[key] = repository.directory

    for index, data in enumerate(locks):
        lock = work / f'{index}.lock'
        lock.write_bytes(data)
        for name, entry in _locked_packages(lock).items():
            version = entry['version']
            package = work / 'check'
            if entry['source'] == 'hosted':
                pin = _hosted_pin(name, entry, mirrors)
                if pin in inputs.hosted:
                    continue
                archive = work / f'{len(inputs.hosted)}.tar.gz'
                try:
                    _fetch_hosted(*pin, archive)
                except HTTPError as error:
                    error.close()
                    raise BundleError(f'{pin[2]}: {name} {version} download failed with HTTP {error.code}') from None
                except (OSError, HTTPException) as error:
                    raise BundleError(f'{pin[2]}: {name} {version} download failed ({type(error).__name__})') from None
                _extract_hosted(archive, package)
                inputs.hosted[pin] = archive
            elif entry['source'] == 'git':
                url, revision, path = _git_pin(name, entry['description'])
                repository = VerifiedRepository(work / f'{index}-{name}.git', url, env)
                fetch_git(repository, revision)
                repository.export(revision, package, nested, include=_portable_package_file, subdirectory=path,
                                  fetch_git=fetch_git)
            else:
                continue
            _check_package(package, name, version)
            shutil.rmtree(package)
    return inputs


def _seed_resolution(root: Path, group: str, install: Path, cache: Path, work: Path,
                     env: dict[str, str], mirrors: dict[str, str],
                     source_members: Collection[str], packages: PrefetchedPackages | None = None) -> dict[str, PackageRoot]:
    def verified_source(package: Path) -> PackageRoot:
        if (package / 'pubspec.yaml').relative_to(install).as_posix() not in source_members:
            raise BundleError(f'{package}: package pubspec is outside the verified shipping source')
        return PackageRoot(package, package)

    expected = {name: verified_source(path) for name, path in _workspace_packages(root).items()}
    nested = work / 'submodules'
    nested.mkdir(parents=True)
    repos = {}
    locked = _locked_packages(root / 'pubspec.lock')
    for name, entry in locked.items():
        if name in expected:
            raise BundleError(f'{name}: resolved lock duplicates a workspace package')
        source, version, description = (entry['source'], entry['version'], entry['description'])
        installed = install / 'tool-packages' / group / name
        if source == 'hosted':
            pin = _hosted_pin(name, entry, mirrors)
            url = description['url']
            archive = work / f'{name}.tar.gz'
            digest = description['sha256']
            if packages is None:
                _fetch_hosted(*pin, archive)
            else:
                if pin not in packages.hosted:
                    raise BundleError(f'{name}: locked hosted package was not prefetched')
                _pinned_file(packages.hosted[pin], archive, digest, _MAX_FILE)
            package = cache / 'hosted' / _cache_host(url) / f'{name}-{version}'
            _extract_hosted(archive, package)
            archive.unlink()
            sidecar = cache / 'hosted-hashes' / _cache_host(url) / f'{name}-{version}.sha256'
            sidecar.parent.mkdir(parents=True, exist_ok=True)
            sidecar.write_text(digest, encoding='ascii')
            expected[name] = PackageRoot(package, installed, copy=True)
        elif source == 'git':
            url, revision, subdirectory = _git_pin(name, description)
            repo_name = urlsplit(url).path.rsplit('/', 1)[-1].removesuffix('.git')
            repo_name = re.sub(r'[^A-Za-z0-9._-]', '_', repo_name)[:50]
            if not repo_name:
                raise BundleError(f'{name}: Git dependency URL has no repository name')
            url_hash = hashlib.sha1(url.encode('utf-8')).hexdigest()
            if url not in repos:
                repos[url] = VerifiedRepository(cache / 'git/cache' / f'{repo_name}-{url_hash}', url, env)
            repository = repos[url]
            if packages is None:
                repository.fetch(revision)
            else:
                packages.fetch_git(repository, revision)
            checkout = cache / 'git' / f'{repo_name}-{revision}'
            package = checkout / subdirectory
            repository.export(revision, package, nested, include=_portable_package_file, subdirectory=subdirectory,
                              fetch_git=packages.fetch_git if packages else None)
            package_list = checkout / '.git/pub-packages'
            package_list.parent.mkdir(parents=True, exist_ok=True)
            prior = package_list.read_text().splitlines() if package_list.exists() else []
            package_list.write_text('\n'.join([*prior, subdirectory]), encoding='utf-8')
            expected[name] = PackageRoot(package, installed, copy=True)
        elif source == 'path':
            if (not isinstance(description, dict) or set(description) != {'path', 'relative'}
                    or description['relative'] != 'true'):
                raise BundleError(f'{name}: only confined relative path dependencies may ship')
            boundary = install if group == 'cli' else install / 'flutter'
            package = _local_path(description['path'], root, boundary, allow_parent=True)
            expected[name] = verified_source(package)
        elif source == 'sdk' and description == 'dart':
            sdk_root = install / DART_SDK
            sdk_packages = _yaml_mapping(sdk_root / 'sdk_packages.yaml').get('packages')
            sdk_package = sdk_packages.get(name) if isinstance(sdk_packages, dict) else None
            if not isinstance(sdk_package, dict) or 'path' not in sdk_package:
                raise BundleError(f'{name}: package is absent from the verified Dart SDK map')
            package = _local_path(sdk_package['path'], sdk_root, sdk_root, allow_parent=False)
            expected[name] = PackageRoot(package, package)
        else:
            raise BundleError(f'{name}: unsupported tool package source {source!r}')
        _check_package(expected[name].resolved, name, version)
    return expected


def _resolution_path(uri: str, base: Path, *, rooted: bool) -> Path:
    if not isinstance(uri, str) or any(ord(c) <= 32 or ord(c) >= 127 for c in uri):
        raise BundleError('expected a printable package URI')
    parsed = urlsplit(uri)
    if parsed.netloc or parsed.query or parsed.fragment or parsed.scheme not in (('', 'file') if rooted else ('',)):
        raise BundleError(f'unsupported package URI {uri!r}')
    path = unquote(parsed.path, errors='strict')
    if (any(char in path for char in ('\\', '%', ':')) or path.startswith('//')
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
            or re.search(r'%(?:2f|5c|2e)', parsed.path, re.IGNORECASE)
            or path.startswith('/') != (parsed.scheme == 'file')):
        raise BundleError(f'ambiguous package URI {uri!r}')
    return Path(os.path.abspath(base / path))


def _relocate_config(config: Path, install: Path, expected: dict[str, PackageRoot]) -> bytes:
    original = ac.strict_loads(config.read_bytes())
    if (not isinstance(original, dict) or original.get('configVersion') != 2
            or not isinstance(original.get('packages'), list)):
        raise BundleError('the pinned SDK did not emit a v2 package configuration')
    packages = {}
    for row in original['packages']:
        if (not isinstance(row, dict) or not {'name', 'rootUri', 'packageUri'} <= set(row)
                or set(row) - {'name', 'rootUri', 'packageUri', 'languageVersion'}
                or not isinstance(row['name'], str)):
            raise BundleError('invalid package configuration entry from Pub')
        name = row['name']
        package = expected.get(name)
        if package is None or name in packages:
            raise BundleError(f'{name}: duplicate or unaccounted package in the pinned resolution')
        path = _resolution_path(row['rootUri'], config.parent, rooted=True)
        if path != package.resolved or path.resolve(strict=True) != path:
            raise BundleError(f'{name}: Pub resolved a different package root from its verified input')
        library = _resolution_path(row['packageUri'], path, rooted=False)
        if (not library.is_relative_to(path) or library.resolve() != library
                or '..' in unquote(row['packageUri']).split('/')):
            raise BundleError(f'{name}: package URI escapes its verified root')
        if 'languageVersion' in row and (not isinstance(row['languageVersion'], str)
                                         or not re.fullmatch(r'[0-9]+\.[0-9]+', row['languageVersion'])):
            raise BundleError(f'{name}: invalid Pub language version')
        if not package.installed.is_relative_to(install):
            raise BundleError(f'{name}: relocated package root escapes the installation')
        relative = os.path.relpath(package.installed, config.parent).replace(os.sep, '/')
        root_uri = quote(relative, safe='/') + '/'
        if _resolution_path(root_uri, config.parent, rooted=False) != package.installed:
            raise BundleError(f'{name}: relocated package URI does not round-trip')
        packages[name] = {**row, 'rootUri': root_uri}
    if packages.keys() != expected.keys():
        raise BundleError('Pub resolution omitted locked or workspace packages: ' +
                          ', '.join(sorted(expected.keys() - packages.keys())))
    return canonical_json({'configVersion': 2, 'packages': [packages[name] for name in sorted(packages)]})


def _sdk_host() -> str:
    machine = platform.machine().lower()
    arch = {'aarch64': 'arm64', 'arm64': 'arm64', 'x86_64': 'x64', 'amd64': 'x64'}.get(machine)
    return f'{sys.platform}-{arch}'


def _extract_sdk(archive: Path, install: Path, host: str) -> Path:
    cache = install / 'flutter/bin/cache'
    with zipfile.ZipFile(archive) as zipped:
        infos = zipped.infolist()
        if len(infos) > 50000 or sum(info.file_size for info in infos) > 4 * _MAX_SDK:
            raise BundleError('native Dart SDK archive exceeds extraction limits')
        entries = am.measure_zip(archive, sdk_host=host)
        dart = entries.get('dart-sdk/bin/dart')
        if not dart or dart.kind != 'F' or not dart.executable:
            raise BundleError('native Dart SDK archive lacks the executable Dart VM')
        for name, entry in entries.items():
            if name == 'LICENSE.dart_sdk_archive.md':
                continue
            if not name.startswith('dart-sdk/'):
                raise BundleError(f'{name}: SDK member outside dart-sdk/')
            target = cache / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if entry.kind == 'L':
                target.symlink_to(entry.link)
            else:
                with zipped.open(name) as handle, target.open('xb') as output:
                    _copy_exact(handle, output, entry.size)
                target.chmod(0o755 if entry.executable else 0o644)
    return install / DART_SDK / 'bin/dart'


def _network_disabled() -> list[str]:
    if sys.platform == 'darwin':
        return ['/usr/bin/sandbox-exec', '-p', '(version 1) (allow default) (deny network*)']
    if sys.platform == 'linux':
        unshare = shutil.which('unshare')
        if unshare:
            return [unshare, '--user', '--map-root-user', '--net', '--']
    raise BundleError('tooling bundle production requires macOS sandbox-exec or a Linux network namespace')


def _resolve(root: Path, group: str, install: Path, dart: Path, work: Path,
             env: dict[str, str], mirrors: dict[str, str], source_members: Collection[str],
             packages: PrefetchedPackages | None = None) -> None:
    cache = work / 'pub-cache'
    expected = _seed_resolution(root, group, install, cache, work, env, mirrors, source_members, packages)
    pub_env = {**env, 'PUB_CACHE': str(cache), 'FLUTTER_ROOT': str(install / 'flutter'),
               'CI': 'true', 'DART_SUPPRESS_ANALYTICS': 'true', 'GIT_ALLOW_PROTOCOL': ''}
    lock = root / 'pubspec.lock'
    prior = ac._sha256_file(lock)
    _run([*_network_disabled(), str(dart), 'pub', 'get', '--offline', '--enforce-lockfile', '--no-precompile'],
         env=pub_env, cwd=root)
    if ac._sha256_file(lock) != prior:
        raise BundleError(f'{group}: clean resolution changed the locked bytes')
    config = root / _CONFIG
    relocated = _relocate_config(config, install, expected)
    for package in expected.values():
        if package.copy:
            shutil.copytree(package.resolved, package.installed, ignore=shutil.ignore_patterns('.git'))
    config.write_bytes(relocated)


def _run_probe(dart: Path, tool: Path, work: Path, env: dict[str, str],
               program: str, *arguments: str) -> None:
    empty = work / 'empty-pub-cache'
    empty.mkdir(exist_ok=True)
    script = work / 'import_probe.dart'
    script.write_text(program, encoding='utf-8')
    output = _run([*_network_disabled(), str(dart), '--disable-dart-dev',
                   f'--packages={tool / _CONFIG}', str(script), *arguments],
                  env={**env, 'PUB_CACHE': str(empty), 'CI': 'true', 'DART_SUPPRESS_ANALYTICS': 'true'}, cwd=tool)
    if output != b'authenticated package probe passed\n' or any(empty.iterdir()):
        raise BundleError(f'{tool}: offline package import and resource probe failed')


def _probe_packages(dart: Path, install: Path, work: Path, env: dict[str, str]) -> None:
    _run_probe(dart, install, work, env, """
import 'package:path/path.dart' as paths;
import 'package:shorebird_build_trace/shorebird_build_trace.dart';

void main() {
  if (BuildTracer.current != null || paths.basename('cli/package') != 'package') {
    throw StateError('unexpected CLI imports');
  }
  print('authenticated package probe passed');
}
""")
    _run_probe(dart, install / FLUTTER_TOOL, work, env, """
import 'dart:io';
import 'package:package_config/package_config.dart';
import 'package:shorebird_build_trace/shorebird_build_trace.dart';

Future<void> main(List<String> arguments) async {
  final config = await loadPackageConfigUri(Uri.file(arguments.single));
  final images = config['flutter_template_images']!;
  final templates = Directory.fromUri(images.root.resolve('templates/'));
  final resource = templates.listSync(recursive: true).whereType<File>().first;
  if (resource.readAsBytesSync().isEmpty || BuildTracer.current != null) {
    throw StateError('unexpected Flutter imports or template resource');
  }
  print('authenticated package probe passed');
}
""", str(install / FLUTTER_TOOL / _CONFIG))


def _write_zip(path: Path, root: Path, files: Iterator[Path]) -> dict[str, am.Member]:
    path.parent.mkdir(parents=True, exist_ok=True)
    names = sorted((file.relative_to(root).as_posix() for file in files), key=str.encode)
    am._namespace(dict.fromkeys(names, 'F'))
    if len(names) != len(set(names)):
        raise BundleError('duplicate archive members')
    with zipfile.ZipFile(path, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in names:
            source = root / name
            mode = source.lstat().st_mode
            if not stat.S_ISREG(mode):
                raise BundleError(f'{name}: portable tooling bundles require regular files')
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | (0o755 if mode & 0o111 else 0o644)) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            info.file_size = source.stat().st_size
            with source.open('rb') as handle, archive.open(info, 'w') as output:
                shutil.copyfileobj(handle, output, _CHUNK)
    return am.measure_zip(path)


def _files(root: Path) -> Iterator[Path]:
    for path in root.rglob('*'):
        if path.is_symlink() or not path.is_dir():
            yield path


def _mirrors(values: list[list[str]]) -> dict[str, str]:
    result = {}
    for repository, mirror in values:
        repository = _https_base(repository)
        if repository in result:
            raise BundleError(f'{repository}: duplicate explicit mirror')
        result[repository] = _https_base(mirror)
    return result


def _compile_ios_linker(dart: Path, source: Path, env: dict[str, str]) -> None:
    # The linker uses only relative imports and the SDK. Keep pub and ambient
    # package configurations out of this private, digest-checked source tree.
    output = source / 'ios_linker'
    isolated = {**env, 'CI': 'true', 'DART_SUPPRESS_ANALYTICS': 'true'}
    sandbox = _network_disabled()
    _run([*sandbox, str(dart), 'compile', 'exe', 'bin/ios_linker.dart', '-o', str(output)],
         cwd=source, env=isolated)
    probe = subprocess.run([*sandbox, str(output)], cwd=source, env=isolated, capture_output=True, timeout=30)
    if probe.returncode != 64 or b'ios_linker link ' not in probe.stderr:
        raise BundleError('the pinned SDK did not produce a runnable ios_linker')


def build_archives(selection: dict, description: dict, *, private: Path, payload: Path, sdk_host: str,
                   sdk_source: Path, sdk_sha256: str, flutter_pubspec_lock: Path,
                   flutter_pubspec_lock_sha256: str, mirrors: dict[str, str],
                   local_workspace: Path | None = None, packages: PrefetchedPackages | None = None,
                   ios_linker_source: Path | None = None) -> list[dict]:
    if sdk_host != _sdk_host() or sys.platform not in ('darwin', 'linux'):
        raise BundleError('the pinned SDK must match the macOS or Linux producer host')
    work = private / 'work'
    home = work / 'home'
    home.mkdir(parents=True)
    env = _git_environment(home)
    install = private / 'install'
    install.mkdir()
    source_proof = _verified_sources(selection, install, work, env, local_workspace=local_workspace)
    sources = _write_zip(payload / BOOTSTRAP_SOURCES, install, _files(install))
    flutter_tool = install / FLUTTER_TOOL
    flutter_lock = _pinned_file(flutter_pubspec_lock, flutter_tool / 'pubspec.lock',
                                flutter_pubspec_lock_sha256, _MAX_METADATA)
    sdk_archive = work / 'sdk.zip'
    sdk_digest = _pinned_file(sdk_source, sdk_archive, sdk_sha256, _MAX_SDK)
    dart = _extract_sdk(sdk_archive, install, sdk_host)
    if ios_linker_source is not None:
        if sdk_host != 'darwin-arm64' or selection['security_profile'] != 'hardened':
            raise BundleError('ios_linker requires the hardened native Darwin arm64 SDK')
        _compile_ios_linker(dart, ios_linker_source, env)
    _resolve(install, 'cli', install, dart, work / 'cli-resolution', env, mirrors, sources, packages)
    _resolve(flutter_tool, 'flutter', install, dart, work / 'flutter-resolution', env, mirrors, sources, packages)
    shutil.rmtree(work / 'cli-resolution')
    shutil.rmtree(work / 'flutter-resolution')
    install = install.rename(private / 'relocated install')
    flutter_tool = install / FLUTTER_TOOL
    _probe_packages(install / DART_SDK / 'bin/dart', install, work, env)
    packages = _write_zip(payload / BOOTSTRAP_PACKAGES, install, iter((
        install / _CONFIG, flutter_tool / _CONFIG, flutter_tool / 'pubspec.lock',
        *_files(install / 'tool-packages'),
    )))
    if sources.keys() & packages.keys():
        raise BundleError('source and dependency archive ownership overlaps')
    am._namespace({**dict.fromkeys(sources, 'F'), **dict.fromkeys(packages, 'F')})
    dependencies_proof = {'cli_lock_sha256': source_proof['cli_lock_sha256'],
                          'flutter_lock_sha256': flutter_lock,
                          'sdk_host': sdk_host, 'sdk_sha256': sdk_digest}
    return [producer.measure_output(selection, description, payload, route, 'any', 'any', None,
                                   tooling_proof=proof)
            for route, proof in ((BOOTSTRAP_SOURCES, source_proof), (BOOTSTRAP_PACKAGES, dependencies_proof))]


def build(args: argparse.Namespace) -> Path:
    selection, description = producer._production_selection(args)
    mirrors = _mirrors(args.pub_mirror)
    destination = args.output.parent.resolve() / args.output.name
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='bootstrap-bundles-', dir=destination.parent) as temporary:
        private = Path(temporary)
        stage = private / 'output'
        payload = stage / 'payload'
        outputs = build_archives(selection, description, private=private, payload=payload, sdk_host=args.sdk_host,
                                 sdk_source=args.sdk_archive, sdk_sha256=args.sdk_sha256,
                                 flutter_pubspec_lock=args.flutter_pubspec_lock,
                                 flutter_pubspec_lock_sha256=args.flutter_pubspec_lock_sha256, mirrors=mirrors)
        producer._write_object(stage / 'records/bootstrap-tooling.json',
                               canonical_json(producer.producer_record(selection, outputs)))
        producer.publish_ready(stage, destination)
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace-root', type=Path, default=ac.ROOT)
    parser.add_argument('--profile', required=True, choices=('hardened', 'hardened-diversified'))
    parser.add_argument('--upstream-engine-revision', required=True)
    parser.add_argument('--release-root')
    parser.add_argument('--release-pins')
    parser.add_argument('--min-delegations-version', type=int, default=0)
    parser.add_argument('--diversification-profile')
    parser.add_argument('--flutter-pubspec-lock', required=True, type=Path)
    parser.add_argument('--flutter-pubspec-lock-sha256', required=True)
    parser.add_argument('--sdk-host', required=True, choices=('darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64'))
    parser.add_argument('--sdk-archive', required=True, type=Path)
    parser.add_argument('--sdk-sha256', required=True, help='SHA-256 from the authenticated producer SDK record')
    parser.add_argument('--pub-mirror', action='append', nargs=2, default=[], metavar=('REPOSITORY', 'MIRROR'))
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        output = build(args)
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile,
            producer.ht.ToolchainError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    print(output)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
