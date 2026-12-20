#!/usr/bin/env python3
r"""Prepare and apply the independently pinned direct iOS tooling overlay.

From the reviewed workspace, after committing both tool revisions:

    python3 scripts/signed_ios_overlay.py prepare \
      --frozen-workspace build/ios-managed-v3/frozen --workspace . \
      --cli-revision FULL_SHA1 --flutter-revision FULL_SHA1 \
      --output /Volumes/P4IOSV3/overlay.json

Retain the printed SHA-256 independently for install_toolchain.py. The archive
contains source and Git tree proofs. Applying it never invokes Git or runs any
code from the transfer.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from artifact_catalog import canonical_json, strict_loads


# The public gitlinks of b365381, before the producer pinned its local signer.
PUBLIC = {
    'cli_revision': '26731a429e1eb255ca72df551d729fb34c638afc',
    'flutter_revision': '0b847c5c171ead975671ada014ab0ae4e4eb8e03',
}
CLI = 'packages/shorebird_cli/lib/src/'
TOOLS = 'flutter/packages/flutter_tools/'
RELEASER = CLI + 'commands/release/ios_releaser.dart'
# The direct deployment requires the signed IPA policy from f76a17de.
SIGNED_RELEASE_SHA256 = 'd5a894d6901302540f6180c7e3348288aa36f634618e8f42f08fd1c6bbd400c7'
IDENTITY_TOKEN = b'__SHOREBIRD_SIGNED_IOS_IDENTITY__'
IDENTITY_FILES = (
    'bin/internal/shorebird_bootstrap.sh',
    'flutter/bin/internal/shorebird_bootstrap.sh',
    CLI + 'shorebird_apple_boot_mount.dart',
    TOOLS + 'lib/src/shorebird/shorebird_apple_boot_mount.dart',
    TOOLS + 'bin/shorebird_podhelper.rb',
)
FILES = frozenset({
    *IDENTITY_FILES,
    'bin/internal/shorebird_sdk_members.pl',
    'flutter/bin/internal/shorebird_sdk_members.pl',
    CLI + 'shorebird_env.dart',
    CLI + 'shorebird_artifacts.dart',
    RELEASER,
    TOOLS + 'lib/src/cache.dart',
    TOOLS + 'lib/src/shorebird/shorebird_artifact_pins.dart',
    TOOLS + 'lib/src/shorebird/shorebird_artifact_origins.dart',
    TOOLS + 'templates/module/ios/library/Flutter.tmpl/podhelper.rb.tmpl',
    TOOLS + 'templates/module/ios/host_app_ephemeral_cocoapods/Podfile.copy.tmpl',
})
REPOS = {'cli_revision': 'shorebird', 'flutter_revision': 'flutter'}
MAX_ARCHIVE = 8 * 1024 * 1024
MAX_SOURCE = 1024 * 1024


class OverlayError(ValueError):
    pass


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _git_id(kind, data):
    return hashlib.sha1(f'{kind} {len(data)}\0'.encode() + data).hexdigest()


def _git(repo, *args):
    result = subprocess.run(
        ['/usr/bin/git', '--no-replace-objects', '-C', str(repo), *args],
        env={'PATH': os.defpath, 'LC_ALL': 'C', 'GIT_CONFIG_NOSYSTEM': '1',
             'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_ALLOW_PROTOCOL': '', 'GIT_NO_LAZY_FETCH': '1'},
        stdout=subprocess.PIPE, check=True, timeout=30,
    )
    return result.stdout


def _tree(data):
    """Read one raw Git tree without interpreting names as filesystem paths."""
    result = {}
    offset = 0
    while offset < len(data):
        end = data.index(b'\0', offset)
        mode, name = data[offset:end].decode().split(' ', 1)
        oid = data[end + 1:end + 21]
        if (len(oid) != 20 or not name or name in ('.', '..') or '/' in name or name in result):
            raise OverlayError('invalid Git tree in overlay')
        result[name] = (mode, oid.hex())
        offset = end + 21
    return result


def _changes(read, old, new, allowed, tests=None, prefix=''):
    """Walk only changed tree branches. A changed leaf must replace a regular file."""
    before = _tree(read('tree', old, public=True))
    after = _tree(read('tree', new))
    for name in sorted(before.keys() | after.keys()):
        path = prefix + name
        if before.get(name) == after.get(name):
            continue
        if name not in before or name not in after:
            raise OverlayError(f'unexpected Git addition or removal at {path}')
        mode, left = before[name]
        new_mode, right = after[name]
        if mode != new_mode:
            raise OverlayError(f'changed Git mode at {path}')
        if mode == '40000':
            if path == tests:
                continue
            if any(item.startswith(path + '/') for item in allowed):
                yield from _changes(read, left, right, allowed, tests, path + '/')
                continue
        elif mode == '100644' and path in allowed:
            yield path, (left, right)
            continue
        raise OverlayError(f'unapproved Git change at {path}')


def _projection(base, reviewed, objects, *, frozen=None, workspace=None):
    """Bind each old/new blob to its commit, even on an offline installer."""
    used = set()
    result = {}
    for key, folder in REPOS.items():
        prefix = 'flutter/' if folder == 'flutter' else ''
        tests = 'packages/flutter_tools/test' if prefix else 'packages/shorebird_cli/test'
        pin = 'bin/internal/shorebird_artifact_trust.json' if prefix else 'bin/internal/flutter.version'
        approved = {name.removeprefix(prefix) for name in FILES if name.startswith('flutter/') == bool(prefix)}

        def read(kind, oid, *, public=False):
            if not isinstance(oid, str) or not re.fullmatch('[0-9a-f]{40}', oid):
                raise OverlayError('expected a full Git object ID')
            used.add(oid)
            if oid not in objects and workspace is not None:
                root_dir = frozen if public or private_pin else workspace
                raw = _git(root_dir / folder, 'cat-file', kind, oid)
                objects[oid] = base64.b64encode(raw).decode()
            if not isinstance(objects.get(oid), str):
                raise OverlayError(f'missing Git proof for {oid}')
            raw = base64.b64decode(objects[oid], validate=True)
            if _git_id(kind, raw) != oid:
                raise OverlayError(f'incorrect Git proof for {oid}')
            return raw

        def root(revision):
            header = read('commit', revision).split(b'\n', 1)[0]
            if not re.fullmatch(rb'tree [0-9a-f]{40}', header):
                raise OverlayError('invalid Git commit')
            return header[5:].decode()

        private_pin = True
        public = root(PUBLIC[key])
        private = dict(_changes(read, public, root(base[key]), {pin}))
        if private.keys() != {pin} or (not prefix and private[pin][1] !=
                _git_id('blob', (base['flutter_revision'] + '\n').encode())):
            raise OverlayError(f'unexpected frozen {folder} producer pin')
        private_pin = False
        changes = dict(_changes(read, public, root(reviewed[key]), approved, tests))
        if changes.keys() != approved:
            raise OverlayError(f'incomplete reviewed {folder} changes: {min(approved - changes.keys())}')
        result.update({prefix + name: pair for name, pair in changes.items()})
    if used != objects.keys():
        raise OverlayError('unused Git proof in overlay')
    return result


def _check_source(name, data, oid):
    if not data or len(data) > MAX_SOURCE or b'\0' in data or _git_id('blob', data) != oid:
        raise OverlayError(f'{name}: source differs from the reviewed Git blob')
    if data.count(IDENTITY_TOKEN) != int(name in IDENTITY_FILES):
        raise OverlayError(f'{name}: unexpected signing identity placeholder count')
    if name == RELEASER and _sha256(data) != SIGNED_RELEASE_SHA256:
        raise OverlayError('the direct CLI must require a signed distribution IPA')


def prepare(frozen: Path, workspace: Path, reviewed: dict) -> bytes:
    base = {key: _git(frozen / folder, 'rev-parse', '--verify', 'HEAD').decode().strip()
            for key, folder in REPOS.items()}
    objects = {}
    changes = _projection(base, reviewed, objects, frozen=frozen, workspace=workspace)
    sources = {}
    for name, (_, oid) in changes.items():
        repo = workspace / ('flutter' if name.startswith('flutter/') else 'shorebird')
        data = _git(repo, 'cat-file', 'blob', oid)
        _check_source(name, data, oid)
        sources[name] = data.decode()
    archive = canonical_json({'schema_version': 1, 'base': base, 'reviewed': reviewed,
                              'objects': objects, 'sources': sources})
    if len(archive) > MAX_ARCHIVE:
        raise OverlayError('overlay exceeds its size limit')
    return archive


def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OverlayError(f'{path}: expected a single regular file')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise OverlayError(f'{path}: exceeds its size limit')
        return data


def apply(stage: Path, overlay: Path, expected_sha256: str, selection: dict) -> dict:
    raw = _read(overlay, MAX_ARCHIVE)
    if _sha256(raw) != expected_sha256:
        raise OverlayError('overlay differs from the independent SHA-256 pin')
    archive = strict_loads(raw)
    if (not isinstance(archive, dict) or canonical_json(archive) != raw
            or archive.keys() != {'schema_version', 'base', 'reviewed', 'objects', 'sources'}
            or type(archive['schema_version']) is not int or archive['schema_version'] != 1
            or any(not isinstance(archive[key], dict) for key in ('base', 'reviewed', 'objects', 'sources'))
            or archive['sources'].keys() != FILES or archive['reviewed'].keys() != REPOS.keys()
            or not all(isinstance(data, str) for data in archive['sources'].values())):
        raise OverlayError('invalid direct iOS overlay')
    base = archive['base']
    if (base != {key: selection[key] for key in REPOS}
            or any(not isinstance(value, str) or not re.fullmatch('[0-9a-f]{40}', value)
                   for value in base.values())):
        raise OverlayError('overlay does not match the producer selection')
    if not stat.S_ISDIR(stage.lstat().st_mode):
        raise OverlayError('expected a real staging directory')
    changes = _projection(base, archive['reviewed'], archive['objects'])
    files = {}
    # Check the whole projection before modifying the installer's private stage.
    for name, (old, new) in changes.items():
        path = stage / name
        parent = stage
        for part in Path(name).parts[:-1]:
            parent /= part
            if not stat.S_ISDIR(parent.lstat().st_mode):
                raise OverlayError(f'{name}: expected real staging directories')
        before = _read(path, MAX_SOURCE)
        if path.lstat().st_mode & 0o111 or _git_id('blob', before) != old:
            raise OverlayError(f'{name}: staged source differs from the frozen Git blob')
        after = archive['sources'][name].encode()
        _check_source(name, after, new)
        files[name] = {'old_sha256': _sha256(before), 'new_sha256': _sha256(after)}
    for name in files:
        fd = os.open(stage / name, os.O_WRONLY | os.O_NOFOLLOW | os.O_TRUNC)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(archive['sources'][name].encode())
    return {'schema_version': 1, 'base': base, 'reviewed': archive['reviewed'], 'files': files}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=['prepare'])
    parser.add_argument('--frozen-workspace', required=True, type=Path)
    parser.add_argument('--workspace', required=True, type=Path)
    parser.add_argument('--cli-revision', required=True)
    parser.add_argument('--flutter-revision', required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    reviewed = {key: getattr(args, key) for key in REPOS}
    raw = prepare(args.frozen_workspace, args.workspace, reviewed)
    with args.output.open('xb') as stream:
        stream.write(raw)
    print(_sha256(raw))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f'signed iOS overlay: {error}')
