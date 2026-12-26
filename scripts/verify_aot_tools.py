#!/usr/bin/env python3
"""Check the workspace AOT mirrors offline or pin a reviewed public commit."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REMOTE = 'https://github.com/tony-cloud/aot-tools.git'
PATCH_TOOLS = 'packages/open_aot_patch_tools'
LINKER = 'tools/ios_linker'
FIXTURE = ('packages/shorebird_code_push_protocol/test/fixtures/'
           'selection-v3/content/interpreter-artifact.json')
SCOPES = (PATCH_TOOLS, LINKER, FIXTURE)


def git(repo, *args):
    return subprocess.check_output(
        ['git', '-C', repo, *args],
        env={**os.environ, 'GIT_NO_LAZY_FETCH': '1', 'GIT_NO_REPLACE_OBJECTS': '1'},
    )


def included(path):
    if ('\\' in path or '\0' in path or
            any(part in ('', '.', '..') for part in path.split('/'))):
        raise ValueError(f'Unsafe path: {path!r}')
    if path.startswith(LINKER + '/scripts/') and path.endswith('.py'):
        return False
    return (path == FIXTURE or path.startswith(PATCH_TOOLS + '/') or
            path.startswith(LINKER + '/'))


def workspace_files(root):
    files = {}
    for scope in SCOPES:
        repo = root if scope == LINKER else root / 'shorebird'
        if repo.is_symlink() or git(repo, 'rev-parse', '--show-prefix') != b'\n':
            raise ValueError(f'Expected a Git checkout at {repo}')
        for entry in git(repo, 'ls-files', '--stage', '-z', '--', scope).split(b'\0'):
            if not entry:
                continue
            info, raw = entry.split(b'\t', 1)
            path = raw.decode()
            if not included(path):
                continue
            mode, _, stage = info.split()
            file = repo / path
            if (mode not in (b'100644', b'100755') or stage != b'0' or
                    file.resolve() != file or not file.is_file()):
                raise ValueError(f'Missing, unsafe or unmerged mirror file: {file}')
            files[path] = hashlib.sha256(file.read_bytes()).hexdigest()
    return files


def source_files(source, commit):
    if git(source, 'config', '--get', 'remote.origin.url').decode().strip() != REMOTE:
        raise ValueError(f'Expected origin {REMOTE}')
    if git(source, 'cat-file', '-t', commit) != b'commit\n':
        raise ValueError(f'Expected a commit: {commit}')
    files = {}
    for entry in git(source, 'ls-tree', '-rz', commit, '--', *SCOPES).split(b'\0'):
        if not entry:
            continue
        info, raw = entry.split(b'\t', 1)
        path = raw.decode()
        if not included(path):
            continue
        mode, _, oid = info.split()
        if mode not in (b'100644', b'100755'):
            raise ValueError(f'Unsafe public file: {path}')
        blob = git(source, 'cat-file', 'blob', oid.decode())
        files[path] = hashlib.sha256(blob).hexdigest()
    return dict(sorted(files.items()))


def compare(expected, actual, label):
    differences = sorted(path for path in expected.keys() | actual.keys()
                         if expected.get(path) != actual.get(path))
    if differences:
        raise ValueError(f'{label} differs at ' + ', '.join(differences))


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate key in aot-tools.lock.json')
    return result


def valid_digest(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)


def workspace_inventory(public, overrides):
    if not isinstance(overrides, dict) or list(overrides) != sorted(overrides):
        raise ValueError('Expected a sorted workspace_overrides map')
    expected = public.copy()
    for path, change in overrides.items():
        if (not included(path) or not path.startswith(PATCH_TOOLS + '/')
                or not isinstance(change, dict)
                or set(change) != {'base_sha256', 'workspace_sha256'}
                or change['base_sha256'] != public.get(path)
                or not valid_digest(change['workspace_sha256'])
                or change['workspace_sha256'] == change['base_sha256']):
            raise ValueError(f'Invalid workspace override: {path}')
        expected[path] = change['workspace_sha256']
    return expected


def verify(root, source=None, refresh=None):
    lock = root / 'aot-tools.lock.json'
    if lock.is_symlink():
        raise ValueError(f'Unsafe lock path: {lock}')
    if refresh is not None and source is None:
        raise ValueError('--refresh requires --source')
    data = {}
    if refresh is None or lock.exists():
        data = json.loads(lock.read_text(encoding='utf-8'), object_pairs_hook=unique_keys)
        if (not isinstance(data, dict)
                or set(data) - {'workspace_overrides'} != {'repository', 'commit', 'sha256'}
                or data['repository'] != REMOTE):
            raise ValueError('Invalid aot-tools lock or repository')
    commit = refresh if refresh is not None else data['commit']
    if not isinstance(commit, str) or not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('Expected a full lowercase commit ID')
    expected = source_files(source, commit) if refresh is not None else data['sha256']
    if (not isinstance(expected, dict) or list(expected) != sorted(expected)
            or FIXTURE not in expected
            or not all(any(path.startswith(scope + '/') for path in expected)
                       for scope in (PATCH_TOOLS, LINKER))
            or not all(included(path) and valid_digest(digest)
                       for path, digest in expected.items())):
        raise ValueError('Invalid or incomplete AOT file list')
    if source is not None and refresh is None:
        compare(expected, source_files(source, commit), 'Public commit')
    overrides = data.get('workspace_overrides', {})
    compare(workspace_inventory(expected, overrides), workspace_files(root), 'Workspace')
    if refresh is not None:
        data = {'repository': REMOTE, 'commit': commit, 'sha256': expected}
        if overrides:
            data['workspace_overrides'] = overrides
        lock.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
    return commit


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, help='Local aot-tools Git checkout')
    parser.add_argument('--refresh', metavar='COMMIT', help='Write a new pin from --source')
    args = parser.parse_args()
    try:
        revision = verify(ROOT, args.source, args.refresh)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f'AOT tools: {error}')
    print(f'AOT mirrors match {revision}')
