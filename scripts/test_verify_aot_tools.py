#!/usr/bin/env python3
"""Exercise the AOT mirror gate using local Git repositories."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from verify_aot_tools import FIXTURE, LINKER, PATCH_TOOLS, REMOTE, verify


def git(repo, *args):
    return subprocess.check_output([
        'git', '-C', repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.com',
        '-c', 'commit.gpgSign=false', *args,
    ]).decode().strip()


def track(repo, path):
    file = repo / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(path)
    git(repo, 'add', '-f', '--', path)
    return file


class MirrorTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / 'workspace'
        self.cli = self.root / 'shorebird'
        self.source = self.root.parent / 'public'
        for repo in (self.root, self.cli, self.source):
            repo.mkdir()
            git(repo, 'init', '-q')
        git(self.source, 'remote', 'add', 'origin', REMOTE)
        self.lock = self.root / 'aot-tools.lock.json'
        self.patch = track(self.cli, PATCH_TOOLS + '/pubspec.yaml')
        self.fixture = track(self.cli, FIXTURE)
        self.linker = track(self.root, LINKER + '/lib/main.dart')
        track(self.root, LINKER + '/scripts/local.py')
        track(self.cli, FIXTURE + '.other')
        for file in (self.patch, self.fixture, self.linker):
            track(self.source, file.read_text())
        git(self.source, 'commit', '-qm', 'initial')
        self.commit = git(self.source, 'rev-parse', 'HEAD')
        verify(self.root, self.source, self.commit)

    def test_offline_and_public_objects(self):
        (self.source / FIXTURE).write_text('dirty')
        (self.patch.parent / 'untracked').write_text('generated')
        self.assertEqual(verify(self.root, self.source), self.commit)
        self.source.rename(self.root.parent / 'absent')
        self.assertEqual(verify(self.root), self.commit)

    def test_worktree_change_and_failed_refresh(self):
        original = self.lock.read_bytes()
        self.patch.write_text('changed')
        with self.assertRaisesRegex(ValueError, 'pubspec.yaml'):
            verify(self.root)
        with self.assertRaisesRegex(ValueError, 'pubspec.yaml'):
            verify(self.root, self.source, self.commit)
        self.assertEqual(self.lock.read_bytes(), original)

    def add_overrides(self):
        data = json.loads(self.lock.read_text())
        self.patch.write_text('workspace patch')
        added = track(self.cli, PATCH_TOOLS + '/test/security_test.dart')
        overrides = data['workspace_overrides'] = {}
        for file in (self.patch, added):
            path = file.relative_to(self.cli).as_posix()
            overrides[path] = {
                'base_sha256': data['sha256'].get(path),
                'workspace_sha256': hashlib.sha256(file.read_bytes()).hexdigest(),
            }
        self.lock.write_text(json.dumps(data, indent=2) + '\n')
        return added

    def test_overrides_preserve_public_inventory_and_refresh(self):
        self.add_overrides()
        original = self.lock.read_bytes()
        self.assertEqual(verify(self.root), self.commit)
        self.assertEqual(verify(self.root, self.source), self.commit)
        verify(self.root, self.source, self.commit)
        self.assertEqual(self.lock.read_bytes(), original)

        path = self.patch.relative_to(self.cli)
        (self.source / path).write_bytes(self.patch.read_bytes())
        git(self.source, 'commit', '-qam', 'public change')
        new_commit = git(self.source, 'rev-parse', 'HEAD')
        with self.assertRaisesRegex(ValueError, 'Invalid workspace override'):
            verify(self.root, self.source, new_commit)
        self.assertEqual(self.lock.read_bytes(), original)
        data = json.loads(original)
        data['commit'] = new_commit
        self.lock.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'Public commit differs'):
            verify(self.root, self.source)

    def test_overrides_require_exact_tracked_files(self):
        added = self.add_overrides()
        original = self.patch.read_bytes()
        self.patch.write_text('unexpected')
        with self.assertRaisesRegex(ValueError, 'pubspec.yaml'):
            verify(self.root)
        self.patch.write_bytes(original)
        extra = track(self.cli, PATCH_TOOLS + '/extra.dart')
        with self.assertRaisesRegex(ValueError, 'extra.dart'):
            verify(self.root)
        git(self.cli, 'rm', '-qf', '--', extra.relative_to(self.cli))
        added.unlink()
        with self.assertRaisesRegex(ValueError, 'security_test.dart'):
            verify(self.root)

    def test_invalid_overrides(self):
        self.add_overrides()
        data = json.loads(self.lock.read_text())
        overrides = data['workspace_overrides']
        path, addition = overrides
        change = overrides[path]
        base = change['base_sha256']
        for key, entry in (
                (path, None),
                (path, {'workspace_sha256': change['workspace_sha256']}),
                (path, {**change, 'extra': True}),
                (path, {**change, 'base_sha256': None}),
                (path, {**change, 'base_sha256': '0' * 64}),
                (path, {**change, 'workspace_sha256': base}),
                (path, {**change, 'workspace_sha256': 'A' * 64}),
                (addition, {**overrides[addition], 'base_sha256': base}),
                (PATCH_TOOLS + '/../outside', overrides[addition]),
                (PATCH_TOOLS + '/bad\\path', overrides[addition]),
                (FIXTURE, {**change, 'base_sha256': data['sha256'][FIXTURE]}),
                (LINKER + '/lib/main.dart', {**change, 'base_sha256':
                                             data['sha256'][LINKER + '/lib/main.dart']})):
            with self.subTest(key=key, entry=entry):
                changes = dict(sorted({**overrides, key: entry}.items()))
                self.lock.write_text(json.dumps({**data, 'workspace_overrides': changes}))
                with self.assertRaisesRegex(ValueError, 'Invalid workspace override|Unsafe path'):
                    verify(self.root)

    def test_deleted_fixture(self):
        self.fixture.unlink()
        with self.assertRaisesRegex(ValueError, 'interpreter-artifact'):
            verify(self.root)

    def test_extra_tracked_file(self):
        track(self.root, LINKER + '/extra.dart')
        with self.assertRaisesRegex(ValueError, 'extra.dart'):
            verify(self.root)

    def test_symlink(self):
        target = self.linker.rename(self.root / 'target')
        self.linker.symlink_to(target)
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            verify(self.root)

    def test_invalid_pin(self):
        data = json.loads(self.lock.read_text())
        for changes in ({'repository': 'other'}, {'commit': 'HEAD'},
                        {'sha256': dict(sorted({**data['sha256'],
                                              LINKER + '/../outside': '0' * 64}.items()))}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.lock.write_text(json.dumps({**data, **changes}))
                verify(self.root)

    def test_public_drift_and_wrong_origin(self):
        track(self.source, PATCH_TOOLS + '/extra.dart')
        git(self.source, 'commit', '-qm', 'extra')
        data = json.loads(self.lock.read_text())
        data['commit'] = git(self.source, 'rev-parse', 'HEAD')
        self.lock.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'Public commit differs'):
            verify(self.root, self.source)
        git(self.source, 'remote', 'set-url', 'origin', 'other')
        with self.assertRaisesRegex(ValueError, 'origin'):
            verify(self.root, self.source)


if __name__ == '__main__':
    unittest.main()
