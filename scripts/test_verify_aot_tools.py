#!/usr/bin/env python3
"""Exercise the AOT mirror gate using local Git repositories."""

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
