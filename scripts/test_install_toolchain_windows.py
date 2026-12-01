#!/usr/bin/env python3
"""Check real NTFS installer ACLs without creating or switching accounts."""

import os
import tempfile
import unittest
from pathlib import Path

import install_toolchain as installer


@unittest.skipUnless(os.name == 'nt', 'requires native Windows ACL APIs')
class WindowsInstallerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='shorebird-ntfs-acl-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_rejects_inherit_only_writer_and_sets_private_acl_before_descendants(self):
        installer._windows_icacls(self.root, '/grant', '*S-1-1-0:(OI)(CI)(IO)(M)')
        before = installer._windows_acl_reader()(self.root)
        self.assertRegex(before, r'(?:WD|S-1-1-0)\)')
        with self.assertRaisesRegex(ValueError, 'An untrusted account can replace'):
            installer._windows_protect_parents(self.root)

        installer._protect_private_stage(self.root)
        read_acl = installer._windows_acl_reader()
        protected = read_acl(self.root)
        self.assertIn('D:P', protected)
        self.assertNotRegex(protected, r'(?:WD|S-1-1-0)\)')
        child = self.root / 'unpublished'
        child.mkdir()
        transfer = child / 'verified-transfer'
        transfer.write_bytes(b'fixture\n')
        self.assertNotRegex(read_acl(child), r'(?:WD|S-1-1-0)\)')
        self.assertNotRegex(read_acl(transfer), r'(?:WD|S-1-1-0)\)')

    def test_runtime_stage_grants_two_sids_and_preserves_external_gradle_acl(self):
        private = self.root / 'private'
        private.mkdir()
        installer._protect_private_stage(private)
        stage = private / 'install'
        stage.mkdir()
        for relative in installer.WRITABLE:
            (stage / relative).mkdir(parents=True, exist_ok=True)
        protected_file = stage / 'protected.config'
        protected_file.write_bytes(b'fixture\n')
        gradle = self.root / 'gradle-private'
        gradle.mkdir()
        installer._protect_private_stage(gradle)

        # These built-in service SIDs verify the ACL shape without adding users.
        installer._windows_permissions(stage, 'S-1-5-19', 'S-1-5-20')
        read_acl = installer._windows_acl_reader()
        for path in (stage, protected_file, stage / 'flutter/bin/cache/shorebird/state'):
            descriptor = read_acl(path)
            self.assertRegex(descriptor, r';(?:LS|S-1-5-19)\)')
            self.assertRegex(descriptor, r';(?:NS|S-1-5-20)\)')
        for path in (private, gradle):
            descriptor = read_acl(path)
            self.assertNotRegex(descriptor, r';(?:LS|S-1-5-19|NS|S-1-5-20)\)')


if __name__ == '__main__':
    unittest.main()
