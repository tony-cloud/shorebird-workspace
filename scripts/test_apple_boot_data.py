"""Exercise the Python Apple mount boundary without mounting or privileged writes."""

import os
from pathlib import Path
import platform
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import apple_boot_data as boot
import install_toolchain as installer
import p4_lifecycle as lifecycle
import p4_local_scope as scope


SYSTEM = (17, 1)
DATA = (18, 1)
FOREIGN = (19, 1)


def mount(fsid, *, flags=boot.MNT_LOCAL, extended=boot.MNT_EXT_ROOT_DATA_VOL, owner=0, kind=b'apfs'):
    result = boot._DarwinStatfs()
    result.filesystem_id[:] = fsid
    result.owner = owner
    result.flags = flags
    result.extended_flags = extended
    result.type_name = kind
    return result


class AppleBootDataTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name).resolve()
        self.volumes = boot.BootVolumes(SYSTEM, DATA)
        self.system = mount(SYSTEM, flags=boot.MNT_LOCAL | boot.MNT_RDONLY | boot.MNT_ROOTFS, extended=0)
        self.data = mount(DATA)

    def query(self, target):
        return self.system if target == boot.SYSTEM else self.data

    @unittest.skipUnless(sys.platform == 'darwin' and platform.machine() == 'arm64', 'native Darwin arm64')
    def test_live_boot_anchors_and_open_descriptor(self):
        volumes = boot.BootVolumes.live()
        self.assertNotEqual(volumes.system_fsid, volumes.data_fsid)
        volumes.require_path(Path('/private/tmp'), directory=True)
        self.assertNotEqual(boot._mount_id(boot._mount('/')), volumes.data_fsid)
        path = Path('/private/etc/hosts')
        expected = volumes.require_path(path, directory=False)
        with volumes.open_file(path, expected) as source:
            self.assertEqual(source.tell(), 0)

    @unittest.skipUnless(sys.platform == 'darwin' and platform.machine() == 'arm64', 'native Darwin arm64')
    def test_live_data_firmlink_cannot_alias_an_excluded_tree(self):
        volumes = boot.BootVolumes.live()
        self.assertTrue(volumes.is_at_or_below(Path('/private/etc/hosts'), boot.DATA / 'private'))
        self.assertFalse(volumes.is_at_or_below(Path('/private/etc/hosts'), boot.DATA / 'private/var'))

    def test_plain_local_apfs_cannot_supply_data_authority(self):
        for candidate in (
            mount(DATA, extended=0),
            mount(DATA, flags=boot.MNT_LOCAL | boot.MNT_IGNORE_OWNERSHIP),
            mount(DATA, flags=0),
            mount(DATA, owner=501),
            mount(DATA, kind=b'hfs'),
            mount(FOREIGN),
        ):
            with self.subTest(candidate=bytes(candidate)), patch.object(
                boot, '_mount', side_effect=lambda path: candidate if path == self.path else self.query(path),
            ):
                with self.assertRaisesRegex(boot.AppleVolumeError, 'boot Data'):
                    self.volumes.require_path(self.path, directory=True)

    def test_foreign_ancestor_stops_before_looking_up_its_child(self):
        foreign = self.path / 'foreign'
        foreign.mkdir()
        with patch.object(boot, '_mount', side_effect=lambda path: mount(FOREIGN) if path == foreign else self.query(path)):
            with self.assertRaisesRegex(boot.AppleVolumeError, 'System or Data ancestor'):
                self.volumes.require_path(foreign / 'absent', directory=True)

    def test_cleanup_rejects_foreign_mount_inside_runtime_state(self):
        foreign = self.path / installer.APPLE_STATE / 'nested'
        foreign.mkdir(parents=True)
        with patch.object(boot, '_mount', side_effect=lambda path: mount(FOREIGN) if path == foreign else self.query(path)):
            with self.assertRaisesRegex(boot.AppleVolumeError, 'boot Data mount'):
                installer._check_apple_cleanup_tree(self.path, self.volumes)

    def test_independent_scope_checks_descriptor_mount_before_reading(self):
        pin = self.path / 'scope.json'
        pin.write_bytes(b'bytes that must never be parsed')
        lstat = Path.lstat

        def protected_lstat(path):
            info = lstat(path)
            return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_dev=info.st_dev, st_ino=info.st_ino)

        def query(target):
            return mount(FOREIGN) if isinstance(target, int) else self.query(target)

        with (patch.object(Path, 'lstat', protected_lstat), patch.object(scope, '_check_authority_acl'),
              patch.object(boot, '_mount', side_effect=query) as mount_query, patch.object(scope, 'parse_scope') as parse):
            with self.assertRaisesRegex(boot.AppleVolumeError, 'boot Data mount'):
                scope.read_independent_scope(pin, transfer=self.path / 'transfer', managed_root=self.path / 'managed',
                                             installer_uid=0, volumes=self.volumes)
            self.assertIsInstance(mount_query.call_args.args[0], int)
            parse.assert_not_called()

    def test_checks_open_file_identity_and_owner(self):
        path = self.path / 'authority.json'
        path.write_bytes(b'old authority')
        expected = path.lstat()
        path.rename(self.path / 'old-authority.json')
        path.write_bytes(b'new authority')
        actual = path.lstat()
        for info in (
            SimpleNamespace(st_uid=0, st_mode=actual.st_mode, st_dev=actual.st_dev, st_ino=actual.st_ino),
            SimpleNamespace(st_uid=501, st_mode=expected.st_mode, st_dev=expected.st_dev, st_ino=expected.st_ino),
        ):
            with (patch.object(boot, '_mount', return_value=self.data), patch.object(boot.os, 'fstat', return_value=info),
                  self.assertRaisesRegex(boot.AppleVolumeError, 'checked root-controlled regular file')):
                with self.volumes.open_file(path, expected):
                    self.fail('opened protected bytes were exposed')

    def test_native_query_failure_does_not_supply_a_mount(self):
        checked = Mock(return_value=-1)
        with patch.object(boot, '_native_queries', return_value=(checked, checked)):
            with self.assertRaisesRegex(boot.AppleVolumeError, 'boot volume query failed'):
                boot._mount(boot.SYSTEM)
            checked.assert_called_once()

    def test_installer_rejects_foreign_managed_root_before_authority_or_stage(self):
        args = SimpleNamespace(apple_build_uid=501, host=scope.HOST, local_scope=self.path / 'scope.json',
                               fixture=False, offline=True, bundle=self.path / 'store', base_url=None,
                               managed_root=self.path)
        with (patch.object(scope, 'require_host'), patch.object(installer.os, 'geteuid', return_value=0),
              patch.object(boot.BootVolumes, 'live', return_value=self.volumes),
              patch.object(boot, '_mount', side_effect=lambda path: mount(FOREIGN) if path == self.path else self.query(path)),
              patch.object(installer, 'parse_selection') as parse, patch.object(installer, 'Store') as store):
            with self.assertRaisesRegex(boot.AppleVolumeError, 'boot Data mount'):
                installer.install(args)
            parse.assert_not_called()
            store.assert_not_called()
            self.assertEqual(list(self.path.iterdir()), [])

    def test_interpreter_rejects_foreign_managed_root_before_cache_or_release_store(self):
        args = SimpleNamespace(runtime='interpreter', managed_install=self.path, selection=self.path / 'selection',
                               signer_trust=self.path / 'signer', local_scope=self.path / 'scope.json',
                               transfer_store=self.path / 'store')
        store = Mock()
        with (patch.object(scope, 'require_host'), patch.object(boot.BootVolumes, 'live', return_value=self.volumes),
              patch.object(boot, '_mount', side_effect=lambda path: mount(FOREIGN) if path == self.path else self.query(path)),
              patch.object(lifecycle.apple.ManagedAppleCache, 'open') as open_cache,
              patch.object(scope, 'read_apple_authority') as read_authority):
            with self.assertRaisesRegex(boot.AppleVolumeError, 'boot Data mount'):
                lifecycle.installed_producer(args, store)
            open_cache.assert_not_called()
            read_authority.assert_not_called()
            store.pin_bytes.assert_not_called()

    def test_interpreter_rejects_disposable_release_copy_before_trust_or_cache(self):
        selected = {'toolchain_id': 'sha256:' + 'a' * 64, 'catalog_sha256': 'b' * 64,
                    'security_profile': 'hardened', 'diversification_profile_id': None}
        scope_data = scope.canonical_json(scope.create_scope(selected, b'signer', b'admitted bundle', b'record',
                                                            kind=scope.APPLE_SCOPE))
        (self.path / 'p4-release-trust.json').write_bytes(b'replaced bundle')
        args = SimpleNamespace(runtime='interpreter', managed_install=self.path / 'managed',
                               selection=self.path / 'selection', signer_trust=self.path / 'signer',
                               local_scope=self.path / 'operator-scope.json', transfer_store=self.path / 'scratch-store',
                               trust_dir=self.path)
        store = Mock()
        with (patch.object(scope, 'require_host'), patch.object(boot.BootVolumes, 'live', return_value=self.volumes),
              patch.object(lifecycle.apple.ManagedAppleCache, 'verify_ancestors'),
              patch.object(scope, 'read_apple_authority', side_effect=(b'selection', b'signer')),
              patch.object(scope, 'read_independent_scope', return_value=scope_data) as read_scope,
              patch.object(installer, 'parse_selection', return_value=selected),
              patch.object(lifecycle.apple.ManagedAppleCache, 'open') as open_cache,
              patch.object(lifecycle.release_trust, 'verify_bundle') as verify_bundle):
            with self.assertRaisesRegex(scope.ScopeError, 'differs from the selected catalog, release root or signer policy'):
                lifecycle.installed_producer(args, store)
            self.assertEqual(read_scope.call_args.kwargs['installer_uid'], 0)
            store.pin_bytes.assert_not_called()
            open_cache.assert_not_called()
            verify_bundle.assert_not_called()


if __name__ == '__main__':
    unittest.main()
