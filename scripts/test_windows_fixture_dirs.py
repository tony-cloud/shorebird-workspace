"""Exercise atomic Windows fixture directory creation with simulated native calls."""
import ctypes
from ctypes import wintypes as win
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import windows_fixture_dirs as dirs


class FixtureDirectoryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.bundle = self.root / 'released'
        self.kernel, self.security = Mock(), Mock()
        self.error = 0
        self.sid = 'S-1-5-21-123-456-789-1001'
        self.sid_buffer = ctypes.create_unicode_buffer(self.sid)
        self.kernel.GetVolumeInformationW.side_effect = self.volume
        self.kernel.CreateDirectoryW.side_effect = self.create
        self.security.GetTokenInformation.side_effect = self.token_info
        self.security.ConvertSidToStringSidW.side_effect = self.convert_sid
        self.security.ConvertStringSecurityDescriptorToSecurityDescriptorW.side_effect = self.convert_descriptor
        self.native = self.mock(dirs, 'require_native_host')
        libraries = {'kernel32': self.kernel, 'advapi32': self.security}
        self.mock(ctypes, 'WinDLL', side_effect=lambda name, **kwargs: libraries[name])
        self.mock(ctypes, 'get_last_error', side_effect=lambda: self.error)
        self.mock(ctypes, 'WinError', side_effect=lambda code: OSError(code, 'Windows failure'))

    def mock(self, module, name, **kwargs):
        patcher = patch.object(module, name, create=True, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def volume(self, anchor, _name, _size, _serial, _length, flags, _fs, _fs_size):
        self.assertEqual(anchor, self.root.anchor)
        ctypes.cast(flags, win.LPDWORD)[0] = 8
        return True

    def token_info(self, _token, kind, buffer, length, required):
        self.assertEqual(kind, 1)
        size = ctypes.sizeof(dirs._TokenUser) + 68
        ctypes.cast(required, win.LPDWORD)[0] = size
        if buffer is None:
            self.assertEqual(length, 0)
            self.error = 122
            return False
        self.assertEqual(length, size)
        dirs._TokenUser.from_buffer(buffer).Sid = 456
        return True

    def convert_sid(self, sid, output):
        self.assertEqual(sid, 456)
        ctypes.cast(output, ctypes.POINTER(win.LPWSTR))[0] = ctypes.cast(self.sid_buffer, win.LPWSTR)
        return True

    def convert_descriptor(self, sddl, revision, output, length):
        self.assertEqual(revision, 1)
        self.assertIsNone(length)
        self.sddl = sddl
        ctypes.cast(output, ctypes.POINTER(win.LPVOID))[0] = 123
        return True

    def create(self, path, attributes):
        attrs = ctypes.cast(attributes, ctypes.POINTER(dirs._SecurityAttributes)).contents
        self.assertEqual(attrs.nLength, ctypes.sizeof(dirs._SecurityAttributes))
        self.assertFalse(attrs.bInheritHandle)
        self.assertEqual(attrs.lpSecurityDescriptor, 123)
        try:
            Path(path).mkdir()
        except FileExistsError:
            self.error = 183
            return False
        return True

    def test_exact_protected_inheritable_dacl_for_each_kind(self):
        for kind, create, rights in (('bundle', dirs.create_bundle, '0x1200a9'),
                                     ('app-data', dirs.create_writable, '0x1301bf'),
                                     ('cache', dirs.create_writable, '0x1301bf')):
            with self.subTest(kind=kind):
                create(self.root / kind)
                self.assertTrue((self.root / kind).is_dir())
                self.assertEqual(self.sddl, 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
                                 f'(A;OICI;RC;;;OW)(A;OICI;{rights};;;{self.sid})')
        self.native.assert_called_with('windows', 'arm64')
        self.assertEqual(self.security.OpenProcessToken.call_args.args[1], 8)
        self.assertEqual(self.kernel.CloseHandle.call_count, 3)
        self.assertEqual(self.kernel.LocalFree.call_count, 6)

    def test_owner_has_no_implicit_or_explicit_permission_to_change_acl(self):
        for leaf, create in (('bundle', dirs.create_bundle), ('data', dirs.create_writable)):
            with self.subTest(leaf=leaf):
                create(self.root / leaf)
                self.assertTrue(self.sddl.startswith('D:P'))
                self.assertIn('(A;OICI;RC;;;OW)', self.sddl)
                account_rights, = [ace.split(';')[2] for ace in self.sddl.split('(')
                                   if ace.endswith(f';;;{self.sid})')]
                self.assertEqual(int(account_rights, 16) & 0x000c0000, 0)  # WRITE_DAC | WRITE_OWNER

    def test_host_guard_runs_before_creation(self):
        self.native.side_effect = ValueError('foreign host')
        with self.assertRaises(ValueError):
            dirs.create_bundle(self.bundle)
        self.kernel.CreateDirectoryW.assert_not_called()

    def test_existing_file_directory_and_dangling_link_are_never_claimed(self):
        existing = self.root / 'cache'
        existing.mkdir()
        marker = existing / 'marker'
        marker.write_bytes(b'unchanged')
        link = self.root / 'link'
        link.symlink_to(self.root / 'missing')
        for path in (existing, marker, link):
            with self.subTest(name=path.name), self.assertRaises(FileExistsError):
                dirs.create_writable(path)
        self.assertEqual(marker.read_bytes(), b'unchanged')
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.kernel.LocalFree.call_count, 6)

    def test_no_creation_under_missing_or_redirected_parents(self):
        link = self.root / 'redirect'
        link.symlink_to(self.root, target_is_directory=True)
        for path in (self.root / 'missing/cache', link / 'cache', self.root / 'a/../cache',
                     Path('relative'), self.root / 'cache.', self.root / 'cache:stream', self.root / 'cache\0other'):
            with self.subTest(name=str(path)), self.assertRaises((RuntimeError, FileNotFoundError)):
                dirs.create_writable(path)
        self.kernel.CreateDirectoryW.assert_not_called()
        self.assertFalse((self.root / 'missing').exists())

    def test_reparse_attribute_on_real_directory_is_rejected(self):
        info = SimpleNamespace(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT, st_mode=stat.S_IFDIR)
        with patch.object(Path, 'lstat', return_value=info), self.assertRaises(RuntimeError):
            dirs.create_bundle(self.bundle)
        self.kernel.CreateDirectoryW.assert_not_called()

    def test_volume_without_persistent_acls_rejected(self):
        self.kernel.GetVolumeInformationW.side_effect = None
        with self.assertRaisesRegex(RuntimeError, 'persistent ACLs'):
            dirs.create_bundle(self.bundle)
        self.kernel.CreateDirectoryW.assert_not_called()

    def test_unknown_user_cannot_fall_back_to_default_acl(self):
        self.security.ConvertSidToStringSidW.side_effect = None
        self.security.ConvertSidToStringSidW.return_value = False
        with self.assertRaises(OSError):
            dirs.create_writable(self.bundle)
        self.kernel.CloseHandle.assert_called_once()
        self.kernel.CreateDirectoryW.assert_not_called()

    def test_descriptor_failure_never_creates_directory(self):
        self.security.ConvertStringSecurityDescriptorToSecurityDescriptorW.side_effect = None
        self.security.ConvertStringSecurityDescriptorToSecurityDescriptorW.return_value = False
        with self.assertRaises(OSError):
            dirs.create_bundle(self.bundle)
        self.kernel.CreateDirectoryW.assert_not_called()
        self.kernel.LocalFree.assert_called_once()

    def test_native_creation_errors_propagate_without_retry(self):
        def deny_access(*args):
            self.error = 5
            return False

        self.kernel.CreateDirectoryW.side_effect = deny_access
        with self.assertRaises(OSError) as raised:
            dirs.create_writable(self.bundle)
        self.assertEqual(raised.exception.errno, 5)
        self.kernel.CreateDirectoryW.assert_called_once()
        self.assertEqual(self.kernel.LocalFree.call_count, 2)
        self.assertFalse(self.bundle.exists())

    def test_bundle_copied_into_exact_root_and_cannot_be_merged(self):
        source = self.root / 'source'
        (source / 'data').mkdir(parents=True)
        (source / 'data/app.so').write_bytes(b'fixture')
        dirs.copy_bundle(source, self.bundle)
        self.assertEqual((self.bundle / 'data/app.so').read_bytes(), b'fixture')
        (source / 'data/app.so').write_bytes(b'changed')
        with self.assertRaises(FileExistsError):
            dirs.copy_bundle(source, self.bundle)
        self.assertEqual((self.bundle / 'data/app.so').read_bytes(), b'fixture')

    def test_source_redirects_and_recursive_copy_refused(self):
        source = self.root / 'source'
        source.mkdir()
        link = self.root / 'link'
        link.symlink_to(source, target_is_directory=True)
        for src, dst in ((source, source / 'nested'), (link, self.bundle)):
            with self.assertRaises(RuntimeError):
                dirs.copy_bundle(src, dst)
        self.kernel.CreateDirectoryW.assert_not_called()
        (source / 'data').mkdir()
        (source / 'data/link').symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(RuntimeError):
            dirs.copy_bundle(source, self.bundle)
        self.assertFalse((self.bundle / 'data/link').exists())

    def test_nonempty_new_destination_refused(self):
        source = self.root / 'source'
        source.mkdir()
        (source / 'app.exe').write_bytes(b'fixture')

        def unexpected_entry(path, attrs):
            self.create(path, attrs)
            (Path(path) / 'app.exe').write_bytes(b'keep')
            return True

        self.kernel.CreateDirectoryW.side_effect = unexpected_entry
        with self.assertRaises(RuntimeError):
            dirs.copy_bundle(source, self.bundle)
        self.assertEqual((self.bundle / 'app.exe').read_bytes(), b'keep')

    def test_replaced_new_destination_refused(self):
        source = self.root / 'source'
        source.mkdir()
        with patch.object(dirs.os.path, 'samestat', return_value=False), self.assertRaises(RuntimeError):
            dirs.copy_bundle(source, self.bundle)

    def test_collision_after_copy_starts_never_overwrites(self):
        source = self.root / 'source'
        source.mkdir()
        (source / 'app.exe').write_bytes(b'fixture')
        original = dirs.shutil.copytree

        def insert_existing_file(src, dst, **kwargs):
            (dst / 'app.exe').write_bytes(b'keep')
            return original(src, dst, **kwargs)

        with patch.object(dirs.shutil, 'copytree', side_effect=insert_existing_file), self.assertRaises(FileExistsError):
            dirs.copy_bundle(source, self.bundle)
        self.assertEqual((self.bundle / 'app.exe').read_bytes(), b'keep')


if __name__ == '__main__':
    unittest.main()
