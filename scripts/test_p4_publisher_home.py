"""Mock image attachment, identity changes and failure cleanup without invoking hdiutil."""

import os
from pathlib import Path
import plistlib
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import p4_lifecycle as live
import p4_publisher_home as image


class PublisherHomeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        args = live.parser().parse_args(['--runtime', 'interpreter', '--database', 'sqlite', '--apple-disposable'])
        self.run_state = live.Lifecycle(args, self.work)
        self.home = self.run_state.publisher_home
        self.device = '/dev/disk111s1'
        self.mount = SimpleNamespace(type_name=b'apfs', mounted_at=os.fsencode(self.home.mountpoint),
                                     mounted_from=self.device.encode(), flags=image.fs.MNT_LOCAL,
                                     extended_flags=0, filesystem_id=(27, 32))
        self.mounted = False
        self.disk = Mock(side_effect=self.disk_command)
        real_lstat = Path.lstat

        def lstat(path):
            info = real_lstat(path)
            if self.mounted and path in (self.home.mountpoint, self.home.home):
                row = list(info)
                row[stat.ST_DEV] += 1
                return os.stat_result(row)
            return info

        for change in (patch.object(image.installer, 'signed_apple_volume', return_value=(11, 12)),
                       patch.object(image.fs, '_mount', return_value=self.mount),
                       patch.object(self.home, '_disk', self.disk),
                       patch.object(Path, 'lstat', lstat)):
            change.start()
            self.addCleanup(change.stop)

    def disk_command(self, operation, *args):
        if operation == 'create':
            self.home.image.touch(mode=0o600, exist_ok=False)
        elif operation == 'attach':
            self.assertIn('-nobrowse', args)
            self.assertEqual(args[args.index('-owners') + 1], 'on')
            self.assertEqual(args[args.index('-mountpoint') + 1], self.home.mountpoint)
            self.mounted = True
            return plistlib.dumps({'system-entities': [
                {'mount-point': str(self.home.mountpoint), 'dev-entry': self.device},
            ]})
        elif operation == 'detach':
            self.assertEqual(args, (self.device,))
            self.mounted = False
            self.home.home.rename(self.work / 'detached-data')
        else:
            self.fail('Unexpected image operation')

    def test_once_per_preflight_and_remove_only_after_stopping_processes(self):
        run = self.run_state
        with patch.object(run, 'preflight_issuer_python', side_effect=live.InputRequired('stop')):
            with self.assertRaisesRegex(live.InputRequired, 'stop'):
                run.preflight()
        self.assertEqual(Path(run.env['HOME']), self.home.home)
        self.assertEqual(stat.S_IMODE(self.home.home.lstat().st_mode), 0o700)
        with self.assertRaisesRegex(image.AppleError, 'already attempted'):
            self.home.attach()
        child = Mock(pid=222)
        child.poll.return_value = None
        run.processes.append(child)
        run.stop = Mock(side_effect=lambda p: setattr(p.poll, 'return_value', 0))
        (self.home.home / 'generated').write_text('untouched')
        # During cleanup the only enumeration is of the original, unmounted, empty mountpoint.
        real_iterdir = Path.iterdir

        def iterdir(path):
            self.assertFalse(self.mounted)
            self.assertEqual(path, self.home.mountpoint)
            return real_iterdir(path)

        with patch.object(Path, 'iterdir', iterdir), patch('shutil.rmtree', side_effect=AssertionError):
            run.cleanup()
        run.stop.assert_called_once_with(child)
        self.assertEqual([call.args[0] for call in self.disk.call_args_list], ['create', 'attach', 'detach'])
        self.assertFalse(self.home.mountpoint.exists())
        self.assertFalse(self.home.image.exists())
        self.assertEqual((self.work / 'detached-data/generated').read_text(), 'untouched')

    def assert_retained(self):
        with self.assertRaises(live.LifecycleError):
            self.run_state.cleanup()
        self.assertIn('remove-owned-publisher-home', self.run_state.receipt['cleanup_errors'])
        self.assertTrue(self.home.image.exists())
        self.assertIsNone(self.home.image_fd)
        self.assertNotIn('detach', [call.args[0] for call in self.disk.call_args_list])

    def test_running_process_blocks_detach(self):
        self.home.attach()
        child = Mock(pid=222)
        child.poll.return_value = None
        self.run_state.processes.append(child)
        self.run_state.stop = Mock()
        self.assert_retained()

    def test_replaced_backing_never_detached_or_unlinked(self):
        self.home.attach()
        self.home.image.rename(self.work / 'prior-image')
        self.home.image.write_bytes(b'foreign')
        self.assert_retained()
        self.assertEqual(self.home.image.read_bytes(), b'foreign')

    def test_changed_mount_device_refuses_detach(self):
        self.home.attach()
        self.mount.mounted_from = b'/dev/disk112s1'
        self.assert_retained()

    def test_changed_fsid_refuses_detach_even_with_same_device(self):
        self.home.attach()
        self.mount.filesystem_id = (27, 33)
        self.assert_retained()

    def test_mount_ownership_required(self):
        self.mount.flags |= image.fs.MNT_IGNORE_OWNERSHIP
        with self.assertRaisesRegex(image.AppleError, 'mount changed'):
            self.home.attach()
        self.assert_retained()

    def test_busy_volume_preserves_image_without_force_or_retry(self):
        self.home.attach()
        self.disk.side_effect = image.AppleError('busy')
        with self.assertRaises(live.LifecycleError):
            self.run_state.cleanup()
        self.assertEqual(self.disk.call_args.args, ('detach', self.device))
        self.assertEqual(self.disk.call_count, 3)
        self.assertTrue(self.home.image.exists())
        self.assertIsNone(self.home.image_fd)

    def test_recheck_backing_after_detach(self):
        self.home.attach()

        def swapped(*args):
            self.disk_command(*args)
            self.home.image.rename(self.work / 'prior-image')
            self.home.image.write_bytes(b'foreign')

        self.disk.side_effect = swapped
        with self.assertRaises(live.LifecycleError):
            self.run_state.cleanup()
        self.assertEqual(self.home.image.read_bytes(), b'foreign')

    def test_nonempty_mountpoint_and_foreign_backing_refused_before_create(self):
        other = self.home.mountpoint / 'unowned'
        other.touch()
        with self.assertRaisesRegex(image.AppleError, 'empty'):
            self.home.attach()
        other.unlink()
        self.home.image.touch()
        with self.assertRaisesRegex(image.AppleError, 'fresh'):
            self.home.attach()
        self.run_state.cleanup()
        self.assertTrue(self.home.image.exists())
        self.disk.assert_not_called()


if __name__ == '__main__':
    unittest.main()
