"""Exercise the Windows preflight with simulated launcher and Win32 results."""
from contextlib import redirect_stderr, redirect_stdout
import ctypes
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import windows_fixture_access_probe as probe


class AccessProbeTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.work = root / 'p4-abc123'
        self.launcher = root / 'standard_user_launcher.exe'
        self.launcher.touch()
        self.exe = root / 'runtime-probe/runtime_probe.exe'
        self.exe.parent.mkdir()
        self.dll = self.exe.with_name('vcruntime140.dll')
        self.dll.write_bytes(b'runtime')
        self.exe.write_bytes(b'probe')
        self.exe.with_suffix('.obj').touch()
        self.env = dict(SYSTEMROOT='windows', WINDIR='windows', TEMP='temp', TMP='temp')
        self.enterContext(patch.dict(os.environ, {**self.env, 'PATH': 'ambient', 'TOKEN': 'secret'}))
        self.enterContext(patch.object(sys, 'argv', ['probe', '--launcher', str(self.launcher),
                                                     '--probe', str(self.exe)]))
        self.enterContext(patch.object(probe, 'require_native_host'))
        self.enterContext(patch.object(probe, '_work_path', return_value=self.work))
        self.copy = self.enterContext(patch.object(probe.dirs, 'copy_bundle', side_effect=shutil.copytree))
        self.create = self.enterContext(patch.object(probe.dirs, 'create_writable', side_effect=Path.mkdir))
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.run = self.enterContext(patch.object(subprocess, 'run', side_effect=self.simulate))
        self.after = [5, 0, 0, 5] + [0, 0, 5, 5] * 2
        self.before = [5] * len(self.after)
        self.runtime = b'ARM64_RUNTIME_OK\r\n'
        self.proof = probe._PROOF + b'\r\n'
        self.exit = 0

    def simulate(self, args, *, cwd, env, stdin, capture_output, timeout):
        self.assertEqual(args[:4], [self.launcher, '--timeout-ms', '30000', '--'])
        self.assertEqual(cwd, Path(args[4]).parent)
        self.assertEqual(env, {**self.env, 'PATH': os.path.join('windows', 'System32')})
        self.assertEqual(stdin, subprocess.DEVNULL)
        self.assertTrue(capture_output)
        self.assertEqual(timeout, 35)
        if args[4] == sys.executable:
            self.assertEqual(args[5:10], ['-I', '-B', '-S', '-c', probe._ACCESS])
            private, data, cache, exe, dll = args[10:]
            self.assertEqual(private.read_bytes(), b'control')
            self.assertEqual(exe.read_bytes(), b'probe')
            self.assertEqual(dll.read_bytes(), b'runtime')
            self.assertCountEqual(exe.parent.iterdir(), [exe, dll])
            self.assertEqual((data.parent, cache.parent, exe.parent.parent), (self.work,) * 3)
            self.assertTrue(data.is_dir() and cache.is_dir() and data != cache)
            codes = self.before if exe.parent.name == 'baseline' else self.after
            output = ' '.join(map(str, codes)).encode() + b'\r\n'
            code = 0
        else:
            self.assertEqual(args[4:], [self.work / 'released/runtime_probe.exe'])
            output, code = self.runtime, self.exit
        return subprocess.CompletedProcess(args, code, output, self.proof + b'secret\r\n')

    def check(self, expected, count):
        self.assertEqual(probe.main(), expected, self.err.getvalue())
        self.assertEqual(self.run.call_count, count)
        self.assertFalse(self.work.exists())
        self.assertTrue(self.exe.exists() and self.dll.exists())
        for value in ['secret', str(self.exe.parent), str(self.work), 'S-1-5-21']:
            self.assertNotIn(value, self.out.getvalue() + self.err.getvalue())
        self.run.reset_mock()

    def test_baseline_denied_then_readonly_bundle_and_writable_data(self):
        self.check(0, 3)
        self.copy.assert_called_once_with(self.work / 'baseline', self.work / 'released')
        self.assertEqual([call.args[0] for call in self.create.call_args_list],
                         [self.work / 'app-data', self.work / 'cache'])
        before, after = map(json.loads, self.out.getvalue().splitlines()[:2])
        self.assertEqual(before['win32']['dll1_execute'], 5)
        self.assertEqual(after['win32']['exe_read'], 0)
        self.assertEqual(after['win32']['exe_write_dac'], 5)
        self.assertEqual(after['win32']['dll1_write_dac'], 5)
        self.assertEqual(after['win32']['cache_create'], 0)

    def test_baseline_accessible_is_diagnostic(self):
        self.before = [0] * len(self.after)
        self.after[0] = 0
        self.check(0, 3)

    def test_each_wrong_access_stops_before_runtime(self):
        for index, code in enumerate(self.after):
            with self.subTest(index=index):
                self.after[index] = 0 if code else 5
                self.check(1, 2)
                self.after[index] = code
        self.after[3] = 3  # Missing path cannot establish write denial.
        self.check(1, 2)

    def test_readonly_data_with_owner_dacl_access_fails(self):
        self.after[-1] = 0
        self.check(1, 2)
        self.assertIn('dll1_write_dac win32=0 expected=5', self.err.getvalue())

    def test_untrusted_output_and_launcher_failures_are_sanitized(self):
        self.proof = b'secret\n' + probe._PROOF + b'\n'
        self.check(1, 1)
        self.proof = probe._PROOF + b'\n'
        self.before[0] = 'S-1-5-21'
        self.check(1, 1)
        self.run.side_effect = subprocess.TimeoutExpired(['secret'], 30)
        self.check(1, 1)
        self.run.side_effect = None
        self.run.return_value = subprocess.CompletedProcess([], 125, b'secret',
                                                           b'STANDARD_USER_ERROR secret (win32=5)\r\n')
        self.check(1, 1)
        self.assertIn('win32=5', self.err.getvalue())

    def test_runtime_requires_correct_output_and_success(self):
        self.exit = 0xc0000135
        self.check(1, 3)
        self.assertIn('0xC0000135', self.err.getvalue())
        self.exit, self.runtime = 0, b'ARM64_RUNTIME_OK\nsecret'
        self.check(1, 3)

    def test_reject_missing_or_unexpected_dll_and_existing_work(self):
        self.dll = self.dll.rename(self.dll.with_name('unexpected.dll'))
        self.check(1, 0)
        self.dll.unlink()
        self.assertEqual(probe.main(), 1)
        self.assertFalse(self.work.exists())
        self.work.mkdir()
        owner = self.work / 'untouched'
        owner.touch()
        self.assertEqual(probe.main(), 1)
        self.assertTrue(owner.exists())
        self.run.assert_not_called()

    def test_child_requests_native_access_and_exclusive_markers(self):
        kernel = Mock()
        invalid = ctypes.c_void_p(-1).value
        kernel.CreateFileW.side_effect = [invalid, 1, 2, invalid, 3, 4, invalid, invalid, 5, 6, invalid, invalid]
        argv = ['-c', 'private', 'data', 'cache', 'bundle/probe.exe', 'bundle/crt.dll']
        with patch.object(ctypes, 'WinDLL', return_value=kernel, create=True), \
                patch.object(ctypes, 'get_last_error', return_value=5, create=True), \
                patch.object(sys, 'argv', argv):
            exec(probe._ACCESS, {})
        self.assertEqual(list(map(int, self.out.getvalue().split())), self.after)
        calls = kernel.CreateFileW.call_args_list
        self.assertEqual([call.args[4] for call in calls], [3, 1, 1, 1] + [3] * 8)
        self.assertEqual([call.args[1] for call in calls[4:]], [0x80000000, 0x20000000, 2, 0x00040000] * 2)
        self.assertEqual(kernel.CloseHandle.call_count, 6)
        self.assertEqual([Path(call.args[0]).parent for call in kernel.DeleteFileW.call_args_list],
                         [Path('data'), Path('cache')])


if __name__ == '__main__':
    unittest.main()
