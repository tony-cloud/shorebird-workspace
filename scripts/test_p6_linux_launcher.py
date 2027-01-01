#!/usr/bin/env python3
"""Exercise the hosted Linux launcher without changing the test process credentials."""

import io
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

import p6_linux_launcher as launcher


NONCE = '1bc4' * 8
APP = '/opt/fixture/runner'
ENV = {
    'HOME': '/private/home', 'XDG_DATA_HOME': '/private/data', 'XDG_CACHE_HOME': '/private/cache',
    'XDG_CONFIG_HOME': '/private/config', 'XDG_RUNTIME_DIR': '/private/run',
    'DISPLAY': ':99', 'XAUTHORITY': '/private/xauth', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/private/bus',
    'GDK_BACKEND': 'x11', 'LIBGL_ALWAYS_SOFTWARE': '1',
    'SHOREBIRD_P4_ACTION': 'observe', 'SHOREBIRD_P4_NONCE': NONCE,
    'SHOREBIRD_P4_DATA_DIR': '/private/fixture', 'SHOREBIRD_P4_DART_ENTRY': '/private/entry',
}
PROOF = {
    'nonce': NONCE, 'uids': [1001] * 4, 'user_namespace': 'user:[4026531837]',
    'no_new_privs': 1, 'cap_inheritable': 0, 'cap_effective': 0, 'cap_ambient': 0, 'cap_permitted': 0,
}
STATUS = """Name:   python3
Uid:    1001   1001   1001   1001
CapInh: 0000000000000000
CapPrm: 0000000000000000
CapEff: 0000000000000000
CapBnd: 000001ffffffffff
CapAmb: 0000000000000000
NoNewPrivs: 1
"""


class LinuxRunnerTest(unittest.TestCase):
    @patch('p6_linux_launcher.subprocess.Popen')
    def test_isolated_interpreter_and_private_desktop(self, popen):
        unsafe = dict(PATH='/untrusted', LD_PRELOAD='inject', LD_LIBRARY_PATH='/foreign',
                      PYTHONPATH='/foreign', PYTHONHOME='/foreign', GTK_MODULES='inject',
                      SHOREBIRD_TOKEN='secret', PATCH_SIGNING_KEY='secret', GITHUB_TOKEN='secret',
                      HTTPS_PROXY='proxy', SSH_AUTH_SOCK='socket', XDG_DATA_DIRS='/foreign')
        process, nonce = launcher.start_linux_runner([APP], cwd='/opt/fixture', env={**ENV, **unsafe})
        self.assertIs(process, popen.return_value)
        self.assertEqual(nonce, NONCE)
        popen.assert_called_once_with(
            [sys.executable, '-I', '-S', '-B', str(Path(launcher.__file__).resolve()), APP],
            cwd='/opt/fixture', close_fds=True, shell=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TMPDIR': '/private/run',
                 'NO_PROXY': '127.0.0.1,localhost', 'no_proxy': '127.0.0.1,localhost'},
        )

    @patch('p6_linux_launcher.subprocess.Popen')
    def test_rejects_unsafe_inputs_before_start(self, popen):
        for argv, cwd in (([], '/opt/fixture'), (['./runner'], '/opt/fixture'), ([APP], '/other')):
            with self.subTest(argv=argv, cwd=cwd), self.assertRaises(ValueError):
                launcher.start_linux_runner(argv, cwd=cwd, env=ENV)
        for key in ('HOME', 'XDG_RUNTIME_DIR', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
                    'SHOREBIRD_P4_NONCE', 'SHOREBIRD_P4_DATA_DIR', 'SHOREBIRD_P4_ACTION',
                    'DISPLAY', 'DBUS_SESSION_BUS_ADDRESS'):
            env = dict(ENV)
            del env[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                launcher.start_linux_runner([APP], cwd='/opt/fixture', env=env)
        for bus in ('tcp:host=remote', 'unix:path=/a;unix:path=/b'):
            with self.subTest(bus=bus), self.assertRaises(ValueError):
                launcher.linux_runner_env(dict(ENV, DBUS_SESSION_BUS_ADDRESS=bus))
        with patch.object(sys, 'executable', 'python3'), self.assertRaises(ValueError):
            launcher.start_linux_runner([APP], cwd='/opt/fixture', env=ENV)
        popen.assert_not_called()

    def test_missing_duplicate_and_malformed_credentials(self):
        parse = launcher._process_proof
        self.assertEqual(parse(STATUS, PROOF['user_namespace'], NONCE), PROOF)
        for line in STATUS.splitlines():
            if line.startswith(('Name:', 'CapBnd:')):
                continue
            for replacement in ('', line + '\n' + line, line + 'x'):
                with self.subTest(line=line, replacement=replacement), self.assertRaises(ValueError):
                    parse(STATUS.replace(line, replacement), PROOF['user_namespace'], NONCE)
        for field in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'):
            status = STATUS.replace(field + ': 0000000000000000', field + ': 0000000000000001')
            with self.subTest(field=field), self.assertRaises(ValueError):
                parse(status, PROOF['user_namespace'], NONCE)

    def test_rejects_privilege_and_invalid_saved_proof(self):
        invalid = [
            dict(PROOF, uids=uids) for uids in
            ([0] * 4, [1001, 1001, 0, 1001], [1, 1, 1, 2], [True] * 4, [1] * 3, [0xffffffff] * 4)
        ]
        invalid.extend([dict(PROOF, user_namespace='user:[4026533001]'),
                        dict(PROOF, no_new_privs=True), dict(PROOF, no_new_privs=0),
                        dict(PROOF, extra=1), dict(PROOF, nonce='0' * 32)])
        for key in PROOF:
            invalid.append({k: v for k, v in PROOF.items() if k != key})
            if key.startswith('cap_'):
                for value in (1, False, 0.0, '0'):
                    invalid.append({**PROOF, key: value})
        for proof in invalid:
            with self.subTest(proof=proof), self.assertRaises(ValueError):
                launcher.validate_linux_proof(proof, NONCE)
        for nonce in ('', 'a' * 31, 'A' * 32, 'g' * 32, None):
            with self.subTest(nonce=nonce), self.assertRaises(ValueError):
                launcher.validate_linux_proof(dict(PROOF, nonce=nonce), nonce)

    def test_proof_framing_and_nonce(self):
        line = launcher.format_linux_proof(PROOF)
        self.assertEqual(launcher.verify_linux_proof(line.encode() + b'P4_LIVE\xff', NONCE), PROOF)
        invalid = ('', 'P4_LIVE\n', 'prefix\n' + line, line + line, line.rstrip(),
                   line + launcher.LINUX_PROOF_PREFIX + '{', launcher.LINUX_PROOF_PREFIX + '{\n',
                   line.replace('{', '{"no_new_privs":0,'), line.replace(NONCE, '0' * 32),
                   line.replace('"no_new_privs":1', '"no_new_privs":0'))
        for output in invalid:
            with self.subTest(output=output), self.assertRaises(ValueError):
                launcher.verify_linux_proof(output, NONCE)

    def test_prctl_then_proof_then_exec_and_fail_closed(self):
        output = io.StringIO()
        libc = Mock()
        events = []

        def prctl(*args):
            events.append('prctl')
            return 0

        def read_status(**kwargs):
            events.append('read')
            return STATUS

        def execve(path, argv, env):
            self.assertEqual(launcher.verify_linux_proof(output.getvalue(), NONCE), PROOF)
            events.append('exec')

        libc.prctl.side_effect = prctl
        with (patch.dict(os.environ, {**ENV, 'LD_PRELOAD': 'forbidden'}, clear=True),
              patch.object(sys, 'platform', 'linux'), patch.object(sys, 'stdout', output),
              patch.object(launcher.ctypes, 'CDLL', return_value=libc),
              patch.object(Path, 'read_text', side_effect=read_status) as read,
              patch.object(os, 'readlink', return_value=PROOF['user_namespace']) as namespace,
              patch.object(os, 'execve', side_effect=execve) as execute):
            launcher._exec_runner([APP])
            self.assertEqual(events, ['prctl', 'read', 'exec'])
            libc.prctl.assert_called_once_with(38, 1, 0, 0, 0)
            namespace.assert_called_once_with('/proc/self/ns/user')
            execute.assert_called_once_with(APP, [APP], launcher.linux_runner_env(ENV))
            output.seek(0)
            output.truncate()
            execute.reset_mock()
            read.reset_mock()
            libc.prctl.side_effect = None
            libc.prctl.return_value = -1
            with self.assertRaises(OSError):
                launcher._exec_runner([APP])
            read.assert_not_called()
            libc.prctl.return_value = 0
            for status in (STATUS.replace('NoNewPrivs: 1', 'NoNewPrivs: 0'),
                           STATUS.replace('1001', '0'), STATUS.replace('1001', '1002', 1)):
                read.side_effect = None
                read.return_value = status
                with self.assertRaises(ValueError):
                    launcher._exec_runner([APP])
            read.return_value = STATUS
            namespace.return_value = 'user:[4026533001]'
            with self.assertRaises(ValueError):
                launcher._exec_runner([APP])
            self.assertEqual(output.getvalue(), '')
            execute.assert_not_called()


if __name__ == '__main__':
    unittest.main()
