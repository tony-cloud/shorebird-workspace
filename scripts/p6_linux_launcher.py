"""Run the hosted Linux desktop fixture with verified, unprivileged credentials."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import re
import subprocess
import sys


LINUX_PROOF_PREFIX = 'P6_LINUX_PROCESS_PROOF '
# The kernel reserves PROC_USER_INIT_INO for the initial user namespace.
INITIAL_USER_NAMESPACE = 'user:[4026531837]'
_CAPS = {
    'CapInh': 'cap_inheritable',
    'CapPrm': 'cap_permitted',
    'CapEff': 'cap_effective',
    'CapAmb': 'cap_ambient',
}
_DIRECTORIES = ('HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME',
                'XDG_RUNTIME_DIR', 'SHOREBIRD_P4_DATA_DIR')
_APP_ENV = (
    *_DIRECTORIES, 'DISPLAY', 'XAUTHORITY', 'DBUS_SESSION_BUS_ADDRESS',
    'LIBGL_ALWAYS_SOFTWARE', 'GDK_BACKEND',
    'SHOREBIRD_P4_NONCE', 'SHOREBIRD_P4_ACTION', 'SHOREBIRD_P4_DART_ENTRY',
)


def _check_nonce(nonce):
    if type(nonce) is not str or not re.fullmatch('[0-9a-f]{32}', nonce):
        raise ValueError('Invalid Linux launch nonce')


def linux_runner_env(env):
    """Forward only the private desktop session and the current fixture inputs."""
    result = {key: env[key] for key in _APP_ENV if key in env}
    _check_nonce(result.get('SHOREBIRD_P4_NONCE'))
    bus = result.get('DBUS_SESSION_BUS_ADDRESS', '')
    if (not bus.startswith('unix:') or ';' in bus or not result.get('DISPLAY') or
            not result.get('SHOREBIRD_P4_ACTION') or
            any(not result.get(key, '').startswith('/') for key in _DIRECTORIES)):
        raise ValueError('Incomplete or invalid Linux desktop session')
    result.update(PATH='/usr/bin:/bin', LANG='C.UTF-8', TMPDIR=result['XDG_RUNTIME_DIR'],
                  NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    return result


def start_linux_runner(argv, *, cwd, env):
    """Replace the launcher in place so the driver's timeout targets the app PID."""
    command = [os.fspath(arg) for arg in argv]
    if (not command or not command[0].startswith('/') or
            os.path.dirname(command[0]) != os.fspath(cwd) or
            not sys.executable or not os.path.isabs(sys.executable)):
        raise ValueError('Linux runner requires absolute interpreter and bundle paths')
    child_env = linux_runner_env(env)
    process = subprocess.Popen(
        [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), *command],
        cwd=cwd, env=child_env, close_fds=True, shell=False,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return process, child_env['SHOREBIRD_P4_NONCE']


def validate_linux_proof(proof, nonce):
    """Check the same credential constraints before exec and in saved evidence."""
    _check_nonce(nonce)
    if (type(proof) is not dict or
            set(proof) != {'nonce', 'uids', 'user_namespace', 'no_new_privs', *_CAPS.values()} or
            proof['nonce'] != nonce or proof['user_namespace'] != INITIAL_USER_NAMESPACE):
        raise ValueError('Invalid Linux process proof or launch binding')
    uids = proof['uids']
    if (type(uids) is not list or len(uids) != 4 or
            any(type(uid) is not int or not 0 < uid < 0xffffffff or uid != uids[0] for uid in uids) or
            any(type(proof[key]) is not int or proof[key] != 0 for key in _CAPS.values()) or
            type(proof['no_new_privs']) is not int or proof['no_new_privs'] != 1):
        raise ValueError('Linux process failed unprivileged credential checks')
    return proof


def format_linux_proof(proof):
    return LINUX_PROOF_PREFIX + json.dumps(proof, sort_keys=True, separators=(',', ':')) + '\n'


def verify_linux_proof(output: str | bytes, nonce: str) -> dict:
    """Require one complete, canonical first line before any app output."""
    if isinstance(output, bytes):
        output = output.decode('utf-8', 'replace')
    line, newline, _ = output.partition('\n')
    if (not newline or not line.startswith(LINUX_PROOF_PREFIX) or len(line) > 1024 or
            output.count(LINUX_PROOF_PREFIX.rstrip()) != 1):
        raise ValueError('Missing, malformed or duplicate Linux process proof')
    try:
        proof = json.loads(line[len(LINUX_PROOF_PREFIX):])
    except (ValueError, RecursionError):
        raise ValueError('Malformed Linux process proof') from None
    validate_linux_proof(proof, nonce)
    if line + newline != format_linux_proof(proof):
        raise ValueError('Noncanonical Linux process proof')
    return proof


def _process_proof(status, namespace, nonce):
    fields = {}
    required = {'Uid', 'NoNewPrivs', *_CAPS}
    for line in status.splitlines():
        name, _, value = line.partition(':')
        if name in required:
            if name in fields:
                raise ValueError('Duplicate Linux credential field')
            fields[name] = value.strip()
    if (set(fields) != required or not re.fullmatch(r'[0-9]+(?:[ \t]+[0-9]+){3}', fields['Uid']) or
            fields['NoNewPrivs'] != '1' or
            any(not re.fullmatch('[0-9a-fA-F]{16}', fields[key]) for key in _CAPS)):
        raise ValueError('Missing or invalid Linux credential fields')
    proof = {
        'nonce': nonce, 'uids': [int(uid) for uid in fields['Uid'].split()],
        'user_namespace': namespace, 'no_new_privs': int(fields['NoNewPrivs']),
        **{key: int(fields[name], 16) for name, key in _CAPS.items()},
    }
    return validate_linux_proof(proof, nonce)


def _exec_runner(argv):
    if sys.platform != 'linux' or not argv or not os.path.isabs(argv[0]):
        raise ValueError('Expected an absolute Linux app runner')
    env = linux_runner_env(os.environ)
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    prctl.restype = ctypes.c_int
    pr_set_no_new_privs = 38
    if prctl(pr_set_no_new_privs, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'PR_SET_NO_NEW_PRIVS failed')
    proof = _process_proof(Path('/proc/self/status').read_text(encoding='ascii'),
                           os.readlink('/proc/self/ns/user'), env['SHOREBIRD_P4_NONCE'])
    sys.stdout.write(format_linux_proof(proof))
    sys.stdout.flush()
    os.execve(argv[0], argv, env)


if __name__ == '__main__':
    try:
        _exec_runner(sys.argv[1:])
    except (AttributeError, OSError, ValueError):
        sys.exit(125)
