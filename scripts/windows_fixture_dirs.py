"""Create fresh ARM64 fixture directories for the same user's restricted token."""
from __future__ import annotations

import ctypes
from ctypes import wintypes as win
import os
from pathlib import Path
import shutil
import stat

from verify_native_desktop_arch import require_native_host


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [('nLength', win.DWORD), ('lpSecurityDescriptor', win.LPVOID),
                ('bInheritHandle', win.BOOL)]


class _TokenUser(ctypes.Structure):
    _fields_ = [('Sid', win.LPVOID), ('Attributes', win.DWORD)]


def _user_sid(kernel, security) -> str:
    kernel.GetCurrentProcess.argtypes = ()
    kernel.GetCurrentProcess.restype = win.HANDLE
    kernel.CloseHandle.argtypes = (win.HANDLE,)
    kernel.CloseHandle.restype = win.BOOL
    security.OpenProcessToken.argtypes = (win.HANDLE, win.DWORD, ctypes.POINTER(win.HANDLE))
    security.OpenProcessToken.restype = win.BOOL
    security.GetTokenInformation.argtypes = (
        win.HANDLE, ctypes.c_int, win.LPVOID, win.DWORD, ctypes.POINTER(win.DWORD))
    security.GetTokenInformation.restype = win.BOOL
    security.ConvertSidToStringSidW.argtypes = (win.LPVOID, ctypes.POINTER(win.LPWSTR))
    security.ConvertSidToStringSidW.restype = win.BOOL

    token = win.HANDLE()
    token_query, token_user = 0x0008, 1
    if not security.OpenProcessToken(kernel.GetCurrentProcess(), token_query, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = win.DWORD()
        insufficient_buffer = 122
        if (security.GetTokenInformation(token, token_user, None, 0, ctypes.byref(size)) or
                ctypes.get_last_error() != insufficient_buffer or size.value < ctypes.sizeof(_TokenUser)):
            raise RuntimeError('Cannot determine Windows token user size')
        buffer = ctypes.create_string_buffer(size.value)
        if not security.GetTokenInformation(token, token_user, buffer, len(buffer), ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid = win.LPWSTR()
        if not security.ConvertSidToStringSidW(_TokenUser.from_buffer(buffer).Sid, ctypes.byref(sid)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return sid.value
        finally:
            kernel.LocalFree(sid)
    finally:
        kernel.CloseHandle(token)


def _create_directory(path: Path, *, writable: bool) -> None:
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    security = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel.LocalFree.argtypes = (win.LPVOID,)
    kernel.LocalFree.restype = win.LPVOID
    kernel.GetVolumeInformationW.argtypes = (
        win.LPCWSTR, win.LPWSTR, win.DWORD, win.LPDWORD, win.LPDWORD, win.LPDWORD, win.LPWSTR, win.DWORD)
    kernel.GetVolumeInformationW.restype = win.BOOL
    kernel.CreateDirectoryW.argtypes = (win.LPCWSTR, ctypes.POINTER(_SecurityAttributes))
    kernel.CreateDirectoryW.restype = win.BOOL
    security.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
        win.LPCWSTR, win.DWORD, ctypes.POINTER(win.LPVOID), win.LPDWORD)
    security.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = win.BOOL

    flags = win.DWORD()
    if not kernel.GetVolumeInformationW(path.anchor, None, 0, None, None, ctypes.byref(flags), None, 0):
        raise ctypes.WinError(ctypes.get_last_error())
    if not flags.value & 0x00000008:  # FILE_PERSISTENT_ACLS
        raise RuntimeError('Windows fixture volume must support persistent ACLs')

    # The elevated token's default owner can be Administrators. Name TokenUser
    # explicitly so the same account still has access with that group disabled.
    sid = _user_sid(kernel, security)
    rights = '0x1301bf' if writable else '0x1200a9'  # Modify or RX, including Synchronize
    # OWNER RIGHTS limits implicit owner access to READ_CONTROL. Otherwise a
    # user-owned bundle would also allow the restricted token to change its ACL.
    sddl = f'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)(A;OICI;{rights};;;{sid})'
    descriptor = win.LPVOID()
    if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
        if not kernel.CreateDirectoryW(str(path), ctypes.byref(attributes)):
            error = ctypes.get_last_error()
            if error in (80, 183):  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
                raise FileExistsError('Windows fixture directory already exists')
            raise ctypes.WinError(error)
    finally:
        kernel.LocalFree(descriptor)


def _direct_entry(path: Path) -> os.stat_result:
    info = path.lstat()
    if (getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or
            not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
        raise RuntimeError('Redirected or special Windows fixture entry')
    return info


def _check_path(path: Path) -> None:
    if (not path.is_absolute() or not path.name or path.drive.startswith('\\\\') or '\0' in str(path) or
            any(':' in part or part.endswith((' ', '.')) for part in path.parts[1:])):
        raise RuntimeError('Expected an absolute Windows fixture path without aliases')
    for parent in reversed(path.parents):
        if not stat.S_ISDIR(_direct_entry(parent).st_mode):
            raise RuntimeError('Expected a Windows fixture directory')
    if path.parent.resolve(strict=True) != path.parent:
        raise RuntimeError('Redirected Windows fixture parent')


def create_writable(path: Path) -> None:
    """Claim one new app-data or cache leaf. Only success transfers ownership."""
    require_native_host('windows', 'arm64')
    _check_path(path)
    _create_directory(path, writable=True)


def create_bundle(path: Path) -> None:
    """Claim one new bundle root with inheritable read and execute access."""
    require_native_host('windows', 'arm64')
    _check_path(path)
    _create_directory(path, writable=False)


def copy_bundle(source: Path, destination: Path) -> None:
    """Copy into the exact newly claimed bundle, refusing links and merges."""
    require_native_host('windows', 'arm64')
    _check_path(source)
    if (not stat.S_ISDIR(_direct_entry(source).st_mode) or source.resolve(strict=True) != source or
            source in destination.parents):
        raise RuntimeError('Invalid Windows fixture bundle source')
    create_bundle(destination)
    identity = _direct_entry(destination)
    if (not stat.S_ISDIR(identity.st_mode) or destination.resolve(strict=True) != destination or
            any(destination.iterdir())):
        raise RuntimeError('Expected a fresh Windows fixture bundle')

    def check_entries(directory, names):
        directory = Path(directory)
        target = destination / directory.relative_to(source)
        for name in names:
            _direct_entry(directory / name)
            try:
                (target / name).lstat()
            except FileNotFoundError:
                continue
            raise FileExistsError('Unexpected Windows fixture bundle entry')
        return ()

    def copy_file(src, dst):
        with open(src, 'rb') as reader, open(dst, 'xb') as writer:
            shutil.copyfileobj(reader, writer)
        return dst

    def check_identity():
        if not os.path.samestat(identity, _direct_entry(destination)):
            raise RuntimeError('Windows fixture bundle ownership changed')

    check_identity()
    shutil.copytree(source, destination, dirs_exist_ok=True, ignore=check_entries, copy_function=copy_file)
    check_identity()
