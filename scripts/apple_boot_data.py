"""Attest protected Apple paths against the current boot APFS volume group."""

from __future__ import annotations

import ctypes
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path
import platform
import stat
import sys


SYSTEM = Path('/')
DATA = Path('/System/Volumes/Data')
MNT_RDONLY = 0x00000001
MNT_LOCAL = 0x00001000
MNT_ROOTFS = 0x00004000
MNT_IGNORE_OWNERSHIP = 0x00200000
MNT_EXT_ROOT_DATA_VOL = 0x00000001


class AppleVolumeError(ValueError):
    """The live boot volume, protected path or opened object could not be attested."""


class _DarwinStatfs(ctypes.Structure):
    # The native arm64 statfs and fstatfs interfaces use Darwin's 64-bit layout.
    _fields_ = [
        ('block_size', ctypes.c_uint32), ('io_size', ctypes.c_int32),
        ('block_and_file_counts', ctypes.c_uint64 * 5), ('filesystem_id', ctypes.c_uint32 * 2),
        ('owner', ctypes.c_uint32), ('filesystem_type', ctypes.c_uint32), ('flags', ctypes.c_uint32),
        ('subtype', ctypes.c_uint32), ('type_name', ctypes.c_char * 16), ('mounted_at', ctypes.c_char * 1024),
        ('mounted_from', ctypes.c_char * 1024), ('extended_flags', ctypes.c_uint32),
        ('reserved', ctypes.c_uint32 * 7),
    ]


@lru_cache(maxsize=1)
def _native_queries():
    if (sys.platform != 'darwin' or platform.machine() != 'arm64' or
        (ctypes.sizeof(_DarwinStatfs), _DarwinStatfs.filesystem_id.offset, _DarwinStatfs.owner.offset,
         _DarwinStatfs.flags.offset, _DarwinStatfs.type_name.offset,
         _DarwinStatfs.extended_flags.offset) != (2168, 48, 56, 64, 72, 2136)):
        raise AppleVolumeError('Apple boot volume attestation requires the native arm64 Darwin statfs layout')
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    statfs, fstatfs = libc.statfs, libc.fstatfs
    for query, argument in ((statfs, ctypes.c_char_p), (fstatfs, ctypes.c_int)):
        query.argtypes = (argument, ctypes.POINTER(_DarwinStatfs))
        query.restype = ctypes.c_int
    return statfs, fstatfs


def _mount(target: Path | int) -> _DarwinStatfs:
    try:
        statfs, fstatfs = _native_queries()
        info = _DarwinStatfs()
        pointer = ctypes.byref(info)
        status = fstatfs(target, pointer) if isinstance(target, int) else statfs(os.fsencode(target), pointer)
        if status:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
    except (AttributeError, OSError) as error:
        raise AppleVolumeError(f'Apple boot volume query failed for {target}: {error}') from error
    return info


def _mount_id(info: _DarwinStatfs) -> tuple[int, int]:
    return tuple(info.filesystem_id)


def _require_mount(info: _DarwinStatfs, *, data: bool, location: Path) -> None:
    base = (info.type_name == b'apfs' and info.owner == 0 and info.flags & MNT_LOCAL and
            not info.flags & MNT_IGNORE_OWNERSHIP)
    role = (info.extended_flags & MNT_EXT_ROOT_DATA_VOL if data else
            info.flags & (MNT_ROOTFS | MNT_RDONLY) == (MNT_ROOTFS | MNT_RDONLY))
    if not base or not role:
        name = 'Data' if data else 'System'
        raise AppleVolumeError(f'{location}: expected the root-owned, local, ownership-enforcing boot {name} APFS volume')


@dataclass(frozen=True)
class BootVolumes:
    system_fsid: tuple[int, int]
    data_fsid: tuple[int, int]

    @classmethod
    def live(cls) -> BootVolumes:
        if not all(stat.S_ISDIR(anchor.lstat().st_mode) for anchor in (SYSTEM, DATA)):
            raise AppleVolumeError('the live Apple boot System and Data anchors must be real directories')
        system, data = _mount(SYSTEM), _mount(DATA)
        _require_mount(system, data=False, location=SYSTEM)
        _require_mount(data, data=True, location=DATA)
        system_fsid, data_fsid = _mount_id(system), _mount_id(data)
        if system_fsid == data_fsid or (0, 0) in (system_fsid, data_fsid):
            raise AppleVolumeError('the live Apple boot System and Data mount identifiers must be distinct')
        return cls(system_fsid, data_fsid)

    def _require_data(self, path: Path, mount: _DarwinStatfs) -> None:
        _require_mount(mount, data=True, location=path)
        if _mount_id(mount) != self.data_fsid:
            raise AppleVolumeError(f'{path}: expected the live Apple boot Data mount')

    def require_entry(self, path: Path, info: os.stat_result) -> None:
        # A symbolic link entry resides on its parent mount. Its target is measured separately.
        self._require_data(path, _mount(path.parent if stat.S_ISLNK(info.st_mode) else path))

    def require_path(self, path: Path, *, directory: bool) -> os.stat_result:
        """Check each real directory before resolving the next component."""
        if path.anchor != '/' or '..' in path.parts:
            raise AppleVolumeError(f'{path}: expected an absolute protected Apple path')
        for parent in reversed(path.parents):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise AppleVolumeError(f'{parent}: expected a real directory in the protected Apple path')
            mount = _mount(parent)
            mount_id = _mount_id(mount)
            if mount_id not in (self.system_fsid, self.data_fsid):
                raise AppleVolumeError(f'{parent}: expected an Apple boot System or Data ancestor')
            _require_mount(mount, data=mount_id == self.data_fsid, location=parent)
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            kind = 'directory' if directory else 'regular file'
            raise AppleVolumeError(f'{path}: expected a real protected Apple {kind}')
        self._require_data(path, _mount(path))
        return info

    def require_open_file(self, path: Path, descriptor: int, expected: os.stat_result) -> None:
        """Bind the actual source of protected bytes to the boot Data volume."""
        info = os.fstat(descriptor)
        self._require_data(path, _mount(descriptor))
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or
            (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino)):
            raise AppleVolumeError(f'{path}: expected the checked root-controlled regular file')

    def is_at_or_below(self, protected: Path, other: Path) -> bool:
        """Detect aliases of an excluded tree, including APFS firmlink spellings."""
        other = other.resolve()
        if protected.is_relative_to(other):
            return True
        try:
            other_info = other.stat()
        except FileNotFoundError:
            return False
        for path in (protected, *protected.parents):
            if os.path.samestat(path.lstat(), other_info) and _mount_id(_mount(path)) == _mount_id(_mount(other)):
                return True
        return False

    @contextmanager
    def open_file(self, path: Path, expected: os.stat_result):
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, 'rb') as source:
            self.require_open_file(path, source.fileno(), expected)
            yield source

    def read_file(self, path: Path, limit: int = -1) -> bytes:
        expected = self.require_path(path, directory=False)
        with self.open_file(path, expected) as source:
            return source.read(limit)
