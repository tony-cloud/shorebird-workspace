"""Isolate a disposable macOS publisher's tool caches without traversing them."""

from __future__ import annotations

import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess

import apple_boot_data as fs
import install_toolchain as installer
from p4_apple_lifecycle import AppleError, require
from p4_signed_macos import check_path


def directory_identity(path: Path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, 'Expected a private publisher directory')
    return info.st_dev, info.st_ino


class PublisherHome:
    """One private APFS image per run. No file inside the mounted HOME is a cleanup target."""

    def __init__(self, work: Path):
        self.work = work
        self.mountpoint = work / 'home'
        self.home = self.mountpoint / 'publisher'
        self.image = work / 'publisher-home.sparseimage'
        self.work_id = directory_identity(work)
        self.mountpoint.mkdir(mode=0o700)
        self.empty_id = directory_identity(self.mountpoint)
        self.attempted = False
        self.image_fd = self.mounted_id = None

    def _disk(self, operation, *args):
        result = subprocess.run(
            ['/usr/bin/hdiutil', operation, *args], cwd=self.work, timeout=120, umask=0o077,
            env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'TMPDIR': str(self.work)},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        require(result.returncode == 0, f'Could not {operation} the disposable publisher image')
        return result.stdout

    def _check_work(self):
        check_path(self.work)
        require(os.getuid() == os.geteuid() != 0 and directory_identity(self.work) == self.work_id,
                'Disposable publisher work directory changed')

    def _check_empty(self):
        self._check_work()
        require(directory_identity(self.mountpoint) == self.empty_id and self.empty_id[0] == self.work_id[0]
                and not any(self.mountpoint.iterdir()), 'Expected the original empty publisher mountpoint')

    def _check_image(self):
        self._check_work()
        info = self.image.lstat()
        require(self.image_fd is not None and os.path.samestat(info, os.fstat(self.image_fd))
                and stat.S_ISREG(info.st_mode) and info.st_dev == self.work_id[0] and info.st_nlink == 1
                and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                'Disposable publisher backing image changed')

    def _mounted_identity(self):
        self._check_image()
        mount = fs._mount(self.mountpoint)
        volume = fs._mount_id(mount)
        require(mount.type_name == b'apfs' and mount.mounted_at == os.fsencode(self.mountpoint)
                and mount.mounted_from == os.fsencode(self.device)
                and mount.flags & (fs.MNT_LOCAL | fs.MNT_RDONLY | fs.MNT_ROOTFS | fs.MNT_IGNORE_OWNERSHIP)
                == fs.MNT_LOCAL and not mount.extended_flags & fs.MNT_EXT_ROOT_DATA_VOL
                and volume not in ((0, 0), self.external_volume),
                'Disposable publisher mount changed')
        info = self.mountpoint.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_dev != self.work_id[0] and not info.st_mode & 0o022,
                'Unexpected publisher volume root')
        return volume, info.st_dev, info.st_ino

    def attach(self):
        require(not self.attempted, 'Disposable publisher image already attempted')
        self._check_empty()
        self.external_volume = installer.signed_apple_volume(self.work)
        require(not os.path.lexists(self.image), 'Expected a fresh publisher image path')
        self.attempted = True
        self._disk('create', '-type', 'SPARSE', '-size', '8g', '-fs', 'APFS', '-volname', 'P4Publisher',
                   '-uid', str(os.getuid()), '-gid', str(os.getgid()), '-mode', '0700', self.image)
        # Keep an open reference so even an unlinked file's inode cannot be recycled.
        self.image_fd = os.open(self.image, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        self._check_image()
        self._check_empty()
        result = self._disk('attach', '-readwrite', '-owners', 'on', '-nobrowse', '-noautoopen',
                            '-mountpoint', self.mountpoint, '-plist', self.image)
        try:
            entries = plistlib.loads(result)['system-entities']
            devices = [entry['dev-entry'] for entry in entries if entry.get('mount-point') == str(self.mountpoint)]
            require(len(devices) == 1 and re.fullmatch(r'/dev/disk[0-9]+s[0-9]+', devices[0]),
                    'Could not identify the disposable publisher mount')
            self.device = devices[0]
        except (plistlib.InvalidFileException, KeyError, TypeError, ValueError, AttributeError):
            raise AppleError('Invalid publisher mount response') from None
        self.mounted_id = self._mounted_identity()
        # APFS can create a 0755 volume root even when hdiutil receives -mode 0700.
        self.home.mkdir(mode=0o700)
        require(directory_identity(self.home)[0] == self.mounted_id[1],
                'Publisher home is outside the mounted image')

    def close(self, processes):
        try:
            if self.attempted:
                require(all(child.poll() is not None for child in processes),
                        'Publisher processes have not stopped')
                require(self.mounted_id is not None and self._mounted_identity() == self.mounted_id,
                        'Cannot confirm the original disposable publisher mount')
                self._disk('detach', self.device)
                self._check_image()
            if os.path.lexists(self.mountpoint):
                self._check_empty()
                self.mountpoint.rmdir()
            if self.attempted:
                self._check_image()
                self.image.unlink()
        except (ValueError, OSError, subprocess.TimeoutExpired):
            raise AppleError('Could not safely remove the disposable publisher image') from None
        finally:
            if self.image_fd is not None:
                os.close(self.image_fd)
                self.image_fd = None
