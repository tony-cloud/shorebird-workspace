"""Measure and validate the portable contents of a custom ZIP artifact."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import stat
import sys
from typing import BinaryIO
import zipfile


class MemberError(ValueError):
    pass


@dataclass(frozen=True)
class Member:
    kind: str
    size: int
    sha256: str
    executable: bool = False
    link: str | None = None


_WINDOWS_DEVICE = re.compile(r'(?:con|prn|aux|nul|(?:com|lpt)[1-9])', re.IGNORECASE)
_PORTABLE_COMPONENT = re.compile(r'[\x20-\x7e]+')
_INDEX_ROW = re.compile(r'([FL])\t(0|[1-9][0-9]*)\t([0-9a-f]{64})\t(.+)')
_MAX_SIGNED_SIZE = (1 << 63) - 1


def _safe_name(name: str, *, link: bool = False) -> list[str]:
    parts = name.split('/')
    for part in parts:
        if link and part in ('.', '..'):
            continue
        if (not _PORTABLE_COMPONENT.fullmatch(part) or part.endswith(('.', ' '))
                or any(char in '<>:"\\|?*' for char in part)
                or _WINDOWS_DEVICE.fullmatch(part.split('.')[0].rstrip(' '))):
            raise MemberError(f'unsafe {"link" if link else "member"} path {name!r}; use portable ASCII names')
    return parts


def _read_digest(handle: BinaryIO) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    for chunk in iter(lambda: handle.read(1024 * 1024), b''):
        digest.update(chunk)
        size += len(chunk)
    return size, digest.hexdigest()


def _namespace(nodes: dict[str, str]) -> dict[str, str]:
    # Include implicit directories in collision checks, along with explicit ZIP entries.
    tree = nodes.copy()
    names: dict[str, str] = {}
    for name in nodes:
        parts = _safe_name(name)
        for end in range(1, len(parts)):
            parent = '/'.join(parts[:end])
            if tree.setdefault(parent, 'D') != 'D':
                raise MemberError(f'member {name!r} traverses non-directory {parent!r}')
    for name in tree:
        portable = name.lower()
        previous = names.setdefault(portable, name)
        if previous != name:
            raise MemberError(f'host-colliding member paths {previous!r} and {name!r}')
    return tree


def _verify_links(tree: dict[str, str], members: dict[str, Member], *, confined: bool) -> None:
    def walk(parts: list[str], target: list[str], active: tuple[str, ...]) -> list[str]:
        for component in target:
            if parts and tree['/'.join(parts)] != 'D':
                raise MemberError(f'link traverses a non-directory: {active[0]!r}')
            if component == '.':
                continue
            if component == '..':
                if len(parts) <= int(confined):
                    raise MemberError(f'link escapes archive: {active[0]!r}')
                parts = parts[:-1]
                continue
            path = '/'.join([*parts, component])
            if path not in tree:
                raise MemberError(f'dangling link {active[0]!r} refers to {path!r}')
            link = links.get(path)
            if link is None:
                parts = [*parts, component]
                continue
            if path in active or len(active) >= 40:
                raise MemberError(f'cyclic or excessive link chain: {active[0]!r}')
            parts = walk(parts, link, (*active, path))
        return parts

    links = {name: _safe_name(item.link, link=True) for name, item in members.items() if item.link is not None}
    for name, target in links.items():
        walk(name.split('/')[:-1], target, (name,))


def measure_zip(path: Path, *, sdk_host: str | None = None) -> dict[str, Member]:
    nodes: dict[str, str] = {}
    members: dict[str, Member] = {}
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.orig_filename != info.filename or info.flag_bits & 1 or info.external_attr & 0x400:
                    raise MemberError(f'ambiguous or encrypted ZIP member {info.orig_filename!r}')
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise MemberError(f'unsupported ZIP compression method for {info.filename!r}')
                name = info.filename.removesuffix('/') if info.is_dir() else info.filename
                _safe_name(name)
                if name in nodes:
                    raise MemberError(f'duplicate ZIP member {name!r}')
                unix_mode = info.external_attr >> 16 if info.create_system == 3 else 0
                mode = stat.S_IFMT(unix_mode)
                with archive.open(info) as handle:
                    if info.is_dir():
                        if mode not in (0, stat.S_IFDIR) or info.file_size or handle.read(1):
                            raise MemberError(f'invalid ZIP directory {name!r}')
                        nodes[name] = 'D'
                        continue
                    if info.external_attr & 0x10 or mode not in (0, stat.S_IFREG, stat.S_IFLNK):
                        raise MemberError(f'special ZIP node {name!r}')
                    if mode == stat.S_IFLNK:
                        if sdk_host and (sdk_host.startswith('windows-') or not name.startswith('dart-sdk/')):
                            raise MemberError(f'unsupported SDK link {name!r} for {sdk_host}')
                        if not 0 < info.file_size <= 4096:
                            raise MemberError(f'invalid link size for {name!r}')
                        raw = handle.read()
                        members[name] = Member('L', len(raw), hashlib.sha256(raw).hexdigest(),
                                               link=raw.decode('utf-8'))
                    else:
                        size, digest = _read_digest(handle)
                        members[name] = Member('F', size, digest, executable=bool(unix_mode & 0o111))
                if members[name].size != info.file_size:
                    raise MemberError(f'wrong ZIP member size for {name!r}')
                nodes[name] = members[name].kind
    except (zipfile.BadZipFile, RuntimeError, UnicodeDecodeError, NotImplementedError) as error:
        raise MemberError(f'{path}: invalid ZIP member data: {error}') from None
    if not members:
        raise MemberError(f'{path}: archive has no file or link members')
    _namespace(nodes)
    _verify_links(_namespace({name: member.kind for name, member in members.items()}), members,
                  confined=sdk_host is not None)
    return members


def render(members: dict[str, Member]) -> bytes:
    return ''.join(f'{members[name].kind}\t{members[name].size}\t{members[name].sha256}\t{name}\n'
                   for name in sorted(members, key=str.encode)).encode('utf-8')


def parse(data: bytes) -> dict[str, Member]:
    if not data.endswith(b'\n'):
        raise MemberError('member index must end with LF')
    try:
        lines = data[:-1].decode('utf-8').split('\n')
    except UnicodeDecodeError as error:
        raise MemberError('member index must be UTF-8') from error
    members: dict[str, Member] = {}
    previous = b''
    for line in lines:
        match = _INDEX_ROW.fullmatch(line)
        if match is None:
            raise MemberError('member index row must contain kind, canonical size, digest and path')
        kind, size, digest, name = match.groups()
        _safe_name(name)
        if len(size) > 19 or int(size) > _MAX_SIGNED_SIZE or kind == 'L' and not 0 < int(size) <= 4096:
            raise MemberError(f'out-of-range member size for {name!r}')
        encoded = name.encode('utf-8')
        if encoded <= previous:
            raise MemberError('member index paths must be unique and in UTF-8 byte order')
        previous = encoded
        members[name] = Member(kind, int(size), digest)
    _namespace({name: member.kind for name, member in members.items()})
    return members


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('index', type=Path)
    args = parser.parse_args()
    try:
        args.index.write_bytes(render(measure_zip(args.archive)))
    except (MemberError, OSError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
