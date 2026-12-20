#!/usr/bin/env python3
"""Exchange four P4 fixture bundles with the existing host signing identity."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import mmap
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import resource
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unicodedata
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo
import zlib

from inventory_release_binaries import macho_slices
import p4_apple_lifecycle as apple

SLOTS = ('release', 'paid-first', 'paid-second', 'tampered')
ZIP_MAX = 512 * 1024**2
EXPANDED_MAX = 1024**3
MEMBER_MAX = 512 * 1024**2
MEMBERS_MAX = 16000
JSON_MAX = 64 * 1024
PROFILE_MAX = 4 * 1024**2
REQUEST = 'request.json'
INPUT = 'input.zip'
SIGNED = 'signed.zip'
COMPLETE = 'completion.json'
ACCEPTED = 'accepted.json'
APP_FRAMEWORK = 'Contents/Frameworks/App.framework'
FLUTTER_FRAMEWORK = 'Contents/Frameworks/FlutterMacOS.framework'
MAIN_EXECUTABLE = 'Contents/MacOS/dalimaster'
_REQUEST_FIELDS = {'v', 'session', 'slot', 'zip_sha256', 'size'}
_COMPLETE_FIELDS = {
    'v', 'session', 'slot', 'input_sha256', 'signed_zip_sha256', 'signed_size',
    'profile_sha256', 'leaf_sha256',
}
_RECEIPT_FIELDS = _COMPLETE_FIELDS | {'approval_sha256', 'input_size', 'signed_tree_sha256'}


class SigningError(apple.AppleError):
    pass


def require(condition, reason):
    if not condition:
        raise SigningError(reason)


def canonical_json(document):
    return json.dumps(document, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii') + b'\n'


def valid_session(value):
    return isinstance(value, str) and re.fullmatch(r'[a-f0-9]{32}', value) is not None


def valid_digest(value):
    return isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value) is not None


def regular(path):
    return stat.S_ISREG(path.lstat().st_mode)


def read_file(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, 'Expected a bounded regular file')
        data = source.read(limit + 1)
        require(len(data) <= limit, 'File exceeds its size limit')
        return data


def read_document(path, fields):
    data = read_file(path, JSON_MAX)
    try:
        document = json.loads(data)
        require(type(document) is dict and set(document) == fields and canonical_json(document) == data,
                'Unexpected or noncanonical signing document')
    except (ValueError, RecursionError, UnicodeError) as exc:
        raise SigningError('Invalid signing document') from exc
    return document


def atomic_file(destination, data, *, sync=False):
    pending = destination.with_name('.' + destination.name)
    with pending.open('xb') as output:
        output.write(data)
        if sync:
            output.flush()
            os.fsync(output.fileno())
    try:
        os.link(pending, destination)
    finally:
        pending.unlink()


def bind_document(document, session, slot):
    require(type(document['v']) is int and document['v'] == 1 and document['session'] == session and
            document['slot'] == slot, 'Signing document has the wrong version, session or slot')


def read_request(directory, session, slot):
    request = read_document(directory / REQUEST, _REQUEST_FIELDS)
    bind_document(request, session, slot)
    require(valid_digest(request['zip_sha256']) and type(request['size']) is int and
            0 < request['size'] <= ZIP_MAX, 'Invalid signing request archive binding')
    return request


def read_completion(directory, request, profile, leaf):
    completion = read_document(directory / COMPLETE, _COMPLETE_FIELDS)
    bind_document(completion, request['session'], request['slot'])
    require(completion['input_sha256'] == request['zip_sha256'] and
            completion['profile_sha256'] == profile and completion['leaf_sha256'] == leaf and
            valid_digest(completion['signed_zip_sha256']) and type(completion['signed_size']) is int and
            0 < completion['signed_size'] <= ZIP_MAX, 'Signing completion differs from its request or public identity')
    return completion


def require_archive(path, size, digest):
    require(regular(path) and path.stat().st_size == size <= ZIP_MAX and apple.sha256(path) == digest,
            'Signing archive differs from its declared size or digest')


def relative_path(value):
    require(isinstance(value, str) and 0 < len(value.encode('utf-8')) <= 1024 and
            unicodedata.normalize('NFC', value) == value and not re.search(r'[\\:\x00-\x1f\x7f]', value),
            'Invalid signing bundle path')
    parts = tuple(value.split('/'))
    require(len(parts) <= 32 and all(part not in ('', '.', '..') and len(part.encode('utf-8')) <= 255
                                    for part in parts), 'Noncanonical signing bundle path')
    return parts


@dataclass(frozen=True)
class Entry:
    kind: str
    mode: int
    size: int = 0
    target: str = ''


def validate_tree(entries):
    require(entries.get((apple.APP_NAME,)) == Entry('directory', 0o755),
            'Signing bundle must contain one DaliMaster app')
    folded = set()
    for path, entry in entries.items():
        alias = tuple(part.casefold() for part in path)
        require(path[0] == apple.APP_NAME and alias not in folded, 'Duplicate, aliased or foreign bundle path')
        folded.add(alias)
        if len(path) > 1:
            require(path[:-1] in entries and entries[path[:-1]].kind == 'directory',
                    'Bundle member has a missing or non-directory parent')
        if entry.kind != 'link':
            continue
        frameworks = [index for index, part in enumerate(path[:-1]) if part.endswith('.framework')]
        require(frameworks, 'Only framework symlinks are allowed')
        root = path[:frameworks[-1] + 1]
        pending = list(path[len(root):-1] + relative_path(entry.target))
        resolved = root
        visited = {path}
        while pending:
            resolved += (pending.pop(0),)
            link = entries.get(resolved)
            require(link is not None, 'Dangling or external framework symlink')
            if link.kind == 'link':
                require(resolved not in visited and len(visited) <= 16, 'Framework symlink cycle')
                visited.add(resolved)
                pending = [*relative_path(link.target), *pending]
                resolved = resolved[:-1]
            else:
                require(not pending or link.kind == 'directory', 'Framework symlink crosses a non-directory')


def inspect_tree(app):
    require(app.name == apple.APP_NAME, 'Expected the fixture app bundle')
    entries = {}
    size = 0

    def visit(file, parts):
        nonlocal size
        relative_path('/'.join(parts))
        info = file.lstat()
        if stat.S_ISDIR(info.st_mode):
            entry = Entry('directory', 0o755)
        elif stat.S_ISREG(info.st_mode):
            require(info.st_nlink == 1 and not info.st_mode & 0o7000 and info.st_size <= MEMBER_MAX,
                    'Unsupported regular bundle member')
            entry = Entry('file', 0o755 if info.st_mode & 0o111 else 0o644, info.st_size)
        elif stat.S_ISLNK(info.st_mode):
            entry = Entry('link', 0o777, target=os.readlink(file))
        else:
            raise SigningError('Unsupported bundle file type')
        size += entry.size + len(entry.target.encode('utf-8'))
        require(size <= EXPANDED_MAX and len(entries) < MEMBERS_MAX, 'Signing bundle exceeds its limits')
        entries[parts] = entry
        if entry.kind == 'directory':
            for child in file.iterdir():
                visit(child, (*parts, child.name))

    visit(app, (app.name,))
    validate_tree(entries)
    return entries


def archive_tree(app, destination):
    entries = inspect_tree(app)
    pending = destination.with_name('.' + destination.name)
    raw = pending.open('xb')
    try:
        with raw, ZipFile(raw, 'w', compression=ZIP_DEFLATED, compresslevel=1, allowZip64=False) as archive:
            for parts, entry in sorted(entries.items()):
                kind = {'directory': stat.S_IFDIR, 'file': stat.S_IFREG, 'link': stat.S_IFLNK}[entry.kind]
                name = '/'.join(parts) + ('/' if entry.kind == 'directory' else '')
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = (kind | entry.mode) << 16
                if entry.kind == 'file':
                    info.compress_type = ZIP_DEFLATED
                    file = app.joinpath(*parts[1:])
                    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, 'rb') as source, archive.open(info, 'w') as output:
                        current = os.fstat(source.fileno())
                        require(stat.S_ISREG(current.st_mode) and current.st_size == entry.size,
                                'Bundle member changed before archiving')
                        left = entry.size
                        while left:
                            data = source.read(min(left, 1024 * 1024))
                            require(data, 'Bundle member changed while archiving')
                            output.write(data)
                            left -= len(data)
                        require(not source.read(1), 'Bundle member grew while archiving')
                else:
                    archive.writestr(info, entry.target.encode('utf-8'))
        require(pending.stat().st_size <= ZIP_MAX, 'Signing ZIP exceeds its limit')
        os.link(pending, destination)
    finally:
        pending.unlink()


def unpack_tree(source, parent):
    try:
        require(regular(source) and 22 <= source.stat().st_size <= ZIP_MAX, 'Signing ZIP size exceeds its limit')
        with source.open('rb') as raw:
            raw.seek(-22, os.SEEK_END)
            magic, disk, central_disk, on_disk, count, length, offset, comment = struct.unpack(
                '<4s4H2IH', raw.read(22),
            )
        require(magic == b'PK\x05\x06' and disk == central_disk == comment == 0 and
                on_disk == count and 0 < count <= MEMBERS_MAX and length <= MEMBERS_MAX * 1100 and
                offset + length == source.stat().st_size - 22, 'Invalid signing ZIP central directory')
        with ZipFile(source) as archive:
            entries = {}
            infos = archive.infolist()
            require(len(infos) == count, 'Invalid signing ZIP member count')
            size = 0
            for info in infos:
                require(info.orig_filename == info.filename and info.create_system == 3 and not info.flag_bits & 1 and
                        info.compress_type in (ZIP_STORED, ZIP_DEFLATED) and not info.extra and not info.comment,
                        'Unsupported signing ZIP metadata')
                parts = relative_path(info.filename[:-1] if info.is_dir() else info.filename)
                mode = info.external_attr >> 16
                require(parts not in entries and info.file_size <= MEMBER_MAX, 'Duplicate or oversized ZIP member')
                size += info.file_size
                require(size <= EXPANDED_MAX, 'Signing ZIP expands beyond its limit')
                if stat.S_ISDIR(mode) and info.is_dir() and info.file_size == 0 and stat.S_IMODE(mode) == 0o755:
                    entry = Entry('directory', 0o755)
                elif stat.S_ISREG(mode) and not info.is_dir() and stat.S_IMODE(mode) in (0o644, 0o755):
                    entry = Entry('file', stat.S_IMODE(mode), info.file_size)
                elif stat.S_ISLNK(mode) and not info.is_dir() and stat.S_IMODE(mode) == 0o777:
                    require(0 < info.file_size <= 1024, 'Invalid framework symlink size')
                    entry = Entry('link', 0o777, target=archive.read(info).decode('utf-8'))
                else:
                    raise SigningError('Unsupported ZIP member type or mode')
                entries[parts] = entry
            validate_tree(entries)
            for parts, entry in sorted(entries.items()):
                file = parent.joinpath(*parts)
                if entry.kind == 'directory':
                    file.mkdir(mode=entry.mode)
                elif entry.kind == 'file':
                    with archive.open('/'.join(parts)) as src, file.open('xb') as dst:
                        shutil.copyfileobj(src, dst)
                    file.chmod(entry.mode)
                else:
                    file.symlink_to(entry.target)
    except (BadZipFile, UnicodeError, RuntimeError, OverflowError, struct.error, zlib.error) as exc:
        if isinstance(exc, SigningError):
            raise
        raise SigningError('Malformed signing ZIP') from exc
    return parent / apple.APP_NAME


def mutate_policy(content):
    original = b'\nauto_update: false\n'
    require(content.count(original) == 1, 'Expected exactly one update policy line in the signed release')
    return content.replace(original, b'\nauto_update: true\n', 1)


class GuestSigning:
    def __init__(self, run, session, profile, leaf):
        require(valid_session(session), 'Use a 32-character lowercase hexadecimal signing session')
        self.run = run
        self.session = session
        self.profile = profile
        self.leaf = leaf
        self.root = run.work / 'apple-signing' / session
        self.root.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.root.parent.chmod(0o700)
        self.index = 0

    def exchange(self, slot, unsigned, destination, verify):
        require(self.index < len(SLOTS) and slot == SLOTS[self.index], 'Unexpected Apple signing slot order')
        directory = self.root / slot
        directory.mkdir(mode=0o700)
        incoming = directory / INPUT
        signed = directory / SIGNED
        if slot == 'tampered':
            os.link(self.root / 'release' / SIGNED, incoming)
        else:
            archive_tree(unsigned, incoming)
        request = {'v': 1, 'session': self.session, 'slot': slot, 'zip_sha256': apple.sha256(incoming),
                   'size': incoming.stat().st_size}
        atomic_file(directory / REQUEST, canonical_json(request))
        self.run.event('external-apple-signing-requested', slot=slot, input_sha256=request['zip_sha256'])
        self.run.wait_for(lambda: os.path.lexists(directory / COMPLETE), self.run.args.build_timeout,
                          'Host Apple signing did not complete the current slot')
        completion = read_completion(directory, request, self.profile, self.leaf)
        require_archive(signed, completion['signed_size'], completion['signed_zip_sha256'])
        with tempfile.TemporaryDirectory(prefix='returned-', dir=directory) as scratch:
            app = unpack_tree(signed, Path(scratch))
            with tempfile.TemporaryDirectory(prefix='measure-', dir=directory) as measurements:
                native = NativeTools(Path(measurements))
                original_layout = code_layout(unsigned)
                require(code_layout(app) == original_layout, 'Returned app changed its native code inventory')
                before = bundle_content(unsigned, original_layout, native)
                after = bundle_content(app, original_layout, native)
                if slot == 'tampered':
                    policy = resolved_policy(unsigned)
                    expected = mutate_policy(read_file(unsigned / policy, apple.wire.YAML))
                    before[policy] = ('file', before[policy][1], hashlib.sha256(expected).hexdigest())
                require(before == after, 'Returned app changed non-signature app content')
            measured = verify(app)
            require(not os.path.lexists(destination), 'Signed app destination already exists')
            app.rename(destination)
        atomic_file(directory / ACCEPTED, canonical_json(completion))
        incoming.unlink()
        if slot != 'release':
            signed.unlink()
        if slot == 'tampered':
            (self.root / 'release' / SIGNED).unlink()
        self.index += 1
        self.run.event('external-apple-signing-accepted', slot=slot,
                       input_sha256=completion['input_sha256'], signed_zip_sha256=completion['signed_zip_sha256'],
                       profile_sha256=self.profile, leaf_sha256=self.leaf)
        return measured

    def cleanup(self):
        shutil.rmtree(self.root)
        self.root.parent.rmdir()


def resolved_policy(app):
    file = (app / apple.PACKAGED_YAML).resolve(strict=True)
    require(file.is_relative_to(app) and regular(file), 'Missing fixture app policy')
    return file.relative_to(app).as_posix()


_MACHO = {bytes.fromhex(magic) for magic in (
    'feedface', 'cefaedfe', 'feedfacf', 'cffaedfe', 'cafebabe', 'bebafeca', 'cafebabf', 'bfbafeca',
)}


def is_macho(file):
    with file.open('rb') as member:
        return member.read(4) in _MACHO


def code_layout(app):
    entries = inspect_tree(app)
    layout = {'.': MAIN_EXECUTABLE}
    owned = {MAIN_EXECUTABLE}
    for parts, entry in sorted(entries.items()):
        relative = '/'.join(parts[1:])
        file = app / relative
        if entry.kind == 'directory' and file.suffix == '.framework':
            binary = (file / file.stem).resolve(strict=True)
            require(binary.is_relative_to(file) and regular(binary) and is_macho(binary),
                    'Framework executable is missing or escapes its bundle')
            executable = binary.relative_to(app).as_posix()
            require(executable not in owned, 'Duplicate framework executable')
            layout[relative] = executable
            owned.add(executable)
    for parts, entry in entries.items():
        if entry.kind != 'file':
            continue
        relative = '/'.join(parts[1:])
        file = app / relative
        if relative not in owned and is_macho(file):
            require(file.suffix == '.dylib' and file.is_relative_to(app / 'Contents/Frameworks'),
                    'Unrecognized executable in DaliMaster fixture')
            layout[relative] = relative
    require((apple.APP_NAME, *MAIN_EXECUTABLE.split('/')) in entries and
            regular(app / MAIN_EXECUTABLE) and is_macho(app / MAIN_EXECUTABLE) and
            {APP_FRAMEWORK, FLUTTER_FRAMEWORK, apple.LIBUSB} <= layout.keys(),
            'DaliMaster app is missing required native code')
    return layout


def stripped_macho_digest(path):
    def slice_digest(data, offset, size):
        require(size >= 32 and data[offset:offset + 4] == b'\xcf\xfa\xed\xfe',
                'Expected a 64-bit little-endian Mach-O slice')
        commands, length = struct.unpack_from('<II', data, offset + 16)
        cursor = offset + 32
        end = cursor + length
        require(0 < commands <= 1024 and end <= offset + size, 'Invalid Mach-O load command bounds')
        vmsize = None
        for _ in range(commands):
            require(cursor + 8 <= end, 'Truncated Mach-O load command')
            command, width = struct.unpack_from('<II', data, cursor)
            require(8 <= width <= end - cursor and width % 8 == 0, 'Invalid Mach-O load command')
            require(command != 0x1d, 'Mach-O signature was not removed')
            if command == 0x19 and width >= 72 and data[cursor + 8:cursor + 24] == b'__LINKEDIT\0\0\0\0\0\0':
                span, fileoff, filesize, maximum, initial, sections = struct.unpack_from('<QQQIII', data, cursor + 32)
                require(vmsize is None and cursor - offset < fileoff and fileoff + filesize <= size and
                        0 < filesize <= span and maximum == initial == 1 and sections == 0,
                        'Invalid read-only Mach-O link-edit segment')
                vmsize = cursor + 32
            cursor += width
        require(cursor == end and vmsize is not None, 'Missing Mach-O link-edit segment')
        # codesign can leave a larger __LINKEDIT VM reservation after stripping
        # a new signature. Every remaining load-command field and file byte
        # still participates in this comparison.
        digest = hashlib.sha256()
        with memoryview(data) as view:
            digest.update(view[offset:vmsize])
            digest.update(b'\0' * 8)
            digest.update(view[vmsize + 8:offset + size])
        return digest.hexdigest()

    with path.open('rb') as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
        magic = data[:4]
        if magic not in (b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf'):
            return slice_digest(data, 0, len(data))
        count = struct.unpack_from('>I', data, 4)[0]
        width = 32 if magic[-1] == 0xbf else 20
        table_end = 8 + count * width
        require(1 <= count <= 4 and table_end <= len(data), 'Invalid universal Mach-O header')
        architecture = []
        end = table_end
        for index, (offset, size) in enumerate(macho_slices(data)):
            start = 8 + index * width
            cpu, subtype = struct.unpack_from('>II', data, start)
            alignment = struct.unpack_from('>I', data, start + width - (8 if width == 32 else 4))[0]
            require(end <= offset and offset + size <= len(data) and alignment <= 20 and
                    offset % (1 << alignment) == 0 and offset - end < 1 << alignment and not any(data[end:offset]),
                    'Invalid universal Mach-O slice bounds')
            require((cpu, subtype) == struct.unpack_from('<II', data, offset + 4),
                    'Universal Mach-O architecture differs from its slice')
            architecture.append([cpu, subtype, alignment, slice_digest(data, offset, size)])
            end = offset + size
        require(end == len(data), 'Unexpected trailing universal Mach-O data')
        return hashlib.sha256(canonical_json(architecture)).hexdigest()


_CODESIGN_FAILURES = {
    b'the timestamp service is not available.': 'timestamp service unavailable',
    b'the timestamp service is not available': 'timestamp service unavailable',
    b'a timestamp was expected but was not found.': 'timestamp missing',
    b'a timestamp was expected but was not found': 'timestamp missing',
    b'the internet connection appears to be offline.': 'network unavailable',
    b'user canceled the operation.': 'user cancelled',
    b'user canceled the operation': 'user cancelled',
    b'user denied access': 'access denied',
    b'user interaction is not allowed.': 'keychain interaction unavailable',
    b'user interaction is not allowed': 'keychain interaction unavailable',
    b'errsecinternalcomponent': 'errSecInternalComponent',
    b'bundle format unrecognized, invalid, or unsuitable': 'invalid bundle',
    b'a sealed resource is missing or invalid': 'invalid resource',
    b'resource fork, finder information, or similar detritus not allowed': 'invalid resource',
    b'invalid entitlements': 'invalid entitlements',
    b'cannot read entitlement data': 'invalid entitlements',
    b'no identity found': 'missing identity',
    b'the specified item could not be found in the keychain.': 'missing identity',
}


def codesign_failure(args, output):
    if '--sign' in args:
        stage = 'sign app' if '--entitlements' in args else 'sign nested'
    elif '--verify' in args:
        stage = 'verify'
    else:
        stage = 'inspect'
    # Match only known diagnostics after the optional path or identity prefix.
    category = 'unknown'
    for line in reversed(output[-8192:].splitlines()):
        match = _CODESIGN_FAILURES.get(line.rpartition(b': ')[2].strip().lower())
        if match:
            category = match
            break
    return f'Apple codesign command failed ({stage}, {category})'


class NativeTools:
    def __init__(self, scratch):
        self.scratch = scratch
        self.env = {'PATH': '/usr/bin:/bin', 'TMPDIR': str(scratch), 'LC_ALL': 'C'}

    def run(self, tool, *args, check=True, merge_stderr=True):
        require(tool in ('codesign', 'lipo', 'openssl', 'security'), 'Unexpected host-native signing tool')
        result = subprocess.run(['/usr/bin/' + tool, *map(str, args)], cwd=self.scratch, env=self.env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT if merge_stderr else (
                                    subprocess.PIPE if tool == 'codesign' else subprocess.DEVNULL),
                                timeout=180)
        if check and result.returncode and tool == 'codesign':
            raise SigningError(codesign_failure(args, result.stdout if merge_stderr else result.stderr))
        require(not check or result.returncode == 0, f'Apple {tool} command failed')
        return result

    def code_digest(self, file):
        scratch = self.scratch / 'measurement'
        shutil.copyfile(file, scratch)
        try:
            result = self.run('codesign', '--remove-signature', scratch, check=False)
            require(result.returncode == 0 or b'code object is not signed at all' in result.stdout,
                    'Could not compare Mach-O content with its signature removed')
            return stripped_macho_digest(scratch)
        finally:
            scratch.unlink()


def bundle_content(app, layout, native):
    signatures = {'Contents/_CodeSignature'}
    for path, executable in layout.items():
        if path.endswith('.framework'):
            signatures.update((path + '/_CodeSignature', str(PurePosixPath(executable).parent / '_CodeSignature')))
    binaries = set(layout.values())
    result = {}
    for parts, entry in inspect_tree(app).items():
        path = '/'.join(parts[1:])
        if path == apple.PROFILE or any(path == signature or path.startswith(signature + '/')
                                       for signature in signatures):
            continue
        if entry.kind == 'file':
            digest = native.code_digest(app / path) if path in binaries else apple.sha256(app / path)
        else:
            digest = entry.target
        result[path] = (entry.kind, entry.mode, digest)
    return result


_APPROVAL_FIELDS = {
    'v', 'session', 'slot', 'source_revision', 'toolchain_id', 'catalog_sha256', 'tree_sha256',
    'code', 'profile_sha256', 'leaf_sha256', 'entitlements_sha256', 'libusb_sha256',
    'engine_sha256', 'release_zip_sha256',
}
_APPROVAL_DIGESTS = {
    'catalog_sha256', 'tree_sha256', 'profile_sha256', 'leaf_sha256', 'entitlements_sha256',
    'libusb_sha256', 'engine_sha256',
}


def load_approval(path, expected, session, slot):
    approval = read_document(path, _APPROVAL_FIELDS)
    require(valid_digest(expected) and hashlib.sha256(canonical_json(approval)).hexdigest() == expected,
            'Signing approval does not match the independent operator digest')
    bind_document(approval, session, slot)
    require(approval['source_revision'] == apple.SOURCE_REVISION and
            isinstance(approval['toolchain_id'], str) and
            re.fullmatch(r'sha256:[a-f0-9]{64}', approval['toolchain_id']) is not None and
            all(valid_digest(approval[name]) for name in _APPROVAL_DIGESTS),
            'Invalid source, managed build or signing pins in operator approval')
    require(valid_digest(approval['release_zip_sha256']) if slot == 'tampered'
            else approval['release_zip_sha256'] is None, 'Invalid released baseline pin')
    code = approval['code']
    require(type(code) is dict and 4 <= len(code) <= 128 and code.get('.') == MAIN_EXECUTABLE and
            {APP_FRAMEWORK, FLUTTER_FRAMEWORK, apple.LIBUSB} <= code.keys(), 'Invalid approved code inventory')
    for path, executable in code.items():
        if path != '.':
            require(relative_path(path)[:2] == ('Contents', 'Frameworks'), 'Unexpected nested code path')
        relative_path(executable)
    return approval


def tree_digest(app):
    rows = []
    for parts, entry in sorted(inspect_tree(app).items()):
        path = '/'.join(parts[1:])
        value = apple.sha256(app / path) if entry.kind == 'file' else entry.target
        rows.append([path, entry.kind, entry.mode, value])
    return hashlib.sha256(canonical_json(rows)).hexdigest()


def measurements(app, native):
    layout = code_layout(app)
    return {'tree_sha256': tree_digest(app), 'code': layout,
            'libusb_sha256': native.code_digest(app / layout[apple.LIBUSB]),
            'engine_sha256': native.code_digest(app / layout[FLUTTER_FRAMEWORK])}


def verify_fixture(app, approval, native):
    require(tree_digest(app) == approval['tree_sha256'], 'Fixture bundle differs from the independently approved tree')
    layout = code_layout(app)
    require(layout == approval['code'], 'Fixture bundle differs from the independently approved code layout')
    require(native.code_digest(app / layout[apple.LIBUSB]) == approval['libusb_sha256'] and
            native.code_digest(app / layout[FLUTTER_FRAMEWORK]) == approval['engine_sha256'],
            'Fixture bundle differs from the independently approved native content')
    info = plistlib.loads(read_file(app / 'Contents/Info.plist', PROFILE_MAX))
    require(type(info) is dict and info.get('CFBundleIdentifier') == apple.BUNDLE_ID and
            info.get('CFBundleExecutable') == 'dalimaster',
            'Fixture bundle has a different macOS identity')
    require(native.run('lipo', '-archs', app / MAIN_EXECUTABLE).stdout.strip() == b'arm64',
            'External Apple signing requires a thin ARM64 app')
    for executable in approval['code'].values():
        require(b'arm64' in native.run('lipo', '-archs', app / executable).stdout.split(),
                'Approved native code lacks ARM64')
    policy_path = app / resolved_policy(app)
    compiled = read_file(policy_path, apple.wire.YAML)
    split = compiled.split(b'\nshorebird_build_manifest: ', 1)
    require(len(split) == 2 and split[1].startswith(b'v2.'), 'Fixture is missing its hardened build manifest')
    policy = apple.wire._compiled_yaml(split[0])
    require(policy.get('toolchain_id') == approval['toolchain_id'] and policy.get('security_profile') == 'hardened' and
            type(policy.get('selection_protocol')) is int and policy['selection_protocol'] == 3 and
            policy.get('aot_patch_runtime_mode') == 'dart-bytecode-interpreter' and
            policy.get('aot_patch_full_replacement') is True and policy.get('auto_update') is False,
            'Fixture policy differs from the managed P4 interpreter target')
    baseline = policy.get('aot_patch_replacement_base')
    require(isinstance(baseline, str) and len(relative_path(baseline)) == 1 and
            regular(policy_path.with_name(baseline)) and
            apple.sha256(policy_path.with_name(baseline)) == policy.get('aot_patch_base_snapshot_hash'),
            'Fixture policy baseline does not match the bundled stock bytes')


def public_signing_material(args, approval, native):
    profile = native.scratch / 'approved.provisionprofile'
    profile_bytes = read_file(args.profile, PROFILE_MAX)
    require(hashlib.sha256(profile_bytes).hexdigest() == approval['profile_sha256'],
            'Provisioning profile differs from the approval')
    atomic_file(profile, profile_bytes)
    # The operator pins the exact Apple-issued profile. Also check the CMS
    # content signature and decode its claims without importing certificates.
    verified = native.run('openssl', 'smime', '-verify', '-noverify', '-inform', 'DER', '-in', profile,
                          merge_stderr=False)
    claims = plistlib.loads(verified.stdout)
    require(type(claims) is dict, 'Expected a provisioning profile claim dictionary')
    group, _, leaf = apple.profile_claims(claims, args.identity, datetime.now(timezone.utc).replace(tzinfo=None))
    require(claims.get('TeamIdentifier') == [apple.TEAM] and leaf == approval['leaf_sha256'],
            'Provisioning profile team or certificate differs from the approval')
    entitlements = native.scratch / 'approved-entitlements.plist'
    data = read_file(args.entitlements, PROFILE_MAX)
    require(hashlib.sha256(data).hexdigest() == approval['entitlements_sha256'],
            'Reviewed entitlements differ from the approval')
    ent = plistlib.loads(data)
    require(type(ent) is dict and ent.get('com.apple.application-identifier') == group and
            ent.get('com.apple.developer.team-identifier') == apple.TEAM and
            ent.get('com.apple.security.app-sandbox') is True and
            ent.get('com.apple.security.network.client') is True and
            ent.get('com.apple.security.device.usb') is True and
            ent.get('keychain-access-groups', []) in ([], [group]) and
            not (apple.FORBIDDEN_ENTITLEMENTS & ent.keys()),
            'Reviewed entitlements do not authorize the fixture signing scope')
    atomic_file(entitlements, data)
    return profile, entitlements, ent


def verify_signatures(app, layout, native, approval, entitlements):
    for path in sorted(layout):
        code = app / path
        native.run('codesign', '--verify', '--strict', '--test-requirement', apple.DEVELOPER_ID, code)
        display = native.run('codesign', '-d', '--verbose=4', code).stdout
        require(b'TeamIdentifier=' + apple.TEAM.encode() + b'\n' in display and
                re.search(rb'^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*\bruntime\b[^)]*\)', display, re.M) and
                re.search(rb'^Timestamp=.+$', display, re.M), 'Signed code lacks its required team, runtime or timestamp')
        prefix = native.scratch / 'verified-cert-'
        try:
            native.run('codesign', '-d', f'--extract-certificates={prefix}', code)
            cert = Path(str(prefix) + '0')
            require(apple.sha256(cert) == approval['leaf_sha256'], 'Signed code used a different leaf certificate')
        finally:
            for cert in native.scratch.glob('verified-cert-*'):
                cert.unlink()
    native.run('codesign', '--verify', '--deep', '--strict', '--test-requirement', apple.DEVELOPER_ID, app)
    embedded = app / apple.PROFILE
    require(regular(embedded) and apple.sha256(embedded) == approval['profile_sha256'],
            'Signed fixture profile differs from the approval')
    # codesign writes the entitlement payload to stdout and display chatter to stderr.
    result = native.run('codesign', '-d', '--xml', '--entitlements', '-', app, merge_stderr=False)
    require(plistlib.loads(result.stdout) == entitlements, 'Signed fixture entitlements differ from the approval')


def sign_fixture(app, approval, args, native, *, claim):
    verify_fixture(app, approval, native)
    profile, entitlements, entitlement_claims = public_signing_material(args, approval, native)
    layout = approval['code']
    before = bundle_content(app, layout, native)
    tampered = approval['slot'] == 'tampered'
    original_nested = {}
    if tampered:
        verify_signatures(app, layout, native, approval, entitlement_claims)
        policy = resolved_policy(app)
        mutated = mutate_policy(read_file(app / policy, apple.wire.YAML))
        (app / policy).write_bytes(mutated)
        before[policy] = ('file', before[policy][1], hashlib.sha256(mutated).hexdigest())
        original_nested = {path: apple.sha256(app / binary) for path, binary in layout.items()
                           if path not in ('.', APP_FRAMEWORK)}
        order = [APP_FRAMEWORK]
    else:
        embedded = app / apple.PROFILE
        if os.path.lexists(embedded):
            require(regular(embedded) and apple.sha256(embedded) == approval['profile_sha256'],
                    'Unsigned fixture has an unexpected embedded profile')
        else:
            shutil.copyfile(profile, embedded)
        order = sorted(set(layout) - {'.'}, key=lambda path: (-len(PurePosixPath(path).parts), path))
    identity = (rb'^\s*\d+\) ' + args.identity.encode() +
                rb' "Developer ID Application: .+ \(' + apple.TEAM.encode() + rb'\)"$')
    identities = native.run('security', 'find-identity', '-v', '-p', 'codesigning').stdout
    require(re.search(identity, identities, re.M), 'Approved Developer ID signing identity is unavailable')
    claim()
    for path in [*order, '.']:
        options = ['--entitlements', entitlements] if path == '.' else []
        native.run('codesign', '--force', '--sign', args.identity, '--options', 'runtime', '--timestamp',
                   *options, app / path)
    require(code_layout(app) == layout and bundle_content(app, layout, native) == before and
            all(apple.sha256(app / layout[path]) == digest for path, digest in original_nested.items()),
            'Apple signing changed content outside its intended seals')
    verify_signatures(app, layout, native, approval, entitlement_claims)


def safe_absolute(path):
    result = str(path)
    require(result.startswith('/') and path != Path('/') and
            all(re.fullmatch(r'[A-Za-z0-9_.-]+', part) and part not in ('.', '..') for part in path.parts[1:]),
            'Use an absolute signing path without shell, SFTP or SSH expansion characters')
    return result


def host_work_path(path):
    require(path.is_absolute() and path == path.resolve() and
            any(path.is_relative_to(apple.ROOT / base) for base in ('build', 'private')),
            'Use a real workspace build or private directory for host signing files')
    return path


class PinnedSftp:
    def __init__(self, args, scratch):
        login, address = args.guest.split('@', 1)
        require(re.fullmatch(r'[a-zA-Z_][a-zA-Z_0-9-]*', login), 'Invalid guest login')
        ip = ipaddress.ip_address(address)
        target = f'{login}@[{ip}]' if ip.version == 6 else f'{login}@{ip}'
        pin = read_file(args.known_hosts, JSON_MAX).splitlines()
        names = [line.split() for line in pin if line.strip() and not line.lstrip().startswith(b'#')]
        require(len(names) == 1 and len(names[0]) >= 3 and names[0][0] == str(ip).encode('ascii') and
                names[0][1] in (b'ssh-ed25519', b'ssh-rsa', b'ecdsa-sha2-nistp256',
                               b'ecdsa-sha2-nistp384', b'ecdsa-sha2-nistp521'),
                'Provide exactly one independently pinned SSH host key for the guest IP')
        known_hosts = scratch / 'known-hosts'
        atomic_file(known_hosts, pin[0] + b'\n' if len(pin) == 1 else b' '.join(names[0]) + b'\n')
        require(regular(args.ssh_key) and (args.ssh_key.stat().st_mode & 0o077) == 0,
                'Guest SSH key must be a private regular file')
        self.argv = [
            '/usr/bin/sftp', '-q', '-F', '/dev/null', '-b', '-', '-i', safe_absolute(args.ssh_key),
            '-oBatchMode=yes', '-oStrictHostKeyChecking=yes', '-oGlobalKnownHostsFile=/dev/null',
            '-oUserKnownHostsFile=' + safe_absolute(known_hosts), '-oUpdateHostKeys=no', '-oIdentitiesOnly=yes',
            '-oIdentityAgent=none', '-oClearAllForwardings=yes', '-oForwardAgent=no', '-oForwardX11=no',
            '-oProxyCommand=none', '-oProxyJump=none', '-oPermitLocalCommand=no', '-oConnectTimeout=10',
            '-oServerAliveInterval=10', '-oServerAliveCountMax=2', target,
        ]
        self.scratch = scratch
        self.remote = f'{safe_absolute(args.guest_work_dir)}/apple-signing/{args.session}/{args.slot}'
        self.binding = {'guest': str(ip), 'login': login, 'guest_work_dir': str(args.guest_work_dir),
                        'ssh_host_pin_sha256': apple.sha256(known_hosts)}

    def batch(self, commands, *, limit=ZIP_MAX):
        def bound_file():
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

        result = subprocess.run(
            self.argv, input=('\n'.join(commands) + '\n').encode('ascii'), cwd=self.scratch,
            env={'PATH': '/usr/bin:/bin', 'TMPDIR': str(self.scratch), 'LC_ALL': 'C'},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=bound_file, timeout=300,
        )
        require(result.returncode == 0, 'Pinned Apple signing SFTP transfer failed')

    def get(self, name, *, limit=JSON_MAX, required=False):
        path = self.scratch / ('download-' + name)
        path.unlink(missing_ok=True)
        self.batch([f'{"get" if required else "-get"} {self.remote}/{name} {path.name}'], limit=limit)
        if not os.path.lexists(path) and not required:
            return None
        require(regular(path) and 0 < path.stat().st_size <= limit, 'Invalid SFTP signing transfer size')
        return path

    def put(self, source, name):
        pending = f'{self.remote}/.{name}.upload-{os.urandom(12).hex()}'
        try:
            self.batch([f'put {safe_absolute(source)} {pending}', f'ln {pending} {self.remote}/{name}'])
        finally:
            self.batch([f'-rm {pending}'])


def poll(check, timeout, reason):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result is not None:
            return result
        time.sleep(1)
    raise SigningError(reason)


@contextmanager
def private_work(args):
    work = host_work_path(args.work_dir)
    if args.slot == 'release' and not os.path.lexists(work):
        work.mkdir(mode=0o700)
    info = work.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
            'Host signing work directory must be owned and private')
    lock = work / '.lock'
    with os.fdopen(os.open(lock, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600), 'rb') as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(dir=work, prefix='operation-') as scratch:
            yield Path(scratch)


def transfer_request(sftp, args, scratch):
    remote = poll(lambda: sftp.get(REQUEST), args.timeout, 'Apple signing request did not arrive')
    remote.rename(scratch / REQUEST)
    return read_request(scratch, args.session, args.slot)


def publish_result(sftp, archive, completion_path, completion):
    for attempt in range(3):
        try:
            received = sftp.get(ACCEPTED)
            if received is not None:
                require(read_document(received, _COMPLETE_FIELDS) == completion,
                        'Guest acknowledged a different signed archive')
                return
            existing = sftp.get(COMPLETE)
            if existing is not None:
                require(read_document(existing, _COMPLETE_FIELDS) == completion,
                        'Completion slot already contains a different signed archive')
                return
            if attempt == 0:
                sftp.put(archive, SIGNED)
            else:
                partial = sftp.get(SIGNED, limit=completion['signed_size'])
                if partial is None:
                    sftp.put(archive, SIGNED)
                else:
                    require_archive(partial, completion['signed_size'], completion['signed_zip_sha256'])
            sftp.put(completion_path, COMPLETE)
            return
        except (SigningError, subprocess.TimeoutExpired):
            if attempt == 2:
                raise


def slot_claim(args):
    return args.work_dir / (args.slot + '.claim.json')


def perform_slot(args, approval, sftp, scratch, request):
    for marker, limit in ((SIGNED, ZIP_MAX), (COMPLETE, JSON_MAX), (ACCEPTED, JSON_MAX)):
        require(sftp.get(marker, limit=limit) is None, 'Guest signing slot already contains a result')
    archive = sftp.get(INPUT, limit=request['size'], required=True)
    require_archive(archive, request['size'], request['zip_sha256'])
    release_archive = args.work_dir / 'release.zip'
    if args.slot == 'tampered':
        require(request['zip_sha256'] == approval['release_zip_sha256'],
                'Tampered slot did not request the approved signed release')
        require_archive(release_archive, request['size'], request['zip_sha256'])
        archive = release_archive
    app = unpack_tree(archive, scratch)

    def claim():
        atomic_file(slot_claim(args), canonical_json({'v': 1, 'session': args.session, 'slot': args.slot,
                    'input_sha256': request['zip_sha256'], 'approval_sha256': args.approval_sha256}), sync=True)

    sign_fixture(app, approval, args, NativeTools(scratch), claim=claim)
    sealed_tree = tree_digest(app)
    signed = scratch / SIGNED
    archive_tree(app, signed)
    completion = {
        'v': 1, 'session': args.session, 'slot': args.slot, 'input_sha256': request['zip_sha256'],
        'signed_zip_sha256': apple.sha256(signed), 'signed_size': signed.stat().st_size,
        'profile_sha256': approval['profile_sha256'], 'leaf_sha256': approval['leaf_sha256'],
    }
    completion_path = scratch / COMPLETE
    atomic_file(completion_path, canonical_json(completion))
    check = sftp.get(REQUEST, required=True)
    require(read_document(check, _REQUEST_FIELDS) == request, 'Guest signing request changed before publication')
    publish_result(sftp, signed, completion_path, completion)
    accepted = poll(lambda: sftp.get(ACCEPTED), args.timeout, 'Guest did not accept the signed bundle')
    require(read_document(accepted, _COMPLETE_FIELDS) == completion,
            'Guest accepted a different signed bundle')
    if args.slot == 'release':
        os.link(signed, release_archive)
    if args.slot == 'tampered':
        release_archive.unlink()
    receipt = {**completion, 'approval_sha256': args.approval_sha256, 'input_size': request['size'],
               'signed_tree_sha256': sealed_tree}
    atomic_file(args.work_dir / (args.slot + '.json'), canonical_json(receipt))


def execute(args):
    require(valid_session(args.session) and args.slot in SLOTS and re.fullmatch('[A-F0-9]{40}', args.identity) and
            1 <= args.timeout <= 8 * 3600, 'Invalid host signing session, identity or timeout')
    require(args.guest.count('@') == 1, 'Specify the pinned guest as user@ip')
    approval = load_approval(args.approval, args.approval_sha256, args.session, args.slot)
    with private_work(args) as scratch:
        native = PinnedSftp(args, scratch)
        binding = {
            **native.binding, 'v': 1, 'session': args.session, 'identity': args.identity, 'code': approval['code'],
            'toolchain_id': approval['toolchain_id'],
            **{key: approval[key] for key in _APPROVAL_DIGESTS - {'tree_sha256'}},
        }
        state_record = {'v': 1, 'session': args.session,
                        'binding_sha256': hashlib.sha256(canonical_json(binding)).hexdigest()}
        state = args.work_dir / 'session.json'
        failure = args.work_dir / 'failed.json'
        require(not state.exists() or read_document(state, state_record.keys()) == state_record,
                'Host signing work directory belongs to a different session or approved fixture')
        require(not failure.exists(), 'The external Apple signing session already failed')
        prior = args.work_dir / (args.slot + '.json')
        for slot in SLOTS[:SLOTS.index(args.slot)]:
            require((args.work_dir / (slot + '.json')).is_file(), 'Apple signing slot is out of order')
        if not state.exists():
            require(args.slot == 'release' and set(args.work_dir.iterdir()) == {scratch, args.work_dir / '.lock'},
                    'Apple signing session must start with a fresh host work directory')
            atomic_file(state, canonical_json(state_record))
        if prior.exists():
            request = transfer_request(native, args, scratch)
            receipt = read_document(prior, _RECEIPT_FIELDS)
            require(receipt['approval_sha256'] == args.approval_sha256 and
                    receipt['input_sha256'] == request['zip_sha256'] and receipt['input_size'] == request['size'],
                    'Completed Apple signing slot was replayed with a changed request or approval')
            accepted = native.get(ACCEPTED, required=True)
            require(read_document(accepted, _COMPLETE_FIELDS) == {key: receipt[key] for key in _COMPLETE_FIELDS},
                    'Completed Apple signing slot has no matching acceptance')
            return
        try:
            require(not os.path.lexists(slot_claim(args)), 'Apple signing slot was claimed without a completed receipt')
            request = transfer_request(native, args, scratch)
            perform_slot(args, approval, native, scratch, request)
        except BaseException:
            (args.work_dir / 'release.zip').unlink(missing_ok=True)
            atomic_file(failure, canonical_json({'v': 1, 'session': args.session, 'slot': args.slot}))
            raise


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    if (sys.argv[1:] if argv is None else argv)[:1] == ['measure']:
        parser.add_argument('measure', choices=('measure',))
        parser.add_argument('--app', required=True, type=Path)
        parser.add_argument('--work-dir', required=True, type=Path)
        args = parser.parse_args(argv)
        try:
            with tempfile.TemporaryDirectory(dir=host_work_path(args.work_dir), prefix='approval-measure-') as scratch:
                sys.stdout.buffer.write(canonical_json(measurements(args.app.resolve(), NativeTools(Path(scratch)))))
        except (SigningError, OSError, ValueError, subprocess.SubprocessError) as exc:
            print('p4-apple-host-sign: measurement failed (' + type(exc).__name__ + ')', file=sys.stderr)
            return 1
        return 0
    parser.add_argument('--guest', required=True)
    parser.add_argument('--known-hosts', required=True, type=Path)
    parser.add_argument('--ssh-key', required=True, type=Path)
    parser.add_argument('--guest-work-dir', required=True, type=Path)
    parser.add_argument('--session', required=True)
    parser.add_argument('--slot', required=True, choices=SLOTS)
    parser.add_argument('--work-dir', required=True, type=Path)
    parser.add_argument('--profile', required=True, type=Path)
    parser.add_argument('--identity', required=True, type=str.upper)
    parser.add_argument('--entitlements', required=True, type=Path)
    parser.add_argument('--approval', required=True, type=Path)
    parser.add_argument('--approval-sha256', required=True)
    parser.add_argument('--timeout', type=int, default=1800)
    args = parser.parse_args(argv)
    try:
        execute(args)
    except KeyboardInterrupt:
        return 130
    except SigningError as exc:
        print(f'p4-apple-host-sign: {exc}', file=sys.stderr)
        return 1
    except (apple.AppleError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print('p4-apple-host-sign: signing operation failed (' + type(exc).__name__ + ')', file=sys.stderr)
        return 1
    print(f'p4-apple-host-sign: accepted {args.slot}')
    return 0


if __name__ == '__main__':
    def terminate(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, terminate)
    sys.exit(main())
