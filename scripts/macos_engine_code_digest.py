"""Compare Mach-O code before and after signing without modifying the original."""

import hashlib
import mmap
import shutil
import struct


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def slice_digest(data, offset, size, require):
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


def _thin_digest(path):
    with path.open('rb') as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
        return slice_digest(data, 0, len(data), _require)


def code_digest(file, scratch_directory, run, *, digest=_thin_digest, require=_require):
    """Strip a private copy. P4 supplies its universal-binary reader and error type."""
    scratch = scratch_directory / 'measurement'
    shutil.copyfile(file, scratch)
    try:
        result = run('codesign', '--remove-signature', scratch, check=False)
        require(result.returncode == 0 or b'code object is not signed at all' in result.stdout,
                'Could not compare Mach-O content with its signature removed')
        return digest(scratch)
    finally:
        scratch.unlink()
