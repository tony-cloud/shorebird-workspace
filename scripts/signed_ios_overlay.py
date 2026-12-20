"""Bind the signing certificate to five sources in the authenticated iOS toolchain."""

from __future__ import annotations

from contextlib import ExitStack
from hashlib import sha256
import io
import os
from pathlib import Path
import re
import stat
import zipfile

from artifact_routes import BOOTSTRAP_SOURCES


IDENTITY_TOKEN = b'__SHOREBIRD_SIGNED_IOS_IDENTITY__'
IDENTITY_FILES = (
    'bin/internal/shorebird_bootstrap.sh',
    'flutter/bin/internal/shorebird_bootstrap.sh',
    'packages/shorebird_cli/lib/src/shorebird_apple_boot_mount.dart',
    'flutter/packages/flutter_tools/lib/src/shorebird/shorebird_apple_boot_mount.dart',
    'flutter/packages/flutter_tools/bin/shorebird_podhelper.rb',
)
RELEASER = 'packages/shorebird_cli/lib/src/commands/release/ios_releaser.dart'
# The approved CLI requires a signed distribution IPA, including for staged releases.
SIGNED_RELEASE_SHA256 = 'd5a894d6901302540f6180c7e3348288aa36f634618e8f42f08fd1c6bbd400c7'


class OverlayError(ValueError):
    pass


def _sources(source_archive, expected_sha256, catalog):
    pins = [item for item in catalog['artifacts'] if item['path'] == BOOTSTRAP_SOURCES]
    if len(pins) != 1 or pins[0]['sha256'] != expected_sha256:
        raise OverlayError('bootstrap source pin differs from the signed catalog')
    fd = os.open(source_archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != pins[0]['size']:
            raise OverlayError('expected the signed bootstrap source archive and size')
        # The device cycle may read from the transfer store. Parse the exact bytes hashed.
        raw = stream.read(info.st_size + 1)
    if len(raw) != info.st_size or sha256(raw).hexdigest() != expected_sha256:
        raise OverlayError('bootstrap source archive differs from its independent SHA-256 pin')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        sources = {}
        for name in (*IDENTITY_FILES, RELEASER):
            if names.count(name) != 1:
                raise OverlayError(f'expected exactly one bootstrap source at {name}')
            entry = archive.getinfo(name)
            if (entry.orig_filename != name or entry.file_size > 1024 * 1024
                    or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)):
                raise OverlayError(f'invalid bootstrap source at {name}')
            sources[name] = archive.read(entry)
    if sha256(sources[RELEASER]).hexdigest() != SIGNED_RELEASE_SHA256:
        raise OverlayError('the direct CLI must require a signed distribution IPA')
    return sources


def audit(source_archive: Path, expected_sha256: str, selection: dict, catalog: dict, identity: str) -> dict:
    """Derive the full identity binding from the verified producer and independent pins."""
    if not isinstance(identity, str) or not re.fullmatch('[0-9A-F]{40}', identity):
        raise OverlayError('expected an uppercase signing certificate fingerprint')
    sources = _sources(source_archive, expected_sha256, catalog)
    files = {}
    for name in IDENTITY_FILES:
        original = sources[name]
        if original.count(IDENTITY_TOKEN) != 1:
            raise OverlayError(f'expected exactly one signing identity placeholder at {name}')
        bound = original.replace(IDENTITY_TOKEN, identity.encode('ascii'))
        files[name] = {'old_sha256': sha256(original).hexdigest(), 'new_sha256': sha256(bound).hexdigest()}
    return {
        'schema_version': 2, 'kind': 'identity-only', 'bootstrap_sources_sha256': expected_sha256,
        'cli_revision': selection['cli_revision'], 'flutter_revision': selection['flutter_revision'],
        'files': files,
    }


def apply(stage: Path, source_archive: Path, expected_sha256: str, selection: dict,
          catalog: dict, identity: str) -> dict:
    record = audit(source_archive, expected_sha256, selection, catalog, identity)
    expected = {name: row['old_sha256'] for name, row in record['files'].items()}
    expected[RELEASER] = SIGNED_RELEASE_SHA256
    # Keep the checked descriptors open and verify every preimage before the first write.
    with ExitStack() as stack:
        replacements = {}
        for name, digest in expected.items():
            path = stage / name
            for parent in Path(name).parents:
                if not stat.S_ISDIR((stage / parent).lstat().st_mode):
                    raise OverlayError(f'expected a real staging directory at {stage / parent}')
            flags = os.O_RDONLY if name == RELEASER else os.O_RDWR
            fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
            stream = stack.enter_context(os.fdopen(fd, 'rb' if name == RELEASER else 'r+b'))
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OverlayError(f'expected a single regular source at {name}')
            original = stream.read(1024 * 1024 + 1)
            if sha256(original).hexdigest() != digest:
                raise OverlayError(f'staged source differs from the authenticated archive at {name}')
            if name != RELEASER:
                replacements[stream] = original.replace(IDENTITY_TOKEN, identity.encode('ascii'))
        for stream, bound in replacements.items():
            stream.seek(0)
            stream.write(bound)
            stream.truncate()
    return record
