#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
from pathlib import Path, PurePosixPath
import sys
import tarfile

DEFAULT_MAX_TOTAL_BYTES = 8 * 1024 * 1024 * 1024  # 8 GiB
_CHUNK_SIZE = 65536


def fail(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(70)


def safe_member_name(member: tarfile.TarInfo) -> str | None:
    name = member.name
    if member.isdir():
        name = name.rstrip("/")
    if not name:
        return None
    if "\\" in name or "\x00" in name:
        return None
    if any(ord(character) < 32 or ord(character) == 127 for character in name):
        return None

    # Conventional tar root-directory markers ('.' / './') and a single
    # leading './' prefix emitted by `tar -C dir .` are normalized away here.
    # Reject repeated/interior dot segments or empty segments, which
    # PurePosixPath would otherwise normalize away silently.
    if name == ".":
        return "." if member.isdir() else None
    if name.startswith("./"):
        name = name[2:]
        if not name:
            return None
    if name.startswith("/"):
        return None
    raw_parts = name.split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        return None
    if ":" in raw_parts[0]:
        return None

    candidate = PurePosixPath(name)
    if candidate.is_absolute() or list(candidate.parts) != raw_parts:
        return None
    return candidate.as_posix()


def validate_members(archive_path: Path, members: list[tarfile.TarInfo], max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES) -> None:
    member_types: dict[str, str] = {}
    file_paths: set[str] = set()
    implied_dir_paths: set[str] = set()
    declared_bytes = 0
    for member in members:
        safe_name = safe_member_name(member)
        if safe_name is None:
            fail(f"{archive_path}: unsafe archive member path {member.name!r}")
        if not (member.isdir() or member.isfile()):
            fail(f"{archive_path}: unsupported archive member type {member.name!r}")
        if member.size < 0:
            fail(f"{archive_path}: negative archive member size {member.name!r}")

        member_type = "dir" if member.isdir() else "file"
        previous_type = member_types.get(safe_name)
        if previous_type is None:
            member_types[safe_name] = member_type
        elif previous_type != "dir" or member_type != "dir":
            fail(f"{archive_path}: duplicate archive member path {member.name!r}")

        if safe_name == ".":
            continue

        parts = safe_name.split("/")
        ancestors = ["/".join(parts[:depth]) for depth in range(1, len(parts))]
        for ancestor in ancestors:
            if ancestor in file_paths:
                fail(f"{archive_path}: file parent collides with file {member.name!r}")

        if member_type == "file":
            if safe_name in implied_dir_paths:
                fail(f"{archive_path}: file collides with directory {member.name!r}")
            declared_bytes += member.size
            if declared_bytes > max_total_bytes:
                fail(f"{archive_path}: archive exceeds maximum extracted size ({max_total_bytes} bytes)")
            file_paths.add(safe_name)
            implied_dir_paths.update(ancestors)
        else:
            if safe_name in file_paths:
                fail(f"{archive_path}: directory collides with file {member.name!r}")
            implied_dir_paths.add(safe_name)
            implied_dir_paths.update(ancestors)


def ensure_within_root(archive_path: Path, extract_root: Path, target: Path, name: str) -> None:
    try:
        target.relative_to(extract_root)
    except ValueError:
        fail(f"{archive_path}: archive member escapes extraction root {name!r}")


def _reject_symlink_ancestors(archive_path: Path, extract_root: Path, safe_name: str, raw_name: str) -> Path:
    cursor = extract_root
    for part in safe_name.split("/"):
        cursor = cursor / part
        if cursor.is_symlink():
            fail(f"{archive_path}: archive member escapes extraction root {raw_name!r}")
    resolved = cursor.resolve()
    ensure_within_root(archive_path, extract_root, resolved, raw_name)
    return cursor


def extract_safe_tar_archive(
    archive_path: Path,
    extract_dir: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> None:
    if extract_dir.is_symlink():
        fail(f"{archive_path}: extraction directory must not be a symlink")
    extract_root = extract_dir.resolve()
    extracted_files: set[Path] = set()
    written_bytes = 0

    try:
        with tarfile.open(archive_path, "r:*") as archive:
            members = archive.getmembers()
            validate_members(archive_path, members, max_total_bytes=max_total_bytes)

            for member in members:
                safe_name = safe_member_name(member)
                assert safe_name is not None
                if safe_name == ".":
                    # Do not apply archive metadata to the extraction root.
                    continue
                target = _reject_symlink_ancestors(archive_path, extract_root, safe_name, member.name)

                if member.isdir():
                    if target in extracted_files or (target.exists() and not target.is_dir()):
                        fail(f"{archive_path}: directory collides with file {member.name!r}")
                    target.mkdir(parents=True, exist_ok=True)
                    continue

                for parent in target.parents:
                    if parent == extract_root:
                        break
                    if parent in extracted_files:
                        fail(f"{archive_path}: file parent collides with file {member.name!r}")

                if target.exists() and not target.is_file():
                    fail(f"{archive_path}: file collides with directory {member.name!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                _reject_symlink_ancestors(archive_path, extract_root, safe_name, member.name)
                source = archive.extractfile(member)
                if source is None:
                    fail(f"{archive_path}: unable to read archive member {member.name!r}")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                if target.exists():
                    target.unlink()
                fd = os.open(target, flags, 0o600)
                with source, os.fdopen(fd, "wb") as output:
                    while True:
                        chunk = source.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        written_bytes += len(chunk)
                        if written_bytes > max_total_bytes:
                            fail(f"{archive_path}: archive exceeds maximum extracted size ({max_total_bytes} bytes)")
                        output.write(chunk)
                os.chmod(target, member.mode & 0o777)
                extracted_files.add(target)
    except tarfile.TarError as error:
        fail(f"{archive_path}: invalid tar archive: {error}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safely extract a tar archive containing only files and directories.",
    )
    parser.add_argument("archive", type=Path)
    parser.add_argument("extract_dir", type=Path)
    parser.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES)
    args = parser.parse_args()

    args.extract_dir.mkdir(parents=True, exist_ok=True)
    extract_safe_tar_archive(args.archive, args.extract_dir, max_total_bytes=args.max_total_bytes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
