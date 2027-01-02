#!/usr/bin/env python3
"""Bundle the workspace's recorded shorebird-server sources into one installer."""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile


ROOT = Path(__file__).resolve().parents[1]
FILES = ("Dockerfile", "go.mod", "go.sum", "LICENSE-MIT", "LICENSE-APACHE", "VERSION")
DIRECTORIES = ("cmd/server", "internal", "web")


def git(repo: Path, *args: str, data: bytes = b"") -> bytes:
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        input=data,
        stdout=subprocess.PIPE,
        check=True,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"},
    ).stdout


def server_commit() -> str:
    entry = git(ROOT, "ls-tree", "HEAD", "--", "shorebird-server")
    if not entry.startswith(b"160000 commit ") or not entry.endswith(b"\tshorebird-server\n"):
        raise ValueError("workspace HEAD must record a shorebird-server gitlink")
    commit = entry.split()[2].decode("ascii")
    server = ROOT / "shorebird-server"
    if server.is_symlink() or not (server / ".git").exists():
        raise ValueError("initialize the shorebird-server submodule first")
    if git(server, "cat-file", "-t", commit) != b"commit\n":
        raise ValueError("the recorded shorebird-server object must be a commit")
    return commit


def source_archive(commit: str) -> bytes:
    server = ROOT / "shorebird-server"
    tree = git(server, "ls-tree", "-rz", commit, "--", *FILES, *DIRECTORIES)
    entries = {}
    for record in tree.rstrip(b"\0").split(b"\0"):
        metadata, _, raw_name = record.partition(b"\t")
        name = raw_name.decode("utf-8")
        if not metadata.startswith(b"100644 blob ") or any(
            not part or part.startswith(".") or "\\" in part for part in name.split("/")
        ):
            raise ValueError(f"unexpected source entry {name!r}")
        entries[name] = metadata.split()[2]
    if not set(FILES).issubset(entries) or not all(
        any(name.startswith(directory + "/") for name in entries) for directory in DIRECTORIES
    ):
        raise ValueError("the recorded server tree is missing required build inputs")

    # Read raw objects so local edits, checkout filters and untracked files cannot enter the build.
    names = sorted(entries)
    requests = b"".join(entries[name] + b"\n" for name in names)
    blobs = io.BytesIO(git(server, "cat-file", "--batch", data=requests))
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", mtime=0, compresslevel=9) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in names:
                oid, kind, size = blobs.readline().split()
                if oid != entries[name] or kind != b"blob":
                    raise ValueError(f"unexpected Git object for {name}")
                info = tarfile.TarInfo(name)
                info.mode = 0o644
                info.size = int(size)
                archive.addfile(info, blobs)
                if blobs.read(1) != b"\n":
                    raise ValueError(f"incomplete Git object for {name}")
    return output.getvalue()


def build(output: Path) -> None:
    commit = server_commit()
    archive = source_archive(commit)
    installer = (ROOT / "scripts/public_test_server.py").read_text(encoding="utf-8")
    for token, value in (
        ("__SOURCE_COMMIT__", commit),
        ("__SOURCE_SHA256__", hashlib.sha256(archive).hexdigest()),
        ("__SOURCE_TGZ_BASE64__", base64.b64encode(archive).decode("ascii")),
    ):
        if installer.count(token) != 1:
            raise ValueError(f"installer template must contain {token} once")
        installer = installer.replace(token, value)
    with output.open("xb") as destination:
        destination.write(installer.encode("utf-8"))
    print(f"Wrote {output} with shorebird-server {commit}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new installer file")
    args = parser.parse_args()
    try:
        build(args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
