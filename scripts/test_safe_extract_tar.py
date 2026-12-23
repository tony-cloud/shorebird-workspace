#!/usr/bin/env python3
"""Security regression tests for scripts/safe_extract_tar.py."""

from __future__ import annotations

import io
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import safe_extract_tar as sat  # noqa: E402


def _make_tar(path: Path, entries: list[tuple[str, str, bytes | str]]) -> None:
    """entries: list of (kind: 'file'|'dir'|'symlink'|'hardlink'|'fifo', name, payload_or_linkname)."""
    with tarfile.open(path, "w:gz") as tf:
        for kind, name, data in entries:
            info = tarfile.TarInfo(name=name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tf.addfile(info)
            elif kind == "file":
                assert isinstance(data, bytes)
                info.type = tarfile.REGTYPE
                info.size = len(data)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(data))
            elif kind == "symlink":
                assert isinstance(data, str)
                info.type = tarfile.SYMTYPE
                info.linkname = data
                tf.addfile(info)
            elif kind == "hardlink":
                assert isinstance(data, str)
                info.type = tarfile.LNKTYPE
                info.linkname = data
                tf.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                tf.addfile(info)


class SafeExtractTarTest(unittest.TestCase):
    def test_valid_archive_with_root_dot_dir_extracts_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            archive = root / "ok.tar.gz"
            out = root / "out"
            out.mkdir()
            _make_tar(archive, [
                ("dir", "./", b""),
                ("dir", "./bin/", b""),
                ("file", "./bin/tool", b"hello"),
            ])
            sat.extract_safe_tar_archive(archive, out)
            self.assertEqual((out / "bin" / "tool").read_bytes(), b"hello")

    def test_rejects_traversal_dot_smuggling_empty_segments_del_and_windows_paths(self):
        bad_names = [
            "../escape",
            "./../escape",
            "a/../escape",
            "/etc/passwd",
            "././sneaky",
            ".//sneaky",
            "./C:evil",
            "a/./b",
            "a//b",
            "a\\b",
            "C:evil",
            "a\nb",
            "a\x7fb",
        ]
        self.assertIsNone(sat.safe_member_name(tarfile.TarInfo("a\x00b")))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for idx, bad in enumerate(bad_names):
                archive = root / f"bad-{idx}.tar.gz"
                out = root / f"out-{idx}"
                out.mkdir()
                _make_tar(archive, [("file", bad, b"x")])
                with self.assertRaises(SystemExit, msg=f"expected {bad!r} to be rejected"):
                    sat.extract_safe_tar_archive(archive, out)

            # Duplicate member via leading './' alias must be rejected.
            dup = root / "dup-dot.tar.gz"
            out_dup = root / "out-dup"
            out_dup.mkdir()
            _make_tar(dup, [("file", "bin/tool", b"a"), ("file", "./bin/tool", b"b")])
            with self.assertRaises(SystemExit):
                sat.extract_safe_tar_archive(dup, out_dup)

    def test_rejects_symlinks_hardlinks_fifos_and_preexisting_symlink_escapes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for kind, target in (("symlink", "/etc/passwd"), ("hardlink", "other"), ("fifo", b"")):
                archive = root / f"{kind}.tar.gz"
                out = root / f"out-{kind}"
                out.mkdir()
                _make_tar(archive, [(kind, "evil", target)])
                with self.assertRaises(SystemExit):
                    sat.extract_safe_tar_archive(archive, out)

            # Pre-existing symlink inside extract_dir pointing outside or intra-root is refused.
            outside = root / "outside"
            outside.mkdir()
            out_dir = root / "out-prelink"
            out_dir.mkdir()
            os.symlink(outside, out_dir / "sub")
            archive = root / "prelink.tar.gz"
            _make_tar(archive, [("file", "sub/pwn", b"nope")])
            with self.assertRaises(SystemExit):
                sat.extract_safe_tar_archive(archive, out_dir)
            self.assertFalse((outside / "pwn").exists())

    def test_rejects_file_parent_collision_before_writing_anything_and_enforces_size_cap(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # File 'a' followed by 'a/b' must fail before writing 'a'.
            collide = root / "collide.tar.gz"
            out = root / "out-collide"
            out.mkdir()
            _make_tar(collide, [
                ("file", "a", b"first"),
                ("file", "a/b", b"second"),
            ])
            with self.assertRaises(SystemExit):
                sat.extract_safe_tar_archive(collide, out)
            self.assertFalse((out / "a").exists())

            # Tar-bomb / max_total_bytes cap.
            big = root / "big.tar.gz"
            out_big = root / "out-big"
            out_big.mkdir()
            _make_tar(big, [("file", "blob", b"A" * 1024)])
            with self.assertRaises(SystemExit):
                sat.extract_safe_tar_archive(big, out_big, max_total_bytes=512)
            self.assertFalse((out_big / "blob").exists())


if __name__ == "__main__":
    unittest.main()
