#!/usr/bin/env python3
"""Offline regression tests for the packaged frontend server."""

from pathlib import Path
import tempfile
import unittest

import verify_dart_sdk_tooling as tooling


REVISION = b'e5239acff0123456789abcdef0123456789abcde'
PREFIX = bytes.fromhex('90abcdef 0000007d')


class KernelRevisionTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = Path(workspace.name)
        self.revision = root / 'revision'
        self.revision.write_bytes(REVISION + b'\r\n')
        self.kernel = root / 'fixture.dill'
        self.kernel.write_bytes(PREFIX + REVISION[:10] + b'body')

    def verify(self):
        tooling.verify_kernel_revision(self.revision, self.kernel)

    def test_matching_revision(self):
        self.verify()

    def test_stale_frontend_server(self):
        self.kernel.write_bytes(PREFIX + b'd3a238dfe0' + REVISION[:10])
        with self.assertRaisesRegex(RuntimeError, 'd3a238dfe0.*e5239acff0'):
            self.verify()

    def test_bad_header(self):
        for header in (b'', PREFIX + REVISION[:9], b'badmagic' + REVISION[:10],
                       PREFIX + b'123456789\xff', PREFIX + b'123456789x'):
            with self.subTest(header=header):
                self.kernel.write_bytes(header)
                with self.assertRaisesRegex(RuntimeError, 'invalid kernel'):
                    self.verify()

    def test_bad_revision(self):
        for revision in (b'', REVISION[:10], REVISION[:-1] + b'x', REVISION + b'0'):
            with self.subTest(revision=revision):
                self.revision.write_bytes(revision)
                with self.assertRaisesRegex(RuntimeError, 'invalid SDK revision'):
                    self.verify()

    def test_missing_files(self):
        for path in (self.kernel, self.revision):
            with self.subTest(path=path):
                data = path.read_bytes()
                path.unlink()
                with self.assertRaisesRegex(RuntimeError, path.name):
                    self.verify()
                path.write_bytes(data)


if __name__ == '__main__':
    unittest.main()
