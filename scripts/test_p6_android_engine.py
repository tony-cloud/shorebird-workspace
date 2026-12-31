#!/usr/bin/env python3
"""Exercise P6 dispatch isolation, public pin handling and the fixture file list."""

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

import p6_android_engine as p6
import release_trust as rt


WORKFLOW = (p6.ROOT / '.github/workflows/open-shorebird-ci.yml').read_text()
SELECTOR = textwrap.dedent(WORKFLOW.split("python3 - <<'PY'\n", 1)[1].split('\n          PY\n', 1)[0])
JOB = WORKFLOW.split('\n  p6-android-arm64:\n', 1)[1].split('\n  android-engine:\n', 1)[0]


def public_test_pin():
    # RFC 8032 test vector 2, public key only.
    key = bytes.fromhex('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c')
    root = rt.root_payload([key], version=1, threshold=1, expires_at='2040-01-01T00:00:00Z')
    return base64.b64encode(rt.canonical_json(root)).decode('ascii')


class DispatchTest(unittest.TestCase):
    def select(self, target, *, reject=False, **overrides):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'output'
            env = dict(os.environ, EVENT_NAME='workflow_dispatch', TARGET_FILTER=target,
                       P6_PUBLIC_ROOT='present', FULL_SDK_BUILD='true', RUN_SYNC='true',
                       EXTRA_JOBS='false', GITHUB_OUTPUT=str(output))
            result = subprocess.run([sys.executable, '-c', SELECTOR], env={**env, **overrides},
                                    text=True, capture_output=True)
            if reject:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            flags = dict(line.split('=') for line in output.read_text().splitlines())
            return {key for key, value in flags.items() if value == 'true'}

    def test_manual_only(self):
        self.assertEqual(self.select('p6-android-arm64'), {'run_p6_android_arm64'})
        self.assertEqual(self.select('android'), {'run_android'})
        default = self.select('all')
        self.assertIn('run_android', default)
        self.assertNotIn('run_p6_android_arm64', default)
        for event in ('push', 'pull_request'):
            self.assertEqual(self.select('p6-android-arm64', EVENT_NAME=event), default)

    def test_reject_mixed_and_incomplete_dispatch(self):
        for target in ('all,p6-android-arm64', 'p6-android-arm64 android', 'p6-android-arm64,p6-android-arm64'):
            self.select(target, reject=True)
        for options in ({'P6_PUBLIC_ROOT': ''}, {'FULL_SDK_BUILD': 'false'},
                        {'RUN_SYNC': 'false'}, {'EXTRA_JOBS': 'true'}):
            self.select('p6-android-arm64', reject=True, **options)

    def test_validate_pin_before_sync(self):
        block = JOB.split('      - name: Validate disposable public pin\n', 1)[1].split('\n      - name:', 1)[0]
        command = textwrap.dedent(block.split('        run: |\n', 1)[1])
        self.assertLess(JOB.index('Validate disposable public pin'), JOB.index('gclient sync --no-history'))
        for word in ('sudo', 'free_ci_disk_linux', 'secrets.', 'gh release'):
            self.assertNotIn(word, JOB)
        good = public_test_pin()
        dev = json.loads(p6.ht.DEVELOPMENT_ROOT.read_text())['payload']
        for pin in (good, '', dev, good + '\n', 'e30=', '$(exit 0)', '--development'):
            result = subprocess.run(['bash', '-eo', 'pipefail', '-c', command], cwd=p6.ROOT,
                                    env={**os.environ, 'PIN': pin}, text=True, capture_output=True)
            self.assertEqual(result.returncode == 0, pin == good, result.stderr)


class FixtureTest(unittest.TestCase):
    def test_only_expected_public_files_get_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            version = '1.0.0-sb.' + '1' * 64
            for name in ('args.gn', 'toolchain_security.json', 'manifest.json'):
                (folder / name).write_text(name)
            for module in ('arm64_v8a_release', 'flutter_embedding_release'):
                package = folder / 'download.flutter.io/io/flutter' / module / version
                package.mkdir(parents=True)
                for suffix in ('pom', 'jar'):
                    (package / f'{module}-{version}.{suffix}').write_text(module)
            unexpected = folder / 'extra'
            unexpected.write_text('unexpected')
            with self.assertRaises(ValueError):
                p6.write_checksums(folder, version)
            unexpected.unlink()
            p6.write_checksums(folder, version)
            checksums = (folder / 'SHA256SUMS').read_text().splitlines()
            self.assertEqual(len(checksums), 7)
            for line in checksums:
                digest, name = line.split('  ')
                self.assertEqual(digest, hashlib.sha256((folder / name).read_bytes()).hexdigest())
            (folder / 'SHA256SUMS').unlink()
            (folder / 'args.gn').unlink()
            with self.assertRaises(ValueError):
                p6.write_checksums(folder, version)

    def test_pin_and_security_identity_must_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            security = Path(tmp) / 'toolchain_security.json'
            identity = 'sha256:' + '1' * 64
            pin = public_test_pin()
            subprocess.run([sys.executable, p6.ROOT / 'scripts/hardened_toolchain.py',
                            '--profile', 'hardened', '--production', '--release-root', pin,
                            '--toolchain-id', identity, 'toolchain-security', '--output', security], check=True)
            p6.verify_security(security, pin, identity)
            with self.assertRaises(ValueError):
                p6.verify_security(security, 'wrong', identity)
            with self.assertRaises(ValueError):
                p6.verify_security(security, pin, 'sha256:' + '2' * 64)


if __name__ == '__main__':
    unittest.main()
