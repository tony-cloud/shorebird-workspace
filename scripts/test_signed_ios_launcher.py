"""Admission checks with fake signatures and a simulated image attachment."""

import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import signed_ios_launcher as launcher


IDENTITY = 'A' * 40
TOOLCHAIN = 'sha256:' + 'b' * 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(shutil.which('cc'), 'launcher dispatch test requires a C compiler')
class LauncherDispatchTest(unittest.TestCase):
    def test_issuer_is_filtered_and_only_reaches_the_cli(self):
        # Compile the real dispatch routine with temporary scripts in place of the mounted image.
        source = Path(__file__).with_name('signed_ios_launcher.c').read_text()
        dispatch = source[source.index('static _Noreturn void dispatch('):source.index('int main(')]
        harness = r'''
#define _GNU_SOURCE
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define SYSTEM_PATH "PATH=/usr/bin:/bin:/usr/sbin:/sbin"
static _Noreturn void fail(const char *reason, const char *path) {
    fprintf(stderr, "%s: %s\n", reason, path);
    exit(1);
}
static void member(char *path, const char *suffix) { snprintf(path, PATH_MAX, ".%s", suffix); }
static int checked_open(const char *path, int regular) { return -1; }
''' + dispatch + 'int main(int argc, char **argv) { dispatch(argc, argv); }\n'
        issuer = 'SHOREBIRD_UPDATE_AUTHORITY_ISSUER'
        command = json.dumps(['/opt/offline issuer', '--approve'])
        env = {issuer: command, 'SHOREBIRD_UPDATE_AUTHORITY_OTHER': 'unknown'}
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'dispatch'
            subprocess.run(['cc', '-x', 'c', '-', '-o', binary], input=harness, text=True, check=True)
            for args, script in (([], 'bin/shorebird'), (['--flutter'], 'flutter/bin/flutter'),
                                 (['--dart'], 'flutter/bin/dart')):
                entry = Path(tmp) / script
                entry.parent.mkdir(parents=True, exist_ok=True)
                entry.write_text('exec /usr/bin/env\n')
                with self.subTest(script=script):
                    output = subprocess.check_output([binary, *args], cwd=tmp, env=env, text=True)
                    forwarded = dict(line.split('=', 1) for line in output.splitlines())
                    self.assertNotIn('SHOREBIRD_UPDATE_AUTHORITY_OTHER', forwarded)
                    if args:
                        self.assertNotIn(issuer, forwarded)
                    else:
                        self.assertEqual(forwarded[issuer], command)
            result = subprocess.run([binary], cwd=tmp, env={issuer: '() { :; }'}, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f'invalid environment: {issuer}', result.stderr)


class SignedLauncherTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name).resolve()
        self.stage = self.parent / 'stage'
        self.mount = self.parent / 'mount'
        self.output = self.parent / 'output'
        self.output.mkdir()
        self.root = self.mount / TOOLCHAIN[7:] / 'darwin-arm64'
        self.cli = self.mount / 'shorebird'
        self.pins = dict(expected_requirement=launcher.requirement(IDENTITY), expected_sha256=sha(b'cli'))
        for method in ('getuid', 'geteuid'):
            mock = patch.object(launcher.os, method, return_value=501)
            mock.start()
            self.addCleanup(mock.stop)
        self.fs = SimpleNamespace(type_name=b'apfs', mounted_at=os.fsencode(self.mount), mounted_from=b'/dev/mock',
                                  filesystem_id=(1, 2),
                                  flags=launcher.MNT_RDONLY | launcher.MNT_LOCAL)
        mock = patch.object(launcher, '_mount', return_value=self.fs)
        self.query = mock.start()
        self.addCleanup(mock.stop)

    def fixture(self, profile=launcher.IOS):
        def write(name, data):
            path = self.stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            return sha(data)

        verifier = write(launcher.VERIFIER, b'verifier')
        write(launcher.MEMBERS, f'F\t8\t{verifier}\t{launcher.VERIFIER}\n'.encode())
        sdk = sha(b'sdk')
        write(f'flutter/bin/internal/members/{sdk}.tsv', b'sdk')
        record = {
            'toolchain_id': TOOLCHAIN, 'signing_identity': IDENTITY, 'build_uid': 501,
            'scope': profile.scope, 'layout': profile.layout, 'sdk_members_sha256': sdk,
            'scope_sha256': write('.shorebird-install/local-scope.json', b'scope'),
            'catalog_sha256': write('flutter/bin/internal/artifact-catalog.v4.json', b'catalog'),
        }
        write(profile.record, json.dumps(record).encode())

    def test_stage_pins_come_from_checked_files(self):
        self.fixture()
        pins = launcher._pins(self.stage, TOOLCHAIN, IDENTITY)
        self.assertEqual(pins['VERIFIER_SHA256'], sha(b'verifier'))
        self.assertEqual(pins['MEMBERS_SHA256'], sha((self.stage / launcher.MEMBERS).read_bytes()))
        for name in (launcher.VERIFIER, '.shorebird-install/local-scope.json',
                     'flutter/bin/internal/artifact-catalog.v4.json',
                     f'flutter/bin/internal/members/{sha(b"sdk")}.tsv'):
            path = self.stage / name
            data = path.read_bytes()
            path.write_bytes(b'changed')
            with self.subTest(name=name), self.assertRaises(ValueError):
                launcher._pins(self.stage, TOOLCHAIN, IDENTITY)
            path.write_bytes(data)
        for identity in ('-', 'Z' * 40, 'B' * 40):
            with self.assertRaises(ValueError):
                launcher._pins(self.stage, TOOLCHAIN, identity)

    def test_verify_requires_independent_pins_and_signature_before_entry(self):
        self.root.mkdir(parents=True)
        self.cli.write_bytes(b'cli')
        with patch.object(launcher, '_run') as run:
            for changes in ({'expected_sha256': '0' * 64}, {'expected_requirement': 'anchor apple generic'}):
                with self.assertRaises(ValueError):
                    launcher.verify_install(self.root, **{**self.pins, **changes})
            run.assert_not_called()
            run.side_effect = ValueError('invalid signature')
            with self.assertRaisesRegex(ValueError, 'invalid signature'):
                launcher.verify_install(self.root, **self.pins)
            run.assert_called_once_with('/usr/bin/codesign', '--verify', '--strict', '-R',
                                        '=' + self.pins['expected_requirement'], self.cli)
        with patch.object(launcher.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            launcher.verify_install(self.root, self.root / 'bin', **self.pins)
            self.assertEqual(run.call_args_list[1].args[0], (self.cli, '--verify-install', self.root, self.root / 'bin'))
            for call in run.call_args_list:
                self.assertEqual(call.kwargs['env'], {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'})

    def test_writable_alias_and_nested_mount_stop_before_codesign(self):
        self.root.mkdir(parents=True)
        self.cli.write_bytes(b'cli')
        alias = self.parent / 'alias'
        alias.symlink_to(self.mount)
        with patch.object(launcher, '_run') as run:
            with self.assertRaises(ValueError):
                launcher.verify_install(alias / self.root.relative_to(self.mount), **self.pins)
            flags = self.fs.flags
            for self.fs.flags in (launcher.MNT_LOCAL, launcher.MNT_RDONLY, flags | launcher.MNT_IGNORE_OWNERSHIP):
                with self.assertRaises(ValueError):
                    launcher.verify_install(self.root, **self.pins)
            self.fs.flags = flags
            self.query.side_effect = lambda path: SimpleNamespace(filesystem_id=(2, 3)) if path == self.root else self.fs
            with self.assertRaises(ValueError):
                launcher.verify_install(self.root, **self.pins)
            self.query.side_effect = None
            self.cli.rename(self.mount / 'other')
            self.cli.symlink_to('other')
            with self.assertRaises(ValueError):
                launcher.verify_install(self.root, **self.pins)
            run.assert_not_called()

    def test_macos_pins_select_exact_verifier_and_reject_cross_target_records(self):
        profile = launcher.MACOS
        self.fixture(profile)
        pins = launcher._pins(self.stage, TOOLCHAIN, IDENTITY, scope=profile.scope)
        self.assertEqual(pins['DEPLOYMENT_PATH'], '/.shorebird-install/signed-macos.json')
        self.assertEqual(pins['VERIFIER_MODE'], '--signed-macos')
        self.assertIn('identifier "org.open-shorebird.signed-macos-cli"', pins['REQUIREMENT'])
        path = self.stage / profile.record
        record = json.loads(path.read_bytes())
        for mismatch in ({'scope': launcher.IOS.scope}, {'layout': launcher.IOS.layout}):
            path.write_text(json.dumps(record | mismatch))
            with self.subTest(mismatch=mismatch), self.assertRaisesRegex(ValueError, 'deployment scope'):
                launcher._pins(self.stage, TOOLCHAIN, IDENTITY, scope=profile.scope)

    def test_macos_rejects_ios_policy_and_unrecognized_scope_before_entry(self):
        self.root.mkdir(parents=True)
        self.cli.write_bytes(b'cli')
        mac = launcher.requirement(IDENTITY, scope=launcher.MACOS.scope)
        with patch.object(launcher, '_run') as run:
            for fields in ({'scope': launcher.MACOS.scope}, {'expected_requirement': mac}, {'scope': 'unknown'},
                           {'scope': launcher.MACOS.scope, 'expected_requirement': mac, 'expected_sha256': '0' * 64}):
                with self.subTest(fields=fields), self.assertRaises(ValueError):
                    launcher.verify_install(self.root, **(self.pins | fields))
            run.assert_not_called()

    def publish_fixture(self, *, fail, profile=launcher.IOS):
        self.fixture(profile)
        self.stage.chmod(0o555)
        self.addCleanup(self.stage.chmod, 0o700)
        calls = []

        def simulate(*args, **kwargs):
            calls.append(args)
            if args[1] == 'create':
                source = args[args.index('-srcfolder') + 1]
                self.assertEqual((source / self.root.relative_to(self.mount)).stat().st_mode & 0o777, 0o555)
                args[-1].write_bytes(b'image')
            if args[1] == 'attach':
                self.assertIn('-readonly', args)
                self.assertEqual(args[args.index('-owners') + 1], 'on')
                self.root.mkdir(parents=True)
                self.cli.write_bytes(b'cli')
                return plistlib.dumps({'system-entities': [{'dev-entry': '/dev/mock', 'mount-point': str(self.mount)}]})
            if args[1] == '--verify-install' and fail:
                raise ValueError('invalid image')
            return b''

        with patch.object(launcher, '_compile', side_effect=lambda tmp, cli, pins: cli.write_bytes(b'cli')), \
                patch.object(launcher, '_run', side_effect=simulate):
            kwargs = dict(identity=IDENTITY, mount=self.mount, toolchain_id=TOOLCHAIN, output=self.output)
            if profile == launcher.MACOS:
                kwargs['scope'] = profile.scope
            if fail:
                with self.assertRaisesRegex(ValueError, 'invalid image'):
                    launcher.publish(self.stage, **kwargs)
            else:
                self.assertEqual(launcher.publish(self.stage, **kwargs), self.root)
        self.assertTrue(self.stage.is_dir())
        self.assertIn('runtime', calls[0])
        self.assertIn('UDRO', calls[2])
        self.assertIn('APFS', calls[2])
        return calls

    def test_receipt_follows_mounted_validation(self):
        calls = self.publish_fixture(fail=False)
        self.assertEqual(calls[-1], (self.cli, '--verify-install', self.root))
        record = json.loads((self.output / 'signed-ios-receipt.json').read_bytes())
        self.assertEqual(record['cli_requirement'], self.pins['expected_requirement'])
        self.assertEqual(record['cli_sha256'], sha(b'cli'))
        self.assertEqual(record['image_sha256'], sha(b'image'))
        self.assertEqual(record['deployment_sha256'], sha((self.stage / launcher.RECORD).read_bytes()))
        self.assertEqual(record['managed_install'], str(self.root))

    def test_publisher_signs_and_verifies_the_exact_macos_requirement(self):
        calls = self.publish_fixture(fail=False, profile=launcher.MACOS)
        record = json.loads((self.output / 'signed-macos-receipt.json').read_bytes())
        requirement = launcher.requirement(IDENTITY, scope=launcher.MACOS.scope)
        self.assertIn('org.open-shorebird.signed-macos-cli', calls[0])
        self.assertIn('=' + requirement, calls[1])
        self.assertIn(self.output / 'signed-macos.dmg', calls[2])
        self.assertIn('=' + requirement, calls[-2])
        self.assertEqual(calls[-1], (self.cli, '--verify-install', self.root))
        self.assertEqual(record['cli_requirement'], requirement)
        self.assertEqual(record['deployment_sha256'], sha((self.stage / launcher.MACOS.record).read_bytes()))
        self.assertFalse((self.output / 'signed-ios-receipt.json').exists())

    def test_failed_verification_detaches_without_receipt(self):
        calls = self.publish_fixture(fail=True)
        self.assertEqual(calls[-1], ('/usr/bin/hdiutil', 'detach', '/dev/mock'))
        self.assertFalse((self.output / 'signed-ios-receipt.json').exists())


if __name__ == '__main__':
    unittest.main()
