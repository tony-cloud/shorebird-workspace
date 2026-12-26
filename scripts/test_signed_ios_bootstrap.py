#!/usr/bin/env python3
"""Exercise the signed iOS bootstrap without mounting or signing a disk image."""

import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

import install_toolchain as installer
import p4_local_scope as local
from validate_hardening_contracts import canonical_json


ROOT = Path(__file__).resolve().parents[1]
SHELL = 'bin/internal/shorebird_bootstrap.sh'
PERL = 'bin/internal/shorebird_sdk_members.pl'
IDENTITY = 'B' * 40
TOKEN = '__SHOREBIRD_SIGNED_IOS_IDENTITY__'
SHA = local.sha256
NATIVE = sys.platform == 'darwin' and platform.machine() == 'arm64' and os.geteuid() != 0
CACHE = 'flutter/bin/cache'
ENGINE = f'{CACHE}/artifacts/engine'
SDK = f'{CACHE}/dart-sdk/bin'
RELEASE = f'{ENGINE}/ios-release'


class SignedIosBootstrapTest(unittest.TestCase):
    def test_forks_share_the_same_bootstrap(self):
        for path in (SHELL, PERL):
            self.assertEqual((ROOT / 'shorebird' / path).read_bytes(), (ROOT / 'flutter' / path).read_bytes())
        self.assertEqual((ROOT / 'flutter' / SHELL).read_text().count(TOKEN), 1)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.mount = self.directory / 'image with spaces'
        self.root = self.mount / ('a' * 64) / 'darwin-arm64'
        self.root.mkdir(parents=True)
        self.state = self.directory / 'private state'
        self.state.mkdir(mode=0o700)
        self.cli = self.mount / 'shorebird'
        self.cli.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$0.ran"\n')
        self.cli.chmod(0o755)

    def shell(self, *, identity=IDENTITY, signature=0, simulate_mount=True, **env):
        script = self.directory / 'bootstrap.sh'
        source = (ROOT / 'flutter' / SHELL).read_text().replace(TOKEN, identity)
        # Replace the statfs result only in this temporary copy.
        if simulate_mount:
            source = source.replace(
                'CORE::syscall(345, $cli, $buffer) == 0 or die "Cannot inspect launcher mount\\n";',
                r'substr($buffer, 64, 4) = pack("L", 0x1001); substr($buffer, 72, 5) = "apfs\0"; '
                'substr($buffer, 88, length($mount)) = $mount;',
            )
        codesign = self.directory / 'codesign'
        codesign.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$0.args"\n'
                            'test -z "$SHOREBIRD_UNTRUSTED" || exit 3\n'
                            f'exit {signature}\n')
        codesign.chmod(0o755)
        script.write_text(source.replace('/usr/bin/codesign', f'"{codesign}"'))
        return subprocess.run([
            '/bin/bash', '-c', 'source "$1"; shorebird_bootstrap_describe "$2"; '
            'shorebird_bootstrap_verify_installation "$3"; test "$SHOREBIRD_ARTIFACT_OFFLINE" = 1',
            'test', str(script), str(self.root / 'bin/internal'), str(self.root),
        ], capture_output=True, text=True, env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
                                                'SHOREBIRD_UNTRUSTED': '1', **env})

    @unittest.skipUnless(NATIVE, 'unprivileged native Darwin arm64 bootstrap')
    def test_shell_authenticates_exact_launcher_before_delegating(self):
        self.install()
        result = self.shell()
        self.assertEqual(result.returncode, 0, result.stderr)
        args = (self.directory / 'codesign.args').read_text().splitlines()
        self.assertEqual(args[:3], ['--verify', '--strict', '-R'])
        self.assertEqual(args[3], '=anchor apple generic and identifier "org.open-shorebird.signed-ios-cli" '
                         'and certificate leaf[subject.OU] = "43FN6K7B4C" '
                         'and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
                         'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
                         f'and certificate leaf = H"{IDENTITY}"')
        self.assertEqual(args[4:], [str(self.cli)])
        self.assertEqual(Path(f'{self.cli}.ran').read_text().splitlines(), ['--verify-install', str(self.root)])

    @unittest.skipUnless(NATIVE, 'unprivileged native Darwin arm64 bootstrap')
    def test_shell_rejects_unsigned_unbound_and_writable_launchers(self):
        self.install()
        marker = self.directory / 'verifier-ran'
        (self.root / PERL).write_text(f'open my $file, ">", "{marker}" or die $!;\n')
        for options in ({'signature': 1}, {'identity': TOKEN, 'SHOREBIRD_SIGNED_IOS_IDENTITY': IDENTITY},
                        {'simulate_mount': False}, {'DART_VM_OPTIONS': '--observe'}):
            with self.subTest(options=options):
                result = self.shell(**options)
                self.assertIn('Signed iOS verification failed', result.stderr)
                if options.get('simulate_mount') is False:
                    self.assertIn('Invalid launcher mount', result.stderr)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(Path(f'{self.cli}.ran').exists())
                self.assertFalse(marker.exists())

    @unittest.skipUnless(NATIVE, 'unprivileged native Darwin arm64 bootstrap')
    def test_bound_bootstrap_never_falls_back_to_legacy(self):
        self.install()
        for path in (installer.SIGNED_IOS_RECORD, installer.CACHE_AUTHORITY, f'{CACHE}/shorebird/layout'):
            (self.root / path).unlink()
        self.assertIn('Signed iOS verification failed', self.shell().stderr)
        for name in ('toolchain_security.json', 'shorebird_install.tsv', 'shorebird_dart_sdk.pins'):
            (self.root / 'bin/internal' / name).unlink()
        self.assertIn('Signed iOS requires the installed hardened toolchain descriptor', self.shell().stderr)
        self.assertFalse(Path(f'{self.cli}.ran').exists())

    def install(self):
        def put(path, data):
            installer._write(self.root, path, data)
        tools = [f'{SDK}/dart', f'{SDK}/dartaotruntime', f'{ENGINE}/darwin-x64/font-subset',
                 'bin/internal/tools/patch/patch', f'{RELEASE}/gen_snapshot_arm64',
                 f'{RELEASE}/analyze_snapshot_arm64', f'{RELEASE}/ios_linker',
                 f'{RELEASE}/Flutter.xcframework/ios-arm64/Flutter.framework/Flutter']
        for path in tools:
            put(path, b'tool')
            (self.root / path).chmod(0o755)
        for path in [f'{SDK}/snapshots/dart2bytecode.dart.snapshot',
                     f'{SDK}/snapshots/frontend_server_aot.dart.snapshot', f'{CACHE}/LICENSE.dart_sdk_archive.md',
                     f'{ENGINE}/common/flutter_patched_sdk_product/platform_strong.dill',
                     f'{RELEASE}/Flutter.xcframework/Info.plist', f'{CACHE}/artifacts/material_fonts/font',
                     f'{CACHE}/pkg/sky_engine/pubspec.yaml', f'{CACHE}/pkg/flutter_gpu/pubspec.yaml',
                     'tool-packages/cli/pkg/lib/input.dart', *installer.CONFIGS.values()]:
            put(path, b'data')
        for prefix in ('', 'flutter/'):
            put(prefix + PERL, (ROOT / 'flutter' / PERL).read_bytes())
            put(prefix + SHELL, (ROOT / 'flutter' / SHELL).read_text().replace(TOKEN, IDENTITY).encode())
        (self.root / SDK / 'alias').symlink_to('dart')
        index = ''.join(installer._member_row(self.root / CACHE, name).replace('X\t', 'F\t', 1)
                        for name in sorted(installer._inventory(self.root / CACHE, mutable=()))
                        if name.startswith('dart-sdk/') or name == 'LICENSE.dart_sdk_archive.md').encode()
        asset = {'sha256': '4' * 64, 'size': 123, 'members': {'sha256': SHA(index), 'size': len(index)}}
        catalog = canonical_json({'artifacts': [dict(asset, path='flutter_infra_release/flutter/$engine/dart-sdk-darwin-arm64.zip')]})
        selection = {
            'toolchain_id': f'sha256:{self.root.parent.name}', 'security_profile': 'hardened',
            'diversification_profile_id': None, 'catalog_sha256': SHA(catalog),
            'release_root': 'cm9vdA==', 'min_delegations_version': 2,
            'engine_revision': 'b' * 40, 'dart_sdk_revision': 'c' * 40, 'upstream_engine_revision': 'd' * 40,
            'cli_revision': 'e' * 40, 'flutter_revision': 'f' * 40,
            'flutter_version_metadata': {'frameworkVersion': '3.0.0', 'frameworkCommitDate': '2026-01-01'},
        }
        scope = canonical_json(local.create_scope(selection, b'signer', b'trust', b'producer', kind=local.IOS_SCOPE))
        lock = dict(selection, contract_version='3', local_scope=local.IOS_SCOPE, local_scope_sha256=SHA(scope),
                    diversification_profile_id='none', assets={'dart-sdk-darwin-arm64.zip': asset})
        installer._install_overlay(self.root, selection, local.HOST, catalog, b'signature', b'signer', b'trust',
                                   lock, [(SHA(index), index)] * 3, apple=True, signed_state=self.state, expected={})
        authority = {'layout': installer.SIGNED_IOS_LAYOUT, 'build_uid': os.geteuid(), 'schema_version': 1}
        put(installer.CACHE_AUTHORITY, canonical_json(authority))
        put(local.SCOPE_PATH, scope)
        put(local.RECORD_PATH, b'producer')
        self.record = dict(authority, scope=local.IOS_SCOPE, scope_sha256=SHA(scope),
                           toolchain_id=selection['toolchain_id'], catalog_sha256=SHA(catalog),
                           selection_sha256=SHA(canonical_json(selection)), sdk_members_sha256=SHA(index),
                           overlay_sha256='8' * 64, overlay={'files': {}}, state=str(self.state), signing_identity=IDENTITY)
        put(installer.SIGNED_IOS_RECORD, canonical_json(self.record))

    def manifest(self):
        names = set(installer._inventory(self.root, mutable=()))
        manifest = installer._manifest(self.root, names, mutable=())
        (self.root / installer.MANIFEST).write_bytes(manifest)
        return SHA(manifest)

    def verify(self, pin=None, simulate_mount=True):
        # Keep the real Perl traversal, ACL, mode, UID, link and digest checks.
        # The test directory and its state share a writable temporary volume.
        source = (ROOT / 'flutter' / PERL).read_text()
        if simulate_mount:
            source = source.replace('my ($path, $readonly) = @_;', 'my ($path, $readonly) = @_; return $signed_mount;')
            source = source.replace('$info[0] != $signed_device &&', '')
        verifier = self.directory / 'verifier.pl'
        verifier.write_text(source)
        command = ['/usr/bin/perl', str(verifier), str(self.root), '--signed-ios', pin or self.manifest()]
        entries = list(installer._fixed_paths(self.root, mutable=()))
        try:
            for _, path, directory in entries:
                if not path.is_symlink():
                    path.chmod(0o555 if directory or path.stat().st_mode & 0o111 else 0o444)
            return subprocess.run(command, capture_output=True, text=True, env={'LC_ALL': 'C'})
        finally:
            for _, path, directory in entries:
                if not path.is_symlink():
                    path.chmod(0o755 if directory or path.stat().st_mode & 0o111 else 0o644)

    @unittest.skipUnless(NATIVE, 'unprivileged native Darwin arm64 verifier')
    def test_complete_inventory_and_writable_copy_rejection(self):
        self.install()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertIn('Invalid signed iOS mount', self.verify(simulate_mount=False).stderr)
        self.assertIn('Incorrect signed iOS inventory digest', self.verify('0' * 64).stderr)

    @unittest.skipUnless(NATIVE, 'unprivileged native Darwin arm64 verifier')
    def test_file_and_state_mutations(self):
        self.install()
        pin = self.manifest()
        for name in (f'{SDK}/dart', f'{RELEASE}/ios_linker', 'bin/internal/tools/patch/patch',
                     'tool-packages/cli/pkg/lib/input.dart', 'flutter/bin/internal/artifact-catalog.v4.json',
                     *installer.CONFIGS.values()):
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(b'!' * len(original))
                self.assertIn(f'Incorrect installed digest at {name}', self.verify(pin).stderr)
                path.write_bytes(original)
        extra = self.root / 'extra.dart'
        extra.write_bytes(b'other')
        self.assertIn('Unexpected installed member extra.dart', self.verify(pin).stderr)
        extra.unlink()
        link = self.root / installer.APPLE_STATE
        link.unlink()
        link.symlink_to(self.directory)
        self.assertIn('Incorrect installed link', self.verify(pin).stderr)

    @unittest.skipUnless(NATIVE, 'unprivileged native Darwin arm64 verifier')
    def test_consistency_checks_even_with_new_inventory_pin(self):
        self.install()
        path = self.root / installer.SIGNED_IOS_RECORD
        for changes in ({'build_uid': os.geteuid() + 1}, {'scope': local.APPLE_SCOPE},
                        {'state': str(self.directory)}, {'catalog_sha256': '0' * 64}):
            with self.subTest(changes=changes):
                path.write_bytes(canonical_json(dict(self.record, **changes)))
                self.assertIn('Signed iOS deployment', self.verify().stderr)
        path.write_bytes(canonical_json(self.record))
        (self.root / SDK / 'dart').write_bytes(b'changed tool')
        self.assertIn('signed SDK member index', self.verify().stderr)
        (self.root / SDK / 'alias').unlink()
        (self.root / SDK / 'alias').symlink_to(str(self.state))
        self.assertIn('Escaping or cyclic', self.verify().stderr)


if __name__ == '__main__':
    unittest.main()
