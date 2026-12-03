#!/usr/bin/env python3
"""Check Apple installation authority at the launcher and CocoaPods boundaries."""

import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FLUTTER = ROOT / 'flutter'
SHOREBIRD = ROOT / 'shorebird'
SHELL = 'bin/internal/shorebird_bootstrap.sh'
PERL = 'bin/internal/shorebird_sdk_members.pl'
FLUTTER_PROBE = 'packages/flutter_tools/lib/src/shorebird/shorebird_apple_boot_mount.dart'
CLI_PROBE = 'packages/shorebird_cli/lib/src/shorebird_apple_boot_mount.dart'
RUBY = 'packages/flutter_tools/bin/shorebird_podhelper.rb'
PODFILE = 'packages/flutter_tools/templates/cocoapods/Podfile-macos'
SCOPE = 'darwin-arm64-macos-arm64-interpreter-full'
NATIVE_APPLE = sys.platform == 'darwin' and platform.machine() == 'arm64'


def shell_probe():
    return (FLUTTER / SHELL).read_text().split("-T -e '\n", 1)[1].split("\n' --", 1)[0]


def run_probe(*args):
    return subprocess.run(
        ['/usr/bin/env', '-i', 'LC_ALL=C', '/usr/bin/perl', '-T', '-e', shell_probe(), '--', *args],
        check=False, capture_output=True, text=True,
    )


class AppleMountConsumerTest(unittest.TestCase):
    def test_trusted_mount_literals_match(self):
        for relative in (SHELL, PERL):
            self.assertEqual((FLUTTER / relative).read_bytes(), (SHOREBIRD / relative).read_bytes())
        literal = shell_probe()
        for path in (FLUTTER / FLUTTER_PROBE, SHOREBIRD / CLI_PROBE):
            self.assertEqual(path.read_text().split("r'''\n", 1)[1].split("\n'''", 1)[0], literal)
        self.assertEqual((FLUTTER / RUBY).read_text().split("<<'PERL'\n", 1)[1].split('\nPERL', 1)[0], literal)
        native_functions = literal.split('\n@ARGV &&', 1)[0]
        self.assertIn(native_functions, (FLUTTER / PERL).read_text())

    @unittest.skipUnless(NATIVE_APPLE, 'native Darwin arm64 mount validation')
    def test_live_data_with_system_and_data_ancestors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / 'space and 非ASCII'
            path.write_text('fixture')
            command = ['D', str(path), 'D', str(root)]
            for ancestor in root.parents:
                command.extend(['A', str(ancestor)])
            accepted = run_probe(*command)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(accepted.stdout, '')
            alias = root / 'alias'
            alias.symlink_to(path)
            for candidate in ('/', str(alias), str(root / 'missing'), f'{root}/./{path.name}'):
                with self.subTest(candidate=candidate):
                    rejected = run_probe('D', candidate)
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertEqual(rejected.stdout, '')
            self.assertNotEqual(run_probe('A').returncode, 0)

    def _shell_rejects_without_perl_child(self, parent, shell, diagnostic):
        identity = 'a' * 64
        root = parent / identity / 'darwin-arm64'
        internal = root / 'bin/internal'
        internal.mkdir(parents=True)
        (internal / 'shorebird_install.tsv').write_text(f'sha256:{identity}\tdarwin-arm64\n')
        side_effect = parent / 'verifier-ran'
        verifier = internal / 'shorebird_sdk_members.pl'
        verifier.write_text(f'open my $marker, ">", {json.dumps(str(side_effect), ensure_ascii=False)} or die $!;\n')
        verifier.chmod(0o644)
        result = subprocess.run(
            ['/bin/bash', '-c', 'source "$1"; SB_INTERNAL="$2"; SB_TOOLCHAIN="$3"; '
             'SB_HOST=darwin-arm64; SB_LOCAL_SCOPE="$4"; shorebird_bootstrap_verify_installation "$5"',
             'test', str(shell), str(internal), f'sha256:{identity}', SCOPE, str(root)],
            check=False, capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(diagnostic, result.stderr)
        self.assertFalse(side_effect.exists())
        return root

    @unittest.skipUnless(NATIVE_APPLE, 'native Darwin arm64 mount validation')
    def test_live_foreign_mount_is_rejected_before_loading_candidate_verifier(self):
        if run_probe('D', str(ROOT)).returncode == 0:
            self.skipTest('repository is on the boot Data volume')
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            root = self._shell_rejects_without_perl_child(
                Path(tmp).resolve(), FLUTTER / SHELL, 'boot Data volume',
            )
            result = subprocess.run(
                ['/usr/bin/env', '-i', 'LC_ALL=C', '/usr/bin/perl', str(FLUTTER / PERL), str(root), '--apple'],
                check=False, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertRegex(result.stderr, r'Invalid Apple mount|outside the boot Data volume')

    @unittest.skipUnless(NATIVE_APPLE, 'native Darwin arm64 mount validation')
    def test_foreign_verifier_or_intermediate_and_failed_probe(self):
        for endpoint in ('bin/internal/shorebird_sdk_members.pl', 'bin/internal'):
            with self.subTest(endpoint=endpoint), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                bootstrap = root / 'trusted-bootstrap.sh'
                source = (FLUTTER / SHELL).read_text()
                # Substitute a distinct APFS identity for one nested path only.
                bootstrap.write_text(source.replace(
                    '    my ($path) = @_;\n',
                    '    my ($path) = @_;\n'
                    rf'    return ["foreign!", 0x1000, 1] if $path =~ m{{/{endpoint}\z}};' '\n',
                    1,
                ))
                self._shell_rejects_without_perl_child(
                    root, bootstrap, f'outside the boot Data volume: {root}',
                )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            bootstrap = root / 'trusted-bootstrap.sh'
            bootstrap.write_text((FLUTTER / SHELL).read_text().replace(
                'CORE::syscall(345, $path, $buffer) == 0', '0',
            ))
            self._shell_rejects_without_perl_child(root, bootstrap, 'Cannot inspect Apple mount')

    @unittest.skipUnless(NATIVE_APPLE, 'macOS system Ruby')
    def test_generated_podfile_checks_binding_before_requiring_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            podfile = root / 'Podfile'
            podfile.write_bytes((FLUTTER / PODFILE).read_bytes())
            config = root / 'Flutter/ephemeral/Flutter-Generated.xcconfig'
            config.parent.mkdir(parents=True)
            foreign_root = root / 'alternate-flutter'
            config.write_text(f'FLUTTER_ROOT={foreign_root}\n')
            helper = foreign_root / 'packages/flutter_tools/bin/podhelper.rb'
            helper.parent.mkdir(parents=True)
            marker = root / 'helper-ran'
            helper.write_text(f'File.write({json.dumps(str(marker))}, "ran")\nexit 0\n')
            cmd = ['/usr/bin/ruby', '-e', 'def platform(*); end; def project(*); end; load ARGV[0]', str(podfile)]
            result = subprocess.run(
                cmd, env={**os.environ, 'SHOREBIRD_MANAGED_FLUTTER_ROOT': str(root / 'admitted-flutter')},
                check=False, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('FLUTTER_ROOT must match', result.stderr)
            self.assertFalse(marker.exists())
            env = dict(os.environ)
            env.pop('SHOREBIRD_MANAGED_FLUTTER_ROOT', None)
            result = subprocess.run(cmd, env=env, check=False, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(marker.exists())


if __name__ == '__main__':
    unittest.main()
