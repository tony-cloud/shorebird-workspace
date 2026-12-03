import json
from pathlib import Path
import plistlib
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import build_hardened_artifact_inputs as build_inputs
import p4_local_producer as local_producer
import p4_local_scope as local
from artifact_producer import ProducerError
from hardened_toolchain import ToolchainError


class AppleBuildInputsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.sdk = self.root / 'MacOSX14.0.sdk'
        self.settings = self.sdk / 'SDKSettings.json'
        self.system = self.sdk / 'System/Library/CoreServices/SystemVersion.plist'
        self.foundation = self.sdk / 'System/Library/Frameworks/Foundation.framework/Foundation.tbd'
        for path in (self.system, self.foundation, self.sdk / 'usr/lib/libSystem.tbd'):
            path.parent.mkdir(parents=True)
            path.touch()
        self.write_sdk_metadata()
        self.developer = self.root / 'Xcode.app/Contents/Developer'
        self.platform = self.developer / 'Platforms/MacOSX.platform'
        self.toolchain = self.developer / 'Toolchains/XcodeDefault.xctoolchain'
        self.swiftc = self.toolchain / 'usr/bin/swiftc'
        self.platform.mkdir(parents=True)
        self.swiftc.parent.mkdir(parents=True)
        self.swiftc.touch()
        self.xcode = {'developer_dir': str(self.developer), 'version': '27.0', 'build': '27A266a',
                      'macos_platform_path': str(self.platform), 'host_toolchain_path': str(self.toolchain),
                      'swiftc_path': str(self.swiftc)}

    def write_sdk_metadata(self, version='14.0', canonical_name='macosx14.0', build='23A334'):
        self.settings.write_text(json.dumps({'Version': version, 'CanonicalName': canonical_name}), encoding='utf-8')
        self.system.write_bytes(plistlib.dumps({'ProductVersion': version, 'ProductBuildVersion': build}))

    def new_build(self):
        build = local_producer.LocalBuild.__new__(local_producer.LocalBuild)
        build.requested_mac_sdk = self.sdk
        build.apple_build_inputs = {'macos_sdk': local_producer._macos_sdk_identity(self.sdk), 'xcode': self.xcode}
        build.dart = self.root / 'dart'
        build.engine = self.root / 'engine'
        build.os = 'darwin'
        build.sdk_output = build.dart / 'xcodebuild/ReleaseARM64'
        build.engine_outputs = []
        build._build_label = 'p4_test'
        build.selection = {'dart_sdk_revision': 'a' * 40}
        build.description = {'security_profile': 'hardened', 'gn': {}}
        return build

    def write_gn(self, output, *fields):
        output.mkdir(parents=True, exist_ok=True)
        (output / 'args.gn').write_text('\n'.join(fields) + '\n', encoding='utf-8')

    def test_sdk_and_xcode_receipt_identities(self):
        alias = self.root / 'MacOSX.sdk'
        alias.symlink_to(self.sdk)
        self.assertEqual(local_producer._macos_sdk_identity(alias), {
            'path': str(self.sdk), 'version': '14.0', 'canonical_name': 'macosx14.0', 'build': '23A334',
            'sdk_settings_sha256': local.sha256(self.settings.read_bytes()),
            'system_version_sha256': local.sha256(self.system.read_bytes()),
        })
        commands = {
            ('/usr/bin/xcrun', '--sdk', 'macosx', '--show-sdk-platform-path'): str(self.platform),
            ('/usr/bin/xcrun', '--find', 'swiftc'): str(self.swiftc),
            ('/usr/bin/xcodebuild', '-version'): 'Xcode 27.0\nBuild version 27A266a\n',
        }
        with mock.patch.object(local_producer.subprocess, 'check_output',
                               side_effect=lambda command, **_: commands[tuple(command)]):
            self.assertEqual(local_producer._xcode_identity(), self.xcode)

    def test_rejects_invalid_sdk_geometry_and_metadata(self):
        for options, error in (
            ({'version': '13.5', 'canonical_name': 'macosx13.5'}, 'below the Dart minimum'),
            ({'version': 'current'}, 'numeric macOS SDK version'),
            ({'canonical_name': 'iphoneos14.0'}, 'inconsistent macOS SDK identifier'),
            ({'build': ''}, 'inconsistent macOS SDK identifier'),
        ):
            with self.subTest(options=options):
                self.write_sdk_metadata(**options)
                with self.assertRaisesRegex(ProducerError, error):
                    local_producer._macos_sdk_identity(self.sdk)
        self.write_sdk_metadata()
        self.foundation.unlink()
        outside = self.root / 'Foundation.tbd'
        outside.touch()
        self.foundation.symlink_to(outside)
        with self.assertRaisesRegex(ProducerError, 'file within the installed macOS SDK'):
            local_producer._macos_sdk_identity(self.sdk)

    def test_dart_adds_both_settings_to_the_existing_gn_argument(self):
        build = self.new_build()
        options = build_inputs.sdk_gn_options(build.selection, build.description, 'arm64')

        def run(command, cwd):
            self.assertEqual(cwd, build.dart)
            self.assertEqual(command[:-1], [sys.executable, 'tools/gn.py', *options[:-1]])
            self.assertEqual(command[-1], options[-1] +
                             f' mac_sdk_path="{self.sdk}" mac_enable_relative_sdk_path=false')
            self.write_gn(build.sdk_output, f'mac_sdk_path = "{self.sdk}"', 'mac_enable_relative_sdk_path = false')

        with mock.patch.object(build_inputs, 'run', side_effect=run) as gn:
            build.configure_sdk(options)
            gn.assert_called_once()

    def test_default_dart_gn_command_is_unchanged(self):
        build = self.new_build()
        build.apple_build_inputs = None
        options = build_inputs.sdk_gn_options(build.selection, build.description, 'arm64')
        with mock.patch.object(build_inputs, 'run') as run:
            build.configure_sdk(options)
            run.assert_called_once_with([sys.executable, 'tools/gn.py', *options], build.dart)

    def test_both_engine_configurations_use_the_dedicated_sdk_argument(self):
        build = self.new_build()
        platform_link = self.root / 'platform-link'
        platform_link.symlink_to(self.platform)
        toolchain_link = self.root / 'toolchain-link'
        toolchain_link.symlink_to(self.toolchain)

        def run(command, cwd):
            self.assertEqual(cwd, build.engine)
            self.assertEqual(command.count('--mac-sdk-path=' + str(self.sdk)), 1)
            self.assertNotIn('mac_sdk_path', command[-1])
            self.write_gn(build.engine / 'out' / command[2].split('=', 1)[1], f'mac_sdk_path = "{self.sdk}"',
                          f'mac_platform_path = "{platform_link}"', f'mac_host_toolchain_path = "{toolchain_link}"',
                          f'swift_toolchain_path = "{toolchain_link}"')

        with mock.patch.object(build_inputs, 'run', side_effect=run) as gn:
            for label, mode in (('host', 'debug'), ('font', 'release')):
                self.assertEqual(build.configure_engine(label, mode, ('--mac', '--mac-cpu=arm64'), interpreter=True),
                                 build.engine / 'out' / f'p4_test_{label}')
            self.assertEqual(gn.call_count, 2)

    def test_gn_rejects_missing_wrong_or_duplicate_sdk_and_wrong_xcode(self):
        build = self.new_build()
        sdk_field = f'mac_sdk_path = "{self.sdk}"'
        for fields, error_type in (((), ProducerError), (('mac_sdk_path = "/wrong.sdk"',), ProducerError),
                                   ((sdk_field, sdk_field), ToolchainError), ((sdk_field,), ProducerError)):
            with self.subTest(fields=fields):
                self.write_gn(build.sdk_output, *fields)
                with self.assertRaisesRegex(error_type, 'mac_sdk_path|mac_enable_relative_sdk_path'):
                    build._check_macos_sdk_args(build.sdk_output, dart=True)
        self.write_gn(build.sdk_output, sdk_field, f'mac_platform_path = "{self.developer}"')
        with self.assertRaisesRegex(ProducerError, 'mac_platform_path must resolve to active Xcode'):
            build._check_macos_sdk_args(build.sdk_output)

    def test_gn_requires_the_active_xcode_swift_toolchain(self):
        build = self.new_build()
        fields = (f'mac_sdk_path = "{self.sdk}"', f'mac_platform_path = "{self.platform}"',
                  f'mac_host_toolchain_path = "{self.toolchain}"')
        for swift_fields in ((), (f'swift_toolchain_path = "{self.developer}"',)):
            with self.subTest(swift_fields=swift_fields):
                self.write_gn(build.sdk_output, *fields, *swift_fields)
                with self.assertRaisesRegex(ProducerError, 'swift_toolchain_path must resolve to active Xcode'):
                    build._check_macos_sdk_args(build.sdk_output)

    def test_prepublication_rechecks_inputs_and_generated_args(self):
        build = self.new_build()
        self.write_gn(build.sdk_output, f'mac_sdk_path = "{self.sdk}"', 'mac_enable_relative_sdk_path = false')
        with mock.patch.object(local_producer, '_xcode_identity', return_value=self.xcode):
            build.check_apple_build_inputs()
            self.write_gn(build.sdk_output, 'mac_sdk_path = "/wrong.sdk"')
            with self.assertRaisesRegex(ProducerError, 'mac_sdk_path'):
                build.check_apple_build_inputs()
            self.write_sdk_metadata(build='23A335')
            with self.assertRaisesRegex(ProducerError, 'inputs changed'):
                build.check_apple_build_inputs()

    def test_non_apple_scope_rejects_sdk_before_any_host_or_build_work(self):
        args = SimpleNamespace(scope=local.SCOPE, mac_sdk_path=self.sdk)
        with mock.patch.object(local, 'require_host') as require_host:
            with self.assertRaisesRegex(ProducerError, 'requires the macOS ARM64 interpreter scope'):
                local_producer.produce(args)
            require_host.assert_not_called()


if __name__ == '__main__':
    unittest.main()
