import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

import build_hardened_artifact_inputs as build_inputs
import p4_local_producer as local_producer
import p4_local_scope as local
from artifact_producer import ProducerError
from hardened_toolchain import ToolchainError


class NetworkPreflightTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.args = SimpleNamespace(official_base_url='https://official.invalid', artifact_origin='https://local.invalid',
                                    output=self.root / 'out', flutter_pubspec_lock=None, flutter_pubspec_lock_sha256=None,
                                    flutter_version_metadata=None, pub_mirror=[])
        self.build = mock.Mock(scope=local.APPLE_SCOPE, root=self.root, transfer=self.root / 'transfer',
                               sdk_output=self.root / 'sdk')
        self.build.selection = dict(upstream_engine_revision='a' * 40, toolchain_id='sha256:' + 'b' * 64,
                                    engine_revision='c' * 40, security_profile='hardened', diversification_profile_id=None,
                                    dart_sdk_revision='d' * 40, min_delegations_version=1,
                                    fork={'flutter': {'revision': 'e' * 40}, 'shorebird_cli': {'revision': 'f' * 40}})
        self.build.description = {'toolchain_security': {'release_root': 'test'}}
        self.fonts = f'flutter_infra_release/flutter/fonts/{"1" * 40}/fonts.zip'
        self.downloads = {}

    def archive(self, destination, base, route, *, overrides=None):
        self.assertEqual(base, self.args.official_base_url)
        package = Path(route).stem
        files = ({'MaterialIcons-Regular.otf': b'font'} if route == self.fonts else
                 {f'{package}/pubspec.yaml': f'name: {package}', 'LICENSE.zip_old_location.md': route})
        with zipfile.ZipFile(destination, 'x') as archive:
            for name, data in (files | (overrides or {})).items():
                archive.writestr(name, data)
        data = destination.read_bytes()
        self.downloads[route] = data
        return local.sha256(data), len(data)

    def test_preflight_failure_stops_before_native_build(self):
        flutter, cli = mock.Mock(), mock.Mock()
        flutter.git.return_value = self.fonts.encode()
        cli.git.return_value = b'cli lock'
        sources = [(flutter, 'e' * 40, self.root / 'flutter'), (cli, 'f' * 40, self.root / 'shorebird')]
        with (mock.patch.object(local_producer.catalog, 'ROOT', self.root / 'workspace'),
              mock.patch.object(local, 'require_host'), mock.patch.object(local_producer, '_read_apple_build_inputs'),
              mock.patch.object(local_producer.installer, '_protect_parent'),
              mock.patch.object(local_producer.installer, '_protect_private_stage'),
              mock.patch.object(local_producer.installer, '_read', return_value=b'{}'),
              mock.patch.object(local_producer.installer, 'parse_selection'),
              mock.patch.object(local_producer, '_verify_signer', return_value=(None,) * 4),
              mock.patch.object(local_producer, '_frozen_sources', return_value=sources),
              mock.patch.object(local_producer, 'LocalBuild', return_value=self.build),
              mock.patch.object(local_producer.producer, '_pinned_flutter_pubspec_lock', return_value=b'flutter lock'),
              mock.patch.object(local_producer.producer, '_measure_official_archive') as official,
              mock.patch.object(local_producer.bundles, 'prefetch_packages') as packages,
              mock.patch.object(local_producer, 'run') as run):
            official.side_effect = ProducerError('missing official ZIP')
            with self.assertRaisesRegex(ProducerError, 'missing official ZIP'):
                local_producer.produce(self.args)
            for overrides, message in (
                ({'sky_engine/pubspec.yaml': b''}, 'complete sky_engine package'),
                ({'LICENSE.zip_old_location.md': b''}, 'non-empty'),
                ({'other/': b''}, 'unexpected member outside sky_engine'),
            ):
                with self.subTest(message=message):
                    official.side_effect = lambda *args: self.archive(*args, overrides=overrides)
                    with self.assertRaisesRegex(local_producer.installer.InstallError, message):
                        local_producer.produce(self.args)
            packages.assert_not_called()
            self.build.native.assert_not_called()
            official.side_effect = self.archive
            packages.side_effect = ProducerError('missing locked package')
            with self.assertRaisesRegex(ProducerError, 'missing locked package'):
                local_producer.produce(self.args)
            self.assertEqual(packages.call_args.args[1], (b'cli lock', b'flutter lock'))
            run.assert_not_called()
            packages.side_effect = None
            run.side_effect = ProducerError('missing Cargo dependency')
            with self.assertRaisesRegex(ProducerError, 'missing Cargo dependency'):
                local_producer.produce(self.args)
            run.assert_called_once_with(['cargo', 'fetch', '--locked', '--target', 'aarch64-apple-darwin'],
                                        self.root / 'updater')
            self.build.scope = local.IOS_SCOPE
            with mock.patch.object(local_producer, '_preflight_ios_device_link',
                                   side_effect=ProducerError('Metal link failed')) as probe:
                official.reset_mock()
                with self.assertRaisesRegex(ProducerError, 'Metal link failed'):
                    local_producer.produce(self.args)
                probe.assert_called_once()
                official.assert_not_called()
            self.build.native.assert_not_called()
            self.assertFalse(self.args.output.exists())

    def test_sdk_resolution_failure_precedes_patch_and_engine_builds(self):
        packages = local_producer.bundles.PrefetchedPackages({}, {})
        self.build.tool_archives.side_effect = local_producer.bundles.BundleError('incompatible SDK')
        with self.assertRaisesRegex(local_producer.bundles.BundleError, 'incompatible SDK'):
            local_producer.LocalBuild.native(self.build, packages, b'flutter lock', 'c' * 64)
        self.assertEqual(self.build.method_calls, [mock.call.sdk(),
                                                   mock.call.tool_archives(packages, b'flutter lock', 'c' * 64)])

    def test_stages_exact_measured_archives_without_refetch(self):
        with mock.patch.object(local_producer.producer, '_measure_official_archive', side_effect=self.archive) as get:
            pins, fonts = local_producer._preflight_official(self.build, self.args, self.root, self.fonts)
            local_producer._stage_official(self.build, self.root, pins, fonts)
            self.assertEqual(get.call_count, 3)
        for route in [*(path.replace('$engine', 'a' * 40) for path in local.APPLE_OFFICIAL), self.fonts]:
            self.assertEqual((self.build.transfer / route).read_bytes(), self.downloads[route])

    def test_changed_companion_or_fonts_fails_before_signing(self):
        with mock.patch.object(local_producer.producer, '_measure_official_archive', side_effect=self.archive):
            for name in ('0.zip', 'fonts.zip'):
                with self.subTest(name=name):
                    work = self.root / name
                    work.mkdir()
                    pins, fonts = local_producer._preflight_official(self.build, self.args, work, self.fonts)
                    (work / 'official' / name).write_bytes(b'changed')
                    with self.assertRaisesRegex(ProducerError, 'changed after preflight'):
                        local_producer._stage_official(self.build, work, pins, fonts)


class MacOSProducerTest(unittest.TestCase):
    def test_only_staged_engine_reaches_archive_and_measurement(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            output = root / 'release'
            build = local_producer.LocalBuild.__new__(local_producer.LocalBuild)
            engine = local_producer.producer._APPLE_ENGINE
            source = output / engine
            source.parent.mkdir(parents=True)
            source.write_bytes(b'private symbols')
            tool = output / 'gen_snapshot_arm64'
            tool.write_bytes(b'host tool')
            build._apple_files = mock.Mock(return_value={engine: source, tool.name: tool})
            archive = root / 'release.zip'
            build._path = mock.Mock(return_value=archive)

            def stage(release, arch, binary, scratch):
                self.assertEqual((release, arch, binary), (output, 'arm64', source))
                stripped = scratch / 'FlutterMacOS'
                stripped.write_bytes(b'release engine')
                return stripped

            def record(*args):
                self.assertEqual(args, (local.APPLE_ROUTE, local.HOST, local.HOST, output / 'args.gn'))
                with zipfile.ZipFile(archive) as packaged:
                    self.assertEqual(set(packaged.namelist()), {engine, tool.name})
                    self.assertEqual(packaged.read(engine), b'release engine')
                    self.assertEqual(packaged.read(tool.name), b'host tool')

            build.record = mock.Mock(side_effect=record)
            with mock.patch.object(local_producer.macos_framework, 'stage_engine', side_effect=stage):
                build.apple(output)
            build.record.assert_called_once()
            self.assertEqual(source.read_bytes(), b'private symbols')


class IOSProducerTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_linker_isolated_from_unlocked_files_and_pinned_to_frozen_source(self):
        workspace = mock.Mock()
        entry = 'tools/ios_linker/bin/ios_linker.dart'
        source = self.root / entry
        source.parent.mkdir(parents=True)
        source.write_bytes(b'void main() {}')
        (source.parent / 'extra.dart').write_bytes(b'ambient')
        lock = json.dumps({'sha256': {entry: local.sha256(source.read_bytes())}}).encode()
        workspace.git.return_value = lock
        local_lock = self.root / 'aot-tools.lock.json'
        local_lock.write_bytes(lock)
        stage = self.root / 'stage'
        with mock.patch.object(local_producer.verify_aot_tools, 'verify', return_value='f' * 40) as verify:
            proof = local_producer._stage_ios_linker(self.root, workspace, 'a' * 40, stage)
            verify.assert_called_once_with(self.root)
            workspace.git.assert_called_once_with('show', 'a' * 40 + ':aot-tools.lock.json')
            self.assertEqual(proof, {'commit': 'f' * 40, 'lock_sha256': local.sha256(lock)})
            self.assertEqual((stage / 'bin/ios_linker.dart').read_bytes(), source.read_bytes())
            self.assertFalse((stage / 'bin/extra.dart').exists())
            source.write_bytes(b'changed')
            with self.assertRaisesRegex(local_producer.bundles.BundleError, 'SHA-256'):
                local_producer._stage_ios_linker(self.root, workspace, 'a' * 40, self.root / 'changed')
            local_lock.write_bytes(b'{}')
            with self.assertRaisesRegex(ProducerError, 'frozen workspace'):
                local_producer._stage_ios_linker(self.root, workspace, 'a' * 40, self.root / 'other')

    def test_compiler_and_probe_use_only_selected_sdk_and_staged_source(self):
        bundles = local_producer.bundles
        dart = self.root / 'selected-sdk/bin/dart'
        source = self.root / 'source'
        with (mock.patch.object(bundles, '_network_disabled', return_value=['sandbox']),
              mock.patch.object(bundles, '_run') as compile_exe, mock.patch.object(bundles.subprocess, 'run') as probe):
            probe.return_value = SimpleNamespace(returncode=64, stderr=b'usage: ios_linker link --base')
            bundles._compile_ios_linker(dart, source, {})
            self.assertEqual(compile_exe.call_args.args[0], [
                'sandbox', str(dart), 'compile', 'exe', 'bin/ios_linker.dart', '-o', str(source / 'ios_linker')])
            self.assertEqual(compile_exe.call_args.kwargs['cwd'], source)
            self.assertEqual(probe.call_args.args[0], ['sandbox', str(source / 'ios_linker')])
            probe.return_value = SimpleNamespace(returncode=1, stderr=b'failed')
            with self.assertRaisesRegex(bundles.BundleError, 'runnable ios_linker'):
                bundles._compile_ios_linker(dart, source, {})

    def test_ios_build_packages_native_tools_and_device_framework(self):
        build = local_producer.LocalBuild.__new__(local_producer.LocalBuild)
        build.ios_linker_source = self.root / 'source'
        build.engine = self.root / 'engine'
        output = build.engine / 'out/ios'
        build.configure_engine = mock.Mock(return_value=output)
        build.archive = mock.Mock()
        framework = output / 'Flutter.xcframework/Info.plist'
        framework.parent.mkdir(parents=True)
        framework.touch()
        with (mock.patch.object(local_producer, 'ninja') as ninja, mock.patch.object(local_producer, 'run')):
            build.ios()
        build.configure_engine.assert_called_once_with('ios_release', 'release', ('--ios',), interpreter=True, ios=True)
        self.assertIn('flutter/shell/platform/darwin/ios:flutter_framework', ninja.call_args.args)
        build.archive.assert_called_once_with(local.IOS_ROUTE, 'any', 'ios-arm64', {
            'Flutter.xcframework/Info.plist': framework,
            'ios_linker': build.ios_linker_source / 'ios_linker',
            'gen_snapshot_arm64': output / 'artifacts_arm64/gen_snapshot_arm64',
            'analyze_snapshot_arm64': output / 'artifacts_arm64/analyze_snapshot_arm64',
        }, output / 'args.gn')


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
        build.options = SimpleNamespace(scope=local.APPLE_SCOPE, mac_sdk_path=self.sdk,
                                        metal_toolchain_path=None, metal_toolchain_sha256=None)
        build.apple_build_inputs = {'macos_sdk': local_producer._macos_sdk_identity(self.sdk), 'xcode': self.xcode}
        build.dart = self.root / 'dart'
        build.engine = self.root / 'engine'
        build.os = 'darwin'
        build.sdk_output = build.dart / 'xcodebuild/ReleaseARM64'
        build.engine_outputs = {}
        build._build_label = 'p4_test'
        build.selection = {'dart_sdk_revision': 'a' * 40}
        build.description = {'security_profile': 'hardened', 'gn': {}}
        return build

    def write_gn(self, output, *fields):
        output.mkdir(parents=True, exist_ok=True)
        (output / 'args.gn').write_text('\n'.join(fields) + '\n', encoding='utf-8')

    def ios_inputs(self):
        linker = self.toolchain / 'usr/bin/ld'
        sdk = self.developer / 'Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk'
        metal = sdk / 'System/Library/Frameworks/Metal.framework/Metal.tbd'
        clang = self.root / 'flutter/engine/src/flutter/buildtools/mac-arm64/clang/bin/clang++'
        for path in (linker, metal, clang):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(path.name.encode())
            path.chmod(0o755)
        return {'path': str(linker), 'sha256': local.sha256(b'ld'),
                'clang_path': str(clang), 'clang_sha256': local.sha256(b'clang++'),
                'sdk_path': str(sdk), 'metal_tbd_sha256': local.sha256(b'Metal.tbd'),
                'linker_flag': f'-fuse-ld={linker}', 'deployment_flag': '-miphoneos-version-min=15.0',
                'enable_lto': False}

    def write_ios_rules(self, output, linker):
        sdk = self.root / 'iPhoneOS27.0.sdk'
        sdk.symlink_to(linker['sdk_path'])
        driver = f'{os.path.relpath(linker["clang_path"], output)} {linker["linker_flag"]}'
        flags = f'-isysroot {os.path.relpath(sdk, output)} -miphoneos-version-min=15.0 -o out'
        shared = f'{driver} -shared {flags}'
        (output / 'toolchain.ninja').write_text(
            f'rule solink\n  command = if true; then {shared}; else {shared}; fi\n'
            f'rule link\n  command = {driver} {flags}\n', encoding='utf-8')
        return (f'ios_device_linker = "{linker["path"]}"', f'ios_device_sdk_path = "{sdk}"')

    def test_ios_inputs_require_active_xcode_and_reject_drift_without_optional_apple_flags(self):
        expected = self.ios_inputs()
        build = self.new_build()
        build.options = SimpleNamespace(scope=local.IOS_SCOPE, mac_sdk_path=None,
                                        metal_toolchain_path=None, metal_toolchain_sha256=None)
        prefix = ('/usr/bin/xcrun', '--no-cache', '--sdk', 'iphoneos')
        commands = {(*prefix, '--find', 'ld'): expected['path'], (*prefix, '--show-sdk-path'): expected['sdk_path']}
        with (mock.patch.object(local_producer.catalog, 'ROOT', self.root),
              mock.patch.object(local_producer, '_xcode_identity', return_value=self.xcode),
              mock.patch.object(local_producer.subprocess, 'check_output',
                                side_effect=lambda command, **_: commands[tuple(command)]),
              mock.patch.object(local_producer.subprocess, 'run') as verify):
            build.apple_build_inputs = local_producer._read_apple_build_inputs(build.options)
            self.assertEqual(build.apple_build_inputs, {'xcode': self.xcode, 'ios_device_linker': expected})
            verify.assert_called_once_with(['/usr/bin/codesign', '--verify', '--strict', '-R=anchor apple',
                                            expected['path']], check=True)
            for key in ('path', 'clang_path'):
                path = Path(expected[key])
                path.write_bytes(b'altered')
                with self.subTest(key=key), self.assertRaisesRegex(ProducerError, 'inputs changed'):
                    build.check_apple_build_inputs()
                path.write_bytes(path.name.encode())
            for key, message in (((*prefix, '--find', 'ld'), 'default iPhoneOS linker'),
                                 ((*prefix, '--show-sdk-path'), 'iPhoneOS SDK with Metal')):
                with mock.patch.dict(commands, {key: expected['clang_path']}), self.assertRaisesRegex(ProducerError, message):
                    local_producer._read_apple_build_inputs(build.options)

    def test_ios_metal_preflight_uses_bundled_compiler_and_apple_linker(self):
        linker = self.ios_inputs()
        inputs = {'xcode': self.xcode, 'ios_device_linker': linker}
        with mock.patch.object(local_producer.subprocess, 'run') as run:
            with self.assertRaisesRegex(ProducerError, 'produced no library'):
                local_producer._preflight_ios_device_link(inputs, self.root)
            command = run.call_args.args[0]
            self.assertEqual(command[:10], [linker['clang_path'], linker['linker_flag'], '-shared', '-isysroot',
                                            linker['sdk_path'], linker['deployment_flag'], '-arch', 'arm64',
                                            '-framework', 'Metal'])
            self.assertIn(b'MTLCreateSystemDefaultDevice()', run.call_args.kwargs['input'])
            self.assertIn('-fno-lto', command)
            run.side_effect = local_producer.subprocess.CalledProcessError(1, command)
            with self.assertRaisesRegex(ProducerError, 'Metal link preflight failed'):
                local_producer._preflight_ios_device_link(inputs, self.root)

    def test_ios_device_rejects_wrong_gn_or_generated_link_flags(self):
        build = self.new_build()
        linker = self.ios_inputs()
        build.apple_build_inputs = {'xcode': self.xcode, 'ios_device_linker': linker}
        output = self.root / 'out'
        output.mkdir()
        ld_field, sdk_field = self.write_ios_rules(output, linker)
        for fields, message in (((sdk_field,), 'ios_device_linker'),
                                (('ios_device_linker = "/other"', sdk_field), 'ios_device_linker'),
                                ((ld_field, f'ios_device_sdk_path = "{self.sdk}"'), 'ios_device_sdk_path')):
            self.write_gn(output, 'enable_lto = false', *fields)
            with self.subTest(fields=fields), self.assertRaisesRegex(ProducerError, message):
                build._check_apple_args(output, engine_target='ios')
        for fields in ((), ('enable_lto = true',)):
            self.write_gn(output, ld_field, sdk_field, *fields)
            with self.subTest(fields=fields), self.assertRaisesRegex(ProducerError, 'enable_lto must be false'):
                build._check_apple_args(output, engine_target='ios')
        self.write_gn(output, ld_field, sdk_field, 'enable_lto = false')
        for target in (None, 'mac', 'android'):
            with self.subTest(target=target), self.assertRaisesRegex(ProducerError, 'unexpected ios_device_linker'):
                build._check_apple_args(output, engine_target=target)
        build._check_apple_args(output, engine_target='ios')
        path = output / 'toolchain.ninja'
        rules = path.read_text(encoding='utf-8')
        for altered in (rules.replace(linker['linker_flag'], '-fuse-ld=lld', 1),
                        rules.replace(' -o out', ' -fuse-ld=lld -o out'), rules.split('rule link')[0]):
            path.write_text(altered, encoding='utf-8')
            with self.assertRaisesRegex(ProducerError, 'unexpected iPhoneOS'):
                build._check_apple_args(output, engine_target='ios')

    def test_sdk_and_xcode_receipt_identities(self):
        alias = self.root / 'MacOSX.sdk'
        alias.symlink_to(self.sdk)
        self.assertEqual(local_producer._macos_sdk_identity(alias), {
            'path': str(self.sdk), 'version': '14.0', 'canonical_name': 'macosx14.0', 'build': '23A334',
            'sdk_settings_sha256': local.sha256(self.settings.read_bytes()),
            'system_version_sha256': local.sha256(self.system.read_bytes()),
        })
        commands = {
            ('/usr/bin/xcrun', '--no-cache', '--sdk', 'macosx', '--show-sdk-platform-path'): str(self.platform),
            ('/usr/bin/xcrun', '--no-cache', '--find', 'swiftc'): str(self.swiftc),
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

    def test_engine_builds_use_explicit_host_sdk_but_only_macos_uses_external_metal(self):
        build = self.new_build()
        linker = self.ios_inputs()
        build.apple_build_inputs['ios_device_linker'] = linker
        metal = self.root / 'Metal.xctoolchain'
        shader_sdk = self.platform / 'Developer/SDKs/MacOSX.sdk'
        build.apple_build_inputs['metal_toolchain'] = {'path': str(metal)}
        build.apple_build_inputs['metal_shader_sdk'] = {'path': str(shader_sdk)}
        platform_link = self.root / 'platform-link'
        platform_link.symlink_to(self.platform)
        toolchain_link = self.root / 'toolchain-link'
        toolchain_link.symlink_to(self.toolchain)

        def run(command, cwd):
            self.assertEqual(cwd, build.engine)
            sdk_arg = '--mac-sdk-path=' + str(self.sdk)
            metal_arg = (f'--gn-args=shorebird_metal_toolchain_path="{metal}" '
                         f'shorebird_metal_shader_sdk_path="{shader_sdk}"')
            output = build.engine / 'out' / command[2].split('=', 1)[1]
            self.assertFalse(any('mac_sdk_path' in arg for arg in command))
            self.assertEqual(command.count(sdk_arg), 1)
            self.assertEqual(command.count('--ios-device-linker=' + linker['path']), int('--ios' in command))
            self.assertEqual(command.count('--no-lto'), int('--ios' in command))
            for flag in ('shorebird_enable_aot_patching=true', 'shorebird_use_interpreter=false'):
                if '--ios' in command:
                    self.assertNotIn(flag.split('=')[0] + '=', command[-1])
                else:
                    self.assertIn(flag, command[-1])
            fields = (f'mac_sdk_path = "{self.sdk}"', f'mac_platform_path = "{platform_link}"',
                      f'mac_host_toolchain_path = "{toolchain_link}"', f'swift_toolchain_path = "{toolchain_link}"')
            if '--android' in command or '--ios' in command:
                self.assertFalse(any('shorebird_metal_' in arg for arg in command))
                target = 'ios' if '--ios' in command else 'android'
                if target == 'ios':
                    output.mkdir(parents=True)
                    fields += (*self.write_ios_rules(output, linker), 'enable_lto = false')
                    for flag in ('dart_enable_shorebird_interpreter=true', 'dart_enable_aot_patching=true',
                                 'dart_mixed_mode=true', 'shorebird_mixed_mode=true', 'shorebird_mixed_dev_patch=false'):
                        self.assertIn(flag, command[-1])
                self.write_gn(output, f'target_os = "{target}"', *fields)
            else:
                self.assertEqual(command.count(metal_arg), 1)
                self.write_gn(output, *fields, f'shorebird_metal_toolchain_path = "{metal}"',
                              f'shorebird_metal_shader_sdk_path = "{shader_sdk}"')

        with (mock.patch.object(build_inputs, 'run', side_effect=run) as gn,
              mock.patch.object(local_producer, '_xcode_identity', return_value=self.xcode),
              mock.patch.object(local_producer, '_ios_device_linker_identity', return_value=linker)):
            for label, mode in (('host', 'debug'), ('font', 'release')):
                self.assertEqual(build.configure_engine(label, mode, ('--mac', '--mac-cpu=arm64'), interpreter=True),
                                 build.engine / 'out' / f'p4_test_{label}')
            for arch in ('arm', 'arm64', 'x64'):
                build.configure_engine('android_' + arch, 'release', ('--android', '--android-cpu=' + arch),
                                       interpreter=False)
            build.configure_engine('ios', 'release', ('--ios',), interpreter=True, ios=True)
            self.assertEqual(gn.call_count, 6)

    def test_android_host_sdk_is_checked_at_generation_and_before_publication(self):
        build = self.new_build()
        self.write_gn(build.sdk_output, f'mac_sdk_path = "{self.sdk}"', 'mac_enable_relative_sdk_path = false')
        output = build.engine / 'out/p4_test_android_arm64'
        options = ('--android', '--android-cpu=arm64')
        with mock.patch.object(build_inputs, 'run', side_effect=lambda *_: self.write_gn(output, 'target_os = "android"')):
            with self.assertRaisesRegex(ProducerError, 'mac_sdk_path'):
                build.configure_engine('android_arm64', 'release', options, interpreter=False)

        fields = (f'mac_sdk_path = "{self.sdk}"', f'mac_platform_path = "{self.platform}"',
                  f'mac_host_toolchain_path = "{self.toolchain}"', f'swift_toolchain_path = "{self.toolchain}"')
        with mock.patch.object(local_producer, '_xcode_identity', return_value=self.xcode):
            self.write_gn(output, 'target_os = "android"', *fields)
            build.check_apple_build_inputs()
            for missing in fields:
                name = missing.split()[0]
                with self.subTest(missing=name), self.assertRaisesRegex(ProducerError, name):
                    self.write_gn(output, 'target_os = "android"', *(field for field in fields if field != missing))
                    build.check_apple_build_inputs()

    def test_gn_rejects_missing_wrong_duplicate_or_cross_target_metal(self):
        build = self.new_build()
        del build.apple_build_inputs['macos_sdk']
        metal = self.root / 'Metal.xctoolchain'
        shader_sdk = self.platform / 'Developer/SDKs/MacOSX.sdk'
        build.apple_build_inputs['metal_toolchain'] = {'path': str(metal)}
        build.apple_build_inputs['metal_shader_sdk'] = {'path': str(shader_sdk)}
        metal_field = f'shorebird_metal_toolchain_path = "{metal}"'
        sdk_field = f'shorebird_metal_shader_sdk_path = "{shader_sdk}"'
        output = self.root / 'out'
        for fields, error_type in (((sdk_field,), ProducerError), ((metal_field,), ProducerError),
                                   (('shorebird_metal_toolchain_path = "/wrong"', sdk_field), ProducerError),
                                   ((metal_field, 'shorebird_metal_shader_sdk_path = "/wrong"'), ProducerError),
                                   ((metal_field, metal_field, sdk_field), ToolchainError),
                                   ((metal_field, sdk_field, sdk_field), ToolchainError)):
            with self.subTest(fields=fields):
                self.write_gn(output, *fields)
                with self.assertRaisesRegex(error_type, 'shorebird_metal_(toolchain|shader_sdk)_path'):
                    build._check_apple_args(output, engine_target='mac')
        self.write_gn(output, metal_field, sdk_field)
        build._check_apple_args(output, engine_target='mac')
        for dart in (True, False):
            for field in (metal_field, sdk_field):
                self.write_gn(output, field)
                with (self.subTest(dart=dart, field=field),
                      self.assertRaisesRegex(ProducerError, 'unexpected shorebird_metal_(toolchain|shader_sdk)_path')):
                    build._check_apple_args(output, dart=dart)

    def test_metal_only_does_not_change_dart_gn_command(self):
        build = self.new_build()
        build.apple_build_inputs = {'metal_toolchain': {'path': str(self.root / 'Metal.xctoolchain')},
                                    'metal_shader_sdk': {'path': str(self.platform / 'Developer/SDKs/MacOSX.sdk')}}
        options = build_inputs.sdk_gn_options(build.selection, build.description, 'arm64')
        self.write_gn(build.sdk_output, 'target_os = "mac"')
        with mock.patch.object(build_inputs, 'run') as run:
            build.configure_sdk(options)
            run.assert_called_once_with([sys.executable, 'tools/gn.py', *options], build.dart)

    def test_gn_rejects_missing_wrong_or_duplicate_sdk_and_wrong_xcode(self):
        build = self.new_build()
        sdk_field = f'mac_sdk_path = "{self.sdk}"'
        for fields, error_type in (((), ProducerError), (('mac_sdk_path = "/wrong.sdk"',), ProducerError),
                                   ((sdk_field, sdk_field), ToolchainError), ((sdk_field,), ProducerError)):
            with self.subTest(fields=fields):
                self.write_gn(build.sdk_output, *fields)
                with self.assertRaisesRegex(error_type, 'mac_sdk_path|mac_enable_relative_sdk_path'):
                    build._check_apple_args(build.sdk_output, dart=True)
        self.write_gn(build.sdk_output, sdk_field, f'mac_platform_path = "{self.developer}"')
        with self.assertRaisesRegex(ProducerError, 'mac_platform_path must resolve to active Xcode'):
            build._check_apple_args(build.sdk_output, engine_target='mac')

    def test_gn_requires_the_active_xcode_swift_toolchain(self):
        build = self.new_build()
        fields = (f'mac_sdk_path = "{self.sdk}"', f'mac_platform_path = "{self.platform}"',
                  f'mac_host_toolchain_path = "{self.toolchain}"')
        for swift_fields in ((), (f'swift_toolchain_path = "{self.developer}"',)):
            with self.subTest(swift_fields=swift_fields):
                self.write_gn(build.sdk_output, *fields, *swift_fields)
                with self.assertRaisesRegex(ProducerError, 'swift_toolchain_path must resolve to active Xcode'):
                    build._check_apple_args(build.sdk_output, engine_target='mac')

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

    def test_each_scope_keeps_shader_sdk_separate_from_explicit_host_sdk(self):
        shader_sdk = self.platform / 'Developer/SDKs/MacOSX.sdk'
        shutil.copytree(self.sdk, shader_sdk)
        (shader_sdk / self.settings.relative_to(self.sdk)).write_text(
            json.dumps({'Version': '27.0', 'CanonicalName': 'macosx27.0'}), encoding='utf-8')
        (shader_sdk / self.system.relative_to(self.sdk)).write_bytes(plistlib.dumps({
            'ProductVersion': '27.0', 'ProductBuildVersion': '26A425',
        }))
        toolchain = self.root / 'Metal.xctoolchain'
        metal_identity = {'path': str(toolchain), 'manifest_sha256': 'a' * 64}
        for scope in local.SCOPES:
            with (self.subTest(scope=scope),
                  mock.patch.object(local_producer, '_metal_toolchain_identity', return_value=metal_identity) as metal,
                  mock.patch.object(local_producer, '_xcode_identity', return_value=self.xcode),
                  mock.patch.object(local_producer, '_ios_device_linker_identity') as ios_linker,
                  mock.patch.object(local_producer.subprocess, 'check_output', return_value=f'{shader_sdk}\n') as xcrun):
                args = SimpleNamespace(scope=scope, mac_sdk_path=self.sdk, metal_toolchain_path=toolchain,
                                       metal_toolchain_sha256='a' * 64)
                inputs = local_producer._read_apple_build_inputs(args)
                self.assertEqual(ios_linker.call_count, int(scope == local.IOS_SCOPE))
                self.assertEqual(inputs['macos_sdk']['path'], str(self.sdk))
                self.assertEqual(inputs['metal_toolchain'], metal_identity)
                self.assertEqual(inputs['metal_shader_sdk']['path'], str(shader_sdk))
                self.assertEqual(inputs['metal_shader_sdk']['version'], '27.0')
                metal.assert_called_once_with(toolchain, 'a' * 64)
                self.assertEqual(xcrun.call_args.args[0],
                                 ['/usr/bin/xcrun', '--no-cache', '--sdk', 'macosx', '--show-sdk-path'])

    def test_metal_options_are_paired_before_source_or_tool_work(self):
        for toolchain, pin in ((self.root / 'Metal.xctoolchain', None), (None, 'a' * 64)):
            args = SimpleNamespace(mac_sdk_path=None, metal_toolchain_path=toolchain, metal_toolchain_sha256=pin)
            with (self.subTest(toolchain=toolchain), mock.patch.object(local, 'require_host'),
                  mock.patch.object(local_producer, 'LocalBuild') as build,
                  mock.patch.object(local_producer, '_xcode_identity') as xcode):
                with self.assertRaisesRegex(ProducerError, 'must be supplied together'):
                    local_producer.produce(args)
                build.assert_not_called()
                xcode.assert_not_called()


class MetalToolchainTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.parent = Path(temporary.name).resolve()
        self.root = self.parent / 'Metal.xctoolchain'
        self.identifier = 'com.apple.dt.toolchain.Metal.1234.5.6'
        self.launcher = 'usr/bin/metal'
        self.compiler = 'usr/metal/1234/bin/metal'
        self.linker = 'usr/metal/1234/bin/air-lld'
        self.header = 'usr/metal/1234/include/metal_stdlib'
        self.metadata = plistlib.dumps({'Identifier': self.identifier})
        self.files = {
            'ToolchainInfo.plist': (0o644, self.metadata),
            self.launcher: (0o755, b'Apple launcher'),
            self.compiler: (0o755, b'Apple compiler'),
            self.linker: (0o755, b'Apple linker'),
            self.header: (0o644, b'Apple Metal standard library'),
        }
        for name, (mode, data) in self.files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
        link = self.root / 'usr/metal/current'
        link.symlink_to('1234')
        rows = [f'{name}\tF\t{mode}\t{len(data)}\t{local.sha256(data)}\n' for name, (mode, data) in self.files.items()]
        rows.append(f'usr/metal/current\tL\t{stat.S_IMODE(link.lstat().st_mode)}\t1234\n')
        self.pin = local.sha256(''.join(sorted(rows)).encode('utf-8'))

    def test_pin_identity_and_apple_anchor_validation(self):
        with (mock.patch.object(local_producer.subprocess, 'run') as verify,
              mock.patch.object(local_producer.subprocess, 'check_output',
                                return_value='Apple metal version 1234.5 (metalfe-1234.5.6)\n') as version):
            identity = local_producer._metal_toolchain_identity(self.root, self.pin)
        self.assertEqual(identity, {
            'path': str(self.root), 'identifier': self.identifier, 'manifest_sha256': self.pin,
            'compiler_version': '1234.5', 'regular_files': 5, 'symlinks': 1,
            'regular_bytes': sum(len(data) for _, data in self.files.values()),
            'launcher_path': str(self.root / self.launcher), 'compiler_path': str(self.root / self.compiler),
            'linker_path': str(self.root / self.linker),
        })
        self.assertEqual(verify.call_args_list, [mock.call(
            ['/usr/bin/codesign', '--verify', '--strict', '-R=anchor apple', str(self.root / binary)], check=True
        ) for binary in (self.launcher, self.compiler, self.linker)])
        version.assert_called_once_with([str(self.root / self.compiler), '--version'], text=True)

    def test_bad_pins_and_header_or_linker_mutations_prevent_tool_execution(self):
        with (mock.patch.object(local_producer.subprocess, 'run') as verify,
              mock.patch.object(local_producer.subprocess, 'check_output') as version):
            for pin, error in (('a' * 63, 'lowercase SHA-256'), ('a' * 64, 'independently supplied SHA-256')):
                with self.subTest(pin=pin), self.assertRaisesRegex(ProducerError, error):
                    local_producer._metal_toolchain_identity(self.root, pin)
            for name in (self.header, self.linker):
                data = self.files[name][1]
                path = self.root / name
                path.write_bytes(data[::-1])
                with self.subTest(name=name), self.assertRaisesRegex(ProducerError, 'independently supplied SHA-256'):
                    local_producer._metal_toolchain_identity(self.root, self.pin)
                path.write_bytes(data)
            verify.assert_not_called()
            version.assert_not_called()

    def test_prepublication_rejects_changed_metal_tree(self):
        build = local_producer.LocalBuild.__new__(local_producer.LocalBuild)
        build.options = SimpleNamespace(mac_sdk_path=None, metal_toolchain_path=self.root,
                                        metal_toolchain_sha256=self.pin)
        build.apple_build_inputs = {'metal_toolchain': {'manifest_sha256': self.pin}}
        (self.root / self.header).write_bytes(b'changed')
        with mock.patch.object(local_producer.subprocess, 'run') as verify:
            with self.assertRaisesRegex(ProducerError, 'independently supplied SHA-256'):
                build.check_apple_build_inputs()
            verify.assert_not_called()

    def test_manifest_rejects_escape_control_characters_and_special_files(self):
        outside = self.parent / 'outside'
        outside.touch()
        unexpected = self.root / 'unexpected'
        for destination, error in (('../outside', 'escapes'), (str(self.root / self.launcher), 'relative targets')):
            unexpected.symlink_to(destination)
            with self.subTest(destination=destination), self.assertRaisesRegex(ProducerError, error):
                local_producer._metal_manifest(self.root)
            unexpected.unlink()
        bad_name = self.root / 'bad\tname'
        bad_name.touch()
        with self.assertRaisesRegex(ProducerError, 'control character'):
            local_producer._metal_manifest(self.root)
        bad_name.unlink()
        os.mkfifo(unexpected)
        with self.assertRaisesRegex(ProducerError, 'unsupported Metal toolchain file type'):
            local_producer._metal_manifest(self.root)

    def test_toolchain_path_must_be_absolute_gn_safe_and_a_real_root(self):
        with self.assertRaisesRegex(ProducerError, 'requires an absolute path'):
            local_producer._metal_toolchain_identity(Path(self.root.name), self.pin)
        link = self.parent / 'alias'
        link.symlink_to(self.root)
        with self.assertRaisesRegex(ProducerError, 'real Metal.xctoolchain directory'):
            local_producer._metal_toolchain_identity(link, self.pin)
        unsafe = self.parent / 'GN unsafe'
        unsafe.mkdir()
        with self.assertRaisesRegex(ToolchainError, 'unexpected GN value'):
            local_producer._metal_toolchain_identity(self.root.rename(unsafe / self.root.name), self.pin)


if __name__ == '__main__':
    unittest.main()
