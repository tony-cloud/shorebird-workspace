#!/usr/bin/env python3
"""Build a native Darwin arm64 P4 transfer from a frozen checkout."""

import argparse
import base64
from copy import copy
from pathlib import Path
import os
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from xml.etree.ElementTree import ParseError
from xml.parsers.expat import ExpatError
import zipfile

import artifact_catalog as catalog
import artifact_members as members
import artifact_producer as producer
from artifact_routes import (BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, CATALOG_V4, ENGINE_PREFIX,
                             MAVEN_EXTENSIONS, materialize_route, maven_route, safe_https_base, sdk_route, toolchain_base)
from build_hardened_artifact_inputs import ANDROID, ANDROID_ARCHES, ARCHIVES, Build, ninja, run, tree
import install_toolchain as installer
from inventory_release_binaries import FormatError
from package_android_maven import package
import package_macos_framework as macos_framework
import p4_local_scope as local
import release_trust
import toolchain_bootstrap_bundles as bundles
import verify_aot_tools


METAL_GN_ARG = 'shorebird_metal_toolchain_path'
METAL_SDK_GN_ARG = 'shorebird_metal_shader_sdk_path'
IOS_LINKER_GN_ARG = 'ios_device_linker'


def _apple_host_archive(source: Path, output: Path) -> None:
    runtime = members.measure_zip(source).keys() - producer.MACOS_PACKAGING_MARKERS
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source) as raw, zipfile.ZipFile(output, 'x') as archive:
        for name in sorted(runtime):
            info = copy(raw.getinfo(name))
            with raw.open(name) as reader, archive.open(info, 'w', force_zip64=True) as writer:
                shutil.copyfileobj(reader, writer, length=1024 * 1024)


def _checked_archive(artifact: Path, route: str, host: str) -> dict:
    files = producer._checked_members(artifact, route, host)
    if route == local.IOS_ROUTE:
        producer._validate_ios_members(artifact, files)
    if route in local.SNAPSHOTTERS:
        with zipfile.ZipFile(artifact) as archive:
            producer._verify_darwin_executable(archive.read('gen_snapshot'), route, 'any')
    return files


def _macos_sdk_identity(requested: Path) -> dict:
    if not requested.is_absolute():
        raise producer.ProducerError('--mac-sdk-path requires an absolute path')
    sdk = requested.resolve(strict=True)
    if not sdk.is_dir() or not re.fullmatch(r'MacOSX(?:\d+(?:\.\d+)*)?\.sdk', sdk.name):
        raise producer.ProducerError(f'{sdk}: expected an installed macOS SDK directory')
    # Both GN toolchains embed the SDK path directly in Ninja command strings.
    producer.ht.gn_fragment({'mac_sdk_path': str(sdk)})
    settings = sdk / 'SDKSettings.json'
    system = sdk / 'System/Library/CoreServices/SystemVersion.plist'
    for path in (settings, system, sdk / 'usr/lib/libSystem.tbd',
                 sdk / 'System/Library/Frameworks/Foundation.framework/Foundation.tbd'):
        if not path.is_file() or not path.resolve(strict=True).is_relative_to(sdk):
            raise producer.ProducerError(f'{path}: expected a file within the installed macOS SDK')

    settings_data = settings.read_bytes()
    system_data = system.read_bytes()
    try:
        metadata = catalog.strict_loads(settings_data)
        system_version = plistlib.loads(system_data)
    except (ValueError, plistlib.InvalidFileException, ExpatError) as error:
        raise producer.ProducerError(f'{sdk}: invalid macOS SDK metadata: {error}') from None
    version = metadata.get('Version') if isinstance(metadata, dict) else None
    if not isinstance(version, str) or not re.fullmatch(r'\d+\.\d+(?:\.\d+)?', version, re.ASCII):
        raise producer.ProducerError(f'{sdk}: expected a numeric macOS SDK version')
    if tuple(map(int, version.split('.')[:2])) < (14, 0):
        raise producer.ProducerError(f'{sdk}: macOS SDK {version} is below the Dart minimum of 14.0')
    canonical_name = metadata.get('CanonicalName')
    build = system_version.get('ProductBuildVersion') if isinstance(system_version, dict) else None
    if (canonical_name != f'macosx{version}' or not isinstance(build, str)
            or not re.fullmatch(r'[0-9]+[A-Z][0-9]+[a-z]?', build)
            or system_version.get('ProductVersion') != version):
        raise producer.ProducerError(f'{sdk}: inconsistent macOS SDK identifier, version or build')
    return {'path': str(sdk), 'version': version, 'canonical_name': canonical_name, 'build': build,
            'sdk_settings_sha256': local.sha256(settings_data), 'system_version_sha256': local.sha256(system_data)}


def _xcode_identity() -> dict:
    platform = Path(subprocess.check_output(
        ['/usr/bin/xcrun', '--no-cache', '--sdk', 'macosx', '--show-sdk-platform-path'],
        text=True).strip()).resolve(strict=True)
    developer = platform.parent.parent
    toolchain = (developer / 'Toolchains/XcodeDefault.xctoolchain').resolve(strict=True)
    swiftc = Path(subprocess.check_output(['/usr/bin/xcrun', '--no-cache', '--find', 'swiftc'],
                                         text=True).strip()).resolve(strict=True)
    version_output = subprocess.check_output(['/usr/bin/xcodebuild', '-version'], text=True).strip()
    version = re.fullmatch(r'Xcode (\S+)\nBuild version (\S+)', version_output)
    if (platform.name != 'MacOSX.platform' or not platform.is_dir() or not toolchain.is_dir()
            or not swiftc.is_file() or not swiftc.is_relative_to(toolchain)
            or swiftc != (toolchain / 'usr/bin/swiftc').resolve(strict=True) or version is None):
        raise producer.ProducerError('explicit Apple build inputs require an active Xcode with its default toolchain')
    return {'developer_dir': str(developer), 'version': version[1], 'build': version[2],
            'macos_platform_path': str(platform), 'host_toolchain_path': str(toolchain), 'swiftc_path': str(swiftc)}


def _ios_device_linker_identity(xcode: dict) -> dict:
    developer = Path(xcode['developer_dir'])
    env = {'DEVELOPER_DIR': str(developer), 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'}

    def iphoneos(*args):
        path = Path(subprocess.check_output(['/usr/bin/xcrun', '--no-cache', '--sdk', 'iphoneos', *args],
                                            text=True, env=env).strip())
        if not path.is_absolute():
            raise producer.ProducerError('xcrun did not report an absolute iPhoneOS path')
        return path.resolve(strict=True)

    linker = iphoneos('--find', 'ld')
    if (linker != developer / 'Toolchains/XcodeDefault.xctoolchain/usr/bin/ld'
            or not linker.is_file() or not os.access(linker, os.X_OK)
            or not re.fullmatch(r'/[A-Za-z0-9+._/-]+\.app/Contents/Developer', str(developer))):
        raise producer.ProducerError(f'{linker}: expected the active Xcode default iPhoneOS linker')
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '-R=anchor apple', str(linker)], check=True)
    sdk = iphoneos('--show-sdk-path')
    metal = sdk / 'System/Library/Frameworks/Metal.framework/Metal.tbd'
    if (sdk.parent != developer / 'Platforms/iPhoneOS.platform/Developer/SDKs'
            or not re.fullmatch(r'iPhoneOS(?:\d+(?:\.\d+)*)?\.sdk', sdk.name)
            or not metal.is_file() or not metal.resolve(strict=True).is_relative_to(sdk)):
        raise producer.ProducerError(f'{sdk}: expected the active Xcode iPhoneOS SDK with Metal')
    clang = catalog.ROOT.resolve() / 'flutter/engine/src/flutter/buildtools/mac-arm64/clang/bin/clang++'
    if not clang.is_file() or not os.access(clang, os.X_OK):
        raise producer.ProducerError(f'{clang}: expected the synced arm64 engine compiler')
    return {'path': str(linker), 'sha256': catalog._sha256_file(linker)[0],
            'clang_path': str(clang), 'clang_sha256': catalog._sha256_file(clang)[0],
            'sdk_path': str(sdk), 'metal_tbd_sha256': catalog._sha256_file(metal)[0],
            'linker_flag': f'-fuse-ld={linker}', 'deployment_flag': '-miphoneos-version-min=15.0',
            'enable_lto': False}


def _preflight_ios_device_link(inputs: dict, work: Path) -> None:
    # Referencing a Metal symbol forces the linker to parse the device SDK's text stub.
    source = b'extern "C" void *MTLCreateSystemDefaultDevice();\nvoid *probe() { return MTLCreateSystemDefaultDevice(); }\n'
    linker = inputs[IOS_LINKER_GN_ARG]
    output = work / 'metal-probe.dylib'
    command = [linker['clang_path'], linker['linker_flag'], '-shared', '-isysroot', linker['sdk_path'],
               linker['deployment_flag'], '-arch', 'arm64', '-framework', 'Metal', '-fno-lto',
               '-x', 'c++', '-', '-o', str(output)]
    try:
        subprocess.run(command, cwd=work, input=source, check=True,
                       env={'DEVELOPER_DIR': inputs['xcode']['developer_dir'], 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'})
    except subprocess.CalledProcessError:
        raise producer.ProducerError(f'iPhoneOS Metal link preflight failed with {linker["path"]}') from None
    if not output.is_file() or not output.stat().st_size:
        raise producer.ProducerError('iPhoneOS Metal link preflight produced no library')


def _check_ios_link_args(output: Path, fields: dict, linker: dict) -> None:
    if fields.get('enable_lto') != 'false':
        raise producer.ProducerError(f'{output}/args.gn: enable_lto must be false for the Apple device linker')
    if fields.get(IOS_LINKER_GN_ARG) != producer.ht._gn_value(linker['path']):
        raise producer.ProducerError(f'{output}/args.gn: ios_device_linker must select {linker["path"]}')
    raw_sdk = fields.get('ios_device_sdk_path', '')
    sdk = Path(raw_sdk[1:-1])
    if (not raw_sdk.startswith('"') or not raw_sdk.endswith('"') or not sdk.is_absolute()
            or str(sdk.resolve(strict=True)) != linker['sdk_path']):
        raise producer.ProducerError(f'{output}/args.gn: ios_device_sdk_path must select {linker["sdk_path"]}')
    # The shared-library rule has two branches for updating the table of contents.
    ninja = (output / 'toolchain.ninja').read_text(encoding='utf-8')
    driver = f'{os.path.relpath(linker["clang_path"], output)} {linker["linker_flag"]}'
    sysroot = f'-isysroot {os.path.relpath(sdk, output)} {linker["deployment_flag"]}'
    for rule, flag, count in (('solink', ' -shared', 2), ('link', '', 1)):
        commands = re.findall(rf'^rule {rule}\n  command = (.+)$', ninja, re.MULTILINE)
        if (len(commands) != 1 or commands[0].count(f'{driver}{flag} {sysroot} ') != count
                or commands[0].count('-fuse-ld=') != count):
            raise producer.ProducerError(f'{output}/toolchain.ninja: unexpected iPhoneOS {rule} command')


def _metal_manifest_field(value: str) -> bytes:
    if re.search(r'[\x00-\x1f\x7f-\x9f]', value):
        raise producer.ProducerError(f'Metal toolchain manifest field contains a control character: {value!r}')
    return value.encode('utf-8')


def _metal_link_target(path: Path, root: Path) -> str:
    target = os.readlink(path)
    if Path(target).is_absolute():
        raise producer.ProducerError(f'{path}: Metal toolchain links must have relative targets inside {root}')
    resolved = path.parent
    for component in Path(target).parts:
        try:
            resolved = (resolved / component).resolve(strict=True)
        except (OSError, RuntimeError) as error:
            raise producer.ProducerError(f'{path}: invalid Metal toolchain link: {error}') from None
        if not resolved.is_relative_to(root):
            raise producer.ProducerError(f'{path}: Metal toolchain link escapes {root}')
    return target


def _metal_manifest(root: Path) -> dict:
    # Canonical UTF-8 TSV, sorted by relative POSIX path. Hash regular files
    # and record raw relative symlink targets without descending through links.
    rows = {}
    seen = set()
    directories = [root]
    regular_files = symlinks = regular_bytes = 0
    while directories:
        for path in directories.pop().iterdir():
            name = _metal_manifest_field(path.relative_to(root).as_posix())
            if name in seen:
                raise producer.ProducerError(f'{path}: duplicate Metal toolchain manifest path')
            seen.add(name)
            info = path.lstat()
            mode = str(stat.S_IMODE(info.st_mode)).encode('ascii')
            if stat.S_ISDIR(info.st_mode):
                directories.append(path)
            elif stat.S_ISREG(info.st_mode):
                digest, size = catalog._sha256_file(path)
                if size != info.st_size:
                    raise producer.ProducerError(f'{path}: Metal toolchain file changed during verification')
                rows[name] = b'\t'.join((name, b'F', mode, str(size).encode('ascii'), digest.encode('ascii')))
                regular_files += 1
                regular_bytes += size
            elif stat.S_ISLNK(info.st_mode):
                target = _metal_manifest_field(_metal_link_target(path, root))
                rows[name] = b'\t'.join((name, b'L', mode, target))
                symlinks += 1
            else:
                raise producer.ProducerError(f'{path}: unsupported Metal toolchain file type')
    manifest = b''.join(rows[name] + b'\n' for name in sorted(rows))
    return {'manifest_sha256': local.sha256(manifest), 'regular_files': regular_files,
            'symlinks': symlinks, 'regular_bytes': regular_bytes}


def _metal_toolchain_identity(requested: Path, expected_sha256: str) -> dict:
    if not re.fullmatch(r'[0-9a-f]{64}', expected_sha256):
        raise producer.ProducerError('--metal-toolchain-sha256 requires a lowercase SHA-256 digest')
    if not requested.is_absolute():
        raise producer.ProducerError('--metal-toolchain-path requires an absolute path')
    if requested.is_symlink():
        raise producer.ProducerError(f'{requested}: expected a real Metal.xctoolchain directory')
    root = requested.resolve(strict=True)
    if root.name != 'Metal.xctoolchain' or not root.is_dir():
        raise producer.ProducerError(f'{requested}: expected a real Metal.xctoolchain directory')
    producer.ht.gn_fragment({METAL_GN_ARG: str(root)})
    manifest = _metal_manifest(root)
    if manifest['manifest_sha256'] != expected_sha256:
        raise producer.ProducerError(f'{root}: Metal toolchain differs from the independently supplied SHA-256')

    metadata_path = root / 'ToolchainInfo.plist'
    metadata = plistlib.loads(metadata_path.read_bytes())
    identifier = metadata.get('Identifier') if isinstance(metadata, dict) else None
    if not isinstance(identifier, str) or not re.fullmatch(r'com\.apple\.dt\.toolchain\.Metal\.[0-9]+(?:\.[0-9]+)*', identifier):
        raise producer.ProducerError(f'{metadata_path}: expected an Apple Metal toolchain identifier')

    identity = {'path': str(root), 'identifier': identifier, **manifest}
    for name, relative in (('launcher', 'usr/bin/metal'), ('compiler', 'usr/metal/current/bin/metal'),
                           ('linker', 'usr/metal/current/bin/air-lld')):
        binary = (root / relative).resolve(strict=True)
        mode = binary.stat().st_mode
        if not binary.is_relative_to(root) or not stat.S_ISREG(mode) or not mode & 0o111:
            raise producer.ProducerError(f'{root / relative}: expected an executable inside the Metal toolchain')
        subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '-R=anchor apple', str(binary)], check=True)
        identity[f'{name}_path'] = str(binary)

    version_output = subprocess.check_output([identity['compiler_path'], '--version'], text=True)
    version = re.match(r'Apple metal version ([0-9]+(?:\.[0-9]+)+)\b', version_output)
    if version is None:
        raise producer.ProducerError(f'{identity["compiler_path"]}: expected an Apple Metal compiler version')
    return {**identity, 'compiler_version': version[1]}


def _read_apple_build_inputs(args) -> dict | None:
    if (args.metal_toolchain_path is None) != (args.metal_toolchain_sha256 is None):
        raise producer.ProducerError('--metal-toolchain-path and --metal-toolchain-sha256 must be supplied together')
    inputs = {}
    if args.mac_sdk_path is not None:
        inputs['macos_sdk'] = _macos_sdk_identity(args.mac_sdk_path)
    if args.metal_toolchain_path is not None:
        inputs['metal_toolchain'] = _metal_toolchain_identity(args.metal_toolchain_path, args.metal_toolchain_sha256)
    ios = args.scope == local.IOS_SCOPE
    if not inputs and not ios:
        return None
    inputs['xcode'] = _xcode_identity()
    if ios:
        inputs[IOS_LINKER_GN_ARG] = _ios_device_linker_identity(inputs['xcode'])
    if 'metal_toolchain' in inputs:
        env = os.environ.copy()
        env.pop('TOOLCHAINS', None)
        env.pop('SDKROOT', None)
        shader_sdk_path = Path(subprocess.check_output(
            ['/usr/bin/xcrun', '--no-cache', '--sdk', 'macosx', '--show-sdk-path'], text=True, env=env).strip())
        if not shader_sdk_path.is_absolute():
            raise producer.ProducerError('xcrun did not report an absolute macOS shader SDK path')
        shader_sdk = _macos_sdk_identity(shader_sdk_path)
        sdk_root = Path(inputs['xcode']['macos_platform_path']) / 'Developer/SDKs'
        if not Path(shader_sdk['path']).is_relative_to(sdk_root):
            raise producer.ProducerError(f'the Metal shader SDK must be inside the active Xcode: {sdk_root}')
        inputs['metal_shader_sdk'] = shader_sdk
    return inputs


def _metal_gn_paths(inputs: dict) -> dict:
    return {METAL_GN_ARG: inputs['metal_toolchain']['path'], METAL_SDK_GN_ARG: inputs['metal_shader_sdk']['path']}


def _stage_ios_linker(root: Path, workspace: bundles.VerifiedRepository, revision: str, destination: Path) -> dict:
    lock = workspace.git('show', f'{revision}:aot-tools.lock.json')
    if (root / 'aot-tools.lock.json').read_bytes() != lock:
        raise producer.ProducerError('the AOT tools lock differs from the frozen workspace')
    commit = verify_aot_tools.verify(root)
    pins = catalog.strict_loads(lock)['sha256']
    prefix = verify_aot_tools.LINKER + '/'
    if prefix + 'bin/ios_linker.dart' not in pins:
        raise producer.ProducerError('the AOT tools lock is missing the ios_linker entry point')
    for name, digest in pins.items():
        if name.startswith((prefix + 'bin/', prefix + 'lib/')) and name.endswith('.dart'):
            target = destination / name.removeprefix(prefix)
            target.parent.mkdir(parents=True, exist_ok=True)
            bundles._pinned_file(root / name, target, digest, bundles._MAX_FILE)
    return {'commit': commit, 'lock_sha256': local.sha256(lock)}


class LocalBuild(Build):
    def __init__(self, args, work: Path, transfer: Path, apple_build_inputs: dict | None):
        super().__init__(argparse.Namespace(**{**vars(args), 'host': local.HOST, 'output': work / 'producer'}))
        self.payload = transfer / toolchain_base(self.selection['toolchain_id'])
        self.transfer = transfer
        self.scope = args.scope
        self.ios_linker_source = work / 'ios-linker' if self.scope == local.IOS_SCOPE else None
        self._build_label = 'p4_' + work.name.removeprefix('p4-build-')
        self.engine_outputs = {}
        self.sdk_output = self.dart / 'xcodebuild/ReleaseARM64'
        self.apple_build_inputs = apple_build_inputs

    def _check_apple_args(self, output: Path, *, engine_target: str | None = None, dart: bool = False) -> None:
        if self.apple_build_inputs is None:
            return
        args_path = output / 'args.gn'
        fields = producer.ht.parse_args_gn(args_path.read_text(encoding='utf-8'))
        if engine_target == 'ios':
            _check_ios_link_args(output, fields, self.apple_build_inputs[IOS_LINKER_GN_ARG])
        elif IOS_LINKER_GN_ARG in fields:
            raise producer.ProducerError(f'{args_path}: unexpected {IOS_LINKER_GN_ARG}')
        if engine_target == 'mac' and 'metal_toolchain' in self.apple_build_inputs:
            for name, path in _metal_gn_paths(self.apple_build_inputs).items():
                if fields.get(name) != producer.ht._gn_value(path):
                    raise producer.ProducerError(f'{args_path}: {name} must select {path}')
        else:
            for name in (METAL_GN_ARG, METAL_SDK_GN_ARG):
                if name in fields:
                    raise producer.ProducerError(f'{args_path}: unexpected {name}')
        if 'macos_sdk' not in self.apple_build_inputs or not (engine_target in ('mac', 'android', 'ios') or dart):
            return
        sdk = self.apple_build_inputs['macos_sdk']['path']
        if fields.get('mac_sdk_path') != producer.ht._gn_value(sdk):
            raise producer.ProducerError(f'{args_path}: mac_sdk_path must select {sdk}')
        if dart:
            if fields.get('mac_enable_relative_sdk_path') != 'false':
                raise producer.ProducerError(f'{args_path}: mac_enable_relative_sdk_path must be false')
            return
        for name, key in (('mac_platform_path', 'macos_platform_path'),
                          ('mac_host_toolchain_path', 'host_toolchain_path'),
                          ('swift_toolchain_path', 'host_toolchain_path')):
            value = fields.get(name, '')
            path = Path(value[1:-1])
            expected = self.apple_build_inputs['xcode'][key]
            if (not value.startswith('"') or not value.endswith('"') or not path.is_absolute()
                    or str(path.resolve(strict=True)) != expected):
                raise producer.ProducerError(f'{args_path}: {name} must resolve to active Xcode path {expected}')

    def check_apple_build_inputs(self) -> None:
        if self.apple_build_inputs is None:
            return
        if _read_apple_build_inputs(self.options) != self.apple_build_inputs:
            raise producer.ProducerError('the Apple build inputs changed during the local P4 build')
        self._check_apple_args(self.sdk_output, dart=True)
        for output, engine_target in self.engine_outputs.items():
            self._check_apple_args(output, engine_target=engine_target)

    def configure_sdk(self, options: list[str]) -> None:
        if self.apple_build_inputs and 'macos_sdk' in self.apple_build_inputs:
            fragment = producer.ht.gn_fragment({'mac_sdk_path': self.apple_build_inputs['macos_sdk']['path'],
                                                'mac_enable_relative_sdk_path': False})
            options = [f'{option} {fragment}' if option.startswith('--gn-args=') else option for option in options]
        super().configure_sdk(options)
        self._check_apple_args(self.sdk_output, dart=True)

    def sdk(self):
        output_root = self.sdk_output.parent
        output_root.mkdir(exist_ok=True)
        if output_root.is_symlink():
            raise producer.ProducerError('the Dart SDK build root must be a real directory')
        with producer._destination_lock(output_root / '.p4-local-producer-build.lock'):
            if os.path.lexists(self.sdk_output):
                raise producer.ProducerError(f'local provenance needs a fresh SDK output at {self.sdk_output}')
            super().sdk()

    def configure_engine(self, label, mode, options, *, interpreter, ios=False):
        target = self._build_label + '_' + label
        path = self.engine / 'out' / target
        if path.exists() or path.is_symlink():
            raise producer.ProducerError(f'expected a fresh GN output at {path}')
        engine_target = next((name for name in ('mac', 'android', 'ios') if '--' + name in options), None)
        self.engine_outputs[path] = engine_target
        if engine_target == 'ios':
            if not self.apple_build_inputs or IOS_LINKER_GN_ARG not in self.apple_build_inputs:
                raise producer.ProducerError('the iOS device build requires the verified Xcode linker')
            linker = self.apple_build_inputs[IOS_LINKER_GN_ARG]
            if _ios_device_linker_identity(_xcode_identity()) != linker:
                raise producer.ProducerError('the iPhoneOS link inputs changed after preflight')
            # Apple's libLTO cannot read bitcode from the newer bundled LLVM.
            options = (*options, '--ios-device-linker=' + linker['path'], '--no-lto')
        if engine_target and self.apple_build_inputs:
            if 'macos_sdk' in self.apple_build_inputs:
                options = (*options, '--mac-sdk-path=' + self.apple_build_inputs['macos_sdk']['path'])
            if engine_target == 'mac' and 'metal_toolchain' in self.apple_build_inputs:
                fragment = producer.ht.gn_fragment(_metal_gn_paths(self.apple_build_inputs))
                options = (*options, '--gn-args=' + fragment)
        output = super().configure_engine(target, mode, options, interpreter=interpreter, ios=ios)
        self._check_apple_args(output, engine_target=engine_target)
        return output

    def check_source_inputs(self):
        for name, path in (('dart', self.dart), ('updater', self.root / 'updater')):
            linked = self.engine / f'flutter/third_party/{name}'
            if not linked.is_symlink() or linked.resolve(strict=True) != path:
                raise producer.ProducerError(f'the engine must build from the frozen workspace {name} checkout')
        deps = (self.root / 'flutter/DEPS').read_text(encoding='utf-8')
        updater = re.findall(r'"updater_rev":\s*"([0-9a-f]{40})"', deps)
        if updater != [self.selection['fork']['updater']['revision']]:
            raise producer.ProducerError('Flutter DEPS must pin the frozen workspace updater')

    def _record_dill(self, route, output):
        evidence = producer.check_build_args(self.description, route, local.HOST,
                                             (output / 'args.gn').read_bytes(), selection=self.selection)
        artifact = self._path(route)
        artifact.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(output / 'zip_archives' / Path(route).name, artifact)
        if self.scope in local.APPLE_SCOPES:
            files = producer._checked_members(artifact, route, 'any')
            installer._apple_package_payloads(route, artifact, files, '', None)
        digest, size = catalog._sha256_file(artifact)
        self.artifacts.append(dict(path=route, host='any', platform='any', sha256=digest, size=size,
                                   configuration=producer.configuration(route), component_args={local.HOST: evidence},
                                   component_binaries={}, tooling_proof=None, analyzer_execution=None))

    def _host_archive(self, output: Path, filename: str) -> None:
        suffix = f'{local.HOST}/{filename}'
        source = output / 'zip_archives' / suffix
        route = ENGINE_PREFIX + suffix
        if self.scope in local.APPLE_SCOPES:
            # GN emits two different signing lists named without_entitlements.txt
            # in archives that share one runtime directory. Flutter discards them.
            _apple_host_archive(source, self._path(route))
            self.record(route, local.HOST, local.HOST, output / 'args.gn')
        else:
            self.copy(source, route, local.HOST, local.HOST, output / 'args.gn')

    def native(self, packages: bundles.PrefetchedPackages, flutter_lock: bytes, cli_lock_sha256: str):
        self.sdk()
        self.tool_archives(packages, flutter_lock, cli_lock_sha256)
        self.patch()
        options = ('--mac', '--mac-cpu=arm64')
        debug = self.configure_engine('host', 'debug', options, interpreter=True)
        ninja(self.engine, debug, ARCHIVES + 'artifacts', ARCHIVES + 'flutter_patched_sdk')
        self._host_archive(debug, 'artifacts.zip')
        self._record_dill(local.PLATFORM_DILLS[0], debug)

        release = self.configure_engine('font', 'release', options, interpreter=True)
        ninja(self.engine, release, 'flutter/tools/font_subset:font_subset', ARCHIVES + 'flutter_patched_sdk')
        self._host_archive(release, 'font-subset.zip')
        self._record_dill(local.PLATFORM_DILLS[1], release)
        if self.scope == local.APPLE_SCOPE:
            self.apple(release)
        elif self.scope == local.IOS_SCOPE:
            self.ios()

    def _apple_files(self, output: Path, platform: str, framework: str) -> dict[str, Path]:
        ninja(self.engine, output, f'flutter/shell/platform/darwin/{platform}:flutter_framework',
              'flutter/lib/snapshot:create_macos_gen_snapshot_arm64_arm64',
              'flutter/lib/snapshot:create_macos_analyze_snapshot_arm64_arm64')
        files = tree(output / framework, framework)
        for name, flag in (('gen_snapshot_arm64', '--version'), ('analyze_snapshot_arm64', '--sdk_version')):
            tool = output / 'artifacts_arm64' / name
            run([str(tool), flag], self.engine)
            files[name] = tool
        return files

    def apple(self, output):
        files = self._apple_files(output, 'macos', 'FlutterMacOS.xcframework')
        if any('_CodeSignature' in Path(name).parts for name in files):
            raise producer.ProducerError('expected the macOS XCFramework before bundle signing')
        with tempfile.TemporaryDirectory(prefix='shorebird-macos-release-') as directory:
            files[producer._APPLE_ENGINE] = macos_framework.stage_engine(
                output, 'arm64', files[producer._APPLE_ENGINE], Path(directory))
            self.archive(local.APPLE_ROUTE, local.HOST, local.HOST, files, output / 'args.gn')

    def ios(self):
        output = self.configure_engine('ios_release', 'release', ('--ios',), interpreter=True, ios=True)
        files = self._apple_files(output, 'ios', 'Flutter.xcframework')
        files['ios_linker'] = self.ios_linker_source / 'ios_linker'
        self.archive(local.IOS_ROUTE, 'any', 'ios-arm64', files, output / 'args.gn')

    def android(self):
        for arch, module in ANDROID_ARCHES.items():
            target = 'android-' + arch
            output = self.configure_engine('android_' + arch, 'release', ('--android', '--stripped', f'--android-cpu={arch}'),
                                           interpreter=False)
            ninja(self.engine, output, ANDROID + 'gen_snapshot', ANDROID + 'android_jar')
            relative = f'{target}-release/darwin-x64.zip'
            args_gn = output / 'args.gn'
            route = ENGINE_PREFIX + relative
            self.copy(output / 'zip_archives' / relative, route, 'any', target, args_gn)
            _checked_archive(self._path(route), route, 'any')
            include_embedding = arch == 'arm64'
            package(output, self.payload, self.selection['engine_revision'], module, include_embedding,
                    toolchain_id=self.selection['toolchain_id'])
            modules = (module, 'flutter_embedding_release') if include_embedding else (module,)
            for name in modules:
                for extension in MAVEN_EXTENSIONS:
                    self.record(maven_route(name, extension, custom=True), 'any',
                                'any' if name == 'flutter_embedding_release' else target, args_gn)

    def tool_archives(self, packages: bundles.PrefetchedPackages, flutter_lock: bytes, cli_lock_sha256: str):
        args = self.options
        route = sdk_route(local.HOST)
        sdk = next(item for item in self.artifacts if item['path'] == route)
        self.artifacts.extend(bundles.build_archives(
            self.selection, self.description, private=self.out.parent / 'bootstrap', payload=self.payload,
            sdk_host=local.HOST, sdk_source=self._path(route), sdk_sha256=sdk['sha256'],
            flutter_pubspec_lock=args.flutter_pubspec_lock,
            flutter_pubspec_lock_sha256=args.flutter_pubspec_lock_sha256,
            mirrors=bundles._mirrors(args.pub_mirror), local_workspace=self.root, packages=packages,
            ios_linker_source=self.ios_linker_source))
        measured = {item['path']: item for item in self.artifacts}
        indexes = {name: producer._checked_members(self._path(name), name, 'any')
                   for name in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES)}
        producer._check_tooling_closure(measured, indexes, flutter_lock, cli_lock_sha256, fixture=False)


def _verify_signer(build: LocalBuild, args, flutter: bundles.VerifiedRepository):
    revision = build.selection['fork']['flutter']['revision']
    trust = flutter.git('show', f'{revision}:bin/internal/shorebird_artifact_trust.json')
    pins = catalog.strict_loads(trust)
    if errors := catalog.check_trust_store(pins):
        raise producer.ProducerError('catalog signer trust: ' + '; '.join(errors))
    delegation = installer._read(args.release_trust, 32 * 1024)
    descriptor = build.description['toolchain_security']
    release = release_trust.verify_bundle(delegation, base64.b64decode(descriptor['release_root'], validate=True),
        descriptor['min_delegations_version'], at=release_trust.now_text(), production=True, strict_history=True)
    key_ids = {key['key_id'] for key in pins['keys']}
    role_ids = {key['key_id'] for role in release.delegations['roles'].values() for key in role}
    if producer._FIXTURE_KEY_IDS & (key_ids | role_ids | release.chain_root_key_ids):
        raise producer.ProducerError('a local P4 transfer requires non-fixture production keys')
    key = catalog.key_id(catalog.load_public_key(args.signing_key))
    if key not in {row['key_id'] for row in pins['keys'] if row['usage'] == 'production'}:
        raise producer.ProducerError('the actual signing key is not pinned for production in the frozen Flutter source')
    release.role_key('artifact-catalog', key, at=release_trust.now_text())
    return trust, delegation, release, key


def _frozen_sources(build: LocalBuild, work: Path):
    fork = build.selection['fork']
    git_area = work / 'frozen-sources'
    home = git_area / 'home'
    home.mkdir(parents=True)
    git_env = bundles._git_environment(home)
    workspace = bundles.VerifiedRepository(git_area / 'workspace.git', fork['workspace']['repository'], git_env)
    workspace_revision = fork['workspace']['revision']
    workspace.fetch(workspace_revision, local_transport=build.root)
    pinned = workspace.submodules(workspace_revision)
    yield workspace, workspace_revision, build.root
    for key, name in (('flutter', 'flutter'), ('shorebird_cli', 'shorebird'), ('dart_sdk', 'dart-sdk'),
                      ('updater', 'updater'), ('shorebird_server', 'shorebird-server')):
        if key not in fork:
            continue
        pin = fork[key]
        revision = pin['revision']
        if (pinned.get(name) != pin['repository'] or list(workspace.tree(workspace_revision, name, recursive=False))
                != [bundles.TreeEntry('160000', revision, name)]):
            raise producer.ProducerError(f'{name}: frozen checkout disagrees with the verified workspace gitlink')
        repository = bundles.VerifiedRepository(git_area / f'{name}.git', pin['repository'], git_env)
        checkout = build.root / name
        repository.fetch(revision, local_transport=checkout)
        yield repository, revision, checkout


def _preflight_official(build: LocalBuild, args, work: Path, fonts_route: str | None):
    directory = work / 'official'
    _, routes = local.artifact_routes(build.scope)
    companions = producer._measure_official_companions(directory, build.selection, args.official_base_url,
                                                       routes=routes)
    if build.scope in local.APPLE_SCOPES:
        payloads = []
        for index, route in enumerate(routes):
            copied = directory / f'{index}.zip'
            payloads.extend(installer._apple_package_payloads(
                route, copied, members.measure_zip(copied), 'flutter/bin/cache/pkg/', None))
        installer._apple_projection_members(payloads, {})
    fonts = None
    if fonts_route is not None:
        digest, size = producer._measure_official_archive(directory / 'fonts.zip', args.official_base_url, fonts_route)
        fonts = {'route': fonts_route, 'sha256': digest, 'size': size}
    return companions, fonts


def _stage_official(build: LocalBuild, work: Path, companions: list[dict], fonts: dict | None) -> None:
    def stage(name, route, pin):
        source = producer._read_object(work, f'official/{name}')
        if catalog._sha256_file(source) != (pin['sha256'], pin['size']):
            raise producer.ProducerError(f'{route}: official archive changed after preflight')
        if build.scope in local.APPLE_SCOPES:
            destination = build.transfer / route
            destination.parent.mkdir(parents=True, exist_ok=True)
            source.rename(destination)

    for index, pin in enumerate(companions):
        route = materialize_route(pin['path'], pin['revision'], build.selection['toolchain_id'])
        stage(f'{index}.zip', route, pin)
    if fonts is not None:
        stage('fonts.zip', fonts['route'], fonts)


def _measure_catalog(build: LocalBuild, args, flutter_lock: bytes, companions: list[dict]) -> tuple[dict, dict]:
    measured = {item['path']: item for item in build.artifacts}
    custom, _ = local.artifact_routes(build.scope)
    if measured.keys() != custom.keys() or len(measured) != len(build.artifacts):
        raise producer.ProducerError('local P4 build did not produce the exact route closure')
    artifacts = []
    indexes = {}
    for route, item in measured.items():
        artifact = producer._read_object(build.payload, producer.relative_path(item, build.selection))
        if catalog._sha256_file(artifact) != (item['sha256'], item['size']):
            raise producer.ProducerError(f'{route}: built artifact changed after measurement')
        index = None
        if route.endswith('.zip'):
            files = _checked_archive(artifact, route, item['host'])
            if route in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES, sdk_route(local.HOST)):
                indexes[route] = files
            data = members.render(files)
            index = {'sha256': local.sha256(data), 'size': len(data)}
            producer._write_object(build.payload / f'members/{index["sha256"]}.tsv', data)
        artifacts.append(producer._entry(item, build.selection['engine_revision'], index))
    producer._check_tooling_closure(measured, indexes, flutter_lock, None, fixture=False)
    installed = {}
    if build.scope == local.SCOPE:
        producer._check_maven(build.payload, build.selection)
    else:
        installed = installer._bootstrap_members(indexes[BOOTSTRAP_SOURCES], indexes[BOOTSTRAP_PACKAGES],
                                                  indexes[sdk_route(local.HOST)])
    artifacts.extend(companions)
    result = catalog.build_v4_catalog(build.selection, args.artifact_origin, args.official_base_url, artifacts)
    local.validate_catalog(result, {'scope': build.scope})
    return result, installed


def produce(args) -> Path:
    local.require_host(local.HOST)
    apple_build_inputs = _read_apple_build_inputs(args)
    args.workspace_root = catalog.ROOT.resolve()
    args.profile = 'hardened'
    args.diversification_profile = None
    output = args.output.parent.resolve(strict=True) / args.output.name
    if output.is_relative_to(args.workspace_root) or output.exists() or output.is_symlink():
        raise producer.ProducerError('choose a new private transfer directory outside the frozen workspace')
    if not all(safe_https_base(url) for url in (args.artifact_origin, args.official_base_url)):
        raise producer.ProducerError('both selected artifact origins must be canonical HTTPS bases')
    installer._protect_parent(output.parent, verify_windows_acl=False)
    flutter_lock = producer._pinned_flutter_pubspec_lock(args.flutter_pubspec_lock, args.flutter_pubspec_lock_sha256)
    versions = catalog.strict_loads(installer._read(args.flutter_version_metadata, 32 * 1024))
    with tempfile.TemporaryDirectory(prefix='p4-build-', dir=output.parent) as temporary:
        work = Path(temporary)
        installer._protect_private_stage(work)
        stage = work / 'output'
        stage.mkdir(mode=0o700)
        build = LocalBuild(args, work, stage / 'store', apple_build_inputs)
        build.check_source_inputs()
        if build.sdk_output.exists() or build.sdk_output.is_symlink():
            raise producer.ProducerError(f'local provenance needs a fresh SDK output at {build.sdk_output}')
        sources = list(_frozen_sources(build, work))
        flutter = next(repository for repository, _, checkout in sources if checkout == build.root / 'flutter')
        trust, delegation, release, key = _verify_signer(build, args, flutter)
        fonts_route = None
        if build.scope in local.APPLE_SCOPES:
            revision = build.selection['fork']['flutter']['revision']
            fonts_route = local.material_fonts_route(flutter.git('show', f'{revision}:{local.MATERIAL_FONTS_VERSION}'))
        selection = {field: build.selection[field] for field in (
            'toolchain_id', 'security_profile', 'diversification_profile_id', 'engine_revision',
            'upstream_engine_revision', 'dart_sdk_revision', 'min_delegations_version')}
        selection.update(catalog_sha256='0' * 64, flutter_revision=build.selection['fork']['flutter']['revision'],
                         cli_revision=build.selection['fork']['shorebird_cli']['revision'],
                         release_root=build.description['toolchain_security']['release_root'],
                         flutter_version_metadata=versions)
        installer.parse_selection(catalog.canonical_json(selection))

        for repository, revision, checkout in sources:
            repository.check_worktree(revision, checkout)
        aot_tools = None
        if build.scope == local.IOS_SCOPE:
            _preflight_ios_device_link(apple_build_inputs, work)
            workspace, revision, _ = next(item for item in sources if item[2] == build.root)
            aot_tools = _stage_ios_linker(build.root, workspace, revision, build.ios_linker_source)
        companions, material_fonts = _preflight_official(build, args, work, fonts_route)
        cli_lock = next(repository.git('show', f'{revision}:pubspec.lock')
                        for repository, revision, checkout in sources if checkout == build.root / 'shorebird')
        packages = bundles.prefetch_packages(work / 'packages', (cli_lock, flutter_lock), bundles._mirrors(args.pub_mirror))
        run(['cargo', 'fetch', '--locked', '--target', 'aarch64-apple-darwin'], build.root / 'updater')
        build.native(packages, flutter_lock, local.sha256(cli_lock))
        if build.scope == local.SCOPE:
            build.android()
        if producer._production_selection(args)[0] != build.selection:
            raise producer.ProducerError('frozen source pins changed during the local P4 build')
        build.check_source_inputs()
        for repository, revision, checkout in sources:
            repository.check_worktree(revision, checkout)
        _stage_official(build, work, companions, material_fonts)
        selected_catalog, installed = _measure_catalog(build, args, flutter_lock, companions)
        data = catalog.canonical_json(selected_catalog)
        selection['catalog_sha256'] = local.sha256(data)
        record = local.make_record(build.selection, build.artifacts, kind=build.scope, material_fonts=material_fonts)
        scope = local.create_scope(selection, trust, delegation, record, kind=build.scope)
        local.validate_record(record, selection, selected_catalog, scope)
        signature = catalog.canonical_json(catalog.sign_catalog(data, args.signing_key, backend='openssl'))
        verified, _ = catalog.verify_catalog(data, signature, catalog.strict_loads(trust), profile='hardened',
            engine_revision=selection['engine_revision'], release_trust=release, toolchain_id=selection['toolchain_id'],
            upstream_engine_revision=selection['upstream_engine_revision'], catalog_sha256=selection['catalog_sha256'])
        producer._write_object(build.payload / local.RECORD_FILE, record)
        store = installer.Store(stage / 'store', None, selection, offline=True, loopback=False)
        installer._local_transfer(store, work, verified, selection, scope)
        if build.scope in local.APPLE_SCOPES:
            verification = work / 'verify-apple-transfer'
            verification.mkdir()
            payloads = installer._apple_payloads(store, verification,
                {row['path']: row for row in verified['artifacts']}, selection, material_fonts)
            installer._apple_projection_members(payloads, installed)
        producer._write_object(build.payload / CATALOG_V4, data)
        producer._write_object(build.payload / (CATALOG_V4 + '.sig'), signature)
        for name, content in (
            ('installer-selection.json', catalog.canonical_json(selection)),
            ('local-scope.json', catalog.canonical_json(scope)),
            ('signer-trust.json', trust), ('release-trust.json', delegation),
            ('operator-receipt.json', catalog.canonical_json({
                'schema': 'open-shorebird.p4-local-producer-receipt', 'contract_version': scope['contract_version'],
                'scope_sha256': local.sha256(catalog.canonical_json(scope)), 'scope': scope,
                'catalog_signer_key_id': key, 'build': build.selection,
                'gn_outputs': list(map(str, (build.sdk_output, *build.engine_outputs))),
                'operator_provisioned_inputs': [
                    'dart-sdk/build/config/gclient_args.gni', 'synced gclient and CIPD dependencies',
                    'host build tools and SDKs',
                ],
                **({'aot_tools': aot_tools} if aot_tools is not None else {}),
                **({'apple_build_inputs': build.apple_build_inputs} if build.apple_build_inputs is not None else {}),
            })),
        ):
            producer._write_object(stage / name, content)
        with producer._destination_lock(output.with_name(f'.{output.name}.local-producer.lock')):
            if os.path.lexists(output):
                raise producer.ProducerError(f'local P4 output already exists: {output}')
            build.check_apple_build_inputs()
            stage.rename(output)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scope', choices=local.SCOPES, default=local.SCOPE)
    parser.add_argument('--release-root')
    parser.add_argument('--release-pins')
    parser.add_argument('--min-delegations-version', type=int, default=0)
    parser.add_argument('--upstream-engine-revision', required=True)
    parser.add_argument('--artifact-origin', required=True)
    parser.add_argument('--official-base-url', default='https://storage.googleapis.com')
    parser.add_argument('--flutter-pubspec-lock', required=True, type=Path)
    parser.add_argument('--flutter-pubspec-lock-sha256', required=True)
    parser.add_argument('--flutter-version-metadata', required=True, type=Path)
    parser.add_argument('--release-trust', required=True, type=Path)
    parser.add_argument('--signing-key', required=True, type=Path)
    parser.add_argument('--pub-mirror', action='append', nargs=2, default=[], metavar=('REPOSITORY', 'MIRROR'))
    parser.add_argument('--mac-sdk-path', type=Path, help='Absolute path to the macOS SDK for Darwin builds and host tools')
    parser.add_argument('--metal-toolchain-path', type=Path, help='Absolute path to an external Apple Metal.xctoolchain')
    parser.add_argument('--metal-toolchain-sha256', help='Independently pinned SHA-256 of the full Metal toolchain manifest')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        print(produce(args))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile,
            producer.ht.ToolchainError, FormatError, ParseError, plistlib.InvalidFileException, struct.error) as error:
        parser.exit(2, f'Local P4 producer: {error}\n')


if __name__ == '__main__':
    main()
