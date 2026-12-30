#!/usr/bin/env python3
"""Build and measure native catalog inputs inside the attesting producer job."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

import artifact_catalog as catalog
import artifact_members as members
from artifact_producer import (_production_selection, _write_object, check_build_args, measure_output,
                               producer_record, relative_path, ProducerError)
from artifact_routes import ENGINE_PREFIX, HOSTS, MAVEN_EXTENSIONS, maven_route, sdk_route
from hardened_toolchain import ToolchainError, gn_fragment
from package_android_maven import package
import package_macos_framework as macos_framework
from validate_hardening_contracts import canonical_json

ANDROID_ARCHES = {'arm': 'armeabi_v7a_release', 'arm64': 'arm64_v8a_release', 'x64': 'x86_64_release'}
ANDROID_HOSTS = {'linux-x64', 'windows-x64', 'darwin-x64'}
NATIVE_TARGET_OPTIONS = {'darwin': ('--mac', '--mac-cpu'), 'linux': ('--linux', '--linux-cpu'),
                         'windows': ('--windows', '--windows-cpu')}
ARCHIVES = 'flutter/build/archives:'
ANDROID = 'flutter/shell/platform/android:'


def run(command: list[str], where: Path) -> None:
    try:
        subprocess.run(command, cwd=where, check=True)
    except subprocess.CalledProcessError as error:
        raise ProducerError(f'{Path(command[0]).name} exited with status {error.returncode}') from None


def ninja(where: Path, output: Path, *targets: str) -> None:
    run(['ninja', '-C', str(output), *targets], where)


def native_host() -> str:
    os_name = {'win32': 'windows', 'darwin': 'darwin', 'linux': 'linux'}.get(sys.platform)
    arch = {'arm64': 'arm64', 'aarch64': 'arm64', 'x86_64': 'x64', 'amd64': 'x64'}.get(platform.machine().lower())
    if os_name is None or arch is None:
        raise ProducerError(f'unsupported producer host {sys.platform}/{platform.machine()}')
    return f'{os_name}-{arch}'


def sdk_gn_options(selection: dict, description: dict, arch: str) -> list[str]:
    # Dart's generator supplies dart_dynamic_modules=false and emits the hash
    # check flag from its option. Extra GN args must not redeclare those names.
    flags = {'dart_enable_aot_patching': True, 'dart_enable_shorebird_interpreter': True,
             'dart_sdk_verification_hash': selection['dart_sdk_revision'][:10]}
    if 'dart_bytecode_profile' in description['gn']:
        flags['dart_bytecode_profile'] = description['gn']['dart_bytecode_profile']
    return ['--mode', 'release', '--arch', arch, '--verify-sdk-hash', '--no-rbe', '--gn-args=' + gn_fragment(flags)]


def mask_profile_for_actions(description: dict) -> None:
    profile = description['gn'].get('dart_bytecode_profile')
    if profile and os.environ.get('GITHUB_ACTIONS') == 'true':
        print(f'::add-mask::{profile}', flush=True)


def write_zip(destination: Path, members: dict[str, Path]) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(destination, 'x', compression=zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
        for name, path in sorted(members.items()):
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = mode << 16
                archive.writestr(info, os.readlink(path).encode('utf-8'))
            elif stat.S_ISREG(mode):
                archive.write(path, name)
            else:
                raise ProducerError(f'{path}: expected a regular ZIP member or symlink')


def tree(root: Path, prefix: str) -> dict[str, Path]:
    if not root.is_dir():
        raise ProducerError(f'missing built SDK or framework directory {root}')
    return {f'{prefix}/{file.relative_to(root).as_posix()}': file
            for file in root.rglob('*') if file.is_symlink() or file.is_file()}


def unpack_components(archive_path: Path, root: Path) -> None:
    index = members.measure_zip(archive_path)
    with zipfile.ZipFile(archive_path) as archive:
        for name, member in index.items():
            if member.kind == 'L':
                continue
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(name) as source, target.open('xb') as output:
                shutil.copyfileobj(source, output)
            target.chmod(0o755 if member.executable else 0o644)
        for name, member in index.items():
            if member.kind == 'L':
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.symlink_to(member.link)


class Build:
    def __init__(self, args: argparse.Namespace):
        self.root = args.workspace_root.resolve()
        self.options = args
        self.out = args.output.resolve()
        if self.out.is_relative_to(self.root) or self.out.exists():
            raise ProducerError('choose a new producer output directory outside the frozen workspace')
        self.host = args.host
        if self.host != native_host():
            raise ProducerError(f'producer host {native_host()} cannot claim {self.host}')
        self.os, self.arch = self.host.split('-')
        self.exe = '.exe' if self.os == 'windows' else ''
        self.selection, self.description = _production_selection(args)
        mask_profile_for_actions(self.description)
        self.engine = self.root / 'flutter/engine/src'
        self.dart = self.root / 'dart-sdk'
        self.payload = self.out / 'payload'
        self.artifacts = []

    def _path(self, route: str) -> Path:
        return self.payload / relative_path({'path': route}, self.selection)

    def record(self, route: str, host: str, target: str, args: Path | None = None, **components) -> None:
        self.artifacts.append(measure_output(self.selection, self.description, self.payload, route,
                                             host, target, args, **components))

    def copy(self, source: Path, route: str, host: str, target: str, args: Path) -> None:
        output = self._path(route)
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, output)
        self.record(route, host, target, args)

    def archive(self, route: str, host: str, target: str, files: dict[str, Path], args: Path | None = None,
                **components) -> None:
        write_zip(self._path(route), files)
        self.record(route, host, target, args, **components)

    def configure_sdk(self, options: list[str]) -> None:
        if self.os == 'windows':
            # GN otherwise drops the runner's native Python and Visual Studio environment.
            bootstrap = ('import os, sys; args = sys.argv[1:]; sys.argv[0] = "tools/gn.py"; '
                         'sys.path.insert(0, "tools"); import gn; '
                         'raise SystemExit(gn.RunGnOnConfiguredConfigurations('
                         'gn.parse_args([sys.argv[0], *args]), dict(os.environ)))')
            run([sys.executable, '-c', bootstrap, *options], self.dart)
        else:
            run([sys.executable, 'tools/gn.py', *options], self.dart)

    def sdk(self) -> None:
        self.configure_sdk(sdk_gn_options(self.selection, self.description, self.arch))
        output = self.dart / ('xcodebuild' if self.os == 'darwin' else 'out') / ('Release' + self.arch.upper())
        ninja(self.dart, output, 'create_sdk')
        sdk = output / 'dart-sdk'
        run([str(sdk / 'bin' / f'dart{self.exe}'), '--version'], self.dart)
        files = tree(sdk, 'dart-sdk')
        for snapshot in ('dart2bytecode', 'frontend_server_aot'):
            name = f'dart-sdk/bin/snapshots/{snapshot}.dart.snapshot'
            if name not in files:
                raise ProducerError(f'{self.host}: create_sdk did not build {name}')
        self.archive(sdk_route(self.host), self.host, self.host, files, output / 'args.gn')

    def patch(self) -> None:
        updater = self.root / 'updater'
        target = self.out / 'cargo-target'
        run(['cargo', 'build', '--release', '--locked', '-p', 'patch', '--bin', 'patch',
             '--target-dir', str(target)], updater)
        name = f'patch{self.exe}'
        self.archive(f'tools/patch-{self.host}.zip', self.host, self.host, {name: target / 'release' / name})
        shutil.rmtree(target)

    def configure_engine(self, label: str, mode: str, options: tuple[str, ...], *, interpreter: bool,
                         ios: bool = False) -> Path:
        use_interpreter = ios or self.description['security_profile'] == 'hardened-diversified'
        flags = {'dart_dynamic_modules': False, 'dart_enable_aot_patching': True,
                 'dart_enable_shorebird_interpreter': interpreter or use_interpreter}
        if not ios:
            flags.update(shorebird_enable_aot_patching=True, shorebird_use_interpreter=use_interpreter)
        flags.update(flutter_prebuilt_dart_sdk=False, **self.description['gn'])
        if ios:
            flags.update(dart_mixed_mode=True, shorebird_mixed_mode=True, shorebird_mixed_dev_patch=False)
        run([sys.executable, 'flutter/tools/gn', '--target-dir=' + label, '--runtime-mode=' + mode,
             '--no-prebuilt-dart-sdk', *options, '--gn-args=' + gn_fragment(flags)], self.engine)
        return self.engine / 'out' / label

    def native(self) -> None:
        self.sdk()
        self.patch()
        target, cpu = NATIVE_TARGET_OPTIONS[self.os]
        options = (target, f'{cpu}={self.arch}')
        debug = self.configure_engine('p2_host_' + self.arch, 'debug', options, interpreter=True)
        debug_targets = [ARCHIVES + 'artifacts']
        if self.host == 'linux-x64':
            debug_targets.append(ARCHIVES + 'flutter_patched_sdk')
        ninja(self.engine, debug, *debug_targets)
        self.copy(debug / 'zip_archives' / self.host / 'artifacts.zip', ENGINE_PREFIX + f'{self.host}/artifacts.zip',
                  self.host, self.host, debug / 'args.gn')
        if self.host == 'linux-x64':
            name = 'flutter_patched_sdk.zip'
            self.copy(debug / 'zip_archives' / name, ENGINE_PREFIX + name, 'any', 'any', debug / 'args.gn')

        # Build the native font tool from the same release sources as the engine.
        release_tools = self.configure_engine('p2_release_tools_' + self.arch, 'release', options, interpreter=True)
        build_targets = ['flutter/tools/font_subset:font_subset']
        if self.host == 'linux-x64':
            build_targets.append(ARCHIVES + 'flutter_patched_sdk')
        ninja(self.engine, release_tools, *build_targets)
        name = f'{self.host}/font-subset.zip'
        self.copy(release_tools / 'zip_archives' / name, ENGINE_PREFIX + name, self.host, self.host,
                  release_tools / 'args.gn')
        if self.host == 'linux-x64':
            name = 'flutter_patched_sdk_product.zip'
            self.copy(release_tools / 'zip_archives' / name, ENGINE_PREFIX + name, 'any', 'any',
                      release_tools / 'args.gn')

        release = self.configure_engine('p2_release_' + self.arch, 'release', options,
                                        interpreter=self.os == 'darwin')
        if self.os == 'linux':
            ninja(self.engine, release, 'flutter/shell/platform/linux:flutter_gtk', ARCHIVES + 'artifacts')
            for suffix in ('artifacts.zip', f'{self.host}-flutter-gtk.zip'):
                route = f'{self.host}-release/{suffix}'
                self.copy(release / 'zip_archives' / route, ENGINE_PREFIX + route, self.host, self.host,
                          release / 'args.gn')
        elif self.os == 'windows':
            ninja(self.engine, release, ARCHIVES + 'windows_flutter')
            route = f'{self.host}-release/{self.host}-flutter.zip'
            self.copy(release / 'zip_archives' / route, ENGINE_PREFIX + route, self.host, self.host, release / 'args.gn')
        else:
            self.macos(release)

    def macos(self, release: Path) -> None:
        ninja(self.engine, release, 'flutter/shell/platform/darwin/macos:zip_macos_flutter_framework',
              'create_macos_gen_snapshots', 'create_macos_analyze_snapshots')
        route = f'{self.host}-release/FlutterMacOS.framework.zip'
        for host in ('darwin-arm64', 'darwin-x64'):
            analyzer = release / f'artifacts_{host[7:]}' / f'analyze_snapshot_{self.arch}'
            run(['codesign', '--force', '--sign', '-', str(analyzer)], self.engine)
            self.copy(analyzer, f'tools/analyze-snapshot-macos-{self.arch}-{host}', host, self.host,
                      release / 'args.gn')
        snapshot = release / 'universal' / f'gen_snapshot_{self.arch}'
        universal_analyzer = release / f'analyze_snapshot_{self.arch}'
        for executable, probe in ((snapshot, '--version'), (universal_analyzer, '--sdk_version')):
            run(['codesign', '--force', '--sign', '-', str(executable)], self.engine)
            run([str(executable), probe], self.engine)
        evidence = check_build_args(self.description, ENGINE_PREFIX + route, self.host,
                                    (release / 'args.gn').read_bytes(), selection=self.selection)
        with tempfile.TemporaryDirectory(prefix='shorebird-macos-evidence-') as directory:
            staged = macos_framework.package(release, self.arch, self._path(ENGINE_PREFIX + route), Path(directory))
            self.record(ENGINE_PREFIX + route, 'any', self.host, release / 'args.gn')
            evidence_path = Path(directory) / 'gn-evidence.json'
            evidence_path.write_bytes(canonical_json(evidence))
            component_files = tree(release / 'FlutterMacOS.framework', 'FlutterMacOS.framework')
            component_files[macos_framework.ENGINE] = staged
            component_files.update({'gn-evidence.json': evidence_path, snapshot.name: snapshot,
                                    universal_analyzer.name: universal_analyzer})
            write_zip(self.out / 'macos-composition.zip', component_files)

    def compose(self, arm64: Path, x64: Path) -> None:
        with tempfile.TemporaryDirectory(prefix='shorebird-macos-inputs-') as directory:
            roots = {'darwin-arm64': Path(directory) / 'arm64', 'darwin-x64': Path(directory) / 'x64'}
            for host, archive in (('darwin-arm64', arm64), ('darwin-x64', x64)):
                unpack_components(archive, roots[host])
            self._compose_inputs(roots)

    def _compose_inputs(self, roots: dict[str, Path]) -> None:
        evidence = {target: catalog.strict_loads((path / 'gn-evidence.json').read_bytes())
                    for target, path in roots.items()}
        framework = macos_framework.ENGINE
        with tempfile.TemporaryDirectory(prefix='shorebird-compose-') as directory:
            staging = Path(directory)
            sky = self.engine / 'flutter/sky/tools'
            run([sys.executable, str(sky / 'create_macos_framework.py'), '--dst', str(staging),
                 '--arm64-out-dir', str(roots['darwin-arm64']), '--x64-out-dir', str(roots['darwin-x64']), '--zip'],
                self.engine)
            route = ENGINE_PREFIX + 'darwin-x64-release/framework.zip'
            output = self._path(route)
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(staging / 'framework.zip', output)
            self.record(route, 'any', 'darwin-x64', component_evidence=evidence,
                        component_binaries={target: path / framework for target, path in roots.items()})

        snapshots = {target: path / f'gen_snapshot_{target[7:]}' for target, path in roots.items()}
        route = ENGINE_PREFIX + 'darwin-x64-release/gen_snapshot.zip'
        write_zip(self._path(route), {file.name: file for file in snapshots.values()})
        self.record(route, 'any', 'darwin-x64', component_evidence=evidence, component_binaries=snapshots)
        self.archive(ENGINE_PREFIX + 'darwin-x64-release/artifacts.zip', 'any', 'darwin-x64', {
            'gen_snapshot': snapshots['darwin-x64'], 'analyze_snapshot': roots['darwin-x64'] / 'analyze_snapshot_x64',
        }, component_evidence={'darwin-x64': evidence['darwin-x64']})

    def android(self) -> None:
        if self.host not in ANDROID_HOSTS:
            raise ProducerError(f'Android release snapshotters are unavailable for {self.host}')
        for arch, module in ANDROID_ARCHES.items():
            target = f'android-{arch}'
            release = self.configure_engine('p2_android_' + arch, 'release', ('--android', '--android-cpu=' + arch),
                                            interpreter=False)
            targets = [ANDROID + 'gen_snapshot']
            if self.host == 'linux-x64':
                targets.extend(ANDROID + name for name in ('flutter_jar_zip', 'android_jar', 'android_symbols',
                                                           'embedding_jars'))
            ninja(self.engine, release, *targets)
            snapshot_host = 'any' if self.os == 'darwin' else self.host
            prefix = f'{target}-release/'
            route = prefix + self.host + '.zip'
            self.copy(release / 'zip_archives' / route, ENGINE_PREFIX + route, snapshot_host, target,
                      release / 'args.gn')
            if self.host != 'linux-x64':
                continue
            for name in ('artifacts.zip', 'symbols.zip'):
                self.copy(release / 'zip_archives' / prefix / name, ENGINE_PREFIX + prefix + name, 'any', target,
                          release / 'args.gn')
            use_embedding = arch == 'arm64'
            package(release, self.payload, self.selection['engine_revision'], module, use_embedding,
                    toolchain_id=self.selection['toolchain_id'])
            modules = (module, 'flutter_embedding_release') if use_embedding else (module,)
            for name in modules:
                for suffix in MAVEN_EXTENSIONS:
                    self.record(maven_route(name, suffix, custom=True), 'any',
                                'any' if name == 'flutter_embedding_release' else target, release / 'args.gn')

    def ios(self) -> None:
        if self.host != 'darwin-arm64':
            raise ProducerError('the iOS release producer requires a Darwin arm64 host')
        output = self.configure_engine('p2_ios_release', 'release', ('--ios',), interpreter=True, ios=True)
        ninja(self.engine, output, 'flutter/shell/platform/darwin/ios:flutter_framework',
              'create_macos_gen_snapshots', 'create_macos_analyze_snapshots')
        files = tree(output / 'Flutter.xcframework', 'Flutter.xcframework')
        files['gen_snapshot_arm64'] = output / 'universal/gen_snapshot_arm64'
        files['analyze_snapshot_arm64'] = output / 'analyze_snapshot_arm64'
        self.archive(ENGINE_PREFIX + 'ios-release/artifacts.zip', 'any', 'ios-arm64', files, output / 'args.gn')

    def finish(self, family: str) -> None:
        selection, _ = _production_selection(self.options)
        if selection != self.selection:
            raise ProducerError('producer source pins changed during the build')
        _write_object(self.out / 'records' / f'{family}-{self.host}.json',
                      canonical_json(producer_record(self.selection, self.artifacts)))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace-root', type=Path, default=catalog.ROOT)
    parser.add_argument('--profile', choices=('hardened', 'hardened-diversified'), required=True)
    parser.add_argument('--upstream-engine-revision', required=True)
    parser.add_argument('--release-root')
    parser.add_argument('--release-pins')
    parser.add_argument('--min-delegations-version', type=int, default=0)
    parser.add_argument('--diversification-profile')
    parser.add_argument('--host', choices=HOSTS, required=True)
    parser.add_argument('--family', choices=('native', 'android', 'ios', 'compose'), required=True)
    parser.add_argument('--arm64-components', type=Path)
    parser.add_argument('--x64-components', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        build = Build(args)
        if args.family == 'compose':
            if args.host != 'darwin-arm64' or not args.arm64_components or not args.x64_components:
                raise ProducerError('macOS composition needs both pinned component outputs and a Darwin arm64 host')
            build.compose(args.arm64_components, args.x64_components)
        elif args.family == 'native':
            build.native()
        elif args.family == 'android':
            build.android()
        else:
            build.ios()
        build.finish(args.family)
    except (OSError, ValueError, ToolchainError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
