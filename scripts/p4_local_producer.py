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
import p4_local_scope as local
import release_trust
import toolchain_bootstrap_bundles as bundles


def _apple_host_archive(source: Path, output: Path) -> None:
    runtime = members.measure_zip(source).keys() - producer.MACOS_PACKAGING_MARKERS
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source) as raw, zipfile.ZipFile(output, 'x') as archive:
        for name in sorted(runtime):
            info = copy(raw.getinfo(name))
            with raw.open(name) as reader, archive.open(info, 'w', force_zip64=True) as writer:
                shutil.copyfileobj(reader, writer, length=1024 * 1024)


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
        ['/usr/bin/xcrun', '--sdk', 'macosx', '--show-sdk-platform-path'], text=True).strip()).resolve(strict=True)
    developer = platform.parent.parent
    toolchain = (developer / 'Toolchains/XcodeDefault.xctoolchain').resolve(strict=True)
    swiftc = Path(subprocess.check_output(['/usr/bin/xcrun', '--find', 'swiftc'],
                                         text=True).strip()).resolve(strict=True)
    version_output = subprocess.check_output(['/usr/bin/xcodebuild', '-version'], text=True).strip()
    version = re.fullmatch(r'Xcode (\S+)\nBuild version (\S+)', version_output)
    if (platform.name != 'MacOSX.platform' or not platform.is_dir() or not toolchain.is_dir()
            or not swiftc.is_file() or not swiftc.is_relative_to(toolchain)
            or swiftc != (toolchain / 'usr/bin/swiftc').resolve(strict=True) or version is None):
        raise producer.ProducerError('--mac-sdk-path requires an active Xcode with its default toolchain')
    return {'developer_dir': str(developer), 'version': version[1], 'build': version[2],
            'macos_platform_path': str(platform), 'host_toolchain_path': str(toolchain), 'swiftc_path': str(swiftc)}


class LocalBuild(Build):
    def __init__(self, args, work: Path, transfer: Path):
        super().__init__(argparse.Namespace(**{**vars(args), 'host': local.HOST, 'output': work / 'producer'}))
        self.payload = transfer / toolchain_base(self.selection['toolchain_id'])
        self.transfer = transfer
        self.scope = args.scope
        self._build_label = 'p4_' + work.name.removeprefix('p4-build-')
        self.engine_outputs = []
        self.sdk_output = self.dart / 'xcodebuild/ReleaseARM64'
        self.requested_mac_sdk = args.mac_sdk_path
        self.apple_build_inputs = self._read_apple_build_inputs() if self.requested_mac_sdk is not None else None

    def _read_apple_build_inputs(self) -> dict:
        return {'macos_sdk': _macos_sdk_identity(self.requested_mac_sdk), 'xcode': _xcode_identity()}

    def _check_macos_sdk_args(self, output: Path, *, dart: bool = False) -> None:
        args_path = output / 'args.gn'
        fields = producer.ht.parse_args_gn(args_path.read_text(encoding='utf-8'))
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
        if self._read_apple_build_inputs() != self.apple_build_inputs:
            raise producer.ProducerError('the macOS SDK or Xcode inputs changed during the local P4 build')
        self._check_macos_sdk_args(self.sdk_output, dart=True)
        for output in self.engine_outputs:
            self._check_macos_sdk_args(output)

    def configure_sdk(self, options: list[str]) -> None:
        if self.apple_build_inputs is None:
            super().configure_sdk(options)
            return
        fragment = producer.ht.gn_fragment({'mac_sdk_path': self.apple_build_inputs['macos_sdk']['path'],
                                            'mac_enable_relative_sdk_path': False})
        options = [f'{option} {fragment}' if option.startswith('--gn-args=') else option for option in options]
        super().configure_sdk(options)
        self._check_macos_sdk_args(self.sdk_output, dart=True)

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
        self.engine_outputs.append(path)
        if self.apple_build_inputs is not None:
            options = (*options, '--mac-sdk-path=' + self.apple_build_inputs['macos_sdk']['path'])
        output = super().configure_engine(target, mode, options, interpreter=interpreter, ios=ios)
        if self.apple_build_inputs is not None:
            self._check_macos_sdk_args(output)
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
        digest, size = catalog._sha256_file(artifact)
        self.artifacts.append(dict(path=route, host='any', platform='any', sha256=digest, size=size,
                                   configuration=producer.configuration(route), component_args={local.HOST: evidence},
                                   component_binaries={}, tooling_proof=None, analyzer_execution=None))

    def _host_archive(self, output: Path, filename: str) -> None:
        suffix = f'{local.HOST}/{filename}'
        source = output / 'zip_archives' / suffix
        route = ENGINE_PREFIX + suffix
        if self.scope == local.APPLE_SCOPE:
            # GN emits two different signing lists named without_entitlements.txt
            # in archives that share one runtime directory. Flutter discards them.
            _apple_host_archive(source, self._path(route))
            self.record(route, local.HOST, local.HOST, output / 'args.gn')
        else:
            self.copy(source, route, local.HOST, local.HOST, output / 'args.gn')

    def native(self):
        self.sdk()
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

    def apple(self, output):
        ninja(self.engine, output, 'flutter/shell/platform/darwin/macos:flutter_framework',
              'flutter/lib/snapshot:create_macos_gen_snapshot_arm64_arm64',
              'flutter/lib/snapshot:create_macos_analyze_snapshot_arm64_arm64')
        files = tree(output / 'FlutterMacOS.xcframework', 'FlutterMacOS.xcframework')
        for name, flag in (('gen_snapshot_arm64', '--version'), ('analyze_snapshot_arm64', '--sdk_version')):
            tool = output / 'artifacts_arm64' / name
            run([str(tool), flag], self.engine)
            files[name] = tool
        self.archive(local.APPLE_ROUTE, local.HOST, local.HOST, files, output / 'args.gn')

    def android(self):
        for arch, module in ANDROID_ARCHES.items():
            target = 'android-' + arch
            output = self.configure_engine('android_' + arch, 'release', ('--android', f'--android-cpu={arch}'),
                                           interpreter=False)
            ninja(self.engine, output, ANDROID + 'gen_snapshot', ANDROID + 'android_jar')
            relative = f'{target}-release/darwin-x64.zip'
            args_gn = output / 'args.gn'
            self.copy(output / 'zip_archives' / relative, ENGINE_PREFIX + relative, 'any', target, args_gn)
            include_embedding = arch == 'arm64'
            package(output, self.payload, self.selection['engine_revision'], module, include_embedding,
                    toolchain_id=self.selection['toolchain_id'])
            modules = (module, 'flutter_embedding_release') if include_embedding else (module,)
            for name in modules:
                for extension in MAVEN_EXTENSIONS:
                    self.record(maven_route(name, extension, custom=True), 'any',
                                'any' if name == 'flutter_embedding_release' else target, args_gn)

    def tool_archives(self, args, work):
        route = sdk_route(local.HOST)
        sdk = next(item for item in self.artifacts if item['path'] == route)
        self.artifacts.extend(bundles.build_archives(
            self.selection, self.description, private=work / 'bootstrap', payload=self.payload,
            sdk_host=local.HOST, sdk_source=self._path(route), sdk_sha256=sdk['sha256'],
            flutter_pubspec_lock=args.flutter_pubspec_lock,
            flutter_pubspec_lock_sha256=args.flutter_pubspec_lock_sha256,
            mirrors=bundles._mirrors(args.pub_mirror), local_workspace=self.root))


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


def _measure_catalog(build: LocalBuild, args, work: Path, flutter_lock: bytes) -> dict:
    measured = {item['path']: item for item in build.artifacts}
    custom, official = local.artifact_routes(build.scope)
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
            files = producer._checked_members(artifact, route, item['host'])
            if route in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES):
                indexes[route] = files
            data = members.render(files)
            index = {'sha256': local.sha256(data), 'size': len(data)}
            producer._write_object(build.payload / f'members/{index["sha256"]}.tsv', data)
            if route in local.SNAPSHOTTERS:
                with zipfile.ZipFile(artifact) as archive:
                    producer._verify_darwin_executable(archive.read('gen_snapshot'), route, 'any')
        artifacts.append(producer._entry(item, build.selection['engine_revision'], index))
    producer._check_tooling_closure(measured, indexes, flutter_lock, None, fixture=False)
    if build.scope == local.SCOPE:
        producer._check_maven(build.payload, build.selection)
    official_dir = work / 'official'
    companions = producer._measure_official_companions(official_dir, build.selection, args.official_base_url,
                                                       routes=official)
    if build.scope == local.APPLE_SCOPE:
        for index, pin in enumerate(companions):
            destination = build.transfer / materialize_route(pin['path'], pin['revision'], build.selection['toolchain_id'])
            destination.parent.mkdir(parents=True, exist_ok=True)
            (official_dir / f'{index}.zip').rename(destination)
    artifacts.extend(companions)
    result = catalog.build_v4_catalog(build.selection, args.artifact_origin, args.official_base_url, artifacts)
    local.validate_catalog(result, {'scope': build.scope})
    return result


def produce(args) -> Path:
    if args.mac_sdk_path is not None and args.scope != local.APPLE_SCOPE:
        raise producer.ProducerError('--mac-sdk-path requires the macOS ARM64 interpreter scope')
    local.require_host(local.HOST)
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
        build = LocalBuild(args, work, stage / 'store')
        build.check_source_inputs()
        if build.sdk_output.exists() or build.sdk_output.is_symlink():
            raise producer.ProducerError(f'local provenance needs a fresh SDK output at {build.sdk_output}')
        sources = list(_frozen_sources(build, work))
        flutter = next(repository for repository, _, checkout in sources if checkout == build.root / 'flutter')
        trust, delegation, release, key = _verify_signer(build, args, flutter)
        fonts_route = None
        if build.scope == local.APPLE_SCOPE:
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
        build.native()
        if build.scope == local.SCOPE:
            build.android()
        build.tool_archives(args, work)
        if producer._production_selection(args)[0] != build.selection:
            raise producer.ProducerError('frozen source pins changed during the local P4 build')
        build.check_source_inputs()
        for repository, revision, checkout in sources:
            repository.check_worktree(revision, checkout)
        selected_catalog = _measure_catalog(build, args, work, flutter_lock)
        material_fonts = None
        if fonts_route is not None:
            fonts = build.transfer / fonts_route
            fonts.parent.mkdir(parents=True)
            fonts_sha, fonts_size = producer._measure_official_archive(fonts, args.official_base_url, fonts_route)
            material_fonts = {'route': fonts_route, 'sha256': fonts_sha, 'size': fonts_size}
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
        if build.scope == local.APPLE_SCOPE:
            verification = work / 'verify-apple-transfer'
            verification.mkdir()
            payloads = installer._apple_payloads(store, verification,
                {row['path']: row for row in verified['artifacts']}, selection, material_fonts)
            installer._apple_projection_members(payloads, {})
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
    parser.add_argument('--mac-sdk-path', type=Path, help='Absolute path to an installed SDK for the macOS ARM64 scope')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        print(produce(args))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile,
            producer.ht.ToolchainError, FormatError, ParseError, plistlib.InvalidFileException, struct.error) as error:
        parser.exit(2, f'Local P4 producer: {error}\n')


if __name__ == '__main__':
    main()
