#!/usr/bin/env python3
"""Generate the deterministic same-engine P2 consumer fixtures in a private directory."""

from __future__ import annotations

import argparse
import base64
import hashlib
from pathlib import Path
import stat
import struct
import sys
import tempfile
import zipfile

import artifact_catalog as ac
from artifact_producer import OFFICIAL_COMPANIONS, build_selection, component_targets, configuration, measure_output, producer_record
from artifact_producer import publish_ready, stage_distribution
from artifact_routes import (ANALYZER_ROUTE, BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, CATALOG_V4, ENGINE_PREFIX,
                             HOSTS, MAVEN_EXTENSIONS, MAVEN_MODULES, materialize_route, maven_route,
                             sdk_route, toolchain_base)
import hardened_toolchain as ht
from package_android_maven import _POM_NS
import release_trust as rt
from validate_hardening_contracts import canonical_json, toolchain_id
from write_artifact_manifest import hardened_routes

ENGINE = '44a553c3b3c7797c7f0f20961d46a8b17e06444c'
UPSTREAM = 'cf636b1dfb818dd6a3ff16e390e93b1a036969c8'
DART = '172acb58bd9a4bbb1203730f11b9db6c05d92bf9'
CUSTOM_URL = 'https://custom.shorebird.test'
OFFICIAL_URL = 'https://official.shorebird.test'
PROFILES = ('hardened', 'hardened-diversified')
FIXTURE_LOCK = b'# P2 fixture for fake Dart dispatch\npackages: {}\nsdks: {}\n'
MANAGED_FIXTURE_LOCK = b'''# P2 fixture for fake Dart dispatch
packages:
  fixture_resource:
    dependency: direct main
    description:
      name: fixture_resource
      url: "https://pub.dev"
    source: hosted
    version: "1.0.0"
sdks: {}
'''


def _seed(role: str) -> bytes:
    return hashlib.sha256(f'Open Shorebird P2 deterministic fixture only: {role}'.encode()).digest()


def _fixture_trust(directory: Path) -> tuple[Path, bytes, bytes, bytes]:
    seeds = {role: _seed(role) for role in ('root', 'artifact-catalog', 'build-manifest')}
    public = {role: ac.ed25519_public_key(seed) for role, seed in seeds.items()}
    starts, expires = '2025-01-01T00:00:00Z', '2045-01-01T00:00:00Z'
    root = rt.root_payload([public['root']], version=1, threshold=1, expires_at=expires)
    delegation = rt.delegations_payload(version=2, root_version=1, issued_at=starts, expires_at=expires,
                                       roles={role: [rt.delegated_key(public[role], starts, expires)]
                                              for role in rt.ROLES}, revoked=[])
    bundle = rt.bundle([], rt.sign_delegations(delegation, root, [seeds['root']]))
    key = directory / 'catalog.FIXTURE-ONLY.pem'
    encoded = base64.b64encode(ac._PKCS8_ED25519_PREFIX + seeds['artifact-catalog'])
    key.write_bytes(b'-----BEGIN PRIVATE KEY-----\n' + encoded + b'\n-----END PRIVATE KEY-----\n')
    key.chmod(0o600)
    trust = {'schema': 'open-shorebird.artifact-catalog-trust', 'contract_version': 1,
             'keys': [ac.trust_entry(public['artifact-catalog'], 'production', 'P2 fixture only')]}
    return key, canonical_json(trust), canonical_json(bundle), canonical_json(root)


def _zip(path: Path, entries: dict[str, tuple[int, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_STORED) as archive:
        for name, (mode, data) in sorted(entries.items()):
            info = zipfile.ZipInfo(name)
            # Preserve literal backslashes on Windows so unsafe-path tests write the exact entry name.
            info.filename = name
            info.create_system = 3
            info.external_attr = mode << 16
            archive.writestr(info, data)


def _file(data: bytes) -> tuple[int, bytes]:
    return stat.S_IFREG | 0o644, data


def _script(marker: str, *, windows: bool = False) -> tuple[int, bytes]:
    if windows:
        return _file(f'Windows fixture bytes: {marker}\n'.encode())
    return (stat.S_IFREG | 0o755,
            f'#!/bin/sh\nprintf "%s\\n" "$@"\nprintf "%s\\n" "{marker}"\n'
            'exit "${SHOREBIRD_P2_FIXTURE_EXIT:-0}"\n'.encode())


def _universal_macho(profile: str) -> bytes:
    # A static FAT Mach-O structure for route validation. It has no runnable program.
    data = bytearray(struct.pack('>II', 0xCAFEBABE, 2))
    slices = []
    for index, (cpu, subtype) in enumerate(((0x0100000C, 0), (0x01000007, 3)), 1):
        build_version = struct.pack('<IIIIII', 0x32, 24, 1, 0x000B0000, 0x000B0000, 0)
        thin = struct.pack('<IIIIIIII', 0xFEEDFACF, cpu, subtype, 2, 1, len(build_version), 0, 0) + build_version
        align = 12
        offset = index << align
        data.extend(struct.pack('>IIIII', cpu, subtype, offset, len(thin), align))
        slices.append((offset, thin))
    for offset, slice_bytes in slices:
        data.extend(bytes(offset - len(data)))
        data.extend(slice_bytes)
    return bytes(data) + f'fixture {profile} arm64 analyzer vector\n'.encode()


def _pom(module: str, version: str, dependencies: tuple[str, ...] = ()) -> bytes:
    entries = ''.join(f'<dependency><groupId>io.flutter</groupId><artifactId>{name}</artifactId>'
                      f'<version>{version}</version><scope>compile</scope></dependency>' for name in dependencies)
    return (f'<project xmlns="{_POM_NS[1:-1]}"><modelVersion>4.0.0</modelVersion>'
            f'<groupId>io.flutter</groupId><artifactId>{module}</artifactId><version>{version}</version>'
            f'<packaging>jar</packaging><dependencies>{entries}</dependencies></project>\n').encode()


def _framework(marker: bytes, *, macos: bool) -> dict[str, tuple[int, bytes]]:
    name = 'FlutterMacOS' if macos else 'Flutter'
    archive = f'{name}.xcframework'
    arch = 'macos-arm64_x86_64' if macos else 'ios-arm64'
    framework = f'{archive}/{arch}/{name}.framework'
    if not macos:
        return {f'{archive}/Info.plist': _file(b'<plist/>\n'), f'{framework}/{name}': _file(marker)}
    link = stat.S_IFLNK | 0o777
    return {f'{archive}/Info.plist': _file(b'<plist/>\n'), f'{framework}/Versions/A/{name}': _file(marker),
            f'{framework}/Versions/Current': (link, b'A'),
            f'{framework}/{name}': (link, f'Versions/Current/{name}'.encode())}


def _archive_entries(route: str, host: str, profile: str) -> dict[str, tuple[int, bytes]]:
    name = route.rsplit('/', 1)[-1]
    windows = host.startswith('windows-')
    suffix = '.exe' if windows else ''
    label = f'fixture {profile} {host}'
    marker = (label + ' ' + route + '\n').encode()
    if name.startswith('dart-sdk-'):
        entries = {f'dart-sdk/bin/{tool}{suffix}': _script(f'{label} {tool}', windows=windows)
                   for tool in ('dart', 'dartaotruntime')}
        for snapshot in ('dart2bytecode.dart.snapshot', 'frontend_server_aot.dart.snapshot'):
            entries[f'dart-sdk/bin/snapshots/{snapshot}'] = _file(marker)
        entries['dart-sdk/version'] = _file(b'3.11.0\n')
        entries['LICENSE.dart_sdk_archive.md'] = _file(b'Open Shorebird SDK archive fixture\n')
        if not windows:
            entries['dart-sdk/bin/dart-link'] = (stat.S_IFLNK | 0o777, b'dart')
        return entries
    if name.startswith('patch-'):
        return {'patch' + suffix: _script(f'{label} patch', windows=windows)}
    if name == 'font-subset.zip':
        entries = {'font-subset' + suffix: _script(f'{label} font-subset', windows=windows),
                   'LICENSE.font_subset.md': _file(marker)}
        if host.startswith('darwin-'):
            entries['without_entitlements.txt'] = _file(b'font-subset\n')
        return entries
    if name.startswith('flutter_patched_sdk'):
        return {f'{name[:-4]}/platform_strong.dill': _file(marker)}
    if route.endswith('/ios-release/artifacts.zip'):
        return {**_framework(marker, macos=False),
                **{tool: _script(f'{label} {tool}') for tool in (
                    'gen_snapshot_arm64', 'gen_snapshot_x64', 'analyze_snapshot_arm64')}}
    if name in ('framework.zip', 'FlutterMacOS.framework.zip'):
        return _framework(marker, macos=True)
    if name == 'gen_snapshot.zip':
        return {f'gen_snapshot_{arch}': _script(f'{label} gen_snapshot_{arch}') for arch in ('arm64', 'x64')}
    if route == ENGINE_PREFIX + 'darwin-x64-release/artifacts.zip':
        return {tool: _script(f'{label} {tool}') for tool in ('gen_snapshot', 'analyze_snapshot')}
    if host in HOSTS and route == ENGINE_PREFIX + f'{host}/artifacts.zip':
        return {'gen_snapshot' + suffix: _script(f'{label} gen_snapshot', windows=windows),
                'dart2bytecode.dart.snapshot': _file(marker), 'frontend_server_aot.dart.snapshot': _file(marker)}
    if name == 'artifacts.zip' and 'android-' in route:
        return {'flutter.jar': _file(marker)}
    if name == 'symbols.zip' and 'android-' in route:
        return {'libflutter.so': _file(marker)}
    if name == 'artifacts.zip' and ('/linux-x64-release/' in route or '/linux-arm64-release/' in route):
        return {'gen_snapshot': _script(f'{label} gen_snapshot')}
    if name in ('linux-x64.zip', 'windows-x64.zip', 'darwin-x64.zip'):
        return {'gen_snapshot' + suffix: _script(f'{label} gen_snapshot', windows=windows)}
    if name.endswith('-flutter-gtk.zip'):
        return {'libflutter_linux_gtk.so': _file(marker)}
    if name.endswith('-flutter.zip'):
        return {'flutter_windows.dll': _file(marker)}
    return {'artifact-fixture.txt': _file(marker)}


def _host(route: str) -> str:
    if match := ANALYZER_ROUTE.fullmatch(route):
        return match[2] or 'any'
    for host in HOSTS:
        if route.endswith((f'/dart-sdk-{host}.zip', f'patch-{host}.zip', f'/{host}.zip')) or route in (
                ENGINE_PREFIX + f'{host}/artifacts.zip', ENGINE_PREFIX + f'{host}/font-subset.zip'):
            return host
    return 'any'


def _official(store: Path) -> list[dict]:
    routes = list(OFFICIAL_COMPANIONS)
    routes.extend(ENGINE_PREFIX + f'{package}.zip' for package in ('sky_engine', 'flutter_gpu'))
    routes.append(ENGINE_PREFIX + 'engine_stamp.json')
    routes.extend(maven_route(module, ext, custom=False) for module in (
        'flutter_embedding_debug', 'arm64_v8a_debug', 'flutter_embedding_profile', 'arm64_v8a_profile')
                  for ext in MAVEN_EXTENSIONS)
    entries = []
    for route in routes:
        path = store / materialize_route(route, UPSTREAM, '')
        if route.endswith('/engine_stamp.json'):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(canonical_json({'git_revision': UPSTREAM, 'git_revision_date': '2026-12-01T00:00:00Z',
                                             'build_time_ms': 1796083200000, 'content_hash': UPSTREAM}))
        elif route.endswith('.pom'):
            module = path.parent.parent.name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(_pom(module, '1.0.0-' + UPSTREAM))
        elif route.endswith('.jar'):
            _zip(path, {'META-INF/fixture.txt': _file(f'official {path.name}\n'.encode())})
        elif route.endswith('-flutter-gtk.zip'):
            _zip(path, {'libflutter_linux_gtk.so': _file(f'official {path.name}\n'.encode())})
        elif route.endswith('/framework.zip'):
            _zip(path, _framework(b'official Darwin debug framework', macos=True))
        elif route.endswith('/gen_snapshot.zip'):
            _zip(path, {f'gen_snapshot_{arch}': _script(f'official {arch} snapshotter') for arch in ('arm64', 'x64')})
        elif route.endswith('-flutter.zip'):
            _zip(path, {'flutter_windows.dll': _file(f'official {path.name}\n'.encode())})
        elif route.endswith('flutter-cpp-client-wrapper.zip'):
            _zip(path, {'cpp_client_wrapper/core_implementations.cc': _file(b'// fixture\n')})
        else:
            _zip(path, {f'{path.stem}/lib/{path.stem}.dart': _file(b'// official fixture\n')})
        digest, size = ac._sha256_file(path)
        entries.append(dict(path=route, origin='flutter-official', **{'class': 'official-unchanged'}, revision=UPSTREAM,
                            host='any', platform=ac.route_platform(route), sha256=digest, size=size,
                            required=True, members=None))
    return entries


def _fixture_build_args(route: str, target: str, description: dict, selection: dict) -> str:
    profile = description['security_profile']
    config = configuration(route)
    os_name, arch = target.split('-')
    interpreter = (config != 'release-engine' or os_name in ('ios', 'darwin')
                   or profile == 'hardened-diversified')
    flags = {**description['gn'], 'dart_dynamic_modules': False, 'dart_enable_aot_patching': True,
             'dart_enable_shorebird_interpreter': interpreter, 'flutter_prebuilt_dart_sdk': False,
             'engine_version': selection['fork']['flutter']['revision'], 'dart_version': DART,
             'dart_sdk_verification_hash': DART[:10],
             'is_debug': False, 'is_release': True, 'is_product': False, 'target_cpu': arch, 'dart_target_arch': arch,
             'target_os': {'darwin': 'mac', 'windows': 'win'}.get(os_name, os_name),
             'flutter_runtime_mode': 'release', 'dart_runtime_mode': 'release',
             'shorebird_use_interpreter': os_name == 'ios' or profile == 'hardened-diversified',
             'shorebird_enable_aot_patching': True}
    if config == 'host-kernel' or route.endswith('/flutter_patched_sdk.zip'):
        flags.update(flutter_runtime_mode='debug', dart_runtime_mode='develop')
    if os_name == 'ios':
        flags.update(dart_mixed_mode=True, shorebird_mixed_mode=True, shorebird_mixed_dev_patch=False,
                     shorebird_enable_aot_patching=False)
    return ''.join(f'{name} = {ht._gn_value(value)}\n' for name, value in flags.items())


def _source_fixture(profile: str, *, managed: bool) -> dict[str, tuple[int, bytes]]:
    files = {'pubspec.lock': _file(MANAGED_FIXTURE_LOCK if managed else FIXTURE_LOCK),
             'flutter/pubspec.lock': _file(b'# Flutter workspace lock fixture.\npackages: {}\n'),
             'bin/shorebird': _script(f'{profile} CLI fixture'),
             'flutter/bin/flutter': _script(f'{profile} Flutter fixture'),
             'flutter/bin/internal/engine.version': _file((ENGINE + '\n').encode()),
             'flutter/DEPS': _file(f'vars = {{\n  "dart_sdk_revision": "{DART}",\n}}\n'.encode())}
    if not managed:
        return files
    from install_toolchain import REQUIRED_SOURCE

    for name in sorted(REQUIRED_SOURCE):
        if name in files and name not in ('bin/shorebird', 'flutter/bin/flutter'):
            continue
        if name.endswith('.dart') or name.endswith('/gradle/build.gradle.kts'):
            files[name] = _file(b'// Fixture entry for verified dispatch tests.\n')
        else:
            source = ac.ROOT / (name if name.startswith('flutter/') else f'shorebird/{name}')
            mode = stat.S_IFREG | (0o755 if name in ('bin/shorebird', 'flutter/bin/flutter', 'flutter/bin/dart') else 0o644)
            files[name] = mode, source.read_bytes()
    for root in ('packages/shorebird_cli', 'flutter/packages/flutter_tools'):
        files[f'{root}/lib/fixture.dart'] = _file(b'const fixture = true;\n')
        files[f'{root}/pubspec.yaml'] = _file(f'name: {root.rsplit("/", 1)[1]}\n'.encode())
    return files


def _dependency_fixture(*, managed: bool) -> dict[str, tuple[int, bytes]]:
    def packages(root: str, name: str, external: str) -> tuple[int, bytes]:
        records = [{'name': name, 'rootUri': root, 'packageUri': 'lib/', 'languageVersion': '3.0'},
                   {'name': 'fixture_resource', 'rootUri': external, 'packageUri': 'lib/', 'languageVersion': '3.0'}]
        return _file(canonical_json({'configVersion': 2, 'packages': records if managed else []}))

    files = {'.dart_tool/package_config.json': packages('../packages/shorebird_cli/', 'shorebird_cli',
                                                       '../tool-packages/cli/fixture_resource/'),
             'flutter/packages/flutter_tools/.dart_tool/package_config.json': packages(
                 '../', 'flutter_tools', '../../../../tool-packages/flutter/fixture_resource/'),
             'flutter/packages/flutter_tools/pubspec.lock': _file(MANAGED_FIXTURE_LOCK if managed else FIXTURE_LOCK)}
    if managed:
        for tool in ('cli', 'flutter'):
            prefix = f'tool-packages/{tool}/fixture_resource'
            files[f'{prefix}/lib/fixture_resource.dart'] = _file(b'const fixture = true;\n')
            files[f'{prefix}/assets/fixture.txt'] = _file(b'signed fixture resource\n')
            files[f'{prefix}/pubspec.yaml'] = _file(b'name: fixture_resource\n')
    return files


def _make_distribution(directory: Path, temp: Path, profile: str, root: bytes,
                       key: Path, trust: bytes, bundle: bytes, official: list[dict], *,
                       universal_analyzer: bool, managed_install: bool) -> dict:
    profile_id = None if profile == 'hardened' else 'sha256:' + hashlib.sha256(b'P2 fixture lineage').hexdigest()
    fork = {name: {'repository': f'https://example.invalid/p2-fixture/{name}.git',
                   'revision': hashlib.sha1(f'P2 fixture {name}'.encode()).hexdigest()}
            for name in ('workspace', 'flutter', 'dart_sdk', 'updater', 'shorebird_cli')}
    fork['dart_sdk']['revision'] = DART
    identity = dict(contract_version=3 if profile_id else 1, security_profile=profile,
                    diversification_profile_id=profile_id, fork=fork, toolchain={'engine_revision': ENGINE})
    identifier = toolchain_id(identity)
    descriptor = dict(schema=ht.TOOLCHAIN_SCHEMA, contract_version=3 if profile_id else 2, security_profile=profile,
                      toolchain_id=identifier, development_exceptions=False,
                      release_root=base64.b64encode(root).decode(), min_delegations_version=2)
    if profile_id:
        descriptor['diversification_profile_id'] = profile_id
    gn = {f'shorebird_{name}': descriptor[name] for name in ('security_profile', 'toolchain_id', 'release_root')}
    gn['shorebird_release_min_delegations_version'] = 2
    if profile_id:
        gn['dart_bytecode_profile'] = base64.b64encode(b'P2 fixture recipe only').decode()
    description = dict(security_profile=profile, diversification_profile_id=profile_id, toolchain_id=identifier,
                       min_delegations_version=2, release_root_sha256='sha256:' + hashlib.sha256(root).hexdigest(),
                       gn=gn, toolchain_security=descriptor)
    selection = build_selection(identity, description, UPSTREAM, DART)
    payload = temp / 'payload'
    records = []
    analyzers = [f'tools/analyze-snapshot-macos-x64-{host}' for host in ('darwin-arm64', 'darwin-x64')]
    if universal_analyzer:
        analyzers.append('tools/analyze-snapshot-macos-arm64')
    else:
        analyzers.extend(f'tools/analyze-snapshot-macos-arm64-{host}' for host in ('darwin-arm64', 'darwin-x64'))
    routes = [*(route for route in hardened_routes() if route not in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES)),
              *analyzers, BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES]
    fixture_lock = MANAGED_FIXTURE_LOCK if managed_install else FIXTURE_LOCK
    lock_sha = hashlib.sha256(fixture_lock).hexdigest()
    for route in routes:
        platform = ac.route_platform(route)
        host = _host(route)
        if route.startswith('tools/'):
            platform = f'darwin-{ANALYZER_ROUTE.fullmatch(route)[1]}' if ANALYZER_ROUTE.fullmatch(route) else host
        output = payload / materialize_route(route, ENGINE, identifier)
        output.parent.mkdir(parents=True, exist_ok=True)
        proof = None
        if route == BOOTSTRAP_SOURCES:
            proof = {'cli_revision': fork['shorebird_cli']['revision'], 'flutter_revision': fork['flutter']['revision'],
                     'cli_lock_sha256': lock_sha}
            _zip(output, _source_fixture(profile, managed=managed_install))
        elif route == BOOTSTRAP_PACKAGES:
            resolved = next(item for item in records if item['path'] == sdk_route('linux-x64'))
            proof = {'cli_lock_sha256': lock_sha, 'flutter_lock_sha256': lock_sha,
                     'sdk_host': 'linux-x64', 'sdk_sha256': resolved['sha256']}
            _zip(output, _dependency_fixture(managed=managed_install))
        elif route.endswith('.zip'):
            _zip(output, _archive_entries(route, host, profile))
        elif route.endswith('.jar'):
            _zip(output, {'META-INF/fixture.txt': _file(f'{profile} {output.name}\n'.encode())})
        elif route.endswith('.pom'):
            module, version = output.parent.parent.name, output.parent.name
            dependencies = MAVEN_MODULES[1:] if module == MAVEN_MODULES[0] else ()
            output.write_bytes(_pom(module, version, dependencies))
        elif ANALYZER_ROUTE.fullmatch(route) and host == 'any':
            output.write_bytes(_universal_macho(profile))
        else:
            output.write_bytes(_script(f'fixture {profile} {host} {platform} analyzer')[1])
        args = {}
        for target in component_targets(route, platform):
            args[target] = temp / f'build-args-{target}.gn'
            args[target].write_text(_fixture_build_args(route, target, description, selection), encoding='utf-8')
        records.append(measure_output(selection, description, payload, route, host, platform, None,
                                      component_gn=args, tooling_proof=proof, fixture=True))
    record = temp / 'fixture-producer.json'
    record_bytes = canonical_json(producer_record(selection, records))
    record.write_bytes(record_bytes)

    def authenticate(source: Path, staged: Path, _: list[dict]) -> None:
        if source != record or staged.read_bytes() != record_bytes:
            raise ValueError('fixture producer record differs from the in-process build outputs')

    staged = temp / 'staged'
    catalog = stage_distribution(selection=selection, description=description, payload=payload,
                                 records=[record], authenticate=authenticate, signing_key=key, trust=trust,
                                 trust_bundle=bundle, custom_base_url=CUSTOM_URL, official_base_url=OFFICIAL_URL,
                                 destination=staged, official_entries=tuple(official), fixture=True,
                                 flutter_pubspec_lock=fixture_lock)
    base = toolchain_base(identifier)
    store = directory / 'store' / base
    store.parent.mkdir(parents=True, exist_ok=True)
    (staged / 'store' / base).rename(store)
    distribution = directory / 'distributions' / profile
    distribution.parent.mkdir(parents=True, exist_ok=True)
    (staged / 'distribution').rename(distribution)
    (distribution / 'bin/internal/engine.version').write_text(ENGINE + '\n')
    (distribution / 'DEPS').write_text(f'vars = {{\n  "dart_sdk_revision": "{DART}",\n}}\n')
    expected = {**{name: catalog[name] for name in ('engine_revision', 'upstream_engine_revision', 'toolchain_id',
                                                   'security_profile', 'diversification_profile_id')},
                'catalog_sha256': ac._sha256_file(store / CATALOG_V4)[0], 'dart_sdk_revision': DART,
                'cli_revision': fork['shorebird_cli']['revision'], 'flutter_revision': fork['flutter']['revision'],
                'custom_version': '1.0.0-sb.' + identifier[7:], 'store_path': f'store/{base}',
                'distribution_path': f'distributions/{profile}'}
    (distribution / 'expected.json').write_bytes(canonical_json(expected))
    if managed_install:
        keys = ('engine_revision', 'upstream_engine_revision', 'toolchain_id', 'security_profile',
                'diversification_profile_id', 'catalog_sha256', 'dart_sdk_revision', 'cli_revision', 'flutter_revision')
        installer = {name: expected[name] for name in keys}
        installer.update(release_root=descriptor['release_root'], min_delegations_version=2, flutter_version_metadata={
            'frameworkVersion': '3.44.0', 'flutterVersion': '3.44.0', 'frameworkRevision': expected['flutter_revision'],
            'engineRevision': ENGINE, 'frameworkCommitDate': '2026-12-01 00:00:00 +0000', 'channel': 'stable',
            'repositoryUrl': 'https://github.com/tony-cloud/flutter.git', 'dartSdkVersion': '3.11.0',
            'devToolsVersion': '2.0.0',
        })
        (distribution / 'installer-selection.json').write_bytes(canonical_json(installer))
    return expected


def generate(destination: Path, *, universal_analyzer: bool = False, managed_install: bool = False) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.shorebird-p2-fixtures-', dir=destination.parent) as tmp:
        temp = Path(tmp)
        out = temp / 'fixtures'
        key, trust, bundle, root = _fixture_trust(temp)
        official = _official(out / 'official')
        summaries = {}
        for profile in PROFILES:
            work = temp / profile
            work.mkdir()
            summaries[profile] = _make_distribution(out, work, profile, root, key, trust, bundle, official,
                                                    universal_analyzer=universal_analyzer,
                                                    managed_install=managed_install)
        (out / 'fixtures.json').write_bytes(canonical_json({'fixture_only': True, 'official_base_url': OFFICIAL_URL,
                                                           'custom_base_url': CUSTOM_URL, 'distributions': summaries}))
        publish_ready(out, destination)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--universal-analyzer', action='store_true',
                        help='replace the arm64 analyzer host pair with a signed static FAT Mach-O vector')
    parser.add_argument('--managed-install', action='store_true',
                        help='include current workspace launchers for managed install fixture checks')
    args = parser.parse_args()
    try:
        generate(args.output, universal_analyzer=args.universal_analyzer, managed_install=args.managed_install)
    except (OSError, ValueError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    print(args.output / 'fixtures.json')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
