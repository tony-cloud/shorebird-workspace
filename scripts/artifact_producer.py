#!/usr/bin/env python3
"""Record build outputs or stage a complete authenticated hardened distribution."""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable
from contextlib import contextmanager
import hashlib
from http.client import HTTPException
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import struct
import sys
import tempfile
import urllib.error
import urllib.request
from xml.etree.ElementTree import ParseError
import zipfile

import artifact_catalog as ac
import artifact_members as am
from artifact_routes import (ANALYZER_ROUTE, APPLE_INTERPRETER_ROUTE, BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, CATALOG_V4,
                             ENGINE_PREFIX, HOSTS, IOS_RELEASE_ROUTE, MAVEN_EXTENSIONS, MAVEN_MODULES, materialize_route,
                             maven_route, safe_https_base, sdk_route, toolchain_base, validate_route)
import dart_sdk_lock as sdk
import hardened_toolchain as ht
from inventory_release_binaries import MACHO_CPUS, FormatError, detect_format, macho_slices, parse_macho
from ios_interpreter_route import verify_ios_route
from package_android_maven import check_jar, check_pom
import release_trust as rt
from validate_hardening_contracts import canonical_json, toolchain_id
from write_artifact_manifest import hardened_routes

RECORD_SCHEMA = 'open-shorebird.artifact-producer-record'
POLICY_SCHEMA = 'open-shorebird.artifact-producer-policy'
GITHUB_REPO = 'tony-cloud/shorebird-workspace'
_SHA256 = re.compile(r'[0-9a-f]{64}')
_REVISION = re.compile(r'[0-9a-f]{40}')
_ARTIFACT_FIELDS = {'path', 'host', 'platform', 'sha256', 'size', 'configuration', 'component_args',
                    'component_binaries', 'tooling_proof', 'analyzer_execution'}
_GN_CONFIGURATIONS = {'release-engine', 'dart-sdk', 'host-kernel', 'platform-kernel', 'font-tools',
                      'snapshot-analyzer', 'aot-tools-kernel'}
_MAC_COMPOSED = {ENGINE_PREFIX + f'darwin-x64-release/{name}.zip' for name in ('framework', 'gen_snapshot')}
_APPLE_XCFRAMEWORK = 'FlutterMacOS.xcframework'
_APPLE_FRAMEWORK = f'{_APPLE_XCFRAMEWORK}/macos-arm64/FlutterMacOS.framework'
_APPLE_ENGINE = f'{_APPLE_FRAMEWORK}/Versions/A/FlutterMacOS'
_APPLE_TOOLS = ('gen_snapshot_arm64', 'analyze_snapshot_arm64')
_IOS_FRAMEWORK = 'Flutter.xcframework/ios-arm64/Flutter.framework'
_IOS_ENGINE = f'{_IOS_FRAMEWORK}/Flutter'
_IOS_TOOLS = (*_APPLE_TOOLS, 'ios_linker')
MACOS_PACKAGING_MARKERS = {'entitlements.txt', 'without_entitlements.txt', 'unsigned_binaries.txt'}
_PUBLIC_POLICY_FIELDS = ('shorebird_security_profile', 'shorebird_toolchain_id', 'shorebird_release_root',
                         'shorebird_release_min_delegations_version', 'shorebird_security_development_exceptions')
OFFICIAL_COMPANIONS = (
    ENGINE_PREFIX + 'flutter-web-sdk.zip',
    ENGINE_PREFIX + 'darwin-x64/framework.zip', ENGINE_PREFIX + 'darwin-x64/gen_snapshot.zip',
    *(ENGINE_PREFIX + f'linux-{arch}-debug/linux-{arch}-flutter-gtk.zip' for arch in ('arm64', 'x64')),
    *(ENGINE_PREFIX + f'windows-{arch}-debug/windows-{arch}-flutter.zip' for arch in ('arm64', 'x64')),
    *(ENGINE_PREFIX + f'windows-{arch}/flutter-cpp-client-wrapper.zip' for arch in ('arm64', 'x64')),
)
_FIXTURE_KEY_IDS = {
    'sha256:4c7ea7bd20b16f77cd4ecabb9131e3cf289235bc5b6b2bc36c71252fa321cf40',
    'sha256:9a9c38aad296eee621fc9b8b112f47617e176f208b5b704267dd1d74a7beb32a',
    'sha256:67738fba71d0893187d40d8c90224cc041a3bedb565ddc6d22ec963c4458fe2e',
}


class ProducerError(ValueError):
    pass


class RejectOfficialRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, location):
        raise ProducerError('official companion download returned a redirect')


def build_selection(identity: dict, description: dict, upstream: str, dart_revision: str) -> dict:
    engine_revision = identity['toolchain']['engine_revision']
    if not all(_REVISION.fullmatch(revision) for revision in (engine_revision, upstream, dart_revision)):
        raise ProducerError('engine, upstream engine and Dart revisions must be full lowercase Git hashes')
    if toolchain_id(identity) != description['toolchain_id']:
        raise ProducerError('the toolchain description is for another build identity')
    if any(identity[field] != description[field] for field in ('security_profile', 'diversification_profile_id')):
        raise ProducerError('the toolchain description disagrees with the build identity profile')
    return {
        **{key: description[key] for key in ('toolchain_id', 'security_profile', 'diversification_profile_id',
                                              'min_delegations_version', 'release_root_sha256')},
        'fork': identity['fork'],
        'engine_revision': engine_revision,
        'upstream_engine_revision': upstream,
        'dart_sdk_revision': dart_revision,
    }


def configuration(route: str) -> str:
    if route == BOOTSTRAP_SOURCES:
        return 'bootstrap-sources'
    if route == BOOTSTRAP_PACKAGES:
        return 'bootstrap-packages'
    if route.startswith('download.flutter.io/') or '-release/' in route:
        return 'release-engine'
    if route.startswith(ENGINE_PREFIX + 'dart-sdk-'):
        return 'dart-sdk'
    if route.startswith(ENGINE_PREFIX + 'flutter_patched_sdk'):
        return 'platform-kernel'
    if route.endswith('/font-subset.zip'):
        return 'font-tools'
    if route.startswith(ENGINE_PREFIX) and route.endswith('/artifacts.zip'):
        return 'host-kernel'
    if ANALYZER_ROUTE.fullmatch(route):
        return 'snapshot-analyzer'
    if route == 'tools/aot-tools.dill':
        return 'aot-tools-kernel'
    return 'profile-independent-helper'


def component_targets(route: str, platform: str) -> set[str]:
    if configuration(route) not in _GN_CONFIGURATIONS:
        return set()
    if route in _MAC_COMPOSED:
        return {'darwin-arm64', 'darwin-x64'}
    if route.startswith('download.flutter.io/') and platform == 'any':
        return {'android-arm64'}
    if platform == 'any':
        return {'linux-x64'}
    return {platform}


def _expected_build_args(description: dict, route: str, platform: str, selection: dict) -> dict[str, str]:
    config = configuration(route)
    os_name, arch = platform.split('-')
    os_name = {'darwin': 'mac', 'windows': 'win'}.get(os_name, os_name)
    expected = {'target_os': f'"{os_name}"', 'dart_target_arch': f'"{arch}"',
                'target_cpu': f'"{arch}"', 'dart_dynamic_modules': 'false',
                'dart_enable_aot_patching': 'true'}
    if config != 'dart-sdk':
        expected.update(engine_version=f'"{selection["fork"]["flutter"]["revision"]}"',
                        dart_version=f'"{selection["dart_sdk_revision"]}"', flutter_prebuilt_dart_sdk='false',
                        dart_sdk_verification_hash=f'"{selection["dart_sdk_revision"][:10]}"', verify_sdk_hash='true')
    wants_interpreter = (config != 'release-engine' or platform == 'ios-arm64' or os_name == 'mac'
                         or description['security_profile'] == 'hardened-diversified')
    expected['dart_enable_shorebird_interpreter'] = 'true' if wants_interpreter else 'false'
    if config == 'release-engine':
        expected.update(shorebird_security_development_exceptions='false')
        expected.update({key: ht._gn_value(description['gn'][key]) for key in _PUBLIC_POLICY_FIELDS
                         if key in description['gn']})
        expected.update(flutter_runtime_mode='"release"', dart_runtime_mode='"release"')
        if route == IOS_RELEASE_ROUTE:
            expected.update(use_ios_simulator='false', ios_use_simulator='false', use_simulator='false',
                            dart_mixed_mode='true', shorebird_mixed_mode='true', shorebird_mixed_dev_patch='false')
        elif description['security_profile'] == 'hardened-diversified':
            expected['shorebird_use_interpreter'] = 'true'
        else:
            expected.update(shorebird_use_interpreter='false', shorebird_enable_aot_patching='true')
        if route in (APPLE_INTERPRETER_ROUTE, IOS_RELEASE_ROUTE):
            expected.update(is_debug='false')
    elif config == 'dart-sdk':
        expected.update(is_debug='false', is_release='true', is_product='false', verify_sdk_hash='true',
                        dart_sdk_verification_hash=f'"{selection["dart_sdk_revision"][:10]}"')
    elif config == 'host-kernel' or route.endswith('/flutter_patched_sdk.zip'):
        expected.update(flutter_runtime_mode='"debug"', dart_runtime_mode='"develop"')
    else:
        expected.update(flutter_runtime_mode='"release"', dart_runtime_mode='"release"')
    return expected


def check_build_args(description: dict, route: str, platform: str, args: bytes, *, selection: dict) -> dict:
    """Validate the actual private GN file before any evidence can be attested."""
    parsed = ht.parse_args_gn(args.decode('utf-8'))
    expected = _expected_build_args(description, route, platform, selection)
    defaults = {'use_ios_simulator': 'false', 'use_simulator': 'false', 'ios_use_simulator': 'false',
                'verify_sdk_hash': 'true', 'shorebird_security_development_exceptions': 'false'}
    errors = []
    for name, value in expected.items():
        if parsed.get(name, defaults.get(name)) != value:
            errors.append(name)
    if parsed.get('dart_bytecode_profile', '""') != ht._gn_value(description['gn'].get('dart_bytecode_profile', '')):
        errors.append('dart_bytecode_profile')
    if errors:
        raise ProducerError(f'{route}: invalid producer args.gn fields: ' + ', '.join(errors))
    return {'raw_sha256': hashlib.sha256(args).hexdigest(), 'fields': expected,
            'diversification_profile_id': selection['diversification_profile_id']}


def _validate_gn_evidence(evidence: object, description: dict, route: str, platform: str,
                          selection: dict) -> None:
    expected = _expected_build_args(description, route, platform, selection)
    accepted = [expected]
    if route == IOS_RELEASE_ROUTE:
        # Earlier authenticated v3 records included both of these fields.
        accepted.append(dict(expected, shorebird_use_interpreter='true', shorebird_enable_aot_patching='false'))
    if (not isinstance(evidence, dict) or set(evidence) != {'raw_sha256', 'fields', 'diversification_profile_id'}
            or not _digest_string(evidence['raw_sha256'])
            or evidence['diversification_profile_id'] != selection['diversification_profile_id']
            or evidence['fields'] not in accepted):
        raise ProducerError(f'{route}: authenticated GN evidence disagrees with the selected {platform} build')


def _read_object(root: Path, relative: str) -> Path:
    path = root
    for part in relative.split('/'):
        path /= part
        if path.is_symlink():
            raise ProducerError(f'input path traverses symlink {path}')
    if not path.is_file():
        raise ProducerError(f'missing producer object {path}')
    return path


def relative_path(entry: dict, selection: dict) -> str:
    return materialize_route(entry['path'], selection['engine_revision'], selection['toolchain_id'])


def _entry(record: dict, revision: str, members: dict | None) -> dict:
    return {**{key: record[key] for key in ('path', 'host', 'platform', 'sha256', 'size')},
            'class': 'custom-toolchain', 'origin': 'project-artifacts', 'revision': revision,
            'required': True, 'members': members}


def _validate_metadata(item: dict, selection: dict) -> None:
    path = item['path']
    indexed = {'sha256': '0' * 64, 'size': 1} if path.endswith('.zip') else None
    error = validate_route(_entry(item, selection['engine_revision'], indexed))
    if error:
        raise ProducerError(f'{path}: {error}')
    if item['host'] not in (*HOSTS, 'any') or item['platform'] != ac.route_platform(path) and not path.startswith('tools/'):
        raise ProducerError(f'{path}: unexpected host or target platform')
    expected_host = next((host for host in HOSTS if path in (
        sdk_route(host), ENGINE_PREFIX + f'{host}/artifacts.zip', ENGINE_PREFIX + f'{host}/font-subset.zip')), None)
    if expected_host is not None and item['host'] != expected_host:
        raise ProducerError(f'{path}: expected runnable host {expected_host}')
    match = re.search(r'/android-(?:arm|arm64|x64)-release/(linux-x64|windows-x64|darwin-x64)\.zip$', path)
    if match and item['host'] not in ((match[1],) if match[1] != 'darwin-x64' else ('darwin-x64', 'any')):
        raise ProducerError(f'{path}: snapshotter host does not match its archive route')


def _validate_tooling_proof(route: str, proof: dict | None, selection: dict) -> None:
    if route == BOOTSTRAP_SOURCES:
        if (not isinstance(proof, dict) or set(proof) != {'cli_revision', 'flutter_revision', 'cli_lock_sha256'}
                or proof['cli_revision'] != selection['fork']['shorebird_cli']['revision']
                or proof['flutter_revision'] != selection['fork']['flutter']['revision']
                or not _digest_string(proof['cli_lock_sha256'])):
            raise ProducerError(f'{route}: tooling proof must bind the frozen CLI and Flutter sources and CLI lock')
    elif route == BOOTSTRAP_PACKAGES:
        if (not isinstance(proof, dict) or set(proof) != {'cli_lock_sha256', 'flutter_lock_sha256',
                                                          'sdk_host', 'sdk_sha256'}
                or proof['sdk_host'] not in HOSTS or not all(_digest_string(proof[field]) for field in (
                    'cli_lock_sha256', 'flutter_lock_sha256', 'sdk_sha256'))):
            raise ProducerError(f'{route}: tooling proof must bind both package locks and the resolution SDK')
    elif proof is not None:
        raise ProducerError(f'{route}: unexpected tooling archive proof')


def _digest_string(value: object) -> bool:
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _probe_universal_analyzer(path: Path) -> dict:
    if sys.platform != 'darwin':
        raise ProducerError('a universal macOS analyzer needs execution probes under both Darwin architectures')
    digest, _ = ac._sha256_file(path)
    result = {}
    for host, architecture in (('darwin-arm64', 'arm64'), ('darwin-x64', 'x86_64')):
        observed = subprocess.run(['/usr/bin/arch', '-' + architecture, str(path.resolve()), '--sdk_version'],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=30)
        if not observed.stdout.strip():
            raise ProducerError(f'{path}: {host} analyzer probe did not report its SDK version')
        result[host] = {'binary_sha256': digest, 'stdout_sha256': hashlib.sha256(observed.stdout).hexdigest()}
    return result


def _validate_analyzer_execution(item: dict, *, fixture: bool) -> None:
    proof = item['analyzer_execution']
    if ANALYZER_ROUTE.fullmatch(item['path']) and item['host'] == 'any' and not fixture:
        if not isinstance(proof, dict) or set(proof) != {'darwin-arm64', 'darwin-x64'}:
            raise ProducerError(f'{item["path"]}: missing execution evidence for both Darwin analyzer slices')
        for execution in proof.values():
            if (not isinstance(execution, dict) or set(execution) != {'binary_sha256', 'stdout_sha256'}
                    or execution['binary_sha256'] != item['sha256'] or not _digest_string(execution['stdout_sha256'])):
                raise ProducerError(f'{item["path"]}: Darwin execution evidence is for different bytes')
    elif proof is not None:
        raise ProducerError(f'{item["path"]}: unexpected Darwin execution evidence')


def measure_output(selection: dict, description: dict, payload: Path,
                   path: str, host: str, platform: str, gn_path: Path | None, *,
                   component_gn: dict[str, Path] | None = None, tooling_proof: dict | None = None,
                   component_binaries: dict[str, Path] | None = None, component_evidence: dict | None = None,
                   fixture: bool = False) -> dict:
    entry = dict(path=path, host=host, platform=platform, sha256='', size=0,
                 configuration=configuration(path), component_args={}, component_binaries={}, tooling_proof=tooling_proof,
                 analyzer_execution=None)
    _validate_metadata(entry, selection)
    _validate_tooling_proof(path, tooling_proof, selection)
    targets = component_targets(path, platform)
    components = dict(component_gn or {})
    attested = component_evidence or {}
    verify_ios = path == IOS_RELEASE_ROUTE and not fixture
    if verify_ios and attested:
        raise ProducerError(f'{path}: iOS requires the actual args.gn and Ninja graph for measurement')
    if gn_path is not None:
        if components or len(targets) != 1:
            raise ProducerError(f'{path}: supply an actual args.gn for each component {sorted(targets)}')
        components[next(iter(targets))] = gn_path
    if components.keys() & attested.keys() or components.keys() | attested.keys() != targets:
        raise ProducerError(f'{path}: supply an actual args.gn for each component {sorted(targets)}')
    for target, args_path in sorted(components.items()):
        if verify_ios and (args_path.name != 'args.gn' or args_path.is_symlink() or not args_path.is_file()):
            raise ProducerError(f'{path}: expected the actual args.gn in the iOS build directory')
        evidence = check_build_args(description, path, target, args_path.read_bytes(), selection=selection)
        if verify_ios:
            try:
                verify_ios_route(args_path.parent)
            except (OSError, ValueError) as error:
                raise ProducerError(f'{path}: invalid iOS interpreter route: {error}') from error
        entry['component_args'][target] = evidence
    for target, evidence in attested.items():
        _validate_gn_evidence(evidence, description, path, target, selection)
        entry['component_args'][target] = evidence
    for target, binary in (component_binaries or {}).items():
        entry['component_binaries'][target] = ac._sha256_file(binary)[0]
    _validate_component_binaries(entry, fixture=fixture)
    output = _read_object(payload, relative_path(entry, selection))
    if verify_ios:
        # Both iOS producers archive the device framework directly from the GN output.
        engine = _read_object(components[platform].parent, _IOS_ENGINE)
        try:
            member = am.measure_zip(output).get(_IOS_ENGINE)
        except am.MemberError as error:
            raise ProducerError(f'{path}: invalid iOS archive: {error}') from error
        if not member or member.kind != 'F' or not member.size or not member.executable:
            raise ProducerError(f'{path}: expected an executable regular file for {_IOS_ENGINE}')
        if ac._sha256_file(engine) != (member.sha256, member.size):
            raise ProducerError(f'{path}: archived {_IOS_ENGINE} differs from the verified iOS build output')
    entry['sha256'], entry['size'] = ac._sha256_file(output)
    if ANALYZER_ROUTE.fullmatch(path) and host == 'any' and not fixture:
        _verify_analyzer(output, host, require_program=True)
        entry['analyzer_execution'] = _probe_universal_analyzer(output)
    _validate_analyzer_execution(entry, fixture=fixture)
    return entry


def producer_record(selection: dict, outputs: list[dict]) -> dict:
    return {'schema': RECORD_SCHEMA, 'contract_version': 3, 'build': selection, 'artifacts': outputs}


def _validate_component_binaries(item: dict, *, fixture: bool) -> None:
    route = item['path']
    composed = route in _MAC_COMPOSED or ANALYZER_ROUTE.fullmatch(route) and item['host'] == 'any'
    expected = {'darwin-arm64', 'darwin-x64'} if composed and not fixture else set()
    actual = item['component_binaries']
    if (not isinstance(actual, dict) or actual.keys() != expected
            or not all(_digest_string(digest) for digest in actual.values())):
        raise ProducerError(f'{route}: expected matching original binary digests for Darwin components {sorted(expected)}')


def _check_record(path: Path, selection: dict, *, fixture: bool = False) -> list[dict]:
    data = path.read_bytes()
    record = ac.strict_loads(data)
    if not isinstance(record, dict) or set(record) != {'schema', 'contract_version', 'build', 'artifacts'}:
        raise ProducerError(f'{path}: invalid producer record fields')
    if record['schema'] != RECORD_SCHEMA or type(record['contract_version']) is not int \
            or record['contract_version'] != 3 or canonical_json(record) != data:
        raise ProducerError(f'{path}: expected a canonical producer record v3')
    if canonical_json(record['build']) != canonical_json(selection):
        raise ProducerError(f'{path}: producer sources, toolchain profile or policy do not match the selected build')
    if not isinstance(record['artifacts'], list) or not record['artifacts']:
        raise ProducerError(f'{path}: producer record has no artifact entries')
    for item in record['artifacts']:
        if (not isinstance(item, dict) or set(item) != _ARTIFACT_FIELDS or any(
                not isinstance(item[key], str) for key in ('path', 'host', 'platform', 'sha256', 'configuration'))
                or not _SHA256.fullmatch(item['sha256']) or type(item['size']) is not int or item['size'] <= 0):
            raise ProducerError(f'{path}: invalid producer artifact entry')
        _validate_metadata(item, selection)
        expected = configuration(item['path'])
        components = item['component_args']
        if (item['configuration'] != expected or not isinstance(components, dict)
                or components.keys() != component_targets(item['path'], item['platform'])
                or not all(isinstance(evidence, dict) for evidence in components.values())):
            raise ProducerError(f'{path}: wrong build configuration or missing component args.gn for {item["path"]}')
        _validate_tooling_proof(item['path'], item['tooling_proof'], selection)
        _validate_component_binaries(item, fixture=fixture)
        _validate_analyzer_execution(item, fixture=fixture)
    return record['artifacts']


def _check_closure(entries: dict[str, dict]) -> None:
    missing = set(hardened_routes()) - entries.keys()
    for target in ('arm64', 'x64'):
        base = f'tools/analyze-snapshot-macos-{target}'
        variants = {base + '-darwin-arm64', base + '-darwin-x64'}
        if base in entries:
            if variants & entries.keys():
                raise ProducerError(f'ambiguous macOS analyzer routes for {target}')
        else:
            missing.update(variants - entries.keys())
    if missing:
        raise ProducerError('missing custom routes:\n  ' + '\n  '.join(sorted(missing)))


def _checked_members(archive: Path, route: str, host: str) -> dict[str, am.Member]:
    is_sdk = route.startswith(ENGINE_PREFIX + 'dart-sdk-')
    members = am.measure_zip(archive, sdk_host=host if is_sdk else None)
    suffix = '.exe' if host.startswith('windows-') else ''
    executable = set()
    files = set()
    if is_sdk:
        executable.update(f'dart-sdk/bin/{name}{suffix}' for name in ('dart', 'dartaotruntime'))
        files.update(f'dart-sdk/bin/snapshots/{name}.dart.snapshot'
                     for name in ('dart2bytecode', 'frontend_server_aot'))
        if any(not name.startswith('dart-sdk/') and name != 'LICENSE.dart_sdk_archive.md' for name in members):
            raise ProducerError(f'{route}: SDK member outside dart-sdk/')
    if route.startswith('tools/patch-'):
        executable.add('patch' + suffix)
    if route.endswith('/font-subset.zip'):
        executable.add('font-subset' + suffix)
        # Older bundles ship the kernel reader. The signed index omits directories,
        # so check the ZIP namespace too before treating the snapshot as absent.
        snapshot = 'const_finder.dart.snapshot'
        with zipfile.ZipFile(archive) as font_zip:
            if any(name.partition('/')[0].casefold() == snapshot for name in font_zip.namelist()):
                files.add(snapshot)
    if any(route == ENGINE_PREFIX + f'{name}/artifacts.zip' for name in HOSTS):
        files.add('frontend_server_aot.dart.snapshot')
        executable.add('gen_snapshot' + suffix)
    if route in (ENGINE_PREFIX + 'flutter_patched_sdk.zip', ENGINE_PREFIX + 'flutter_patched_sdk_product.zip'):
        files.add(f'{Path(route).stem}/platform_strong.dill')
    if route == IOS_RELEASE_ROUTE:
        executable.update(('gen_snapshot_arm64', 'analyze_snapshot_arm64'))
        files.update(('Flutter.xcframework/Info.plist', _IOS_ENGINE))
    if route == APPLE_INTERPRETER_ROUTE:
        executable.update(_APPLE_TOOLS)
        files.update((f'{_APPLE_XCFRAMEWORK}/Info.plist', _APPLE_ENGINE))
    if route == ENGINE_PREFIX + 'darwin-x64-release/gen_snapshot.zip':
        executable.update(('gen_snapshot_arm64', 'gen_snapshot_x64'))
    if route == ENGINE_PREFIX + 'darwin-x64-release/artifacts.zip':
        executable.update(('gen_snapshot', 'analyze_snapshot'))
    if re.search(r'/linux-(?:arm64|x64)-release/artifacts\.zip$', route):
        executable.add('gen_snapshot')
    if re.search(r'/android-(?:arm|arm64|x64)-release/(?:linux|darwin|windows)-x64\.zip$', route):
        executable.add('gen_snapshot' + suffix)
    if re.search(r'/android-(?:arm|arm64|x64)-release/(?:artifacts|symbols)\.zip$', route):
        files.add('flutter.jar' if route.endswith('/artifacts.zip') else 'libflutter.so')
    if route.endswith('-flutter-gtk.zip'):
        files.add('libflutter_linux_gtk.so')
    if re.search(r'/windows-(?:arm64|x64)-release/windows-(?:arm64|x64)-flutter\.zip$', route):
        files.add('flutter_windows.dll')
    if route == ENGINE_PREFIX + 'darwin-x64-release/framework.zip':
        files.add('FlutterMacOS.xcframework/Info.plist')
        if not any(name.startswith('FlutterMacOS.xcframework/macos-')
                   and '/FlutterMacOS.framework/' in name and name.endswith('/FlutterMacOS') for name in members):
            raise ProducerError(f'{route}: missing vendored FlutterMacOS framework binary')
    if route.endswith('/FlutterMacOS.framework.zip') and not any(
            member.kind == 'F' and member.size > 0 and name.endswith('Versions/A/FlutterMacOS')
            for name, member in members.items()):
        raise ProducerError(f'{route}: missing architecture-specific FlutterMacOS framework binary')
    for name in executable | files:
        member = members.get(name)
        if member is None or member.kind != 'F' or member.size <= 0:
            raise ProducerError(f'{route}: missing regular member {name}')
        if name in executable and not suffix and not member.executable:
            raise ProducerError(f'{route}: {name} is not executable')
    if route == APPLE_INTERPRETER_ROUTE:
        _validate_apple_members(archive, members)
    return members


def _validate_apple_members(path: Path, members: dict[str, am.Member]) -> None:
    plist = f'{_APPLE_XCFRAMEWORK}/Info.plist'
    if any(name.rsplit('/', 1)[-1] in MACOS_PACKAGING_MARKERS for name in members):
        raise ProducerError(f'{path}: the macOS interpreter projection excludes legacy packaging metadata')
    if any(name not in (*_APPLE_TOOLS, plist) and not name.startswith(_APPLE_FRAMEWORK + '/')
           for name in members):
        raise ProducerError(f'{path}: unexpected member outside the ARM64 macOS framework and tools')
    framework = {name.removeprefix(_APPLE_FRAMEWORK + '/'): member for name, member in members.items()
                 if name.startswith(_APPLE_FRAMEWORK + '/')}
    am._verify_links(am._namespace({name: member.kind for name, member in framework.items()}), framework,
                     confined=False)
    links = {'Versions/Current': 'A', 'FlutterMacOS': 'Versions/Current/FlutterMacOS',
             **{name: f'Versions/Current/{name}' for name in ('Headers', 'Modules', 'Resources')}}
    if any((member := members.get(f'{_APPLE_FRAMEWORK}/{name}')) is None or member.link != target
           for name, target in links.items()):
        raise ProducerError(f'{path}: the macOS framework version links are incomplete or invalid')
    _validate_apple_binaries(path, members, plist, 'macos', _APPLE_FRAMEWORK, _APPLE_ENGINE, _APPLE_TOOLS)


def _validate_ios_members(path: Path, members: dict[str, am.Member]) -> None:
    # The local AOT toolchain only serves ARM64 devices and native ARM64 build hosts.
    plist = 'Flutter.xcframework/Info.plist'
    for name in (*_IOS_TOOLS, _IOS_ENGINE):
        member = members.get(name)
        if not member or member.kind != 'F' or not member.size or not member.executable:
            raise ProducerError(f'{path}: expected an executable regular file for {name}')
    if any(member.kind != 'F' or (name not in (*_IOS_TOOLS, plist) and not name.startswith(_IOS_FRAMEWORK + '/'))
           for name, member in members.items()):
        raise ProducerError(f'{path}: unexpected member outside the ARM64 iOS framework and tools')
    _validate_apple_binaries(path, members, plist, 'ios', _IOS_FRAMEWORK, _IOS_ENGINE, _IOS_TOOLS)


def _validate_apple_binaries(path: Path, members: dict[str, am.Member], plist: str, platform: str,
                             framework: str, engine: str, tools: tuple[str, ...]) -> None:
    if members[plist].size > 32 * 1024:
        raise ProducerError(f'{path}: oversized XCFramework Info.plist')
    with zipfile.ZipFile(path) as archive:
        metadata = plistlib.loads(archive.read(plist))
        libraries = metadata.get('AvailableLibraries') if isinstance(metadata, dict) else None
        if not isinstance(libraries, list) or len(libraries) != 1 or not isinstance(libraries[0], dict):
            raise ProducerError(f'{path}: expected one library in the {platform} XCFramework')
        library = libraries[0]
        expected = {'LibraryIdentifier': f'{platform}-arm64', 'LibraryPath': Path(framework).name,
                    'SupportedArchitectures': ['arm64'], 'SupportedPlatform': platform}
        if any(library.get(key) != value for key, value in expected.items()) or 'SupportedPlatformVariant' in library:
            raise ProducerError(f'{path}: expected the ARM64 {platform} XCFramework library')
        for name, filetype in ((engine, 6), *((tool, 2) for tool in tools)):
            target = platform if filetype == 6 else 'macos'
            data = archive.read(name)
            try:
                binary = parse_macho(data)
            except (FormatError, struct.error) as error:
                raise ProducerError(f'{path}: invalid {target} Mach-O member {name}: {error}') from None
            if (binary['os'], binary['arch'], binary['macho_filetype']) != (target, 'arm64', filetype):
                raise ProducerError(f'{path}: {name} is not a thin ARM64 {target} Mach-O of the expected type')
            if filetype == 2:
                _verify_program_entry(data, name)


def _check_maven(payload: Path, selection: dict) -> None:
    version = '1.0.0-sb.' + selection['toolchain_id'][7:]
    graph = {}
    for name in MAVEN_MODULES:
        files = {ext: payload / relative_path({'path': maven_route(name, ext, custom=True)}, selection)
                 for ext in MAVEN_EXTENSIONS}
        graph[name] = check_pom(files['pom'], name, version)
        check_jar(files['jar'])

    def visit(name: str, stack: set[str]) -> None:
        if name in stack:
            raise ProducerError(f'cycle in the Maven io.flutter graph through {name}')
        for dependency in graph[name]:
            visit(dependency, stack | {name})

    for name in graph:
        visit(name, set())


def _write_object(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() != data:
            raise ProducerError(f'immutable staged object conflicts at {path}')
        return
    path.write_bytes(data)


def _verify_program_entry(data: bytes, label: str) -> None:
    commands, size = struct.unpack_from('<II', data, 16)
    cursor = 32
    end = cursor + size
    entry = None
    executable = []
    if end > len(data):
        raise ProducerError(f'{label}: truncated Mach-O load commands')
    for _ in range(commands):
        if cursor + 8 > end:
            raise ProducerError(f'{label}: truncated Mach-O load command')
        command, length = struct.unpack_from('<II', data, cursor)
        if length < 8 or cursor + length > end:
            raise ProducerError(f'{label}: invalid Mach-O load command')
        if command == 0x19 and length >= 72:  # LC_SEGMENT_64
            offset, length_in_file, _, protection = struct.unpack_from('<QQII', data, cursor + 40)
            if protection & 4 and offset + length_in_file <= len(data):
                executable.append((offset, offset + length_in_file))
        if command == 0x80000028 and length == 24:  # LC_MAIN
            if entry is not None:
                raise ProducerError(f'{label}: repeated Mach-O entry point')
            entry = struct.unpack_from('<Q', data, cursor + 8)[0]
        cursor += length
    if (cursor != end or entry is None or entry < end
            or not any(start <= entry < stop for start, stop in executable)):
        raise ProducerError(f'{label}: no executable Mach-O program entry')


def _verify_darwin_executable(data: bytes, label: str, host: str, *, require_program: bool = True) -> None:
    kind = detect_format(data)
    if kind == 'macho-fat':
        slices = macho_slices(data)
        is_64_bit_table = data[:4] == b'\xca\xfe\xba\xbf'
        row_size = 32 if is_64_bit_table else 20
        end_of_table = 8 + row_size * len(slices)
        parsed = []
        end = end_of_table
        for offset, size in sorted(slices):
            if size < 32 or offset < end:
                raise ProducerError(f'{label}: overlapping or truncated macOS analyzer slices')
            end = offset + size
        for index, (offset, size) in enumerate(slices):
            row = 8 + index * row_size
            cpu = struct.unpack_from('>I', data, row)[0]
            alignment = struct.unpack_from('>I', data, row + row_size - (8 if is_64_bit_table else 4))[0]
            item = parse_macho(data[offset:offset + size])
            if alignment > 31 or offset % (1 << alignment) or item['arch'] != MACHO_CPUS[cpu]:
                raise ProducerError(f'{label}: inconsistent macOS analyzer FAT header')
            if require_program:
                _verify_program_entry(data[offset:offset + size], label)
            parsed.append(item)
    elif kind == 'macho':
        parsed = [parse_macho(data)]
        if require_program:
            _verify_program_entry(data, label)
    else:
        raise ProducerError(f'{label}: expected a runnable macOS Mach-O executable')
    valid = {item['arch'] for item in parsed if item['os'] == 'macos' and item['macho_filetype'] == 2}
    wanted = {'arm64', 'x64'} if host == 'any' else {host[7:]}
    if not wanted <= valid or host == 'any' and (kind != 'macho-fat' or len(parsed) != 2):
        raise ProducerError(f'{label}: missing runnable macOS analyzer slices {sorted(wanted - valid)}')


def _verify_analyzer(path: Path, host: str, *, require_program: bool = True) -> None:
    _verify_darwin_executable(path.read_bytes(), str(path), host, require_program=require_program)


def _check_component_output(output: Path, item: dict) -> None:
    promised = item['component_binaries']
    if not promised:
        return
    if item['path'].endswith('/gen_snapshot.zip'):
        with zipfile.ZipFile(output) as archive:
            actual = {target: hashlib.sha256(archive.read('gen_snapshot_' + target[7:])).hexdigest()
                      for target in promised}
    else:
        if item['path'].endswith('/framework.zip'):
            with zipfile.ZipFile(output) as archive:
                paths = [member for member in archive.namelist() if member.endswith('/Versions/A/FlutterMacOS')]
                if len(paths) != 1:
                    raise ProducerError(f'{output}: expected one composed framework library')
                data = archive.read(paths[0])
        else:
            data = output.read_bytes()
        if detect_format(data) != 'macho-fat':
            raise ProducerError(f'{output}: expected two Mach-O output slices')
        actual = {}
        for offset, size in macho_slices(data):
            component = data[offset:offset + size]
            parsed = parse_macho(component)
            if parsed['os'] != 'macos':
                raise ProducerError(f'{output}: unexpected non-macOS component')
            actual['darwin-' + parsed['arch']] = hashlib.sha256(component).hexdigest()
    if actual != promised:
        raise ProducerError(f'{output}: staged binary components differ from the authenticated producer inputs')


def _check_tooling_closure(entries: dict[str, dict], indexes: dict[str, dict],
                           flutter_lock: bytes, cli_lock_sha256: str | None, *, fixture: bool) -> None:
    source, packages = (entries[route]['tooling_proof'] for route in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES))
    source_files, package_files = (indexes[route] for route in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES))
    for files, expected in (
        (source_files, {'pubspec.lock': source['cli_lock_sha256'], 'flutter/pubspec.lock': None}),
        (package_files, {'flutter/packages/flutter_tools/pubspec.lock': packages['flutter_lock_sha256'],
                         '.dart_tool/package_config.json': None,
                         'flutter/packages/flutter_tools/.dart_tool/package_config.json': None}),
    ):
        for path, digest in expected.items():
            member = files.get(path)
            if member is None or member.kind != 'F' or member.size == 0 or digest and digest != member.sha256:
                raise ProducerError(f'tooling archive is missing the required file or lock digest for {path}')
    if (source['cli_lock_sha256'] != packages['cli_lock_sha256']
            or cli_lock_sha256 and source['cli_lock_sha256'] != cli_lock_sha256
            or packages['flutter_lock_sha256'] != hashlib.sha256(flutter_lock).hexdigest()
            or packages['sdk_sha256'] != entries[sdk_route(packages['sdk_host'])]['sha256']):
        raise ProducerError('tooling sources, dependencies and selected SDK disagree on their build inputs')
    if source_files.keys() & package_files.keys():
        raise ProducerError('tooling source and dependency archives overlap')
    combined = {name: entry.kind for files in (source_files, package_files) for name, entry in files.items()}
    overlays = ('toolchain_security.json', sdk.LOCK_PATH.name, ac.TRUST_FILE.name, 'shorebird_release_trust.json',
                CATALOG_V4, CATALOG_V4 + '.sig', 'shorebird_install.tsv', 'shorebird_flutter.pubspec.lock',
                'flutter.version', 'shorebird.version')
    protected = {prefix + 'bin/internal/' + name: 'F' for prefix in ('', 'flutter/') for name in overlays}
    reserved_directories = ('.shorebird-install', 'bin/cache', 'flutter/bin/cache')
    if any(name in protected or any(name.lower() == root or name.lower().startswith(root + '/')
                                   for root in reserved_directories) for name in combined):
        raise ProducerError('tooling archives collide with installer-owned paths')
    am._namespace({**combined, **protected, '.shorebird-install': 'D', 'bin/cache': 'D', 'flutter/bin/cache': 'D'})
    if not fixture:
        from install_toolchain import _paths

        _paths(source_files, package_files)


def _measure_official_companions(directory: Path, selection: dict, base: str, *,
                                 routes: tuple[str, ...] = OFFICIAL_COMPANIONS) -> list[dict]:
    """Fetch official members of shared install directories at the selected upstream revision."""
    directory.mkdir()
    upstream = selection['upstream_engine_revision']
    result = []
    for index, route in enumerate(routes):
        relative = materialize_route(route, upstream, selection['toolchain_id'])
        digest, size = _measure_official_archive(directory / f'{index}.zip', base, relative)
        result.append({'path': route, 'host': 'any', 'platform': ac.route_platform(route),
                       'sha256': digest, 'size': size, 'members': None, 'required': True,
                       'origin': 'flutter-official', 'class': 'official-unchanged', 'revision': upstream})
    return result


def _measure_official_archive(output: Path, base: str, route: str) -> tuple[str, int]:
    base = base.rstrip('/')
    if not safe_https_base(base):
        raise ProducerError('official companion origin must be an operator-selected HTTPS base')
    request = urllib.request.Request(f'{base}/{route}', headers={'Accept-Encoding': 'identity'})
    opener = urllib.request.build_opener(RejectOfficialRedirect())
    maximum = 1024 * 1024 * 1024
    size = 0
    digest = hashlib.sha256()
    try:
        response = opener.open(request, timeout=60)
    except urllib.error.HTTPError as error:
        error.close()
        raise ProducerError(f'official archive GET {base}/{route} failed with HTTP {error.code}') from None
    except (OSError, HTTPException) as error:
        raise ProducerError(f'official archive GET {base}/{route} failed ({type(error).__name__})') from None
    with response, output.open('xb') as stream:
        length = response.headers.get('Content-Length')
        if length is not None and (not length.isdecimal() or not 0 < int(length) <= maximum):
            raise ProducerError(f'{route}: official archive size is outside the supported bound')
        for block in iter(lambda: response.read(1024 * 1024), b''):
            size += len(block)
            if size > maximum:
                raise ProducerError(f'{route}: official archive exceeds its size bound')
            stream.write(block)
            digest.update(block)
    if size == 0 or length is not None and size != int(length):
        raise ProducerError(f'{route}: official archive is empty or incomplete')
    am.measure_zip(output)
    return digest.hexdigest(), size


def _tree(directory: Path) -> dict[str, tuple[str, int] | None]:
    result = {}
    if directory.is_symlink() or not directory.is_dir():
        raise ProducerError(f'immutable destination is not a real directory: {directory}')
    for root, dirs, files in os.walk(directory, followlinks=False):
        for name in dirs + files:
            path = Path(root) / name
            mode = path.lstat().st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise ProducerError(f'immutable tree contains a special object: {path}')
            result[str(path.relative_to(directory))] = ac._sha256_file(path) if stat.S_ISREG(mode) else None
    return result


@contextmanager
def _destination_lock(lock: Path):
    with lock.open('a+b') as handle:
        if os.name == 'nt':
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def publish_ready(stage: Path, destination: Path) -> None:
    lock = destination.with_name(f'.{destination.name}.publish.lock')
    with _destination_lock(lock):
        if os.path.lexists(destination):
            if _tree(stage) != _tree(destination):
                raise ProducerError(f'immutable destination already contains different bytes: {destination}')
            return
        stage.rename(destination)


def stage_distribution(*, selection: dict, description: dict, payload: Path | None,
                       records: list[Path], authenticate: Callable[[Path, Path, list[dict]], None],
                       signing_key: Path, trust: bytes, trust_bundle: bytes, custom_base_url: str,
                       official_base_url: str, destination: Path, official_entries: tuple[dict, ...] = (),
                       fixture: bool = False, flat_sdk_base_url: str | None = None,
                       flutter_pubspec_lock: bytes | None = None, cli_lock_sha256: str | None = None,
                       bundle_catalog: bool = False) -> dict:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f'.{destination.name}.staging-', dir=destination.parent) as tmp:
        private = Path(tmp)
        stage = private / 'output'
        entries = {}
        inputs = {}
        for index, source in enumerate(records):
            local = private / f'producer-record-{index}.json'
            shutil.copyfile(source, local)
            measured = _check_record(local, selection, fixture=fixture)
            authenticate(source, local, measured)
            for entry in measured:
                if entry['path'] in entries:
                    raise ProducerError(f'duplicate producer route {entry["path"]}')
                entries[entry['path']] = entry
                root = source.parent.parent
                inputs[entry['path']] = payload or root / 'payload'
        _check_closure(entries)
        if flutter_pubspec_lock is None:
            if not fixture:
                raise ProducerError('production staging requires an independently pinned Flutter tool dependency lock')
            flutter_pubspec_lock = b'# P2 fixture for fake Dart dispatch\npackages: {}\nsdks: {}\n'

        remote_base = toolchain_base(selection['toolchain_id'])
        staged_payload = stage / 'store' / remote_base
        artifacts = list(official_entries)
        tooling_indexes = {}
        for item in entries.values():
            route = item['path']
            for target, evidence in item['component_args'].items():
                _validate_gn_evidence(evidence, description, route, target, selection)
            relative = relative_path(item, selection)
            output = staged_payload / relative
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(_read_object(inputs[route], relative), output)
            if ac._sha256_file(output) != (item['sha256'], item['size']):
                raise ProducerError(f'{route}: staged bytes differ from the authenticated producer record')
            index_pin = None
            if route.endswith('.zip'):
                members = _checked_members(output, route, item['host'])
                if route in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES):
                    tooling_indexes[route] = members
                data = am.render(members)
                index_pin = {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
                _write_object(staged_payload / 'members' / f'{index_pin["sha256"]}.tsv', data)
                if item['host'] == 'any' and re.search(r'/android-[^/]+-release/darwin-x64\.zip$', route):
                    with zipfile.ZipFile(output) as archive:
                        _verify_darwin_executable(archive.read('gen_snapshot'), route, 'any')
            if ANALYZER_ROUTE.fullmatch(route) and (not fixture or item['host'] == 'any'):
                _verify_analyzer(output, item['host'], require_program=not fixture)
            _check_component_output(output, item)
            artifacts.append(_entry(item, selection['engine_revision'], index_pin))
        _check_tooling_closure(entries, tooling_indexes, flutter_pubspec_lock, cli_lock_sha256, fixture=fixture)
        _check_maven(staged_payload, selection)
        if not fixture:
            if official_entries:
                raise ProducerError('production measures official companions directly at the upstream revision')
            artifacts.extend(_measure_official_companions(private / 'official', selection, official_base_url))
        catalog = ac.build_v4_catalog(selection, custom_base_url, official_base_url, artifacts)
        data = canonical_json(catalog)
        digest = hashlib.sha256(data).hexdigest()
        descriptor = description['toolchain_security']
        release = rt.verify_bundle(trust_bundle, base64.b64decode(descriptor['release_root']),
                                   descriptor['min_delegations_version'], at=rt.now_text(), production=True)
        pinned_trust = ac.strict_loads(trust)
        errors = ac.check_trust_store(pinned_trust)
        if errors:
            raise ProducerError('catalog signer trust: ' + '; '.join(errors))
        trust_ids = {key['key_id'] for key in pinned_trust['keys']}
        delegated_ids = {key['key_id'] for role in release.delegations['roles'].values() for key in role}
        if not fixture and _FIXTURE_KEY_IDS & (trust_ids | release.chain_root_key_ids | delegated_ids):
            raise ProducerError('production staging rejects P2 fixture-only keys')
        signer = ac.key_id(ac.load_public_key(signing_key))
        if signer not in {key['key_id'] for key in pinned_trust['keys'] if key['usage'] == 'production'}:
            raise ProducerError('catalog signer has no pinned production usage')
        release.role_key('artifact-catalog', signer, at=rt.now_text())
        signature = canonical_json(ac.sign_catalog(data, signing_key, backend='python' if fixture else 'openssl'))
        catalog, _ = ac.verify_catalog(data, signature, pinned_trust, release_trust=release,
                                       profile=selection['security_profile'], engine_revision=selection['engine_revision'],
                                       toolchain_id=selection['toolchain_id'], catalog_sha256=digest,
                                       upstream_engine_revision=selection['upstream_engine_revision'],
                                       diversification_profile_id=selection['diversification_profile_id'])
        lock = sdk.from_verified_catalog(catalog, digest, selection['dart_sdk_revision'], base_url=flat_sdk_base_url)
        if flat_sdk_base_url is not None:
            flat = stage / 'flat-sdk'
            for host in HOSTS:
                name = f'dart-sdk-{host}.zip'
                index = Path('members') / f'{lock["assets"][name]["members"]["sha256"]}.tsv'
                for source, relative in ((staged_payload / relative_path({'path': sdk_route(host)}, selection), name),
                                         (staged_payload / index, index)):
                    target = flat / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if not target.exists():
                        shutil.copyfile(source, target)
        internal = stage / 'distribution' / 'bin' / 'internal'
        _write_object(internal / 'toolchain_security.json', ht.toolchain_security_text(description).encode())
        _write_object(internal / sdk.LOCK_PATH.name, sdk.render(lock).encode())
        _write_object(internal / ac.TRUST_FILE.name, trust)
        _write_object(internal / 'shorebird_release_trust.json', trust_bundle)
        if fixture:
            _write_object(internal / 'shorebird_flutter.pubspec.lock', flutter_pubspec_lock)
            _write_object(stage / 'distribution' / 'packages/flutter_tools/pubspec.lock', flutter_pubspec_lock)
        if bundle_catalog:
            _write_object(internal / CATALOG_V4, data)
            _write_object(internal / (CATALOG_V4 + '.sig'), signature)
        _write_object(staged_payload / CATALOG_V4, data)
        _write_object(staged_payload / (CATALOG_V4 + '.sig'), signature)
        for item in catalog['artifacts']:
            if item['class'] != 'custom-toolchain':
                continue
            if ac._sha256_file(staged_payload / relative_path(item, selection)) != (item['sha256'], item['size']):
                raise ProducerError(f'{item["path"]}: staged artifact no longer matches the signed catalog')
            if pin := item['members']:
                index = staged_payload / 'members' / f'{pin["sha256"]}.tsv'
                if ac._sha256_file(index) != (pin['sha256'], pin['size']):
                    raise ProducerError(f'{item["path"]}: staged member index no longer matches the signed catalog')
        objects = sorted(path.relative_to(stage / 'store').as_posix() for path in staged_payload.rglob('*')
                         if path.is_file() and path.name not in (CATALOG_V4, CATALOG_V4 + '.sig'))
        manifest = {'toolchain_id': selection['toolchain_id'], 'catalog_sha256': digest, 'fixture_only': fixture,
                    'objects': objects, 'catalog_pair': [f'{remote_base}/{CATALOG_V4}{extension}'
                                                         for extension in ('', '.sig')]}
        _write_object(stage / 'publish.json', canonical_json(manifest))
        publish_ready(stage, destination)
    return catalog


class GitHubProvenance:
    """Authenticate records against a protected, per-route producer allowlist."""

    def __init__(self, policy: Path, workspace_revision: str):
        self.policy = ac.strict_loads(policy.read_bytes())
        entries = self.policy.get('producers') if isinstance(self.policy, dict) else None
        if (not isinstance(entries, list) or not entries
                or set(self.policy) != {'schema', 'contract_version', 'source_ref', 'run_id', 'run_attempt', 'producers'}
                or self.policy['schema'] != POLICY_SCHEMA or type(self.policy['contract_version']) is not int
                or self.policy['contract_version'] != 1
                or not isinstance(self.policy['source_ref'], str)
                or not re.fullmatch(r'refs/(?:heads|tags)/[A-Za-z0-9._/-]+', self.policy['source_ref'])
                or any(type(self.policy[field]) is not int or self.policy[field] <= 0
                       for field in ('run_id', 'run_attempt'))):
            raise ProducerError('invalid protected producer policy')
        for entry in entries:
            if (not isinstance(entry, dict) or set(entry) != {'workflow', 'workflow_revision', 'routes',
                                                               'allow_self_hosted'}
                    or not isinstance(entry['workflow'], str) or not re.fullmatch(
                        r'\.github/workflows/[A-Za-z0-9_-]+\.ya?ml', entry['workflow'])
                    or entry['workflow'] == '.github/workflows/open-shorebird-ci.yml'
                    or not isinstance(entry['workflow_revision'], str) or not _REVISION.fullmatch(
                        entry['workflow_revision'])
                    or type(entry['allow_self_hosted']) is not bool or not isinstance(entry['routes'], list)
                    or not entry['routes'] or any(not isinstance(route, str) for route in entry['routes'])):
                raise ProducerError('invalid protected producer workflow or route allowance')
        self.workspace_revision = workspace_revision
        self.allowed = entries
        self.invocation = (f'https://github.com/{GITHUB_REPO}/actions/runs/{self.policy["run_id"]}'
                           f'/attempts/{self.policy["run_attempt"]}')

    def __call__(self, source: Path, staged: Path, records: list[dict]) -> None:
        routes = {item['path'] for item in records}
        matching = [entry for entry in self.allowed if routes <= set(entry['routes'])]
        if not matching:
            raise ProducerError(f'{source}: producer policy does not allow this set of routes')
        bundle = source.with_suffix(source.suffix + '.sigstore.jsonl')
        if bundle.is_symlink() or not bundle.is_file():
            raise ProducerError(f'{source}: missing independently authenticated GitHub producer attestation')
        subject_sha256 = ac._sha256_file(staged)[0]
        for entry in matching:
            command = [
                'gh', 'attestation', 'verify', str(staged), '--bundle', str(bundle), '--hostname', 'github.com',
                '--repo', GITHUB_REPO,
                '--signer-workflow', f'{GITHUB_REPO}/{entry["workflow"]}',
                '--signer-digest', entry['workflow_revision'], '--source-digest', self.workspace_revision,
                '--source-ref', self.policy['source_ref'], '--predicate-type', 'https://slsa.dev/provenance/v1',
                '--format', 'json',
            ]
            if not entry['allow_self_hosted']:
                command.append('--deny-self-hosted-runners')
            response = subprocess.run(command, check=False, capture_output=True)
            if response.returncode:
                continue
            results = ac.strict_loads(response.stdout)
            if not isinstance(results, list):
                raise ProducerError(f'{source}: GitHub verifier returned malformed evidence')
            for result in results:
                try:
                    verified = result['verificationResult']
                    certificate = verified['signature']['certificate']
                    statement = verified['statement']
                    subjects = {subject['digest']['sha256'] for subject in statement['subject']}
                except (KeyError, TypeError):
                    continue
                if (isinstance(certificate, dict) and certificate.get('runInvocationURI') == self.invocation
                        and certificate.get('sourceRepositoryDigest') == self.workspace_revision
                        and subject_sha256 in subjects):
                    return
        raise ProducerError(f'{source}: attestation failed for the allowlisted workflow and selected run attempt')


def _check_checkout(root: Path, fork: dict) -> None:
    paths = {'workspace': '.', 'flutter': 'flutter', 'dart_sdk': 'dart-sdk', 'updater': 'updater',
             'shorebird_cli': 'shorebird', 'shorebird_server': 'shorebird-server'}
    for source, metadata in fork.items():
        relative = paths[source]
        checkout = root / relative
        top = subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', '--show-toplevel'], text=True).strip()
        if Path(top).resolve() != checkout.resolve():
            raise ProducerError(f'{relative}: source checkout is not initialized')
        dirty = subprocess.check_output(['git', '-C', str(checkout), 'status', '--porcelain',
                                         '--untracked-files=normal', '--ignore-submodules=none'], text=True)
        if dirty:
            raise ProducerError(f'{relative}: freeze a clean source checkout before selecting a build')
        if relative == '.':
            continue
        pin = subprocess.check_output(['git', '-C', str(root), 'ls-tree', 'HEAD', '--', relative], text=True).split()
        if len(pin) != 4 or pin[:3] != ['160000', 'commit', metadata['revision']]:
            raise ProducerError(f'{relative}: source HEAD differs from the workspace pin')


def _production_selection(args: argparse.Namespace) -> tuple[dict, dict]:
    args.production = True
    args.development = False
    args.no_opcode_table = False
    args.constants = str(args.workspace_root / ht.dp.CONSTANTS_KBC.relative_to(ac.ROOT))
    args.toolchain_id = None
    description = ht.describe(args)
    identity = ac.checkout_build_identity(args.workspace_root, args.profile, description['diversification_profile_id'])
    _check_checkout(args.workspace_root, identity['fork'])
    engine, dart = sdk.checkout_identity(args.workspace_root / 'flutter')
    if identity['toolchain']['engine_revision'] != engine or identity['fork']['dart_sdk']['revision'] != dart:
        raise ProducerError('the frozen Flutter engine.version and DEPS must agree with the workspace pins')
    return build_selection(identity, description, args.upstream_engine_revision, dart), description


def _pinned_flutter_pubspec_lock(path: Path, digest: str) -> bytes:
    data = path.read_bytes()
    if not _SHA256.fullmatch(digest) or hashlib.sha256(data).hexdigest() != digest:
        raise ProducerError('Flutter tool dependency lock differs from the independently supplied SHA-256')
    text = data.decode('utf-8')
    if (not re.search(r'^packages:\n  [a-z0-9_]+:\n', text, re.M)
            or not re.search(r'^sdks:\n  dart: .+', text, re.M)):
        raise ProducerError('Flutter tool dependency lock is missing locked dependencies or its Dart SDK constraint')
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace-root', type=Path, default=ac.ROOT)
    parser.add_argument('--profile', required=True, choices=('hardened', 'hardened-diversified'))
    parser.add_argument('--upstream-engine-revision', required=True)
    parser.add_argument('--release-root')
    parser.add_argument('--release-pins')
    parser.add_argument('--min-delegations-version', type=int, default=0)
    parser.add_argument('--diversification-profile')
    commands = parser.add_subparsers(dest='operation', required=True)
    record = commands.add_parser('record', help='measure exact produced outputs before attestation')
    record.add_argument('--payload-dir', required=True, type=Path)
    record.add_argument('--artifact', action='append', nargs=4, required=True,
                        metavar=('ROUTE', 'HOST', 'TARGET', 'ARGS_GN_OR_DASH'))
    record.add_argument('--component', action='append', nargs=4, default=[],
                        metavar=('ROUTE', 'TARGET', 'ARGS_GN', 'BINARY_OR_DASH'),
                        help='record matching GN and source binary for each composed artifact input')
    record.add_argument('--output', required=True, type=Path)
    stage = commands.add_parser('stage', help='verify and atomically prepare a distribution for publication')
    stage.add_argument('--payload-dir', type=Path)
    stage.add_argument('--records-dir', type=Path)
    stage.add_argument('--producer-outputs-dir', type=Path,
                       help='directory containing one unpacked Actions artifact subdirectory per producer')
    stage.add_argument('--producer-policy', required=True, type=Path, help='protected operator-controlled allowlist')
    stage.add_argument('--release-trust', required=True, type=Path)
    stage.add_argument('--signing-key', required=True, type=Path)
    stage.add_argument('--flutter-pubspec-lock', required=True, type=Path)
    stage.add_argument('--flutter-pubspec-lock-sha256', required=True,
                       help='independent trusted digest of the frozen Flutter tool dependency lock')
    stage.add_argument('--custom-base-url', required=True)
    stage.add_argument('--official-base-url', default='https://storage.googleapis.com')
    stage.add_argument('--flat-sdk-base-url', help='optional immutable HTTPS release-assets prefix')
    stage.add_argument('--bundle-catalog', action='store_true', help='include the verified catalog pair in the overlay')
    stage.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        selection, description = _production_selection(args)
        if args.operation == 'record':
            component_args, component_binaries = {}, {}
            declared_routes = {route for route, *_ in args.artifact}
            for route, target, gn, binary in args.component:
                sources = component_args.setdefault(route, {})
                if route not in declared_routes or target in sources:
                    raise ProducerError(f'{route}: unexpected or duplicate component {target}')
                sources[target] = Path(gn)
                if binary != '-':
                    component_binaries.setdefault(route, {})[target] = Path(binary)
            outputs = [measure_output(selection, description, args.payload_dir, route, host, platform,
                                      None if gn_path == '-' else Path(gn_path), component_gn=component_args.get(route),
                                      component_binaries=component_binaries.get(route))
                       for route, host, platform, gn_path in args.artifact]
            _write_object(args.output, canonical_json(producer_record(selection, outputs)))
        else:
            authenticate = GitHubProvenance(args.producer_policy, selection['fork']['workspace']['revision'])
            flutter_revision = selection['fork']['flutter']['revision']
            trust = subprocess.check_output(['git', '-C', str(args.workspace_root / 'flutter'), 'show',
                                             f'{flutter_revision}:bin/internal/{ac.TRUST_FILE.name}'])
            cli_revision = selection['fork']['shorebird_cli']['revision']
            cli_lock = subprocess.check_output(['git', '-C', str(args.workspace_root / 'shorebird'), 'show',
                                                f'{cli_revision}:pubspec.lock'])
            flat = (args.payload_dir, args.records_dir)
            if args.producer_outputs_dir is not None and not any(flat):
                records = sorted(args.producer_outputs_dir.glob('p2-producer-*/records/*.json'))
            elif args.producer_outputs_dir is None and all(flat):
                records = sorted(args.records_dir.glob('*.json'))
            else:
                raise ProducerError('provide --producer-outputs-dir or the flat payload and record directories')
            stage_distribution(selection=selection, description=description, payload=args.payload_dir,
                               records=records, authenticate=authenticate,
                               signing_key=args.signing_key, trust=trust,
                               trust_bundle=args.release_trust.read_bytes(), custom_base_url=args.custom_base_url,
                               official_base_url=args.official_base_url, destination=args.output,
                               flat_sdk_base_url=args.flat_sdk_base_url, bundle_catalog=args.bundle_catalog,
                               cli_lock_sha256=hashlib.sha256(cli_lock).hexdigest(),
                               flutter_pubspec_lock=_pinned_flutter_pubspec_lock(
                                   args.flutter_pubspec_lock, args.flutter_pubspec_lock_sha256))
    except (OSError, ValueError, subprocess.CalledProcessError, ht.ToolchainError, FormatError, ParseError,
            struct.error) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    print(args.output)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
