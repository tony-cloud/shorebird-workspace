import base64
from contextlib import contextmanager
import os
from pathlib import Path
import platform
import plistlib
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

import artifact_catalog as ac
import artifact_members as am
import artifact_producer as producer
from artifact_routes import (BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, ENGINE_PREFIX, materialize_route,
                             sdk_route, toolchain_base, validate_route)
import dart_sdk_lock as sdk
import install_toolchain as installer
from p4_local_producer import LocalBuild, _apple_host_archive, _checked_archive
import p4_local_scope as local
from validate_hardening_contracts import toolchain_id


PACKAGE_NOTICE = 'LICENSE.zip_old_location.md'
SDK_NOTICE = 'LICENSE.flutter_patched_sdk.md'
FONT_ROUTE = f'flutter_infra_release/flutter/fonts/{"a" * 40}/fonts.zip'


def write_archive(path, files, *, executable=(), links=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, 'x') as archive:
        for name, data in files.items():
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (0o100755 if name in executable else 0o100644) << 16
            archive.writestr(entry, data)
        for name, target in (links or {}).items():
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o120777 << 16
            archive.writestr(entry, target)
    return path


def macho(filetype, cpu=0x0100000c, *, target=1):
    version = struct.pack('<6I', 0x32, 24, target, 0, 0, 0)
    main = struct.pack('<2I2Q', 0x80000028, 24, 152, 0)
    text = struct.pack('<2I16s4Q4I', 0x19, 72, b'__TEXT', 0, 153, 0, 153, 5, 5, 0, 0)
    commands = version + (text + main if filetype == 2 else b'')
    return struct.pack('<8I', 0xfeedfacf, cpu, 0, filetype, 3 if filetype == 2 else 1,
                       len(commands), 0, 0) + commands + b'\0'


def apple_archive(path, overrides=None, *, link_overrides=None):
    framework = producer._APPLE_FRAMEWORK
    library = {'LibraryIdentifier': 'macos-arm64', 'LibraryPath': 'FlutterMacOS.framework',
               'SupportedArchitectures': ['arm64'], 'SupportedPlatform': 'macos'}
    aliases = {'Versions/Current': 'A', 'FlutterMacOS': 'Versions/Current/FlutterMacOS',
               **{name: f'Versions/Current/{name}' for name in ('Headers', 'Modules', 'Resources')}}
    files = {f'{producer._APPLE_XCFRAMEWORK}/Info.plist': plistlib.dumps({'AvailableLibraries': [library]}),
             producer._APPLE_ENGINE: macho(6), **{name: macho(2) for name in producer._APPLE_TOOLS},
             **{f'{framework}/Versions/A/{name}/file': b'data' for name in ('Headers', 'Modules', 'Resources')}}
    return write_archive(path, files | (overrides or {}), executable=(*producer._APPLE_TOOLS, producer._APPLE_ENGINE),
                         links={f'{framework}/{name}': target
                                for name, target in (aliases | (link_overrides or {})).items()})


def ios_archive(path, overrides=None, *, omit=(), executable=producer._IOS_TOOLS):
    library = {'LibraryIdentifier': 'ios-arm64', 'LibraryPath': 'Flutter.framework',
               'SupportedArchitectures': ['arm64'], 'SupportedPlatform': 'ios'}
    files = {'Flutter.xcframework/Info.plist': plistlib.dumps({'AvailableLibraries': [library]}),
             producer._IOS_ENGINE: macho(6, target=2), **{name: macho(2) for name in producer._IOS_TOOLS}}
    return write_archive(path, {name: data for name, data in files.items() if name not in omit} | (overrides or {}),
                         executable=(*executable, producer._IOS_ENGINE))


class LocalP4ScopeTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.selection = {
            'security_profile': 'hardened',
            'diversification_profile_id': None, 'engine_revision': 'b' * 40,
            'upstream_engine_revision': 'c' * 40, 'dart_sdk_revision': 'd' * 40,
            'flutter_revision': 'e' * 40, 'cli_revision': 'f' * 40,
            'min_delegations_version': 2, 'release_root': base64.b64encode(b'root pin').decode('ascii'),
        }
        fork = {name: {'revision': rev, 'repository': f'https://github.invalid/{name}'} for name, rev in (
            ('flutter', self.selection['flutter_revision']), ('shorebird_cli', self.selection['cli_revision']),
            ('dart_sdk', self.selection['dart_sdk_revision']), ('workspace', 'a' * 40), ('updater', '1' * 40),
        )}
        self.selection['toolchain_id'] = toolchain_id({
            'contract_version': 1, 'security_profile': 'hardened', 'diversification_profile_id': None,
            'toolchain': {'engine_revision': self.selection['engine_revision']}, 'fork': fork,
        })
        self.build = {key: value for key, value in self.selection.items() if key not in (
            'release_root', 'flutter_revision', 'cli_revision')}
        self.build.update(release_root_sha256='sha256:' + local.sha256(b'root pin'), fork=fork)
        self.description = {'security_profile': 'hardened', 'gn': {
            'shorebird_security_profile': 'hardened', 'shorebird_toolchain_id': self.selection['toolchain_id'],
            'shorebird_release_root': self.selection['release_root'], 'shorebird_release_min_delegations_version': 2,
        }}
        self.catalog, self.artifacts = self.make_transfer()
        self.selection['catalog_sha256'] = local.sha256(ac.canonical_json(self.catalog))
        self.record = local.make_record(self.build, self.artifacts)
        self.scope = local.create_scope(self.selection, b'signer policy', b'release trust', self.record)
        self.scope_path = self.root / 'scope.json'
        self.scope_path.write_bytes(ac.canonical_json(self.scope))
        self.payload = self.root / toolchain_base(self.selection['toolchain_id'])
        (self.payload / local.RECORD_FILE).write_bytes(self.record)

    def make_transfer(self, kind=local.SCOPE):
        build = self.build
        index_bytes = b'indexed archive'
        index = {'sha256': local.sha256(index_bytes), 'size': len(index_bytes)}
        payload = self.root / toolchain_base(build['toolchain_id'])
        (payload / 'members').mkdir(parents=True, exist_ok=True)
        (payload / 'members' / f'{index["sha256"]}.tsv').write_bytes(index_bytes)
        records = []
        rows = []
        custom, official = local.artifact_routes(kind)
        for route, (host, target) in custom.items():
            path = payload / materialize_route(route, build['engine_revision'], build['toolchain_id'])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(route, encoding='ascii')
            proof = None
            if route == BOOTSTRAP_SOURCES:
                proof = {'cli_revision': self.selection['cli_revision'],
                         'flutter_revision': self.selection['flutter_revision'], 'cli_lock_sha256': '1' * 64}
            if route == BOOTSTRAP_PACKAGES:
                proof = {'cli_lock_sha256': '1' * 64, 'flutter_lock_sha256': '2' * 64,
                         'sdk_host': local.HOST, 'sdk_sha256': local.sha256(sdk_route(local.HOST).encode())}
            actual_targets = {local.HOST} if route in local.PLATFORM_DILLS else producer.component_targets(route, target)
            record = {'path': route, 'host': host, 'platform': target, 'sha256': local.sha256(route.encode()),
                      'size': len(route), 'configuration': producer.configuration(route), 'component_binaries': {},
                      'analyzer_execution': None, 'tooling_proof': proof, 'component_args': {
                          actual: {'raw_sha256': '3' * 64, 'diversification_profile_id': None,
                                   'fields': producer._expected_build_args(self.description, route, actual, build)}
                          for actual in actual_targets}}
            records.append(record)
            rows.append(producer._entry(record, build['engine_revision'], index if route.endswith('.zip') else None))
        rows.extend({'path': route, 'host': 'any', 'platform': ac.route_platform(route), 'sha256': '4' * 64, 'size': 1,
                     'origin': 'flutter-official', 'class': 'official-unchanged', 'required': True,
                     'members': None, 'revision': build['upstream_engine_revision']} for route in official)
        return ac.build_v4_catalog(build, 'https://local.invalid', 'https://official.invalid', rows), records

    def test_ios_scope_binds_native_device_release_and_pinned_sdk(self):
        catalog, artifacts = self.make_transfer(local.IOS_SCOPE)
        selected = {**self.selection, 'catalog_sha256': local.sha256(ac.canonical_json(catalog))}
        fonts = {'route': FONT_ROUTE, 'sha256': '1' * 64, 'size': 512}
        record = local.make_record(self.build, artifacts, kind=local.IOS_SCOPE, material_fonts=fonts)
        scope = local.create_scope(selected, b'signer policy', b'release trust', record, kind=local.IOS_SCOPE)
        encoded = ac.canonical_json(scope)
        self.assertEqual(local.parse_scope(encoded), scope)
        self.assertEqual((scope['contract_version'], scope['target'], scope['execution']), (2, 'ios-arm64', 'native'))
        self.assertEqual(local.artifact_routes(local.IOS_SCOPE),
                         ({**local._COMMON, local.IOS_ROUTE: ('any', 'ios-arm64')}, local.APPLE_OFFICIAL))
        local.validate_catalog(catalog, scope)
        local.validate_record(record, selected, catalog, scope)
        lock = sdk.from_verified_local_catalog(catalog, selected['catalog_sha256'], selected['dart_sdk_revision'], encoded)
        self.assertEqual(lock['local_scope'], local.IOS_SCOPE)
        with self.assertRaisesRegex(local.ScopeError, 'Material Fonts'):
            local.make_record(self.build, artifacts, kind=local.IOS_SCOPE)
        with self.assertRaisesRegex(local.ScopeError, 'routes differ'):
            local.validate_catalog(catalog, {'scope': local.APPLE_SCOPE})
        for change in ({'target': 'macos-arm64'}, {'security_profile': 'hardened-diversified'},
                       {'execution': 'simulator'}, {'host': 'darwin-x64'}):
            with self.subTest(change=change), self.assertRaises(local.ScopeError):
                local.parse_scope(ac.canonical_json(scope | change))
        engine = next(row for row in artifacts if row['path'] == local.IOS_ROUTE)
        fields = engine['component_args']['ios-arm64']['fields']
        for key, value in (('dart_mixed_mode', 'false'), ('shorebird_mixed_mode', 'false'),
                           ('shorebird_mixed_dev_patch', 'true'), ('shorebird_security_development_exceptions', 'true'),
                           ('use_ios_simulator', 'true'), ('is_debug', 'true')):
            with self.subTest(key=key), mock.patch.dict(fields, {key: value}):
                changed = local.make_record(self.build, artifacts, kind=local.IOS_SCOPE, material_fonts=fonts)
                with self.assertRaisesRegex(producer.ProducerError, 'GN evidence'):
                    local.validate_record(changed, selected, catalog, scope | {'producer_record_sha256': local.sha256(changed)})
        row = next(row for row in catalog['artifacts'] if row['path'] == local.IOS_ROUTE)
        for change in ({'host': local.HOST}, {'platform': 'ios-x64'}, {'required': False}):
            with self.subTest(change=change), mock.patch.dict(row, change), self.assertRaises(local.ScopeError):
                local.validate_catalog(catalog, scope)

    def test_ios_archive_rejects_missing_linker_wrong_os_and_extra_slices(self):
        good = _checked_archive(ios_archive(self.root / 'valid.zip'), local.IOS_ROUTE, 'any')
        self.assertTrue(all(good[name].executable for name in producer._IOS_TOOLS))
        for case, options in (
            ('missing', {'omit': ('ios_linker',)}),
            ('mode', {'executable': producer._APPLE_TOOLS}),
            ('x64', {'overrides': {'ios_linker': macho(2, 0x01000007)}}),
            ('simulator', {'overrides': {producer._IOS_ENGINE: macho(6, target=7)}}),
            ('foreign', {'overrides': {'gen_snapshot_arm64': macho(2, target=2)}}),
            ('extra', {'overrides': {'Flutter.xcframework/ios-x64/Flutter.framework/Flutter': b'bad'}}),
        ):
            with self.subTest(case=case), self.assertRaises(producer.ProducerError):
                _checked_archive(ios_archive(self.root / f'{case}.zip', **options), local.IOS_ROUTE, 'any')

    def test_ios_requires_protected_apple_build_account(self):
        catalog, artifacts = self.make_transfer(local.IOS_SCOPE)
        selected = self.selection | {'catalog_sha256': local.sha256(ac.canonical_json(catalog))}
        record = local.make_record(self.build, artifacts, kind=local.IOS_SCOPE,
                                   material_fonts={'route': FONT_ROUTE, 'sha256': '1' * 64, 'size': 512})
        scope = local.create_scope(selected, b'signer', b'release', record, kind=local.IOS_SCOPE)
        args = SimpleNamespace(local_scope=self.scope_path, host=local.HOST, fixture=False, offline=True,
                               bundle=self.root, base_url=None, managed_root=self.root / 'managed')
        with (mock.patch.object(local, 'require_host'),
              mock.patch.object(local, 'read_independent_scope', return_value=ac.canonical_json(scope))):
            with self.assertRaisesRegex(installer.InstallError, 'apple-build-uid'):
                installer._local_inputs(args, selected)
            with mock.patch.object(local, 'read_apple_authority', side_effect=[b'signer', b'release']):
                args.signer_trust = self.root / 'signer'
                args.release_trust = self.root / 'release'
                self.assertEqual(installer._local_inputs(args, selected, volumes=mock.Mock())[-1], scope)

    def test_apple_scope_has_its_own_record_sdk_lock_and_route_closure(self):
        catalog, artifacts = self.make_transfer(local.APPLE_SCOPE)
        selected = {**self.selection, 'catalog_sha256': local.sha256(ac.canonical_json(catalog))}
        fonts = {'route': FONT_ROUTE, 'sha256': '1' * 64, 'size': 512}
        record = local.make_record(self.build, artifacts, kind=local.APPLE_SCOPE, material_fonts=fonts)
        scope = local.create_scope(selected, b'signer policy', b'release trust', record, kind=local.APPLE_SCOPE)
        encoded = ac.canonical_json(scope)
        self.assertEqual(local.parse_scope(encoded), scope)
        self.assertEqual((scope['contract_version'], scope['target']), (2, 'macos-arm64'))
        local.validate_catalog(catalog, scope)
        local.validate_record(record, selected, catalog, scope)
        with self.assertRaisesRegex(local.ScopeError, 'routes differ'):
            local.validate_catalog(catalog, self.scope)
        with self.assertRaisesRegex(local.ScopeError, 'invalid canonical'):
            local.parse_scope(ac.canonical_json({**scope, 'contract_version': 1}))
        with self.assertRaisesRegex(local.ScopeError, 'independent digest'):
            local.validate_record(self.record, selected, catalog, scope)
        with self.assertRaisesRegex(local.ScopeError, 'Material Fonts'):
            local.make_record(self.build, artifacts, kind=local.APPLE_SCOPE)
        for change in ({'route': 'https://example.invalid/fonts.zip'}, {'sha256': 'x' * 64}, {'size': True}):
            with self.subTest(change=change), self.assertRaisesRegex(local.ScopeError, 'Material Fonts'):
                local.make_record(self.build, artifacts, kind=local.APPLE_SCOPE, material_fonts=fonts | change)
        changed_record = local.make_record(self.build, artifacts, kind=local.APPLE_SCOPE,
                                           material_fonts=fonts | {'sha256': '0' * 64})
        with self.assertRaisesRegex(local.ScopeError, 'independent digest'):
            local.validate_record(changed_record, selected, catalog, scope)
        lock = sdk.from_verified_local_catalog(catalog, selected['catalog_sha256'], selected['dart_sdk_revision'], encoded)
        self.assertEqual(lock['local_scope'], local.APPLE_SCOPE)
        with self.assertRaises(sdk.LockError):
            sdk.parse(sdk.render(lock), local_scope_sha256=local.sha256(encoded))
        swapped = sdk.render(lock).replace(local.APPLE_SCOPE, local.SCOPE)
        with self.assertRaises(sdk.LockError):
            sdk.parse(swapped, local_scope_sha256=local.sha256(encoded), local_scope_kind=local.APPLE_SCOPE)
        route = next(row for row in catalog['artifacts'] if row['path'] == local.APPLE_ROUTE)
        self.assertIsNone(validate_route(route))
        for fields in ({'host': 'any'}, {'platform': 'darwin-x64'}, {'required': False}):
            self.assertIsNotNone(validate_route({**route, **fields}))
        engine = next(row for row in artifacts if row['path'] == local.APPLE_ROUTE)
        self.assertEqual(set(engine['component_args']), {local.HOST})
        evidence = engine['component_args'][local.HOST]['fields']
        wrong_gn = {**evidence, 'shorebird_security_development_exceptions': 'true'}
        args = '\n'.join(f'{key}={value}' for key, value in wrong_gn.items()).encode()
        with self.assertRaisesRegex(producer.ProducerError, 'shorebird_security_development_exceptions'):
            producer.check_build_args(self.description, local.APPLE_ROUTE, local.HOST, args, selection=self.build)

    def test_apple_archive_requires_single_arm64_slice_regular_tools_and_framework_links(self):
        framework = producer._APPLE_FRAMEWORK
        info = f'{producer._APPLE_XCFRAMEWORK}/Info.plist'
        library = {'LibraryIdentifier': 'macos-arm64', 'LibraryPath': 'FlutterMacOS.framework',
                   'SupportedArchitectures': ['arm64'], 'SupportedPlatform': 'macos'}
        good = producer._checked_members(apple_archive(self.root / 'valid.zip'), local.APPLE_ROUTE, local.HOST)
        self.assertEqual(good[producer._APPLE_ENGINE].kind, 'F')
        self.assertEqual(good['gen_snapshot_arm64'].sha256, local.sha256(macho(2)))
        for case, overrides in (
            ('x64', {'gen_snapshot_arm64': macho(2, 0x01000007)}),
            ('universal', {info: plistlib.dumps({'AvailableLibraries': [
                library | {'SupportedArchitectures': ['arm64', 'x86_64']}]})}),
            ('extra-slice', {'FlutterMacOS.xcframework/macos-x86_64/info': b'bad'}),
            ('legacy-metadata', {f'{framework}/Versions/A/Resources/entitlements.txt': b'bad'}),
        ):
            with self.subTest(case=case), self.assertRaises(producer.ProducerError):
                producer._checked_members(apple_archive(self.root / f'{case}.zip', overrides),
                                          local.APPLE_ROUTE, local.HOST)
        with self.assertRaisesRegex(producer.ProducerError, 'version links'):
            invalid = apple_archive(self.root / 'alternate-link.zip',
                                    link_overrides={'FlutterMacOS': 'Versions/A/FlutterMacOS'})
            producer._checked_members(invalid, local.APPLE_ROUTE, local.HOST)

    @unittest.skipUnless(os.name == 'posix', 'Apple framework links require POSIX')
    def test_apple_payloads_extract_private_verified_archives_and_reject_collisions(self):
        self._check_apple_payloads(local.APPLE_SCOPE, local.APPLE_ROUTE)

    @unittest.skipUnless(os.name == 'posix', 'Apple executable modes require POSIX')
    def test_ios_payloads_stage_distinct_host_and_device_archives(self):
        self._check_apple_payloads(local.IOS_SCOPE, local.IOS_ROUTE)

    def _check_apple_payloads(self, scope, engine_route):
        transfer = self.root / 'apple-transfer'
        custom = transfer / toolchain_base(self.selection['toolchain_id'])
        routes = {}
        patch = f'tools/patch-{local.HOST}.zip'
        host = ENGINE_PREFIX + f'{local.HOST}/artifacts.zip'
        fonts = ENGINE_PREFIX + f'{local.HOST}/font-subset.zip'
        archives = {
            **{route: ({f'{Path(route).stem}/platform_strong.dill': b'dill', SDK_NOTICE: route}, ())
               for route in local.PLATFORM_DILLS},
            host: ({'gen_snapshot': b'compiler', 'frontend_server_aot.dart.snapshot': b'frontend'}, ('gen_snapshot',)),
            fonts: ({'font-subset': b'subsetter', 'const_finder.dart.snapshot': b'const finder'}, ('font-subset',)),
            patch: ({'patch': b'patcher', 'COPYING': b'patch license'}, ('patch',)),
        }
        revision = self.selection['engine_revision']
        for route in (*archives, engine_route):
            relative = materialize_route(route, revision, self.selection['toolchain_id'])
            path = custom / relative
            if route == local.APPLE_ROUTE:
                apple_archive(path)
            elif route == local.IOS_ROUTE:
                ios_archive(path)
            else:
                files, executable = archives[route]
                if route in (host, fonts):
                    raw = write_archive(self.root / 'gn' / path.name,
                                        files | {'without_entitlements.txt': route}, executable=executable)
                    _apple_host_archive(raw, path)
                else:
                    write_archive(path, files, executable=executable)
            digest, size = ac._sha256_file(path)
            index = am.render(am.measure_zip(path))
            index_digest = local.sha256(index)
            installer._write(custom, f'members/{index_digest}.tsv', index)
            routes[route] = {'host': local.artifact_routes(scope)[0][route][0], 'revision': revision, 'sha256': digest, 'size': size,
                             'members': {'sha256': index_digest, 'size': len(index)}}
        revision = self.selection['upstream_engine_revision']
        for route in local.APPLE_OFFICIAL:
            package = Path(route).stem
            relative = materialize_route(route, revision, self.selection['toolchain_id'])
            path = write_archive(transfer / relative, {f'{package}/pubspec.yaml': f'name: {package}',
                                                       PACKAGE_NOTICE: route})
            digest, size = ac._sha256_file(path)
            routes[route] = {'revision': revision, 'sha256': digest, 'size': size}
        fonts_source = write_archive(transfer / FONT_ROUTE, {'MaterialIcons-Regular.otf': b'font'})
        digest, size = ac._sha256_file(fonts_source)
        material_fonts = {'route': FONT_ROUTE, 'sha256': digest, 'size': size}
        record = local.make_record(self.build, [], kind=scope, material_fonts=material_fonts)
        stage = self.root / 'install'
        installer._write(stage, 'flutter/' + local.MATERIAL_FONTS_VERSION, FONT_ROUTE.encode())
        self.assertEqual(installer._apple_material_fonts_pin(stage, record), material_fonts)
        wrong_fonts = FONT_ROUTE.replace('a' * 40, 'b' * 40)
        (stage / 'flutter' / local.MATERIAL_FONTS_VERSION).write_text(wrong_fonts, encoding='ascii')
        with self.assertRaisesRegex(installer.InstallError, 'staged Flutter Material Fonts'):
            installer._apple_material_fonts_pin(stage, record)

        store = installer.Store(transfer, None, self.selection, offline=True, loopback=False, untrusted_transfer=True)
        private = self.root / 'private'
        private.mkdir()
        payloads = installer._apple_payloads(store, private, routes, self.selection, material_fonts)
        projected = installer._apple_projection_members(payloads, {})
        with self.assertRaisesRegex(installer.InstallError, 'projections overlap'):
            installer._apple_projection_members([*payloads, payloads[0]], {})
        host_executable = 'flutter/bin/cache/artifacts/engine/darwin-x64/gen_snapshot'
        member = projected[host_executable]
        for source, deps, sdk_members in (
            ({'bin/internal/tools/patch/patch': member}, {}, {}),
            ({}, {'bin/internal/tools/patch/COPYING': member}, {}),
            ({}, {}, {'artifacts/engine/darwin-x64/gen_snapshot': member}),
        ):
            installed = installer._bootstrap_members(source, deps, sdk_members)
            with self.assertRaisesRegex(installer.InstallError, 'projections overlap'):
                installer._apple_projection_members(payloads, installed)
        with self.assertRaisesRegex(am.MemberError, 'host-colliding'):
            installer._apple_projection_members(payloads, {host_executable.upper(): projected[host_executable]})

        # Mutating the transfer after verification cannot change the copy used for extraction.
        fonts_source.write_bytes(b'0' * size)
        for copied, members, prefix, _ in payloads:
            installer._extract(stage, copied, members, prefix)
        cache = stage / 'flutter/bin/cache'
        self.assertEqual((cache / 'artifacts/material_fonts/MaterialIcons-Regular.otf').read_bytes(), b'font')
        self.assertEqual((stage / 'bin/internal/tools/patch/COPYING').read_bytes(), b'patch license')
        self.assertTrue(os.access(stage / host_executable, os.X_OK))
        self.assertFalse(any(name.endswith('/without_entitlements.txt') for name in projected))
        if scope == local.IOS_SCOPE:
            device = cache / 'artifacts/engine/ios-release'
            self.assertEqual((device / producer._IOS_ENGINE).read_bytes(), macho(6, target=2))
            self.assertTrue(all(os.access(device / name, os.X_OK) for name in producer._IOS_TOOLS))
            self.assertEqual((stage / host_executable).read_bytes(), b'compiler')
        else:
            self.assertTrue((cache / 'artifacts/engine/darwin-x64-release' / producer._APPLE_ENGINE).is_file())
        self.assertEqual(len([name for name in projected if name.endswith('/platform_strong.dill')]), 2)
        self.assertTrue(all((cache / 'pkg' / package / 'pubspec.yaml').is_file()
                            for package in ('sky_engine', 'flutter_gpu')))
        for route in (*local.APPLE_OFFICIAL, *local.PLATFORM_DILLS):
            notice = PACKAGE_NOTICE if route in local.APPLE_OFFICIAL else SDK_NOTICE
            name = f'.shorebird-install/licenses/{Path(route).stem}/{notice}'
            self.assertEqual((stage / name).read_text(encoding='ascii'), route)
            if route in local.PLATFORM_DILLS:
                indices = [index for copied, _, _, index in payloads if copied.name == Path(route).name and index]
                self.assertEqual(indices, [(routes[route]['members']['sha256'],
                                            am.render(am.measure_zip(private / Path(route).name)))])
        self.assertFalse((cache / 'pkg' / PACKAGE_NOTICE).exists())
        self.assertFalse((cache / 'artifacts/engine/common' / SDK_NOTICE).exists())
        retry = self.root / 'retry'
        retry.mkdir()
        with self.assertRaisesRegex(installer.InstallError, 'transfer differs'):
            installer._apple_payloads(store, retry, routes, self.selection, material_fonts)

    def test_apple_package_notices_are_optional_and_strictly_scoped(self):
        for route in (*local.APPLE_OFFICIAL, *local.PLATFORM_DILLS):
            package = Path(route).stem
            notice, other = ((PACKAGE_NOTICE, SDK_NOTICE) if route in local.APPLE_OFFICIAL
                             else (SDK_NOTICE, PACKAGE_NOTICE))
            content = f'{package}/pubspec.yaml' if route in local.APPLE_OFFICIAL else f'{package}/platform_strong.dill'
            plain = write_archive(self.root / Path(route).name, {content: b'data'})
            measured = am.measure_zip(plain)
            self.assertEqual(installer._apple_package_payloads(route, plain, measured, 'cache/', None),
                             [(plain, measured, 'cache/', None)])
            for case, files, executable, links, error in (
                ('wrong-notice', {other: b'license'}, (), {}, 'unexpected member'),
                ('extra', {notice: b'license', 'other/file': b'extra'}, (), {}, 'unexpected member'),
                ('empty', {notice: b''}, (), {}, 'regular file'),
                ('executable', {notice: b'license'}, (notice,), {}, 'regular file'),
                ('link', {}, (), {notice: content}, 'regular file'),
                ('dangling', {notice: b'license'}, (), {f'{package}/alias': f'../{notice}'}, 'dangling link'),
            ):
                with self.subTest(route=route, case=case):
                    path = write_archive(self.root / case / plain.name, {content: b'data'} | files,
                                         executable=executable, links=links)
                    members = am.measure_zip(path)
                    expected = am.MemberError if case == 'dangling' else installer.InstallError
                    with self.assertRaisesRegex(expected, error):
                        installer._apple_package_payloads(route, path, members, 'cache/', None)

    def test_bootstrap_lock_mismatch_stops_before_patch_and_engine_builds(self):
        build = LocalBuild.__new__(LocalBuild)
        build.root = self.root
        build.ios_linker_source = None
        build.out = self.root / 'producer'
        build.payload = self.root / 'bootstrap-test'
        build.selection = self.build
        build.description = self.description
        build.options = SimpleNamespace(flutter_pubspec_lock=None, flutter_pubspec_lock_sha256=None, pub_mirror=[])
        build.artifacts = [{'path': sdk_route(local.HOST), 'sha256': 'a' * 64}]
        build.sdk = mock.Mock()
        build.patch = mock.Mock()
        build.configure_engine = mock.Mock()
        write_archive(build.payload / BOOTSTRAP_SOURCES, {'pubspec.lock': b'cli', 'flutter/pubspec.lock': b'flutter'})
        write_archive(build.payload / BOOTSTRAP_PACKAGES, dict.fromkeys(installer.REQUIRED_DEPS, b'tools'))
        source = {'cli_lock_sha256': local.sha256(b'cli')}
        deps = dict(source, sdk_host=local.HOST, sdk_sha256='a' * 64, flutter_lock_sha256=local.sha256(b'tools'))
        archives = [{'path': BOOTSTRAP_SOURCES, 'tooling_proof': source},
                    {'path': BOOTSTRAP_PACKAGES, 'tooling_proof': deps}]
        with (mock.patch('p4_local_producer.bundles.build_archives', return_value=archives),
              self.assertRaisesRegex(producer.ProducerError, 'disagree on their build inputs')):
            build.native(mock.Mock(), b'tools', local.sha256(b'different CLI lock'))
        build.patch.assert_not_called()
        build.configure_engine.assert_not_called()

    def test_android_checks_each_copied_snapshotter_before_packaging_or_building_the_next(self):
        cpus = (0x0100000c, 0x01000007)
        arm, x64 = (macho(2, cpu) for cpu in cpus)
        universal = struct.pack('>12I', 0xcafebabe, 2, cpus[0], 0, 48, len(arm), 0,
                                cpus[1], 0, 48 + len(arm), len(x64), 0) + arm + x64
        for case, snapshots, message in (
            ('missing', (None,), 'missing regular member gen_snapshot'),
            ('thin', (arm,), 'missing runnable macOS analyzer slices'),
            ('second', (universal, arm), 'missing runnable macOS analyzer slices'),
        ):
            with self.subTest(case=case):
                build = LocalBuild.__new__(LocalBuild)
                build.engine = self.root / case
                build.payload = build.engine / 'payload'
                build.selection = self.selection
                build.configure_engine = mock.Mock(return_value=build.engine)
                build.record = mock.Mock()
                for route, data in zip(local.SNAPSHOTTERS, snapshots):
                    path = build.engine / 'zip_archives' / route.removeprefix(ENGINE_PREFIX)
                    files = {'entitlements.txt': 'gen_snapshot'}
                    if data is not None:
                        files['gen_snapshot'] = data
                    write_archive(path, files, executable=('gen_snapshot',))
                with (mock.patch('p4_local_producer.ninja') as ninja, mock.patch('p4_local_producer.package') as package,
                      self.assertRaisesRegex(producer.ProducerError, message)):
                    build.android()
                self.assertEqual(ninja.call_count, len(snapshots))
                self.assertEqual(package.call_count, len(snapshots) - 1)

    def install_overlay(self, root, *, apple):
        selection = dict(self.selection, flutter_version_metadata={
            'frameworkVersion': '1.0.0', 'frameworkCommitDate': '2026-01-01',
        })
        lock = sdk.from_verified_local_catalog(self.catalog, selection['catalog_sha256'],
                                               selection['dart_sdk_revision'], self.scope_path.read_bytes())
        installer._install_overlay(root, selection, local.HOST, ac.canonical_json(self.catalog),
                                   b'signature', b'signer policy', b'release trust', lock, [], apple=apple)

    @unittest.skipUnless(os.name == 'posix', 'Apple overlay requires POSIX modes')
    def test_apple_overlay_protects_state_parent_in_launcher_inventory(self):
        root = self.root / 'install'
        self.install_overlay(root, apple=True)
        state = root / installer.APPLE_STATE
        marker = state.parent / 'layout'
        data = (installer.APPLE_LAYOUT + '\n').encode()
        self.assertEqual(marker.read_bytes(), data)
        self.assertEqual(marker.stat().st_mode & 0o7777, 0o644)
        self.assertEqual(marker.stat().st_uid, os.geteuid())
        names = set(installer._inventory(root, mutable=installer.APPLE_MUTABLE))
        expected = installer._manifest(root, names, mutable=installer.APPLE_MUTABLE)
        installer._write(root, installer.MANIFEST, expected)
        self.assertIn(f'F\t{len(data)}\t{local.sha256(data)}\tflutter/bin/cache/shorebird/layout',
                      expected.decode().splitlines())
        installer._write(state, 'nested/state.json', b'build-user data')
        self.assertEqual(installer._manifest(root, names, mutable=installer.APPLE_MUTABLE), expected)
        marker.write_bytes(b'changed')
        self.assertNotEqual(installer._manifest(root, names, mutable=installer.APPLE_MUTABLE), expected)
        marker.write_bytes(data)
        installer._write(state.parent, 'extra', b'unlisted')
        with self.assertRaisesRegex(installer.InstallError, 'member inventory differs'):
            installer._manifest(root, names, mutable=installer.APPLE_MUTABLE)

    @unittest.skipUnless(os.name == 'posix', 'Cache mapping requires symlinks')
    def test_apple_overlay_rejects_cache_collisions_and_android_omits_marker(self):
        root = self.root / 'collision'
        cache = (root / installer.APPLE_STATE).parent
        cache.parent.mkdir(parents=True)
        cache.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            self.install_overlay(root, apple=True)
        self.assertFalse((self.root / 'layout').exists())
        android = self.root / 'android'
        self.install_overlay(android, apple=False)
        self.assertFalse((android / installer.APPLE_STATE).with_name('layout').exists())

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin ACL checks')
    def test_apple_inventory_prunes_only_state_and_rejects_modes_owner_and_acl_drift(self):
        root = self.root.resolve() / 'install'
        state = root / installer.APPLE_STATE
        state.mkdir(parents=True, mode=0o700)
        installer._write(root, installer.CACHE_AUTHORITY, b'fixture authority')
        artifact = 'flutter/bin/cache/artifacts/material_fonts/font.otf'
        installer._write(root, artifact, b'font')
        for directory, _, _ in os.walk(root):
            if Path(directory) != state:
                Path(directory).chmod(0o755)
        # This same-user fixture can live on an external volume. test_apple_boot_data
        # covers mount policy separately. Ownership, modes and ACLs use the real files.
        volumes = mock.create_autospec(installer.BootVolumes, instance=True, spec_set=True)
        uid = os.geteuid()
        installer._assert_apple_permissions(root, uid, uid, volumes=volumes)
        names = set(installer._inventory(root, mutable=installer.APPLE_MUTABLE))
        expected = installer._manifest(root, names, mutable=installer.APPLE_MUTABLE)
        installer._write(root, installer.MANIFEST, expected)
        installer._write(state, 'nested/state.json', b'build-user data')
        installer._assert_apple_permissions(root, uid, uid, volumes=volumes)
        self.assertEqual(installer._manifest(root, names, mutable=installer.APPLE_MUTABLE), expected)
        (root / artifact).write_bytes(b'fake')
        self.assertNotEqual(installer._manifest(root, names, mutable=installer.APPLE_MUTABLE), expected)
        with self.assertRaisesRegex(installer.InstallError, 'wrong owner'):
            installer._assert_apple_permissions(root, uid, uid + 1, volumes=volumes)
        state.chmod(0o750)
        with self.assertRaisesRegex(installer.InstallError, 'mode 700'):
            installer._assert_apple_permissions(root, uid, uid, volumes=volumes)
        state.chmod(0o700)
        (root / artifact).chmod(0o664)
        with self.assertRaisesRegex(installer.InstallError, 'mode 644'):
            installer._assert_apple_permissions(root, uid, uid, volumes=volumes)
        (root / artifact).chmod(0o644)
        subprocess.run(['/bin/chmod', '+a', 'everyone allow write', str(root / artifact)], check=True)
        with self.assertRaisesRegex(installer.InstallError, 'extended ACL'):
            installer._assert_apple_permissions(root, uid, uid, volumes=volumes)

    @unittest.skipUnless(os.name == 'posix', 'Apple account enrollment uses POSIX UIDs')
    def test_apple_enrollment_requires_existing_distinct_nonroot_build_uid(self):
        args = SimpleNamespace(apple_build_uid=0)
        with self.assertRaisesRegex(installer.InstallError, 'existing non-root'):
            installer._apple_runtime_access(args, self.root)
        args.apple_build_uid = 1234
        with mock.patch.object(installer.os, 'geteuid', return_value=1234):
            with self.assertRaisesRegex(installer.InstallError, 'requires a root installer'):
                installer._apple_runtime_access(args, self.root)
        args.gradle_user = '1234'
        with self.assertRaisesRegex(installer.InstallError, 'rejects cache-writer and Gradle'):
            installer._apple_runtime_access(args, self.root)
        del args.gradle_user
        with (mock.patch.object(installer.os, 'geteuid', return_value=0),
              mock.patch('pwd.getpwuid', side_effect=KeyError(1234))):
            with self.assertRaisesRegex(installer.InstallError, 'existing account'):
                installer._apple_runtime_access(args, self.root)
        with (mock.patch.object(installer.os, 'geteuid', return_value=0),
              mock.patch('pwd.getpwuid', return_value=SimpleNamespace(pw_name='build', pw_gid=200)),
              mock.patch.object(installer.os, 'getgrouplist', return_value=[200]),
              mock.patch.object(installer, '_posix_runtime_traversal') as traversal):
            authority = installer._apple_runtime_access(args, self.root)
            self.assertEqual(authority, {'schema_version': 1, 'layout': 'shorebird-apple-immutable-v1',
                                         'build_uid': 1234})
            traversal.assert_called_once_with(self.root, 1234, {200}, 'Apple build account')

    def test_independent_scope_binds_catalog_signer_and_root(self):
        scope = local.read_scope(self.scope_path)
        local.validate_scope_binding(scope, self.selection, b'signer policy', b'release trust')
        for selection, signer, trust in (
            ({**self.selection, 'catalog_sha256': '1' * 64}, b'signer policy', b'release trust'),
            ({**self.selection, 'release_root': 'different'}, b'signer policy', b'release trust'),
            (self.selection, b'wrong signer', b'release trust'),
            (self.selection, b'signer policy', b'wrong trust'),
        ):
            with self.assertRaises(local.ScopeError):
                local.validate_scope_binding(scope, selection, signer, trust)
        for field, value in (('host', 'darwin-x64'), ('target', 'android-x64'), ('execution', 'interpreter'),
                             ('provenance', 'github'), ('scope', 'unscoped')):
            with self.subTest(field=field), self.assertRaises(local.ScopeError):
                local.parse_scope(ac.canonical_json({**scope, field: value}))

    def test_single_sdk_is_allowed_only_for_explicit_matching_scope(self):
        selected = self.selection
        with self.assertRaisesRegex(sdk.LockError, 'no required custom SDK archive'):
            sdk.from_verified_catalog(self.catalog, selected['catalog_sha256'], selected['dart_sdk_revision'])
        scope = self.scope_path.read_bytes()
        lock = sdk.from_verified_local_catalog(self.catalog, selected['catalog_sha256'],
                                               selected['dart_sdk_revision'], scope)
        rendered = sdk.render(lock)
        with self.assertRaisesRegex(sdk.LockError, 'matching protected local P4 scope'):
            sdk.parse(rendered)
        with self.assertRaisesRegex(sdk.LockError, 'matching protected local P4 scope'):
            sdk.parse(rendered, local_scope_sha256='0' * 64)
        self.assertEqual(sdk.parse(rendered, local_scope_sha256=local.sha256(scope))['assets'].keys(),
                         {'dart-sdk-darwin-arm64.zip'})
        for extra in ('\nbase_url https://local.invalid/release', '\n' + next(row for row in rendered.splitlines()
                if row.startswith('asset ')).replace('darwin-arm64', 'linux-x64')):
            with self.assertRaises(sdk.LockError):
                sdk.parse(rendered + extra + '\n', local_scope_sha256=local.sha256(scope))
        standard = '\n'.join(row for row in rendered.replace('contract_version 3', 'contract_version 2').splitlines()
                             if not row.startswith('local_scope'))
        with self.assertRaisesRegex(sdk.LockError, 'each supported host'):
            sdk.parse(standard)

    def test_standard_staging_rejects_local_provenance_before_authentication(self):
        record = self.root / 'local.json'
        record.write_bytes(self.record)
        validate = mock.Mock()
        with self.assertRaisesRegex(producer.ProducerError, 'invalid producer record fields'):
            producer.stage_distribution(selection=self.build, description=self.description, payload=self.payload,
                records=[record], authenticate=validate, signing_key=self.root / 'irrelevant.pem', trust=b'',
                trust_bundle=b'', custom_base_url='https://local.invalid', official_base_url='https://official.invalid',
                destination=self.root / 'standard-output')
        validate.assert_not_called()

    def test_catalog_demands_four_maven_pairs_and_signed_shared_companions(self):
        local.validate_catalog(self.catalog)
        self.assertTrue(set(local.OFFICIAL) < set(producer.OFFICIAL_COMPANIONS))
        for missing in (*local.OFFICIAL, next(row['path'] for row in self.catalog['artifacts'] if row['path'].endswith('.pom'))):
            with self.subTest(missing=missing), self.assertRaisesRegex(local.ScopeError, 'routes differ'):
                local.validate_catalog({**self.catalog, 'artifacts': [row for row in self.catalog['artifacts']
                                                                    if row['path'] != missing]})
        invalid = [{**row, 'revision': self.selection['engine_revision']} if row['path'] == local.OFFICIAL[0] else row
                   for row in self.catalog['artifacts']]
        with self.assertRaisesRegex(local.ScopeError, 'upstream revision'):
            local.validate_catalog({**self.catalog, 'artifacts': invalid})

    def test_platform_dill_requires_actual_darwin_gn(self):
        row = next(row for row in self.artifacts if row['path'] == local.PLATFORM_DILLS[0])
        wrong_args = {'linux-x64': next(iter(row['component_args'].values()))}
        invalid = local.make_record(self.build, [{**row, 'component_args': wrong_args}
            if item is row else item for item in self.artifacts])
        scope = local.create_scope(self.selection, b'signer policy', b'release trust', invalid)
        with self.assertRaisesRegex(local.ScopeError, 'actual GN target'):
            local.validate_record(invalid, self.selection, self.catalog, scope)

        fields = row['component_args'][local.HOST]['fields']
        args = '\n'.join(f'{key}={value}' for key, value in {**fields, 'target_os': '"linux"'}.items()).encode()
        with self.assertRaisesRegex(producer.ProducerError, 'target_os'):
            producer.check_build_args(self.description, row['path'], local.HOST, args, selection=self.build)

    def test_local_transfer_rejects_modified_custom_binary(self):
        store = installer.Store(self.root, None, self.selection, offline=True, loopback=False)
        for directory, valid in (('preflight', True), ('modified', False)):
            private = self.root / directory
            private.mkdir()
            if valid:
                self.assertEqual(installer._local_transfer(store, private, self.catalog, self.selection, self.scope),
                                 self.record)
            else:
                route = local.SNAPSHOTTERS[0]
                binary = self.payload / materialize_route(route, self.selection['engine_revision'],
                                                         self.selection['toolchain_id'])
                binary.write_bytes(b'x' * binary.stat().st_size)
                with self.assertRaisesRegex(installer.InstallError, 'signed catalog'):
                    installer._local_transfer(store, private, self.catalog, self.selection, self.scope)

    def test_wrong_host_and_online_or_fixture_install_stop_before_store_reads(self):
        args = SimpleNamespace(local_scope=self.scope_path, host='linux-x64', bundle=self.root,
                               offline=True, base_url=None, fixture=False)
        with self.assertRaisesRegex(local.ScopeError, 'native darwin-arm64'):
            installer._local_inputs(args, self.selection)
        with mock.patch.object(local, 'require_host'):
            for overrides in ({'offline': False}, {'fixture': True}, {'base_url': 'https://bad.invalid'},
                              {'bundle': None}):
                with self.subTest(overrides=overrides), self.assertRaisesRegex(installer.InstallError, 'offline non-fixture'):
                    installer._local_inputs(SimpleNamespace(**{**vars(args), **overrides}), self.selection)

    def test_local_sdk_rechecks_fresh_output_inside_the_build_lock(self):
        build = LocalBuild.__new__(LocalBuild)
        build.sdk_output = self.root / 'xcodebuild/ReleaseARM64'

        @contextmanager
        def lock(path):
            self.assertEqual(path, build.sdk_output.parent / '.p4-local-producer-build.lock')
            build.sdk_output.mkdir()
            yield

        with (mock.patch.object(producer, '_destination_lock', side_effect=lock) as acquire,
              mock.patch('build_hardened_artifact_inputs.Build.sdk') as build_sdk):
            with self.assertRaisesRegex(producer.ProducerError, 'fresh SDK output'):
                build.sdk()
            acquire.assert_called_once()
            build_sdk.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'protected POSIX scope path')
    def test_independent_scope_path_rejects_transfer_symlink_and_shared_write(self):
        root = self.root.resolve()
        transfer = root / 'transfer'
        transfer.mkdir()
        protected = root / 'installer-pins'
        protected.mkdir(mode=0o700)
        expected = self.scope_path.read_bytes()
        path = protected / 'scope.json'
        path.write_bytes(expected)
        options = {'transfer': transfer, 'managed_root': root / 'managed', 'installer_uid': os.geteuid()}
        self.assertEqual(local.read_independent_scope(path, **options), expected)
        link = protected / 'alias.json'
        link.symlink_to(path)
        for alias in (link, transfer / 'scope.json'):
            if not alias.is_symlink():
                alias.write_bytes(expected)
            with self.assertRaises(local.ScopeError):
                local.read_independent_scope(alias, **options)
        path.chmod(0o664)
        with self.assertRaisesRegex(local.ScopeError, 'installer-controlled'):
            local.read_independent_scope(path, **options)
        path.chmod(0o644)
        protected.chmod(0o775)
        with self.assertRaisesRegex(local.ScopeError, 'unprotected ancestor'):
            local.read_independent_scope(path, **options)

    @unittest.skipUnless(sys.platform == 'darwin' and platform.machine() == 'arm64', 'native Darwin arm64 bootstrap')
    def test_native_launcher_checks_protected_local_scope_before_dispatch(self):
        root = self.root / self.selection['toolchain_id'][7:] / local.HOST
        internal = root / 'flutter/bin/internal'
        fixture = ac.ROOT / 'flutter/bin/internal'
        lock = sdk.from_verified_local_catalog(self.catalog, self.selection['catalog_sha256'],
                                               self.selection['dart_sdk_revision'], self.scope_path.read_bytes())
        for relative in installer.MUTABLE:
            (root / relative).mkdir(parents=True)
        installer._write(root, 'flutter/bin/cache/engine.stamp', self.selection['engine_revision'].encode())
        installer._write(root, local.SCOPE_PATH, self.scope_path.read_bytes())
        installer._write(root, local.RECORD_PATH, self.record)
        installer._write(root, '.shorebird-install/selection.json', ac.canonical_json(self.selection))
        for prefix in ('bin/internal', 'flutter/bin/internal'):
            files = {
                'shorebird_install.tsv': f'{self.selection["toolchain_id"]}\t{local.HOST}\n'.encode(),
                'shorebird_dart_sdk.pins': sdk.render(lock).encode(),
                'shorebird_artifact_trust.json': b'signer policy', 'shorebird_release_trust.json': b'release trust',
                installer.CATALOG: ac.canonical_json(self.catalog),
                'shorebird_sdk_members.pl': (fixture / 'shorebird_sdk_members.pl').read_bytes(),
                'toolchain_security.json': ac.canonical_json({
                    'schema': 'open-shorebird.toolchain-security', 'contract_version': 2,
                    'toolchain_id': self.selection['toolchain_id'], 'security_profile': 'hardened',
                    'release_root': self.selection['release_root'], 'min_delegations_version': 2,
                    'development_exceptions': False,
                }),
            }
            for name, data in files.items():
                installer._write(root, f'{prefix}/{name}', data)
        index = lock['assets']['dart-sdk-darwin-arm64.zip']['members']['sha256']
        installer._write(root, f'flutter/bin/internal/members/{index}.tsv', b'indexed archive')
        manifest = installer._manifest(root, set(installer._inventory(root)))
        installer._write(root, installer.MANIFEST, manifest)
        command = ['/bin/bash', '-c', 'source "$1"; shorebird_bootstrap_describe "$2"; '
                   'shorebird_bootstrap_verify_installation "$3"', 'test',
                   str(fixture / 'shorebird_bootstrap.sh'), str(internal), str(root)]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        (root / local.SCOPE_PATH).write_text('changed', encoding='utf-8')
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
