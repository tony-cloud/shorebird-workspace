"""Exercise direct installation up to the native image publisher."""

import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

import artifact_catalog as catalog
import artifact_members as members
import install_toolchain as installer
import p4_local_scope as local
import signed_ios_overlay as binding


@unittest.skipUnless(os.name == 'posix', 'Apple deployment requires POSIX file modes')
class SignedIosInstallerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.stage = self.root / 'stage'
        self.stage.mkdir()
        self.args = SimpleNamespace(
            apple_signed_ios=True, host=local.HOST, offline=True, fixture=False, repair=False, quiesced=False,
            bundle=self.root / 'store', base_url=None, local_scope=self.root / 'scope.json',
            signer_trust=self.root / 'signer.json', release_trust=self.root / 'release.json',
            apple_signing_identity='A' * 40, apple_bootstrap_sources_sha256='b' * 64,
            apple_mount=self.root / 'mount', apple_state=self.root / 'state', managed_root=self.root / 'output')
        self.args.apple_state.mkdir(mode=0o700)
        self.args.managed_root.mkdir(mode=0o700)
        self.args.signer_trust.write_bytes(b'signer')
        self.args.release_trust.write_bytes(b'release')
        self.selection = {
            'toolchain_id': 'sha256:' + 'c' * 64, 'catalog_sha256': 'd' * 64,
            'security_profile': 'hardened', 'diversification_profile_id': None,
            'engine_revision': '1' * 40, 'flutter_revision': '2' * 40, 'cli_revision': '3' * 40,
            'flutter_version_metadata': {'frameworkVersion': '1.0', 'frameworkCommitDate': '2026-01-01'},
            'release_root': 'cm9vdA==', 'min_delegations_version': 1,
        }
        self.scope = self.make_scope(local.IOS_SCOPE)
        self.args.apple_scope_sha256 = local.sha256(self.scope)

    def make_scope(self, kind):
        return catalog.canonical_json(local.create_scope(self.selection, b'signer', b'release', b'record', kind=kind))

    def test_signed_mode_requires_an_explicit_offline_unprivileged_install(self):
        with (mock.patch.object(local, 'require_host') as host,
              mock.patch.object(os, 'getuid', return_value=501),
              mock.patch.object(os, 'geteuid', return_value=501)):
            self.assertTrue(installer._signed_apple_mode(self.args))
            host.assert_called_once_with(local.HOST)
            for change in ({'apple_signed_ios': False}, {'apple_signed_macos': True}, {'apple_build_uid': 502}, {'cache_writer': '2'},
                           {'cache_writer_uid': 2}, {'gradle_user': '3'}, {'gradle_state_root': self.root},
                           {'offline': False}, {'base_url': 'https://bad.invalid'}, {'bundle': None},
                           {'fixture': True}, {'repair': True}, {'quiesced': True}, {'local_scope': None},
                           {'apple_signing_identity': '-'}, {'apple_bootstrap_sources_sha256': ''},
                           {'apple_bootstrap_sources_sha256': None},
                           {'apple_scope_sha256': 'A' * 64}, {'apple_mount': None}):
                with self.subTest(change=change), self.assertRaises(installer.InstallError):
                    installer._signed_apple_mode(SimpleNamespace(**(vars(self.args) | change)))
            with mock.patch.object(os, 'geteuid', return_value=0), self.assertRaisesRegex(ValueError, 'unprivileged'):
                installer._signed_apple_mode(self.args)

    def test_signed_scope_requires_the_independent_digest_and_exact_ios_binding(self):
        with mock.patch.object(local, 'read_independent_scope', return_value=self.scope) as read:
            self.assertEqual(installer._signed_apple_inputs(self.args, self.selection)[:3],
                             (self.scope, b'signer', b'release'))
            with self.assertRaisesRegex(local.ScopeError, 'differs'):
                installer._signed_apple_inputs(self.args, self.selection | {'catalog_sha256': 'e' * 64})
            for kind in (local.SCOPE, local.APPLE_SCOPE):
                read.return_value = self.make_scope(kind)
                with self.assertRaisesRegex(installer.InstallError, 'independent SHA-256'):
                    installer._signed_apple_inputs(self.args, self.selection)
                self.args.apple_scope_sha256 = local.sha256(read.return_value)
                with self.assertRaisesRegex(installer.InstallError, 'ios-arm64'):
                    installer._signed_apple_inputs(self.args, self.selection)

    def test_signed_macos_requires_exact_independent_scope_and_separate_deployment(self):
        self.args.apple_signed_ios = False
        self.args.apple_signed_macos = True
        with (mock.patch.object(local, 'require_host'), mock.patch.object(os, 'getuid', return_value=501),
              mock.patch.object(os, 'geteuid', return_value=501)):
            self.assertEqual(installer._signed_apple_mode(self.args), installer.MACOS)
        with mock.patch.object(local, 'read_independent_scope') as read:
            for kind in (local.IOS_SCOPE, local.SCOPE):
                read.return_value = self.make_scope(kind)
                self.args.apple_scope_sha256 = local.sha256(read.return_value)
                with self.subTest(kind=kind), self.assertRaisesRegex(installer.InstallError, 'macos-arm64'):
                    installer._signed_apple_inputs(self.args, self.selection)
            read.return_value = self.make_scope(local.APPLE_SCOPE)
            self.args.apple_scope_sha256 = local.sha256(read.return_value)
            scope, signer, trust, parsed = installer._signed_apple_inputs(self.args, self.selection)
            self.assertEqual((scope, signer, trust), (read.return_value, b'signer', b'release'))
            self.assertEqual(parsed['scope'], local.APPLE_SCOPE)
            self.args.release_trust.write_bytes(b'other')
            with self.assertRaisesRegex(local.ScopeError, 'differs'):
                installer._signed_apple_inputs(self.args, self.selection)
        archive, verified, expected = self.bootstrap()
        with (mock.patch.object(binding, '_R2_ARCHIVE', self.args.apple_bootstrap_sources_sha256),
              self.assertRaisesRegex(installer.InstallError, 'frozen iOS')):
            installer._signed_apple_overlay(self.args, self.stage, self.selection, expected, 'a' * 64, archive, verified)
        raw = installer._signed_apple_overlay(self.args, self.stage, self.selection, expected, 'a' * 64, archive, verified)
        record = catalog.strict_loads(raw)
        self.assertEqual(record['layout'], 'shorebird-apple-signed-macos-v1')
        self.assertEqual(record['scope'], local.APPLE_SCOPE)
        self.assertEqual(record['scope_sha256'], local.sha256(scope))
        self.assertEqual(record['overlay']['kind'], 'identity-only')
        self.assertEqual(record['overlay']['bootstrap_sources_sha256'], self.args.apple_bootstrap_sources_sha256)

    def test_volume_rejects_boot_noowners_remote_and_read_only(self):
        fs = installer.apple_fs
        mount = SimpleNamespace(type_name=b'apfs', mounted_at=b'/Volumes/Test', flags=fs.MNT_LOCAL,
                                extended_flags=0, filesystem_id=(10, 11))
        root = Path('/Volumes/Test/output')
        with mock.patch.object(fs, '_mount', return_value=mount):
            self.assertEqual(installer.signed_apple_volume(root), (10, 11))
            for change in ({'type_name': b'exfat'}, {'flags': 0}, {'flags': fs.MNT_LOCAL | fs.MNT_IGNORE_OWNERSHIP},
                           {'flags': fs.MNT_LOCAL | fs.MNT_RDONLY}, {'flags': fs.MNT_LOCAL | fs.MNT_ROOTFS},
                           {'extended_flags': fs.MNT_EXT_ROOT_DATA_VOL}, {'mounted_at': b'/System/Volumes/Data'}):
                with (self.subTest(change=change), mock.patch.dict(vars(mount), change),
                      self.assertRaisesRegex(installer.InstallError, 'external APFS')):
                    installer.signed_apple_volume(root)

    def test_rejects_shared_linked_or_overlapping_state(self):
        with (mock.patch.object(installer, 'signed_apple_volume', return_value=(1, 2)),
              mock.patch.object(installer, '_protect_parent'), mock.patch.object(installer, '_mac_acl', return_value=[])):
            installer._signed_apple_paths(self.args)
            self.args.apple_state.chmod(0o750)
            with self.assertRaisesRegex(installer.InstallError, '0700'):
                installer._signed_apple_paths(self.args)
            self.args.apple_state.chmod(0o700)
            link = self.root / 'alias'
            link.symlink_to(self.args.apple_state)
            for state in (link, self.args.managed_root, self.args.apple_mount / 'state'):
                with self.subTest(state=state), self.assertRaises(installer.InstallError):
                    installer._signed_apple_paths(SimpleNamespace(**(vars(self.args) | {'apple_state': state})))

    def test_catalog_requires_the_approved_bootstrap_sources_before_extraction(self):
        pin = self.args.apple_bootstrap_sources_sha256
        installer._signed_apple_sources({installer.SOURCES: {'sha256': pin}}, pin)
        for routes in ({}, {installer.SOURCES: {'sha256': 'f' * 64}}):
            with self.subTest(routes=routes), self.assertRaisesRegex(installer.InstallError, 'bootstrap sources'):
                installer._signed_apple_sources(routes, pin)

    def bootstrap(self, overrides=None):
        cli = Path(__file__).resolve().parents[1] / 'shorebird'
        files = {name: ((cli.parent if name.startswith('flutter/') else cli) / name).read_bytes()
                 for name in binding.IDENTITY_FILES}
        files[binding.RELEASER] = (cli / binding.RELEASER).read_bytes()
        files.update(overrides or {})
        archive = self.root / 'bootstrap-sources.zip'
        with zipfile.ZipFile(archive, 'w') as output:
            for name, data in files.items():
                output.writestr(name, data)
                source = self.stage / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(data)
        self.args.apple_bootstrap_sources_sha256 = local.sha256(archive.read_bytes())
        entry = {'path': installer.SOURCES, 'sha256': self.args.apple_bootstrap_sources_sha256,
                 'size': archive.stat().st_size}
        return archive, {'artifacts': [entry]}, members.measure_zip(archive)

    def test_identity_only_substitutions_and_deployment_record(self):
        archive, verified, expected = self.bootstrap()
        original = expected.copy()
        record = installer._signed_apple_overlay(self.args, self.stage, self.selection, expected, 'a' * 64,
                                                archive, verified)
        self.assertEqual(len(binding.IDENTITY_FILES), 5)
        self.assertEqual(expected[binding.RELEASER], original[binding.RELEASER])
        self.assertEqual(local.sha256((self.stage / binding.RELEASER).read_bytes()), binding.SIGNED_RELEASE_SHA256)
        changes = {}
        with zipfile.ZipFile(archive) as sources:
            for name in binding.IDENTITY_FILES:
                final = sources.read(name).replace(binding.IDENTITY_TOKEN, self.args.apple_signing_identity.encode())
                self.assertEqual((self.stage / name).read_bytes(), final)
                self.assertEqual(expected[name], members.Member('F', len(final), local.sha256(final)))
                changes[name] = {'old_sha256': original[name].sha256, 'new_sha256': local.sha256(final)}
        audit = {
            'schema_version': 2, 'kind': 'identity-only',
            'bootstrap_sources_sha256': self.args.apple_bootstrap_sources_sha256,
            'cli_revision': self.selection['cli_revision'], 'flutter_revision': self.selection['flutter_revision'],
            'files': changes,
        }
        self.assertEqual(record, catalog.canonical_json({
            'schema_version': 1, 'layout': installer.SIGNED_IOS_LAYOUT, 'build_uid': os.geteuid(),
            'toolchain_id': self.selection['toolchain_id'], 'scope': local.IOS_SCOPE,
            'scope_sha256': self.args.apple_scope_sha256, 'sdk_members_sha256': 'a' * 64,
            'selection_sha256': local.sha256(catalog.canonical_json(self.selection)),
            'catalog_sha256': self.selection['catalog_sha256'], 'overlay': audit,
            'overlay_sha256': local.sha256(catalog.canonical_json(audit)), 'state': str(self.args.apple_state),
            'signing_identity': self.args.apple_signing_identity,
        }))

    def test_r2_reconciles_both_flutter_corrections_with_installed_inventory(self):
        files = {}
        for name in binding.IDENTITY_FILES:
            files[name] = b'/usr/bin/codesign ' + binding._ARGV[Path(name).suffix][0] + b'\n' + binding.IDENTITY_TOKEN
        preimages = {name: local.sha256(data) for name, data in files.items()}
        changes = {}
        for name, (_, _, edits) in binding._r2_changes().items():
            files[name] = b''.join(original for original, _ in edits)
            fixed = b''.join(bound for _, bound in edits)
            changes[name] = (local.sha256(files[name]), local.sha256(fixed), edits)
        current = (Path(__file__).resolve().parents[1] / 'shorebird' / binding.RELEASER).read_bytes()
        files[binding.RELEASER] = current.replace(
            b'https://github.com/tony-cloud/shorebird/issues/4270',
            b'https://github.com/shorebirdtech/shorebird/issues/4270',
        )
        self.assertEqual(local.sha256(files[binding.RELEASER]), binding._R2_RELEASE_SHA256)
        archive, verified, expected = self.bootstrap(files)
        pin = self.args.apple_bootstrap_sources_sha256
        with self.assertRaisesRegex(binding.OverlayError, 'signed distribution IPA'):
            binding.audit(archive, pin, self.selection, verified, self.args.apple_signing_identity)
        with (mock.patch.multiple(binding, _R2_ARCHIVE=pin, _R2_PREIMAGES=preimages),
              mock.patch.object(binding, '_r2_changes', return_value=changes)):
            raw = installer._signed_apple_overlay(self.args, self.stage, self.selection, expected, 'a' * 64,
                                                archive, verified)
            audit = binding.audit(archive, pin, self.selection, verified, self.args.apple_signing_identity)
        record = catalog.strict_loads(raw)
        self.assertEqual(record['overlay'], audit)
        self.assertEqual(record['overlay_sha256'], local.sha256(catalog.canonical_json(audit)))
        self.assertEqual(audit['files'].keys(), {*binding.IDENTITY_FILES, binding.R2_TARGET, binding.R2_PROVIDER})
        for name, (before, after, edits) in changes.items():
            fixed = b''.join(bound for _, bound in edits)
            self.assertEqual(audit['files'][name], {'old_sha256': before, 'new_sha256': after})
            self.assertEqual(expected[name], members.Member('F', len(fixed), after))
            self.assertEqual((self.stage / name).read_bytes(), fixed)

    def test_rejects_changed_policy_placeholder_or_authenticated_member(self):
        identity = binding.IDENTITY_FILES[0]
        for changes in ({binding.RELEASER: b'changed policy'}, {identity: b'no token'},
                        {identity: binding.IDENTITY_TOKEN * 2}, {}):
            archive, verified, expected = self.bootstrap(changes)
            if not changes:
                expected[identity] = members.Member('F', 3, local.sha256(b'bad'))
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                installer._signed_apple_overlay(self.args, self.stage, self.selection, expected, 'a' * 64,
                                               archive, verified)

    def test_rejects_unbound_target_specific_dart_requirement(self):
        name = binding.IDENTITY_FILES[2]
        original = (Path(__file__).resolve().parents[1] / 'shorebird' / name).read_bytes()
        for part in (b'requirement = target._requirement;', b'"org.open-shorebird.signed-$name-cli"',
                     b'and certificate leaf = H"$_signedAppleIdentity"'):
            with self.subTest(part=part):
                self.assertEqual(original.count(part), 1)
                archive, verified, expected = self.bootstrap({name: original.replace(part, b'other')})
                with self.assertRaisesRegex(binding.OverlayError, 'target-specific codesign requirement'):
                    installer._signed_apple_overlay(self.args, self.stage, self.selection, expected,
                                                    'a' * 64, archive, verified)

    def stage_install(self, root):
        expected = {}
        with mock.patch.object(installer.sdk_lock, 'render', return_value='lock v3'):
            installer._install_overlay(root, self.selection, local.HOST, b'catalog', b'signature', b'signer',
                                       b'release', {}, [], apple=True, signed_state=self.args.apple_state,
                                       expected=expected)
        for name in ('flutter/bin/cache/dart-sdk/bin/dart', 'flutter/bin/cache/artifacts/engine/ios-release/ios_linker'):
            tool = root / name
            tool.parent.mkdir(parents=True)
            tool.write_bytes(b'tool')
            tool.chmod(0o755)
            expected[name] = members.Member('F', 4, local.sha256(b'tool'), True)
        return expected

    def test_only_verified_read_only_inventory_reaches_publisher(self):
        expected = self.stage_install(self.stage)
        (self.args.apple_state / 'stamp').write_bytes(b'mutable')
        destination = self.args.apple_mount / self.selection['toolchain_id'][7:] / local.HOST

        def publish(stage, **kwargs):
            self.assertEqual(kwargs, {'identity': self.args.apple_signing_identity, 'mount': self.args.apple_mount,
                                      'toolchain_id': self.selection['toolchain_id'], 'output': self.args.managed_root,
                                      'scope': local.IOS_SCOPE})
            data = (stage / installer.MANIFEST).read_bytes()
            self.assertEqual(data, installer._manifest(stage, set(expected), mutable=()))
            self.assertNotIn((installer.APPLE_STATE + '/stamp').encode(), data)
            target = os.fsencode(self.args.apple_state)
            self.assertIn(f'L\t{len(target)}\t{local.sha256(target)}\t{installer.APPLE_STATE}\n'.encode(), data)
            self.assertEqual((stage / installer.APPLE_STATE).with_name('layout').read_text(),
                             installer.SIGNED_IOS_LAYOUT + '\n')
            for name, path, directory in installer._fixed_paths(stage, mutable=()):
                if not path.is_symlink():
                    mode = 0o555 if directory or name.endswith(('/dart', '/ios_linker')) else 0o444
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, name)
            return destination

        with (mock.patch.dict(sys.modules, {'signed_ios_launcher': SimpleNamespace(publish=publish)}),
              mock.patch.object(installer, '_signed_apple_paths')):
            self.assertEqual(installer._publish_signed_apple(self.args, self.stage, self.selection, expected), destination)
        self.assertEqual(stat.S_IMODE(self.stage.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.args.apple_state.stat().st_mode), 0o700)

    def test_injected_or_changed_inputs_never_reach_publisher(self):
        publisher = mock.Mock()
        with mock.patch.dict(sys.modules, {'signed_ios_launcher': publisher}):
            for case, name in (
                ('sdk', 'flutter/bin/cache/dart-sdk/bin/dart'),
                ('artifact', 'flutter/bin/cache/artifacts/engine/ios-release/ios_linker'),
                ('catalog', 'flutter/bin/internal/' + installer.CATALOG),
                ('mode', 'flutter/bin/cache/dart-sdk/bin/dart'),
                ('state', installer.APPLE_STATE), ('extra', 'extra.dart'),
            ):
                root = self.root / ('stage-' + case)
                expected = self.stage_install(root)
                path = root / name
                if case == 'state':
                    path.unlink()
                    path.symlink_to(self.root)
                elif case == 'mode':
                    path.chmod(0o644)
                else:
                    path.write_bytes(b'fake')
                with self.subTest(case=case), self.assertRaisesRegex(installer.InstallError, 'inventory'):
                    installer._publish_signed_apple(self.args, root, self.selection, expected)
            publisher.publish.assert_not_called()


if __name__ == '__main__':
    unittest.main()
