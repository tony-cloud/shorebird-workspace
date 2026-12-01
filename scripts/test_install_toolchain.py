#!/usr/bin/env python3
"""Exercise authenticated managed installation and native fixture dispatch."""

import argparse
import concurrent.futures
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

import artifact_members
import install_toolchain as installer
from artifact_routes import sdk_route
from install_toolchain import (
    CATALOG, GRADLE_MAPPING, GRADLE_STATE, IDENTITY, MANIFEST, MUTABLE, PACKAGES, SOURCES, WRITABLE, _archive,
)


SCRIPTS = Path(__file__).resolve().parent
INSTALL = SCRIPTS / 'install_toolchain.py'


def native_host():
    system = platform.system().lower()
    machine = platform.machine().lower()
    return f'{system}-{"arm64" if machine in ("arm64", "aarch64") else "x64"}'


def prepare(fixtures: Path, work: Path, profile: str):
    summary = json.loads((fixtures / 'fixtures.json').read_bytes())['distributions'][profile]
    internal = fixtures / summary['distribution_path'] / 'bin/internal'
    published = internal.parent.parent / 'installer-selection.json'
    if published.exists():
        return published, internal
    descriptor = json.loads((internal / 'toolchain_security.json').read_bytes())
    selection = {
        **{key: summary[key] for key in IDENTITY if key in summary},
        'release_root': descriptor['release_root'],
        'min_delegations_version': descriptor['min_delegations_version'],
        'flutter_version_metadata': {
            'frameworkVersion': '3.44.0',
            'flutterVersion': '3.44.0',
            'frameworkRevision': summary['flutter_revision'],
            'engineRevision': summary['engine_revision'],
            'frameworkCommitDate': '2026-12-01T00:00:00Z',
            'channel': 'stable',
            'repositoryUrl': 'https://example.invalid/flutter.git',
            'dartSdkVersion': '3.11.0',
            'devToolsVersion': '2.50.0',
        },
    }
    destination = work / f'{profile}-selection.json'
    destination.write_text(json.dumps(selection), encoding='utf-8')
    return destination, internal


def command(fixtures, work, profile, host, *, bundle=None, root=None, mode=()):
    selection, pins = prepare(fixtures, work, profile)
    return [sys.executable, str(INSTALL), '--fixture', '--offline',
            '--managed-root', str(root or work), '--host', host,
            '--selection', str(selection), '--signer-trust', str(pins / 'shorebird_artifact_trust.json'),
            '--release-trust', str(pins / 'shorebird_release_trust.json'),
            '--bundle', str(bundle or fixtures / 'store'), *mode]


class InstallerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='shorebird-manage-test.')
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name).resolve()
        self.host = native_host()
        self.selection, _ = prepare(ARGS.fixtures, self.work, 'hardened')
        self.expected = json.loads(self.selection.read_bytes())
        self.identity = self.expected['toolchain_id'][7:]

    def run_command(self, args, *, status=0, extra_env=None):
        env = os.environ.copy()
        for name in ('SHOREBIRD_ORIGIN_MODE', 'SHOREBIRD_ARTIFACT_BASE_URL', 'SHOREBIRD_SECURITY_PROFILE',
                     'SHOREBIRD_TOOLCHAIN_ID', 'SHOREBIRD_DIVERSIFICATION_PROFILE_ID', 'SHOREBIRD_RELEASE_ROOT',
                     'SHOREBIRD_ARTIFACT_OFFLINE', 'FLUTTER_STORAGE_BASE_URL', 'SHOREBIRD_DOWNLOAD_URL'):
            env.pop(name, None)
        env.update(extra_env or {})
        result = subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(result.returncode, status, f'{args}\n{result.stdout}\n{result.stderr}')
        return result

    def installed(self, profile='hardened', *, host=None, mode=()):
        result = self.run_command(command(ARGS.fixtures, self.work, profile, host or self.host, mode=mode))
        root = Path(result.stdout.strip())
        self.assertEqual(root.name, host or self.host)
        self.assertTrue((root / MANIFEST).is_file())
        return root

    def gradle_workspace(self, name='gradle state'):
        owner = str(os.geteuid())
        managed = self.work / 'managed'
        managed.mkdir(exist_ok=True)
        state_root = self.work / name
        state = state_root / self.identity / self.host
        state.mkdir(parents=True, exist_ok=True)
        state.chmod(0o700)
        args = command(ARGS.fixtures, self.work, 'hardened', self.host, root=managed,
                       mode=('--gradle-state-root', str(state_root), '--gradle-user', owner))
        return state, args

    def test_native_entries_use_pinned_sources_and_verify_every_member(self):
        if os.name == 'nt':
            self.skipTest('native fixture Dart executables are POSIX scripts')
        root = self.installed()
        flutter = root / 'flutter/bin/flutter'
        dart = root / 'flutter/bin/dart'
        cli = root / 'bin/shorebird'
        env = {'SHOREBIRD_ARTIFACT_OFFLINE': '1', 'GIT_DIR': str(root / 'absent-git-db'),
               'PUB_CACHE': str(self.work / 'bogus-pub-cache'), 'SHOREBIRD_P2_FIXTURE_EXIT': '37'}
        # The former cache can contain arbitrary clients and startup helpers.
        former = root / f'bin/cache/flutter/{self.expected["flutter_revision"]}/{self.identity}/{self.host}/bin/internal'
        former.mkdir(parents=True)
        (former / 'shared.sh').write_text('exit 91\n')
        (root / 'bin/cache/shorebird.snapshot').write_text('untrusted\n')
        (root / 'flutter/bin/cache/shorebird/state/cli-precache.stamp').write_text('current\n')
        for entry, source, config in (
            (flutter, root / 'flutter/packages/flutter_tools/bin/flutter_tools.dart',
             root / 'flutter/packages/flutter_tools/.dart_tool/package_config.json'),
            (cli, root / 'packages/shorebird_cli/bin/shorebird.dart', root / '.dart_tool/package_config.json'),
        ):
            result = self.run_command([str(entry), '--offline', '', 'two words', '--', '--dart-define=A=B'],
                                      status=37, extra_env=env)
            for value in (str(source), f'--packages={config}', '', 'two words', '--', '--dart-define=A=B'):
                self.assertIn(value, result.stdout.splitlines())
        selected = self.run_command([str(dart), '--version'], status=37, extra_env=env)
        self.assertIn(f'fixture hardened {self.host} dart', selected.stdout)
        for path in (
            root / 'flutter/bin/cache/dart-sdk/bin/dart',
            root / 'flutter/bin/cache/dart-sdk/bin/snapshots/dart2bytecode.dart.snapshot',
            root / 'packages/shorebird_cli/bin/shorebird.dart',
            root / 'flutter/packages/flutter_tools/gradle/build.gradle.kts',
            root / 'flutter/pubspec.lock',
            root / '.dart_tool/package_config.json',
        ):
            with self.subTest(path=path):
                actual = path.read_bytes()
                path.write_bytes(b'{"redirect":"/outside/the/install"}\n')
                result = self.run_command([str(cli), '--version'], status=2, extra_env=env)
                self.assertIn('Installed toolchain verification failed', result.stderr)
                self.assertEqual(result.stdout, '')
                path.write_bytes(actual)
        extra = root / 'packages/shorebird_cli/bin/extra.dart'
        extra.write_text('void main() {}\n')
        result = self.run_command([str(cli), '--version'], status=2, extra_env=env)
        self.assertIn('Unexpected installed member', result.stderr)
        extra.unlink()
        result = self.run_command([str(flutter), '--version'], status=2,
                                  extra_env={**env, 'SHOREBIRD_TOOLCHAIN_ID': ''})
        self.assertIn('disagrees with the installed distribution', result.stderr)

    def test_source_closure_rejects_missing_flutter_workspace_lock(self):
        store = ARGS.fixtures / 'store' / 'shorebird/toolchains' / self.identity
        source = artifact_members.measure_zip(store / SOURCES)
        deps = artifact_members.measure_zip(store / PACKAGES)
        installer._paths(source, deps)
        source.pop('flutter/pubspec.lock')
        with self.assertRaisesRegex(installer.InstallError, r'missing installed tool input: flutter/pubspec\.lock'):
            installer._paths(source, deps)

    def test_corrupt_or_missing_inputs_never_publish(self):
        toolchain = Path('shorebird/toolchains') / self.identity
        stored = ARGS.fixtures / 'store' / toolchain
        catalog = json.loads((stored / CATALOG).read_bytes())
        routes = {entry['path']: entry for entry in catalog['artifacts']}
        for damaged in (
            SOURCES,
            PACKAGES,
            f'members/{routes[SOURCES]["members"]["sha256"]}.tsv',
        ):
            with self.subTest(damaged=damaged):
                bundle = self.work / 'staging-inputs'
                local = bundle / toolchain
                shutil.copytree(stored, local)
                target = local / damaged
                source = target.read_bytes()
                target.write_bytes(bytes([source[0] ^ 1]) + source[1:])
                result = self.run_command(command(ARGS.fixtures, self.work, 'hardened', self.host, bundle=bundle),
                                          status=2)
                self.assertIn('transfer differs', result.stderr)
                self.assertFalse((self.work / self.identity / self.host).exists())
                shutil.rmtree(bundle)
        result = self.run_command(command(ARGS.fixtures, self.work, 'hardened', self.host, bundle=self.work / 'no store'),
                                  status=2)
        self.assertIn('missing local transfer input', result.stderr)
        self.assertFalse((self.work / self.identity / self.host).exists())

    def test_interrupted_concurrent_publish_and_repair(self):
        if os.name == 'nt':
            self.skipTest('host lacks the POSIX atomic directory exchange')
        args = command(ARGS.fixtures, self.work, 'hardened', self.host)
        interrupt = '''
import os, sys
sys.path.insert(0, sys.argv.pop(1))
import install_toolchain as installer
extract = installer._extract
def stop(*args, **kwargs):
    extract(*args, **kwargs)
    os._exit(91)
installer._extract = stop
installer.main()
'''
        self.run_command([sys.executable, '-c', interrupt, str(SCRIPTS), *args[2:]], status=91)
        directory = self.work / self.identity
        self.assertFalse((directory / self.host).exists())
        self.assertTrue(list(directory.glob(f'.{self.host}.stage-*')))
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            first = pool.submit(self.run_command, args)
            peer = pool.submit(self.run_command, args)
            diversified = pool.submit(self.run_command, command(ARGS.fixtures, self.work, 'hardened-diversified', self.host))
            self.assertEqual(first.result().stdout, peer.result().stdout)
            other = Path(diversified.result().stdout.strip())
        self.assertFalse(list(directory.glob(f'.{self.host}.stage-*')))
        root = directory / self.host
        self.assertNotEqual(root, other)
        self.assertEqual((root / 'flutter/bin/cache/engine.stamp').read_bytes(),
                         (other / 'flutter/bin/cache/engine.stamp').read_bytes())
        changed = root / 'packages/shorebird_cli/bin/shorebird.dart'
        expected = changed.read_bytes()
        changed.write_bytes(b'local change\n')
        self.run_command(args, status=2)
        self.run_command([*args, '--repair'], status=2)
        self.assertEqual(changed.read_bytes(), b'local change\n')
        self.run_command([*args, '--repair', '--quiesced'])
        self.assertEqual(changed.read_bytes(), expected)

    def test_protected_cache_mapping_and_modes(self):
        if os.name == 'nt':
            self.skipTest('POSIX owner/group modes')
        root = self.installed(mode=('--cache-writer', str(os.getgid())))
        for name in WRITABLE:
            target = root / name
            self.assertTrue(target.stat().st_mode & 0o020)
            self.assertEqual(target.stat().st_gid, os.getgid())
        for name in MUTABLE:
            target = root / name
            self.assertFalse(target.parent.stat().st_mode & 0o022)
        for relative in ('bin/shorebird', 'flutter/bin/cache/dart-sdk/bin/dart',
                         'flutter/packages/flutter_tools/gradle/build.gradle.kts', '.dart_tool/package_config.json'):
            path = root / relative
            self.assertFalse(path.stat().st_mode & 0o022)
            self.assertTrue(all(not ancestor.stat().st_mode & 0o022 for ancestor in path.parents if root in ancestor.parents))
        self.assertEqual(os.readlink(root / 'flutter/bin/cache/pkg'), 'shorebird/working/pkg')
        self.assertEqual(os.readlink(root / 'flutter/bin/cache/flutter_web_sdk'), 'shorebird/working/flutter_web_sdk')

    def test_existing_winner_must_match_directories_and_permission_policy(self):
        if os.name == 'nt':
            self.skipTest('POSIX permission-mode fixture')
        root = self.installed()
        install = command(ARGS.fixtures, self.work, 'hardened', self.host)
        unexpected = root / 'packages/shorebird_cli/unsigned-empty'
        unexpected.mkdir()
        self.run_command(install, status=2)
        unexpected.rmdir()
        entry = root / 'bin/shorebird'
        entry.chmod(0o777)
        self.run_command(install, status=2)
        entry.chmod(0o755)
        self.run_command([*install, '--cache-writer', str(os.getgid())], status=2)
        result = self.run_command(
            [*install, '--cache-writer', str(os.getgid()), '--repair', '--quiesced'], status=2)
        self.assertIn('repair requires the same runtime accounts', result.stderr)
        self.run_command(install)

    def test_windows_acl_policy_grants_both_runtime_accounts_only_the_required_paths(self):
        owners = {'S-1-5-18', 'S-1-5-32-544', 'S-1-5-21-1-2-3-500'}
        writer = 'S-1-5-21-1-2-3-1100'
        gradle_user = 'S-1-5-21-1-2-3-1101'
        with patch.object(installer, '_windows_owners', return_value=owners), \
             patch.object(installer, '_windows_icacls') as icacls:
            installer._windows_permissions(self.work, writer, gradle_user)
        public = icacls.call_args_list[0].args
        self.assertEqual(public[0], self.work)
        self.assertIn('/inheritancelevel:r', public)
        self.assertIn(f'*{writer}:(OI)(CI)(RX)', public)
        self.assertIn(f'*{gradle_user}:(OI)(CI)(RX)', public)
        self.assertFalse(any('(M)' in str(value) for value in public))
        writable = icacls.call_args_list[1:]
        self.assertEqual({call.args[0] for call in writable}, {self.work / path for path in WRITABLE})
        for call in writable:
            for principal in (writer, gradle_user):
                self.assertIn(f'*{principal}:(WD,AD,REA,WEA,WA)', call.args)
                self.assertIn(f'*{principal}:(OI)(CI)(IO)(M)', call.args)
        with self.assertRaisesRegex(ValueError, 'distinct from the artifact cache writer'):
            installer._windows_runtime_readers(writer, writer, owners)

    def test_posix_gradle_user_must_be_in_the_configured_cache_group(self):
        if os.name == 'nt':
            self.skipTest('POSIX account group fixture')
        from types import SimpleNamespace
        args = SimpleNamespace(cache_writer='22', cache_writer_uid=4000, gradle_user='4001', fixture=True)
        with patch('pwd.getpwuid', side_effect=lambda uid: SimpleNamespace(pw_name=str(uid), pw_gid=30)), \
             patch.object(os, 'getgrouplist', side_effect=lambda name, _: [22] if name == '4000' else [30]):
            with self.assertRaisesRegex(ValueError, 'Gradle caller UID 4001 must belong to cache group 22'):
                installer._runtime_access(args, self.work)

    def test_stage_is_private_before_transfer_and_cannot_rebless_changed_bytes(self):
        install = command(ARGS.fixtures, self.work, 'hardened', self.host)
        probe = '''
import sys
sys.path.insert(0, sys.argv.pop(1))
import install_toolchain as installer
protect = installer._protect_private_stage
obtain = installer.Store.obtain
permissions = installer._permissions
private_stages = set()
def mark_private(path):
    assert list(path.iterdir()) == []
    protect(path)
    private_stages.add(path)
def check_transfer(self, relative, output, **kwargs):
    assert output.parent in private_stages
    return obtain(self, relative, output, **kwargs)
def change_after_acl(stage, writer, gradle_user):
    permissions(stage, writer, gradle_user)
    (stage / 'packages/shorebird_cli/bin/shorebird.dart').write_text('untrusted staged change')
installer._protect_private_stage = mark_private
installer.Store.obtain = check_transfer
installer._permissions = change_after_acl
installer.main()
'''
        result = self.run_command([sys.executable, '-c', probe, str(SCRIPTS), *install[2:]], status=2)
        self.assertIn('staged toolchain changed while applying the deployment permissions', result.stderr)
        self.assertFalse((self.work / self.identity / self.host).exists())

    def test_acl_grant_in_parent_or_winner_is_refused(self):
        if sys.platform != 'darwin':
            self.skipTest('macOS extended ACL fixture')
        install = command(ARGS.fixtures, self.work, 'hardened', self.host)
        try:
            subprocess.run(['/bin/chmod', '+a', 'everyone allow add_file', str(self.work)], check=True)
            result = self.run_command(install, status=2)
            self.assertIn('deployment ancestors grant write', result.stderr)
            self.assertFalse((self.work / self.identity / self.host).exists())
        finally:
            subprocess.run(['/bin/chmod', '-N', str(self.work)], check=True)
        installed = self.installed()
        entry = installed / 'bin/shorebird'
        try:
            subprocess.run(['/bin/chmod', '+a', 'everyone allow write', str(entry)], check=True)
            self.run_command(install, status=2)
        finally:
            subprocess.run(['/bin/chmod', '-N', str(entry)], check=True)
        self.run_command(install)

    def test_cryptographically_matching_sdk_requires_runtime_members(self):
        zip_path = self.work / 'input.zip'
        with zipfile.ZipFile(zip_path, 'w') as archive:
            archive.writestr('dart-sdk/version', '3.44.0\n')
        digest = zip_path.read_bytes()
        index = artifact_members.render(artifact_members.measure_zip(zip_path, sdk_host=self.host))
        pin = {'sha256': sha256(digest).hexdigest(), 'size': len(digest),
               'members': {'sha256': sha256(index).hexdigest(), 'size': len(index)}}

        class SuppliedObjects:
            def obtain(self, relative, destination, **kwargs):
                destination.write_bytes(index if relative.startswith('members/') else digest)

        route = sdk_route(self.host)
        with self.assertRaisesRegex(ValueError, 'missing regular member dart-sdk/bin/'):
            _archive(SuppliedObjects(), self.work, route, route.replace('$engine', 'a' * 40), pin, self.host)

    def test_gradle_state_is_separate_protected_and_pinned_for_repairs(self):
        if os.name == 'nt':
            self.skipTest('POSIX Gradle state topology fixture')
        state, args = self.gradle_workspace()
        state.rmdir()
        self.run_command(args, status=2)
        state.mkdir()
        state.chmod(0o770)
        self.run_command(args, status=2)
        state.chmod(0o700)
        root = Path(self.run_command(args).stdout.strip())
        target = root / GRADLE_MAPPING
        self.assertTrue(target.is_symlink())
        self.assertEqual(target.resolve(), state)
        self.assertEqual(json.loads((root / GRADLE_STATE).read_bytes())['path'], str(state))
        (target / 'compiled').write_text('state owned by the Gradle caller')
        self.run_command(args)
        self.run_command([str(root / 'flutter/bin/dart'), '--version'])
        _, other_args = self.gradle_workspace('other gradle state')
        result = self.run_command([*other_args, '--repair', '--quiesced'], status=2)
        self.assertIn('repair requires the same trusted Gradle state path and caller', result.stderr)
        self.assertEqual(target.resolve(), state)

    def test_os_sandbox_cache_writer(self):
        if not ARGS.sandbox or sys.platform != 'darwin' or not shutil.which('sandbox-exec'):
            self.skipTest('optional macOS cache-writer sandbox')
        state, args = self.gradle_workspace()
        root = Path(self.run_command(args).stdout.strip())
        protected = (
            '(require-any '
            f'(subpath {json.dumps(str(root), ensure_ascii=False)}) '
            f'(subpath {json.dumps(str(state), ensure_ascii=False)}))'
        )
        children = ' '.join('(subpath ' + json.dumps(str(root / name), ensure_ascii=False) + ')'
                            for name in MUTABLE)
        profile = (
            '(version 1)(allow default)'
            f'(deny file-write* (require-all {protected} (require-not (require-any {children}))))'
        )
        probe = '''
import sys
from pathlib import Path
root = Path(sys.argv[1])
for name in ('bin/cache/status', 'flutter/bin/cache/downloads/object',
             'flutter/bin/cache/shorebird/state/artifact.stamp'):
    (root / name).write_text('writable')
for name in ('bin/shorebird', 'bin/internal/shorebird_bootstrap.sh',
             'flutter/bin/cache/dart-sdk/bin/dart',
             'flutter/packages/flutter_tools/gradle/build.gradle.kts'):
    try:
        (root / name).unlink()
    except PermissionError:
        continue
    raise SystemExit(f'protected entry was replaceable: {name}')
try:
    (root / 'flutter/bin/cache').rename(root / 'flutter/bin/replaced-cache')
except PermissionError:
    pass
else:
    raise SystemExit('protected cache parent was replaceable')
try:
    (root / 'flutter/packages/flutter_tools/gradle/.gradle/protected').write_text('outside cache')
except PermissionError:
    print('OS sandbox denied protected entries, parent replacement and Gradle state; cache writes succeeded')
else:
    raise SystemExit('external Gradle workspace was writable')
'''
        result = subprocess.run(['sandbox-exec', '-p', profile, sys.executable, '-c', probe, str(root)],
                                text=True, capture_output=True)
        if 'Operation not permitted' in result.stderr and 'sandbox_apply' in result.stderr:
            self.skipTest(result.stderr.strip())
        self.assertEqual(result.returncode, 0, result.stderr)
        print(result.stdout.strip())

    def test_real_dart_reads_installed_locked_resource_offline(self):
        if not ARGS.real_dart or sys.platform != 'darwin' or not shutil.which('sandbox-exec'):
            self.skipTest('optional real Dart fixture with macOS network sandbox')
        root = self.installed()
        probe = self.work / 'read_resource.dart'
        probe.write_text('''
import 'dart:io';
import 'dart:isolate';
import 'package:fixture_resource/fixture_resource.dart';

Future<void> main() async {
  if (!fixture) throw StateError('import failed');
  final file = await Isolate.resolvePackageUri(
    Uri.parse('package:fixture_resource/fixture_resource.dart'),
  );
  final resource = File.fromUri(file!.resolve('../assets/fixture.txt'));
  if (resource.readAsStringSync() != 'signed fixture resource\\n') {
    throw StateError('resource differs from the installed package');
  }
  try {
    final connection = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    await connection.close();
    throw StateError('network unexpectedly available');
  } on SocketException {
    print('read the installed resource with network denied');
  }
}
''', encoding='utf-8')
        cache = self.work / 'empty-pub'
        cache.mkdir()
        for config in (root / '.dart_tool/package_config.json',
                       root / 'flutter/packages/flutter_tools/.dart_tool/package_config.json'):
            result = subprocess.run(['sandbox-exec', '-p', '(version 1)(allow default)(deny network*)',
                                     str(ARGS.real_dart), f'--packages={config}', str(probe)],
                                    env={**os.environ, 'PUB_CACHE': str(cache)}, capture_output=True, text=True)
            if 'Operation not permitted' in result.stderr and 'sandbox_apply' in result.stderr:
                self.skipTest(result.stderr.strip())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('read the installed resource with network denied', result.stdout)
        self.assertEqual(list(cache.iterdir()), [])


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('fixtures', type=lambda value: Path(value).resolve())
    cli.add_argument('--prepare', type=Path, help='output a fixture selection and bootstrapped host root')
    cli.add_argument('--host')
    cli.add_argument('--sandbox', action='store_true')
    cli.add_argument('--real-dart', type=Path, help='trusted host Dart for the installed package graph fixture')
    ARGS, remaining = cli.parse_known_args()
    if ARGS.prepare:
        work = ARGS.prepare.resolve()
        work.mkdir(parents=True, exist_ok=True)
        result = subprocess.run(command(ARGS.fixtures, work, 'hardened', ARGS.host or native_host()), check=True)
    else:
        unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
