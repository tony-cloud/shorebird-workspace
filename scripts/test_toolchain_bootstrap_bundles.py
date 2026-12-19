#!/usr/bin/env python3

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import zipfile
import zlib

import artifact_members as am
import toolchain_bootstrap_bundles as bundles


class BundlesTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.home = self.root / 'home'
        self.home.mkdir()
        self.env = bundles._git_environment(self.home, local=True)

    def write(self, directory: Path, name: str, data: str) -> Path:
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding='utf-8')
        return path

    def git(self, directory: Path, *arguments: str) -> str:
        return subprocess.check_output(['git', '-C', str(directory), *arguments],
                                       env=self.env, stderr=subprocess.PIPE, text=True).strip()

    def origin(self) -> tuple[Path, str]:
        repo = self.root / 'origin'
        repo.mkdir()
        self.git(repo, 'init', '--template=')
        self.git(repo, 'config', 'user.name', 'Bundle Tests')
        self.git(repo, 'config', 'user.email', 'bundle-tests@example.invalid')
        self.write(repo, 'packages/git_fixture/pubspec.yaml', self.spec('git_fixture'))
        self.write(repo, 'packages/git_fixture/lib/git_fixture.dart', 'const gitValue = "locked git";\n')
        script = self.write(repo, 'packages/git_fixture/bin/probe', '#!/bin/sh\nexit 0\n')
        script.chmod(0o755)
        self.git(repo, 'add', '.')
        self.git(repo, 'commit', '-m', 'Add Git package fixture')
        return repo, self.git(repo, 'rev-parse', 'HEAD')

    def spec(self, name: str) -> str:
        return f'name: {name}\nversion: 1.0.0\nenvironment:\n  sdk: ">=3.9.0 <4.0.0"\n'

    def pub_version(self, version: str, url: str, **extensions) -> dict:
        return {'version': version, 'archive_url': url,
                'pubspec': {'name': 'hosted_fixture', 'version': version}, **extensions}

    def pub_listing(self, *versions: dict, **extensions) -> dict:
        return {'name': 'hosted_fixture', 'latest': versions[-1], 'versions': list(versions), **extensions}

    def tar(self, regular: dict[str, str], *, link: str | None = None) -> bytes:
        out = io.BytesIO()
        with gzip.GzipFile(fileobj=out, mode='wb', mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode='w') as archive:
                for name, data in regular.items():
                    raw = data.encode('utf-8')
                    item = tarfile.TarInfo(name)
                    item.size = len(raw)
                    archive.addfile(item, io.BytesIO(raw))
                if link:
                    item = tarfile.TarInfo(link)
                    item.type = tarfile.SYMTYPE
                    item.linkname = '../escaped'
                    archive.addfile(item)
        return out.getvalue()

    def test_git_exports_tracked_bytes_and_modes_and_rejects_corrupt_object(self):
        origin, revision = self.origin()
        self.write(origin, 'packages/git_fixture/lib/git_fixture.dart', 'writable checkout\n')
        self.write(origin, 'packages/git_fixture/untracked.txt', 'ambient worktree\n')
        repository = bundles.VerifiedRepository(self.root / 'frozen.git', origin.as_uri(), self.env)
        repository.fetch(revision)
        nested = self.root / 'submodules'
        nested.mkdir()
        exported = self.root / 'export'
        repository.export(revision, exported, nested, include=lambda _: True,
                          subdirectory='packages/git_fixture')
        self.assertEqual((exported / 'lib/git_fixture.dart').read_text(), 'const gitValue = "locked git";\n')
        self.assertEqual((exported / 'bin/probe').stat().st_mode & 0o777, 0o755)
        self.assertFalse((exported / 'untracked.txt').exists())
        self.assertFalse((exported / '.git').exists())

        entry, = repository.tree(revision, 'packages/git_fixture/lib/git_fixture.dart')
        loose = repository.directory / 'objects' / entry.object_id[:2] / entry.object_id[2:]
        loose.parent.mkdir(exist_ok=True)
        if loose.exists():
            loose.chmod(0o644)
        loose.write_bytes(zlib.compress(b'blob 5\x00wrong'))
        with self.assertRaisesRegex(bundles.BundleError, 'hash|mismatch|corrupt'):
            repository.verify(revision)

    def test_source_export_resolves_submodule_from_the_frozen_gitlink(self):
        child, child_revision = self.origin()
        parent = self.root / 'parent'
        parent.mkdir()
        self.git(parent, 'init', '--template=')
        self.git(parent, 'config', 'user.name', 'Bundle Tests')
        self.git(parent, 'config', 'user.email', 'bundle-tests@example.invalid')
        child_url = 'https://git-fixture.invalid/submodule.git'
        self.write(parent, '.gitmodules', f'[submodule "child"]\n  path = packages/child\n  url = {child_url}\n')
        self.git(parent, 'add', '.gitmodules')
        self.git(parent, 'update-index', '--add', '--cacheinfo', f'160000,{child_revision},packages/child')
        self.git(parent, 'commit', '-m', 'Pin child package')
        parent_revision = self.git(parent, 'rev-parse', 'HEAD')

        self.write(child, 'packages/git_fixture/lib/git_fixture.dart', 'newer source\n')
        self.git(child, 'commit', '-am', 'Advance child repository')

        repository = bundles.VerifiedRepository(self.root / 'frozen.git', parent.as_uri(), self.env)
        repository.fetch(parent_revision)
        nested = self.root / 'nested'
        nested.mkdir()
        fetch = bundles.VerifiedRepository.fetch

        def fetch_child(repo, pin):
            self.assertEqual(repo.url, child_url)
            self.assertEqual(pin, child_revision)
            repo.url = child.as_uri()
            fetch(repo, pin)

        with patch.object(bundles.VerifiedRepository, 'fetch', fetch_child):
            repository.export(parent_revision, self.root / 'export', nested,
                              include=lambda name: bundles._within(name, 'packages'))
        exported = self.root / 'export/packages/child/packages/git_fixture/lib/git_fixture.dart'
        self.assertEqual(exported.read_text(), 'const gitValue = "locked git";\n')

    def test_local_transport_rehashes_worktree_with_pinned_checkout_eol(self):
        origin, _ = self.origin()
        self.write(origin, '.gitattributes', '*.ps1 text eol=crlf\n')
        launcher = self.write(origin, 'launcher.ps1', 'Write-Output pinned\n')
        self.git(origin, 'add', '.gitattributes', 'launcher.ps1')
        self.git(origin, 'commit', '-m', 'Add launcher with explicit checkout EOL')
        revision = self.git(origin, 'rev-parse', 'HEAD')
        launcher.unlink()
        self.git(origin, 'checkout', 'HEAD', '--', 'launcher.ps1')
        self.assertEqual(launcher.read_bytes(), b'Write-Output pinned\r\n')
        canonical = 'https://git-fixture.invalid/frozen.git'
        repository = bundles.VerifiedRepository(self.root / 'frozen.git', canonical,
                                                bundles._git_environment(self.home))
        repository.fetch(revision, local_transport=origin)
        self.assertEqual(repository.url, canonical)
        repository.check_worktree(revision, origin)
        dart = 'packages/git_fixture/lib/git_fixture.dart'
        self.git(origin, 'update-index', '--assume-unchanged', dart)
        self.write(origin, dart, 'hidden change\n')
        self.assertEqual(self.git(origin, 'status', '--porcelain'), '')
        with self.assertRaisesRegex(bundles.BundleError, 'worktree bytes differ'):
            repository.check_worktree(revision, origin)

    def test_hosted_api_metadata_does_not_authorize_changed_archive(self):
        good = self.tar({'pubspec.yaml': self.spec('hosted_fixture'), 'data/message.txt': 'pinned resource'})
        digest = hashlib.sha256(good).hexdigest()
        archive = self.root / 'download.tar.gz'
        urls = []

        def download(url, output, limit, accept):
            urls.append(url)
            if url.endswith('/api/packages/hosted_fixture'):
                data = json.dumps(self.pub_listing(
                    self.pub_version('0.0.9', 'https://mirror.invalid/other.tar.gz'),
                    self.pub_version('1.0.0', 'https://mirror.invalid/archive.tar.gz', archive_sha256=digest),
                )).encode()
            else:
                data = b'archive changed after the API response'
            output.write(data)
            return hashlib.sha256(data).hexdigest()

        with patch.object(bundles, '_download', side_effect=download):
            with self.assertRaisesRegex(bundles.BundleError, 'downloaded archive differs'):
                bundles._fetch_hosted('hosted_fixture', '1.0.0', 'https://mirror.invalid', digest, archive)
        self.assertEqual(urls, ['https://mirror.invalid/api/packages/hosted_fixture',
                                'https://mirror.invalid/archive.tar.gz'])

    def hosted_lock(self, digest: str) -> bytes:
        return f'''
packages:
  hosted_fixture:
    dependency: "direct main"
    description:
      name: hosted_fixture
      sha256: "{digest}"
      url: "https://pub.dev"
    source: hosted
    version: "1.0.0"
sdks:
  dart: ">=3.9.0 <4.0.0"
'''.encode()

    def test_hosted_preflight_reuses_one_verified_archive_and_rejects_drift_without_network(self):
        data = self.tar({'pubspec.yaml': self.spec('hosted_fixture')})
        digest = hashlib.sha256(data).hexdigest()
        lock = self.hosted_lock(digest)
        install = self.root / 'install'
        self.write(install, 'pubspec.yaml', self.spec('root_fixture'))
        self.write(install, 'pubspec.lock', lock.decode())
        mirrors = {'https://pub.dev': 'https://mirror.invalid'}

        def seed(name, source):
            work = self.root / name
            return bundles._seed_resolution(install, 'cli', install, work / 'cache', work, self.env,
                                            source, {'pubspec.yaml'}, inputs)

        def fetch(name, version, url, expected, archive):
            self.assertEqual((name, version, url, expected), ('hosted_fixture', '1.0.0', mirrors['https://pub.dev'], digest))
            archive.write_bytes(data)

        with patch.object(bundles, '_fetch_hosted', side_effect=fetch) as download:
            inputs = bundles.prefetch_packages(self.root / 'preflight', (lock, lock), mirrors)
            for group in ('cli', 'flutter'):
                self.assertTrue((seed(group, mirrors)['hosted_fixture'].resolved / 'pubspec.yaml').is_file())
            with self.assertRaisesRegex(bundles.BundleError, 'was not prefetched'):
                seed('other-source', {})
            next(iter(inputs.hosted.values())).write_bytes(b'changed after preflight')
            with self.assertRaisesRegex(bundles.BundleError, 'differ from the independently supplied'):
                seed('changed', mirrors)
            download.assert_called_once()

    def test_hosted_preflight_checks_extracted_identity_and_omits_untrusted_error_details(self):
        lock = self.hosted_lock('a' * 64)
        with patch.object(bundles, '_fetch_hosted') as fetch:
            fetch.side_effect = HTTPError('https://other.invalid?secret', 404, 'untrusted', {}, None)
            with self.assertRaises(bundles.BundleError) as failure:
                bundles.prefetch_packages(self.root / 'missing', (lock,), {})
            self.assertEqual(str(failure.exception), 'https://pub.dev: hosted_fixture 1.0.0 download failed with HTTP 404')
            fetch.side_effect = lambda *args: args[-1].write_bytes(self.tar({'pubspec.yaml': self.spec('wrong_name')}))
            with self.assertRaisesRegex(bundles.BundleError, 'metadata differs'):
                bundles.prefetch_packages(self.root / 'wrong', (lock,), {})

    def test_git_preflight_rejects_conflicting_commit_before_fetch_and_allows_symbolic_ref(self):
        description = {'url': 'https://git-fixture.invalid/origin.git', 'path': '.',
                       'ref': 'A' * 40, 'resolved-ref': 'b' * 40}
        entry = {'dependency': 'direct main', 'description': description, 'source': 'git', 'version': '1.0.0'}
        lock = json.dumps({'packages': {'git_fixture': entry}, 'sdks': {'dart': '>=3.9.0 <4.0.0'}}).encode()
        with patch.object(bundles.VerifiedRepository, 'fetch') as fetch:
            with self.assertRaisesRegex(bundles.BundleError, 'explicit Git commit ref disagrees with resolved-ref'):
                bundles.prefetch_packages(self.root / 'conflict', (lock,), {})
            fetch.assert_not_called()
        for ref in ('main', 'refs/tags/v1.0.0', 'B' * 40):
            with self.subTest(ref=ref):
                self.assertEqual(bundles._git_pin('git_fixture', {**description, 'ref': ref}),
                                 (description['url'], description['resolved-ref'], '.'))

    def test_git_preflight_omits_remote_diagnostics(self):
        revision = 'a' * 40
        url = 'https://git-fixture.invalid/origin.git'
        description = {'url': url, 'path': '.', 'ref': 'main', 'resolved-ref': revision}
        entry = {'dependency': 'direct main', 'description': description, 'source': 'git', 'version': '1.0.0'}
        lock = json.dumps({'packages': {'git_fixture': entry}, 'sdks': {'dart': '>=3.9.0 <4.0.0'}}).encode()
        with patch.object(bundles.VerifiedRepository, 'fetch', side_effect=bundles.BundleError('signed?secret')):
            with self.assertRaises(bundles.BundleError) as failure:
                bundles.prefetch_packages(self.root / 'failure', (lock,), {})
        self.assertEqual(str(failure.exception), f'{url}: failed to fetch or verify Git commit {revision}')

    def test_git_preflight_rechecks_pinned_commit_from_private_repository(self):
        origin, revision = self.origin()
        url = 'https://git-fixture.invalid/origin.git'
        lock = f'''
packages:
  git_fixture:
    dependency: "direct main"
    description:
      path: packages/git_fixture
      ref: "{revision}"
      resolved-ref: "{revision}"
      url: "{url}"
    source: git
    version: "1.0.0"
sdks:
  dart: ">=3.9.0 <4.0.0"
'''.encode()
        fetch = bundles.VerifiedRepository.fetch

        def fetch_fixture(repository, pin):
            self.assertEqual((repository.url, pin), (url, revision))
            return fetch(repository, pin, local_transport=origin)

        with patch.object(bundles.VerifiedRepository, 'fetch', fetch_fixture):
            inputs = bundles.prefetch_packages(self.root / 'preflight', (lock,), {})
        origin.rename(self.root / 'unavailable')
        target = bundles.VerifiedRepository(self.root / 'new.git', url, self.env)
        inputs.fetch_git(target, revision)
        self.assertEqual(target.git('show', f'{revision}:packages/git_fixture/pubspec.yaml'),
                         self.spec('git_fixture').encode())
        with self.assertRaisesRegex(bundles.BundleError, 'was not prefetched'):
            inputs.fetch_git(target, 'a' * 40)

    def test_pub_listing_validates_all_versions_and_preserves_extensions(self):
        oldest = self.pub_version('0.0.9', 'https://mirror.invalid/old.tar.gz', retracted=True)
        selected = self.pub_version('1.0.0', 'https://mirror.invalid/new.tar.gz?ttl=3600',
                                    published='2026-06-17T14:00:00Z')
        valid = self.pub_listing(oldest, selected, isDiscontinued=True, replacedBy='new_package',
                                 advisoriesUpdated='2026-08-03T14:00:59.999Z', mirrorExtension=['ok'])
        self.assertEqual(bundles._pub_listing('hosted_fixture', valid), {'0.0.9': oldest, '1.0.0': selected})
        for malformed in (
            {key: value for key, value in valid.items() if key != 'latest'},
            {**valid, 'latest': self.pub_version('1.0.1', 'https://mirror.invalid/newer.tar.gz')},
            {**valid, 'versions': [oldest, {key: value for key, value in selected.items() if key != 'pubspec'}]},
            {**valid, 'versions': ['corrupt non-selected row', selected]},
            {**valid, 'versions': [{**oldest, 'archive_url': 'file:///local/archive.tar.gz'}, selected]},
            {**valid, 'versions': [{**oldest, 'archive_sha256': None}, selected]},
            {**valid, 'versions': [oldest, selected, selected]},
            {**valid, 'isDiscontinued': 'true'},
            {**valid, 'advisoriesUpdated': 'yesterday'},
        ):
            with self.subTest(malformed=malformed), self.assertRaises(bundles.BundleError):
                bundles._pub_listing('hosted_fixture', malformed)

    def test_hosted_nested_fixture_configs_are_preserved_under_the_package_root(self):
        # build_runner 2.16.1 publishes fixture configs at these paths.
        paths = [f'test/fixtures/{project}/.dart_tool/package_config.json'
                 for project in ('flutter_pkg', 'no_pubspec')]
        data = '{"configVersion":2,"packages":[]}'
        archive = self.root / 'build_runner-2.16.1.tar.gz'
        archive.write_bytes(self.tar({
            'pubspec.yaml': self.spec('build_runner').replace('1.0.0', '2.16.1'),
            **dict.fromkeys(paths, data),
        }))
        install = self.root / 'install'
        package = install / 'tool-packages/cli/build_runner'
        bundles._extract_hosted(archive, package)
        config = self.write(install, bundles._CONFIG, '{"configVersion":2,"packages":[{"name":"build_runner"}]}')
        members = bundles._write_zip(self.root / 'dependencies.zip', install, bundles._files(install))
        for path in paths:
            self.assertEqual((package / path).read_text(), data)
            self.assertIn(f'tool-packages/cli/build_runner/{path}', members)
        self.assertNotEqual(config.read_text(), data)

    def test_hosted_extraction_rejects_traversal_links_and_host_collisions(self):
        for index, archive_bytes in enumerate((
            self.tar({'pubspec.yaml': self.spec('hosted_fixture'), '../escaped': 'escaped'}),
            self.tar({'pubspec.yaml': self.spec('hosted_fixture')}, link='link'),
            self.tar({'pubspec.yaml': self.spec('hosted_fixture'), 'lib/A.dart': 'a', 'lib/a.dart': 'b'}),
            self.tar({'pubspec.yaml': self.spec('hosted_fixture'), '.git/config': 'injected config'}),
        )):
            archive = self.root / f'{index}.tar.gz'
            archive.write_bytes(archive_bytes)
            with self.assertRaises((bundles.BundleError, am.MemberError, FileExistsError)):
                bundles._extract_hosted(archive, self.root / f'package-{index}')
        self.assertFalse((self.root / 'escaped').exists())

    def test_config_builds_only_exact_relocatable_roots(self):
        install = self.root / 'install'
        verified = install / 'packages/verified'
        self.write(verified, 'lib/value.dart', 'const value = 1;')
        outside = self.root / 'ambient-cache'
        outside.mkdir()
        config = self.write(install, bundles._CONFIG, '{}')
        expected = {'verified': bundles.PackageRoot(verified, verified)}

        def relocate(root_uri, package_uri='lib/', *, extra=False):
            row = {'name': 'verified', 'rootUri': root_uri, 'packageUri': package_uri, 'languageVersion': '3.9'}
            rows = [row, {**row, 'name': 'extra'}] if extra else [row]
            config.write_text(json.dumps({'configVersion': 2, 'packages': rows, 'pubCache': outside.as_uri()}))
            return json.loads(bundles._relocate_config(config, install, expected))

        self.assertEqual(relocate(verified.as_uri()), {'configVersion': 2, 'packages': [
            {'name': 'verified', 'rootUri': '../packages/verified/', 'packageUri': 'lib/', 'languageVersion': '3.9'},
        ]})
        for root, library in (
            (outside.as_uri(), 'lib/'), ('../../ambient-cache/', 'lib/'),
            ('https://dependency.invalid/verified/', 'lib/'), ('//dependency.invalid/package/', 'lib/'),
            (verified.as_uri(), '../../ambient-cache/'), (verified.as_uri(), '%2e%2e/'),
            (verified.as_uri(), 'file:///tmp/lib/'),
        ):
            with self.subTest(root=root, library=library), self.assertRaises(bundles.BundleError):
                relocate(root, library)
        with self.assertRaisesRegex(bundles.BundleError, 'unaccounted'):
            relocate(verified.as_uri(), extra=True)

    def test_source_ownership_and_exact_zip_are_repeatable(self):
        self.assertTrue(bundles._source_path('packages/flutter_tools/gradle/build.gradle.kts',
                                             bundles.FLUTTER_ROOTS, flutter=True))
        self.assertTrue(bundles._source_path('pubspec.lock', bundles.CLI_ROOTS, flutter=False))
        self.assertFalse(bundles._source_path('packages/flutter_tools/pubspec.lock',
                                              bundles.FLUTTER_ROOTS, flutter=True))
        for excluded in ('bin/cache/dart-sdk/bin/dart', 'bin/internal/shorebird_dart_sdk.pins',
                         'bin/internal/artifact-catalog.v4.json.sig', 'bin/internal/flutter.version',
                         'packages/tool/.dart_tool/package_config.json', 'packages/tool/test/fixtures/example.zip'):
            self.assertFalse(bundles._source_path(excluded, bundles.CLI_ROOTS, flutter=False))
        source = self.root / 'source'
        entry = self.write(source, 'bin/fixture', '#!/bin/sh\nexit 0\n')
        entry.chmod(0o755)
        self.write(source, 'packages/tool/lib/resource.txt', 'resource bytes')
        first, second = (self.root / f'{name}.zip' for name in ('first', 'second'))
        members = bundles._write_zip(first, source, bundles._files(source))
        bundles._write_zip(second, source, reversed(list(bundles._files(source))))
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertTrue(members['bin/fixture'].executable)

    def test_flutter_source_archive_uses_the_pinned_workspace_lock(self):
        origin, _ = self.origin()
        pinned_lock = b'# Pinned Flutter workspace lock\npackages: {}\n'
        workspace_lock = origin / 'pubspec.lock'
        workspace_lock.write_bytes(pinned_lock)
        self.write(origin, 'packages/flutter_tools/pubspec.lock', 'packages: {}\n')
        self.git(origin, 'add', '.')
        self.git(origin, 'commit', '-m', 'Pin the Flutter locks')
        revision = self.git(origin, 'rev-parse', 'HEAD')
        workspace_lock.write_bytes(b'changed workspace lock\n')
        self.git(origin, 'commit', '-am', 'Advance the workspace lock')

        repository = bundles.VerifiedRepository(self.root / 'frozen.git', origin.as_uri(), self.env)
        repository.fetch(revision)
        nested = self.root / 'submodules'
        nested.mkdir()
        source = self.root / 'source'
        repository.export(revision, source / 'flutter', nested,
                          include=lambda path: bundles._source_path(path, bundles.FLUTTER_ROOTS, flutter=True))
        archive_path = self.root / 'bootstrap-sources.zip'
        members = bundles._write_zip(archive_path, source, bundles._files(source))
        self.assertEqual(members['flutter/pubspec.lock'].sha256, hashlib.sha256(pinned_lock).hexdigest())
        with zipfile.ZipFile(archive_path) as archive:
            self.assertEqual(archive.read('flutter/pubspec.lock'), pinned_lock)
            self.assertNotIn('flutter/packages/flutter_tools/pubspec.lock', archive.namelist())

    def test_ambiguous_yaml_and_mismatched_independent_digest_are_rejected(self):
        yaml = self.write(self.root, 'lock.yaml', 'packages: {}\npackages: {}\nsdks: {}\n')
        with self.assertRaisesRegex(bundles.BundleError, 'duplicate'):
            bundles._locked_packages(yaml)
        with self.assertRaisesRegex(bundles.BundleError, 'independently supplied'):
            bundles._pinned_file(yaml, self.root / 'staged.yaml', 'f' * 64, 10_000)

    @unittest.skipUnless(os.environ.get('DART_TOOLING_FIXTURE_DART'), 'set DART_TOOLING_FIXTURE_DART to a real Dart SDK')
    def test_real_dart_resolves_verified_workspace_hosted_git_and_path_then_runs_offline(self):
        dart = Path(os.environ['DART_TOOLING_FIXTURE_DART']).resolve(strict=True)
        origin, revision = self.origin()
        install = self.root / 'install'
        git_url = 'https://git-fixture.invalid/origin.git'
        hosted_bytes = self.tar({
            'pubspec.yaml': self.spec('hosted_fixture'),
            'lib/hosted_fixture.dart': 'const hostedValue = "locked hosted";',
            'data/asset.txt': 'authenticated resource',
        })
        digest = hashlib.sha256(hosted_bytes).hexdigest()
        self.write(install, 'pubspec.yaml', self.spec('fixture_root') + f'''
workspace:
  - packages/workspace_fixture
dependencies:
  hosted_fixture: 1.0.0
  git_fixture:
    git:
      url: {git_url}
      ref: {revision}
      path: packages/git_fixture
  path_fixture:
    path: packages/path_fixture
''')
        for name, value in (('workspace_fixture', 'workspace'), ('path_fixture', 'path')):
            self.write(install, f'packages/{name}/pubspec.yaml',
                       self.spec(name) + ('resolution: workspace\n' if value == 'workspace' else ''))
            self.write(install, f'packages/{name}/lib/{name}.dart', f'const {value}Value = "{value}";\n')
        self.write(install, 'pubspec.lock', f'''
packages:
  git_fixture:
    dependency: "direct main"
    description:
      path: packages/git_fixture
      ref: "{revision}"
      resolved-ref: "{revision}"
      url: "{git_url}"
    source: git
    version: "1.0.0"
  hosted_fixture:
    dependency: "direct main"
    description:
      name: hosted_fixture
      sha256: "{digest}"
      url: "https://pub.dev"
    source: hosted
    version: "1.0.0"
  path_fixture:
    dependency: "direct main"
    description:
      path: packages/path_fixture
      relative: true
    source: path
    version: "1.0.0"
sdks:
  dart: ">=3.9.0 <4.0.0"
''')
        ambient = self.root / 'poisoned-ambient-cache'
        self.write(ambient, 'hosted/pub.dev/hosted_fixture-1.0.0/lib/hosted_fixture.dart',
                   'const hostedValue = "poisoned";')
        self.write(ambient, 'hosted-hashes/pub.dev/hosted_fixture-1.0.0.sha256', digest)
        self.write(ambient, f'git/origin-{revision}/packages/git_fixture/lib/git_fixture.dart',
                   'const gitValue = "poisoned";')

        def download(url, output, limit, accept):
            if url == 'https://pub.dev/api/packages/hosted_fixture':
                data = json.dumps(self.pub_listing(
                    self.pub_version('1.0.0', 'https://pub.dev/locked-fixture.tar.gz', archive_sha256=digest),
                )).encode()
            else:
                self.assertEqual(url, 'https://pub.dev/locked-fixture.tar.gz')
                data = hosted_bytes
            output.write(data)
            return hashlib.sha256(data).hexdigest()

        fetch = bundles.VerifiedRepository.fetch

        def fetch_fixture(repository, pin):
            self.assertEqual(repository.url, git_url)
            self.assertEqual(pin, revision)
            repository.url = origin.as_uri()
            return fetch(repository, pin)

        source_members = {path.relative_to(install).as_posix() for path in bundles._files(install)}
        with patch.dict(os.environ, {'PUB_CACHE': str(ambient), 'PUB_HOSTED_URL': 'https://poison.invalid'}), \
                patch.object(bundles, '_download', side_effect=download), \
                patch.object(bundles.VerifiedRepository, 'fetch', fetch_fixture):
            bundles._resolve(install, 'cli', install, dart, self.root / 'resolve', self.env, {}, source_members)
        shutil.rmtree(self.root / 'resolve')
        install = install.rename(self.root / 'relocated fixture')
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            bundles._run_probe(dart, install, self.root, self.env, """
import 'dart:io';
import 'dart:isolate';
import 'package:git_fixture/git_fixture.dart';
import 'package:hosted_fixture/hosted_fixture.dart';
import 'package:path_fixture/path_fixture.dart';
import 'package:workspace_fixture/workspace_fixture.dart';

Future<void> main(List<String> args) async {
  final url = await Isolate.resolvePackageUri(Uri.parse('package:hosted_fixture/hosted_fixture.dart'));
  final asset = File.fromUri(url!.resolve('../data/asset.txt'));
  if ([gitValue, hostedValue, pathValue, workspaceValue, asset.readAsStringSync()].join('|')
      != 'locked git|locked hosted|path|workspace|authenticated resource') {
    throw StateError('unexpected installed package bytes');
  }
  try {
    final socket = await Socket.connect('127.0.0.1', int.parse(args.single));
    socket.destroy();
    throw StateError('network isolation allowed a connection');
  } on SocketException {
    print('authenticated package probe passed');
  }
}
""", str(listener.getsockname()[1]))


if __name__ == '__main__':
    unittest.main()
