#!/usr/bin/env python3
"""Exercise a signed managed fixture with frozen tools and a native Dart SDK.

Provide a clean bootstrap-packages ZIP, its independently pinned SHA-256 and
the summary of the source and lock inputs used for its resolution. The local
workspace must contain the selected committed gitlinks and tool revisions.
Use Python with PyYAML, a trusted host Gradle executable and a disposable
warmed Gradle home.
The output directory receives the installed fixture and its runtime receipts.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
from threading import Thread
import zipfile

import artifact_catalog as ac
import artifact_producer as producer
import dart_sdk_lock as sdk_lock
import generate_p2_fixtures as fixtures
import hardened_toolchain as ht
import install_toolchain as installer
import release_trust as rt
import toolchain_bootstrap_bundles as bundles
from artifact_routes import (ANALYZER_ROUTE, BOOTSTRAP_PACKAGES, BOOTSTRAP_SOURCES, CATALOG_V4, ENGINE_PREFIX,
                             MAVEN_MODULES, materialize_route, maven_route, sdk_route, toolchain_base)
from validate_hardening_contracts import canonical_json, toolchain_id
from write_artifact_manifest import hardened_routes


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return path


def digest(path):
    sha256, size = ac._sha256_file(path)
    return {'sha256': sha256, 'size': size}


def dart_version_banner(result):
    streams = [stream.strip() for stream in (result.stdout, result.stderr) if stream.strip()]
    require(len(streams) == 1, 'Dart version banner must appear in exactly one output stream')
    return streams[0]


class Run:
    def __init__(self, output):
        self.output = output
        self.requests = []
        self.home = output / 'home'
        self.home.mkdir()
        self.env = {
            'PATH': os.environ['PATH'],
            'HOME': str(self.home),
            'XDG_CONFIG_HOME': str(self.home / '.config'),
            'CI': 'true',
            'TERM': 'dumb',
            'FLUTTER_SUPPRESS_ANALYTICS': 'true',
            'DART_SUPPRESS_ANALYTICS': 'true',
            'PUB_CACHE': str(output / 'empty-pub-cache'),
        }
        Path(self.env['PUB_CACHE']).mkdir()

    def command(self, name, arguments, *, cwd=None, env=None, offline=False, failure=None, sandbox=()):
        command = [*sandbox, *map(str, arguments)]
        if offline:
            command = [*bundles._network_disabled(), *command]
        cwd = cwd or self.output
        changes = env or {}
        request_count = len(self.requests)
        result = subprocess.run(command, cwd=cwd, env={**self.env, **changes},
                                capture_output=True, text=True, errors='replace', timeout=420)
        stdout = put(self.output / 'commands' / f'{name}.stdout', result.stdout)
        stderr = put(self.output / 'commands' / f'{name}.stderr', result.stderr)
        with (self.output / 'commands.jsonl').open('a') as log:
            log.write(json.dumps({'name': name, 'argv': command, 'cwd': str(cwd), 'environment': changes,
                                  'exit': result.returncode, 'stdout': str(stdout), 'stderr': str(stderr),
                                  'requests': self.requests[request_count:]}) + '\n')
        print(f'{name} exited {result.returncode}', flush=True)
        if offline:
            require(len(self.requests) == request_count, f'{name} attempted an offline HTTP request')
        if failure is None:
            require(result.returncode == 0, f'{name} failed. See {stdout} and {stderr}')
        else:
            require(result.returncode and failure in result.stdout + result.stderr,
                    f'{name} failed to refuse as expected. See {stdout} and {stderr}')
        return result

    @contextmanager
    def origin(self, name, directory):
        run = self

        class Handler(SimpleHTTPRequestHandler):
            def log_request(self, code='-', size='-'):
                with (run.output / 'requests.jsonl').open('a') as log:
                    row = {'origin': name, 'method': self.command, 'path': self.path, 'status': int(code)}
                    run.requests.append(row)
                    log.write(json.dumps(row) + '\n')

        with ThreadingHTTPServer(('127.0.0.1', 0), partial(Handler, directory=str(directory))) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield f'http://127.0.0.1:{server.server_port}'
            finally:
                server.shutdown()
                thread.join()


def verified_source(args, run):
    work = run.output / 'source-inputs'
    source = work / 'export'
    nested = work / 'nested'
    nested.mkdir(parents=True)
    env = bundles._git_environment(run.home, local=True)

    def repository(name, path, pin):
        repo = bundles.VerifiedRepository(work / f'{name}.git', path.as_uri(), env)
        repo.fetch(pin)
        return repo

    workspace = repository('workspace', ROOT, args.workspace_revision)
    modules = workspace.submodules(args.workspace_revision)
    fork = {'workspace': {'repository': 'https://github.com/tony-cloud/shorebird-workspace.git',
                          'revision': args.workspace_revision}}
    for name, identity in (('shorebird', 'shorebird_cli'), ('flutter', 'flutter'), ('dart-sdk', 'dart_sdk'),
                           ('updater', 'updater'), ('shorebird-server', 'shorebird_server')):
        rows = list(workspace.tree(args.workspace_revision, name, recursive=False))
        if name == 'shorebird-server' and not rows:
            continue
        require(len(rows) == 1 and rows[0].mode == '160000', f'Missing pinned gitlink {name}')
        fork[identity] = {'repository': modules[name], 'revision': rows[0].object_id}

    graph = json.loads(args.graph_summary.read_text())
    require(digest(args.dependency_zip)['sha256'] == args.dependency_sha256 ==
            graph['dependency_zip_sha256'], 'Reused package archive failed its digest pin')
    for name, identity, cli in (('shorebird', 'shorebird_cli', True), ('flutter', 'flutter', False)):
        pin = fork[identity]['revision']
        expected_pin = args.cli_revision if cli else args.flutter_revision
        require(pin == expected_pin, f'{name} pin differs from the verified workspace gitlink')
        repo = repository(name, ROOT / name, pin)
        roots = bundles.CLI_ROOTS if cli else bundles.FLUTTER_ROOTS
        destination = source if cli else source / 'flutter'
        include = partial(bundles._source_path, roots=roots, flutter=not cli)
        repo.export(pin, destination, nested, include=include)
        graph_pin = graph['cli_pin' if cli else 'flutter_pin']
        previous = repo if graph_pin == pin else repository(name + '-graph', ROOT / name, graph_pin)

        def manifests(repository, revision):
            return {row.path: (row.mode, row.object_id) for row in repository.tree(revision, *roots)
                    if include(row.path) and Path(row.path).name in ('pubspec.yaml', 'pubspec_overrides.yaml')}

        require(manifests(repo, pin) == manifests(previous, graph_pin),
                f'{name} package manifests changed since the clean locked resolution')

    cli_lock = digest(source / 'pubspec.lock')['sha256']
    require(cli_lock == graph['cli_lock_sha256'], 'The frozen CLI lock changed since dependency resolution')
    flutter_lock = args.flutter_lock.read_bytes()
    with zipfile.ZipFile(args.dependency_zip) as archive:
        require(archive.read(installer.PACKAGE_LOCKS['flutter']) == flutter_lock and
                len(archive.infolist()) == graph['dependency_zip_member_count'] and
                digest(args.flutter_lock)['sha256'] == graph['flutter_lock_sha256'],
                'The independent Flutter lock or dependency archive changed')
        for tool, filename in installer.CONFIGS.items():
            packages = json.loads(archive.read(filename))['packages']
            require(len(packages) == graph[f'{tool}_package_count'], f'{tool} package count changed')
    native_version = run.command('trusted-input-dart-version', [args.dart_sdk / 'bin/dart', '--version'],
                                 offline=True)
    dart_version = dart_version_banner(native_version)
    require(dart_version == graph['sdk_version'], 'Native Dart version changed since dependency resolution')
    return source, fork, cli_lock, flutter_lock, dart_version


def sdk_archive(sdk, output):
    with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
        for path in sorted(sdk.rglob('*')):
            name = 'dart-sdk/' + path.relative_to(sdk).as_posix()
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(info, os.readlink(path))
            elif stat.S_ISREG(mode):
                archive.write(path, name)
            elif not stat.S_ISDIR(mode):
                raise ValueError(f'Unexpected SDK node {path}')


def make_trust(output):
    seeds = {role: os.urandom(32) for role in ('root', *rt.ROLES)}
    public = {role: ac.ed25519_public_key(seed) for role, seed in seeds.items()}
    starts, expires = '2025-01-01T00:00:00Z', '2045-01-01T00:00:00Z'
    root = rt.root_payload([public['root']], version=1, threshold=1, expires_at=expires)
    delegation = rt.delegations_payload(
        version=2, root_version=1, issued_at=starts, expires_at=expires, revoked=[],
        roles={role: [rt.delegated_key(public[role], starts, expires)] for role in rt.ROLES})
    trust = canonical_json({'schema': 'open-shorebird.artifact-catalog-trust', 'contract_version': 1,
                            'keys': [ac.trust_entry(public['artifact-catalog'], 'production',
                                                    'Disposable managed runtime fixture')]})
    release = rt.bundle([], rt.sign_delegations(delegation, root, [seeds['root']]))
    broken = json.loads(canonical_json(release))
    item = broken['delegations']['signatures'][0]
    signature = item['signature']
    item['signature'] = ('A' if signature[0] != 'A' else 'B') + signature[1:]
    put(output / 'tampered-release-trust.json', canonical_json(broken))
    key = output / 'catalog.FIXTURE-ONLY.pem'
    encoded = base64.b64encode(ac._PKCS8_ED25519_PREFIX + seeds['artifact-catalog'])
    with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as private:
        private.write(b'-----BEGIN PRIVATE KEY-----\n' + encoded + b'\n-----END PRIVATE KEY-----\n')
    return base64.b64encode(canonical_json(root)).decode(), key, trust, canonical_json(release), public


def distribution(args, run, host):
    source, fork, cli_lock, flutter_lock, dart_version = verified_source(args, run)
    output = run.output
    inputs = output / 'fixture-producer'
    payload = inputs / 'payload'
    independent = output / 'independent selection'
    independent.mkdir(mode=0o700)
    root, key, trust, release, keys = make_trust(independent)
    engine, dart_revision = sdk_lock.checkout_identity(source / 'flutter')
    profile = 'hardened'
    identity = dict(contract_version=1, security_profile=profile, diversification_profile_id=None,
                    fork=fork, toolchain={'engine_revision': engine})
    identifier = toolchain_id(identity)
    descriptor = dict(schema=ht.TOOLCHAIN_SCHEMA, contract_version=2, security_profile=profile,
                      toolchain_id=identifier, development_exceptions=False, release_root=root,
                      min_delegations_version=2)
    gn = {f'shorebird_{name}': descriptor[name] for name in ('security_profile', 'toolchain_id', 'release_root')}
    gn['shorebird_release_min_delegations_version'] = 2
    description = dict(security_profile=profile, diversification_profile_id=None, toolchain_id=identifier,
                       min_delegations_version=2, toolchain_security=descriptor, gn=gn,
                       release_root_sha256='sha256:' + hashlib.sha256(base64.b64decode(root)).hexdigest())
    selection = producer.build_selection(identity, description, fixtures.UPSTREAM, dart_revision)
    official = fixtures._official(output / 'official')
    routes = set(hardened_routes()) | {
        f'tools/analyze-snapshot-macos-{target}-{analyzer_host}' for target in ('arm64', 'x64')
        for analyzer_host in ('darwin-arm64', 'darwin-x64')}
    records = {}
    for route in [sdk_route(host), BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES,
                  *sorted(routes - {sdk_route(host), BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES})]:
        platform = ac.route_platform(route)
        artifact_host = fixtures._host(route)
        if route.startswith('tools/'):
            match = ANALYZER_ROUTE.fullmatch(route)
            platform = f'darwin-{match[1]}' if match else artifact_host
        target = payload / materialize_route(route, engine, identifier)
        target.parent.mkdir(parents=True, exist_ok=True)
        proof = None
        if route == sdk_route(host):
            if args.native_sdk_archive:
                shutil.copyfile(args.native_sdk_archive, target)
                require(digest(target)['sha256'] == args.native_sdk_sha256,
                        'Native SDK archive changed after the fixture preparation')
            else:
                sdk_archive(args.dart_sdk, target)
        elif route == BOOTSTRAP_SOURCES:
            bundles._write_zip(target, source, bundles._files(source))
            proof = {'cli_revision': args.cli_revision, 'flutter_revision': args.flutter_revision,
                     'cli_lock_sha256': cli_lock}
        elif route == BOOTSTRAP_PACKAGES:
            shutil.copyfile(args.dependency_zip, target)
            proof = {'cli_lock_sha256': cli_lock, 'flutter_lock_sha256': digest(args.flutter_lock)['sha256'],
                     'sdk_host': host, 'sdk_sha256': records[sdk_route(host)]['sha256']}
        elif route == f'tools/patch-{host}.zip':
            fixtures._zip(target, {'patch': (stat.S_IFREG | 0o755, b"""#!/bin/sh
set -eu
[ "$#" -eq 3 ]
printf '%s\n' "$0" "$@" > "$3"
""")})
        elif route.endswith('.zip'):
            fixtures._zip(target, fixtures._archive_entries(route, artifact_host, profile))
        elif route.endswith('.jar'):
            fixtures._zip(target, {'META-INF/fixture.txt': fixtures._file(f'{profile} {target.name}\n'.encode())})
        elif route.endswith('.pom'):
            module, version = target.parent.parent.name, target.parent.name
            target.write_bytes(fixtures._pom(module, version, MAVEN_MODULES[1:] if module == MAVEN_MODULES[0] else ()))
        else:
            target.write_bytes(fixtures._script(f'fixture {profile} {artifact_host} {platform} analyzer')[1])
        evidence = {}
        for part in producer.component_targets(route, platform):
            gn_args = fixtures._fixture_build_args(route, part, description, selection)
            gn_args = gn_args.replace(f'"{fixtures.DART}"', f'"{dart_revision}"')
            gn_args = gn_args.replace(f'"{fixtures.DART[:10]}"', f'"{dart_revision[:10]}"')
            evidence[part] = put(inputs / 'args' / f'{part}.gn', gn_args)
        records[route] = producer.measure_output(
            selection, description, payload, route, artifact_host, platform, None, component_gn=evidence,
            tooling_proof=proof, fixture=True)
    record_data = canonical_json(producer.producer_record(selection, list(records.values())))
    record = put(inputs / 'records' / 'fixture.json', record_data)

    def authenticate(original, staged, _):
        require(original == record and staged.read_bytes() == record_data, 'Fixture record changed')

    staged = output / 'staged'
    catalog = producer.stage_distribution(
        selection=selection, description=description, payload=payload, records=[record],
        authenticate=authenticate, signing_key=key, trust=trust, trust_bundle=release,
        custom_base_url=fixtures.CUSTOM_URL, official_base_url=fixtures.OFFICIAL_URL,
        destination=staged, official_entries=tuple(official), fixture=True, flutter_pubspec_lock=flutter_lock,
        cli_lock_sha256=cli_lock)
    key.unlink()
    store = staged / 'store'
    relative = toolchain_base(identifier)
    catalog_pin = digest(store / relative / CATALOG_V4)['sha256']
    sdk_version = re.search(r'Dart SDK version: (\S+)', dart_version)[1]
    independent_selection = {
        **{field: catalog[field] for field in ('toolchain_id', 'security_profile', 'diversification_profile_id',
                                              'engine_revision', 'upstream_engine_revision')},
        'catalog_sha256': catalog_pin, 'dart_sdk_revision': dart_revision, 'release_root': root,
        'min_delegations_version': 2, 'cli_revision': args.cli_revision, 'flutter_revision': args.flutter_revision,
        'flutter_version_metadata': {
            'frameworkVersion': args.flutter_version, 'flutterVersion': args.flutter_version,
            'frameworkRevision': args.flutter_revision, 'engineRevision': engine,
            'frameworkCommitDate': '2026-12-01 00:00:00 +0000', 'channel': 'stable',
            'repositoryUrl': fork['flutter']['repository'], 'dartSdkVersion': sdk_version, 'devToolsVersion': '2.0.0',
        },
    }
    selection_path = put(independent / 'selection.json', canonical_json(independent_selection))
    signer_path = put(independent / 'catalog-trust.json', trust)
    release_path = put(independent / 'release-trust.json', release)
    managed = output / 'managed installation'
    managed.mkdir()
    gradle_root = output / 'caller Gradle state'
    gradle_state = gradle_root / identifier[7:] / host
    gradle_state.mkdir(parents=True, mode=0o700)
    install = [sys.executable, SCRIPTS / 'install_toolchain.py', '--fixture', '--host', host,
               '--managed-root', managed, '--selection', selection_path, '--signer-trust', signer_path,
               '--release-trust', release_path, '--gradle-state-root', gradle_root, '--gradle-user', os.getuid()]
    with run.origin('custom-install', store) as url:
        installed = run.command('cold-network-install', [*install, '--base-url', url]).stdout.strip()
    destination = managed / identifier[7:] / host
    require(installed == str(destination), 'Installer returned an unexpected public path')
    dart = destination / 'flutter/bin/cache/dart-sdk/bin/dart'
    require(digest(dart) == digest(args.dart_sdk / 'bin/dart'),
            'Installed Dart executable differs from the trusted local fixture input')
    signed = {row['path']: row for row in catalog['artifacts']}
    expected = {CATALOG_V4, CATALOG_V4 + '.sig'}
    for route in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES, sdk_route(host)):
        expected.add(materialize_route(route, engine, identifier))
        expected.add(f"members/{signed[route]['members']['sha256']}.tsv")
    requested = {row['path'] for row in run.requests if row['origin'] == 'custom-install'}
    require(requested == {f'/{relative}/{name}' for name in expected}, 'Cold install fetched unexpected routes')
    run.command('offline-reinstall', [*install, '--bundle', store, '--offline'], offline=True)
    for route in (BOOTSTRAP_SOURCES, BOOTSTRAP_PACKAGES, sdk_route(host)):
        index = store / relative / 'members' / (signed[route]['members']['sha256'] + '.tsv')
        signed[route]['verified_member_count'] = len(index.read_bytes().splitlines())
    put(output / 'installation.json', canonical_json({
        'fixture_only': True, 'host': host, 'fork': fork, 'selection': independent_selection,
        'installed': str(destination), 'store': str(store), 'gradle_state': str(gradle_state),
        'dart_fixture_input': str(args.dart_sdk), 'dart_version': dart_version,
        'dart_executable': digest(dart),
        'signed_inputs': signed, 'key_ids': {role: ac.key_id(key) for role, key in keys.items()},
        'sdk_provenance': 'Existing trusted local SDK repackaged for this fixture',
        'auxiliary_provenance': 'Synthetic patch, engine, Maven and non-native SDK artifacts',
    }))
    return destination, catalog, store, independent, gradle_state


def cache_writer_probe(run, install, state):
    if sys.platform != 'darwin':
        return [], 'Unrun. The cache-writer sandbox fixture requires macOS.'
    protected = (install.parent.parent, state.parent.parent)
    writable = [install / name for name in installer.WRITABLE]

    def paths_filter(paths):
        return '(require-any ' + ' '.join(f'(subpath {json.dumps(str(path))})' for path in paths) + ')'

    rule = ('(version 1)(allow default)'
            f'(deny file-write* (require-all {paths_filter(protected)} '
            f'(require-not {paths_filter(writable)})))')
    probe = """
from pathlib import Path
import sys

root = Path(sys.argv[1])
for name in ('bin/cache/runtime-fixture.lock', 'flutter/bin/cache/downloads/runtime-fixture.object',
             'flutter/bin/cache/shorebird/state/runtime-fixture.stamp'):
    path = root / name
    path.write_text('writable')
    assert path.read_text() == 'writable'
    path.unlink()
for name in ('bin/shorebird', 'flutter/bin/flutter', 'flutter/bin/dart',
             'flutter/bin/cache/dart-sdk/bin/dart', 'flutter/packages/flutter_tools/gradle/build.gradle.kts'):
    with (root / name).open('rb'):
        pass
    try:
        (root / name).open('r+b').close()
    except PermissionError:
        continue
    raise SystemExit(f'Protected path was writable: {name}')
for path in (root, root.parent, root / 'flutter/bin/cache'):
    try:
        path.rename(path.with_name(path.name + '.cache-writer'))
    except PermissionError:
        continue
    path.with_name(path.name + '.cache-writer').rename(path)
    raise SystemExit(f'Protected ancestor was replaceable: {path}')
try:
    (root / 'flutter/packages/flutter_tools/gradle/.gradle/runtime-fixture').touch()
except PermissionError:
    pass
else:
    raise SystemExit('External Gradle state was writable by the cache writer')
"""
    run.command('cache-writer-os-sandbox', [sys.executable, '-c', probe, install],
                sandbox=['/usr/bin/sandbox-exec', '-p', rule + '(deny network*)'])
    return ['/usr/bin/sandbox-exec', '-p', rule], 'macOS sandbox path permissions on one fixture account'


def routes(run, origin, since):
    return [row['path'] for row in run.requests[since:] if row['origin'] == origin]


def resolved_file(report, root):
    file = Path(report['path'])
    require(file.resolve().is_relative_to(root) and not file.is_symlink(),
            'Resolver selected bytes outside the installed Flutter SDK')
    require(digest(file) == {name: report[name] for name in ('sha256', 'size')}, 'Resolver digest mismatch')
    return file


@contextmanager
def replace_for_probe(path, replacement, temporary):
    path.rename(temporary)
    try:
        if isinstance(replacement, Path):
            path.symlink_to(replacement)
        else:
            put(path, replacement)
            path.chmod(stat.S_IMODE(temporary.stat().st_mode))
        yield
    finally:
        path.unlink(missing_ok=True)
        temporary.rename(path)


def poison_old_inputs(run, install, catalog):
    dart_poison = "void main() => throw StateError('UNTRUSTED DART EXECUTED');\n"
    cli_revision = (install / 'bin/internal/flutter.version').read_text().strip()
    old_flutter = install / 'bin/cache/flutter' / cli_revision
    for name in ('bin/flutter', 'bin/internal/shared.sh'):
        put(old_flutter / name, '#!/bin/sh\necho "UNTRUSTED CACHE EXECUTED" >&2\nexit 91\n').chmod(0o755)
    put(old_flutter / '.git/HEAD', 'ref: refs/heads/attacker\n')
    put(old_flutter / 'packages/flutter_tools/gradle/settings.gradle.kts', 'error("untrusted SDK loaded")\n')
    put(old_flutter / 'packages/flutter_tools/gradle/build/libs/gradle.jar', 'untrusted cached Gradle plugin\n')
    put(install / 'bin/cache/shorebird.stamp', cli_revision + '\n')
    put(install / 'bin/cache/shorebird.snapshot', 'untrusted CLI snapshot\n')
    old_patch = install / 'bin/cache/artifacts/patch' / catalog['engine_revision'] / 'patch'
    put(old_patch, '#!/bin/sh\necho "UNTRUSTED PATCH EXECUTED" >&2\nexit 91\n').chmod(0o755)
    pub = run.output / 'poisoned-pub-cache'
    lock = bundles._locked_packages(install / 'pubspec.lock')
    hosted = lock['path']
    require(hosted['source'] == 'hosted', 'Unexpected hosted package fixture input')
    repository = bundles._cache_host(hosted['description']['url'])
    package = f"path-{hosted['version']}"
    put(pub / 'hosted' / repository / package / 'lib/path.dart', dart_poison)
    put(pub / 'hosted-hashes' / repository / f'{package}.sha256', hosted['description']['sha256'])
    flutter_lock = bundles._locked_packages(install / installer.PACKAGE_LOCKS['flutter'])
    git = flutter_lock['shorebird_build_trace']['description']
    repository = git['url'].rsplit('/', 1)[-1].removesuffix('.git')
    url_hash = hashlib.sha1(git['url'].encode()).hexdigest()
    put(pub / 'git' / f"{repository}-{git['resolved-ref']}" / git['path']
        / 'lib/shorebird_build_trace.dart', dart_poison)
    put(pub / 'git/cache' / f'{repository}-{url_hash}' / 'HEAD', 'untrusted repository\n')
    return {'PUB_CACHE': str(pub)}


def precache_gate(args, run, install, catalog, state, environment, cache_sandbox):
    if not cache_sandbox:
        return
    official = run.output / 'official/download.flutter.io/io/flutter'
    version = f"1.0.0-{catalog['upstream_engine_revision']}"
    for mode in ('debug', 'profile'):
        modules = [f'{name.removesuffix("_release")}_{mode}' for name in MAVEN_MODULES]
        if mode == 'debug':
            modules.append('x86_debug')
        for module in modules:
            directory = official / module / version
            directory.mkdir(parents=True, exist_ok=True)
            pom = directory / f'{module}-{version}.pom'
            jar = directory / f'{module}-{version}.jar'
            if not pom.exists():
                put(pom, fixtures._pom(module, version))
                fixtures._zip(jar, {'META-INF/fixture.txt': fixtures._file(f'official {jar.name}\n'.encode())})

    sdk = run.output / 'Android SDK discovery fixture'
    (sdk / 'platform-tools').mkdir(parents=True)
    witness_data = run.output / 'precache.json'
    witness = put(run.output / 'caller-path' / 'precache_witness.py', r'''
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

args = sys.argv[1:]
project = Path(args[args.index('--project-dir') + 1])
state = Path(os.environ['FIXTURE_GRADLE_STATE'])
if project.parent != state or not project.name.startswith('precache-') or project.stat().st_mode & 0o077:
    raise SystemExit(f'Flutter created a non-private precache project at {project}')
files = [project / 'settings.gradle', project / 'build.gradle']
probe = """
from pathlib import Path
import sys
for name in sys.argv[1:]:
    path = Path(name)
    assert path.is_file(), name
    try:
        path.open('r+b').close()
    except PermissionError:
        continue
    raise SystemExit(f'Cache writer could modify the caller-owned Gradle script {name}')
"""
subprocess.run([*json.loads(os.environ['FIXTURE_CACHE_SANDBOX']), sys.executable,
                '-c', probe, *map(str, files)], check=True)
gradle = os.environ['FIXTURE_TRUSTED_GRADLE']
command = [gradle, '--no-daemon', *args]
Path(os.environ['FIXTURE_PRECACHE_RECEIPT']).write_text(json.dumps({
    'project': str(project),
    'scripts': {str(file): {'sha256': hashlib.sha256(file.read_bytes()).hexdigest(),
                            'contents': file.read_text(), 'cache_writer_write': 'denied'}
                for file in files},
    'argv': command,
}))
os.execv(gradle, command)
''')
    launcher = put(witness.parent / 'gradle',
                   f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(witness))} "$@"\n')
    launcher.chmod(0o755)
    precache_env = {
        **environment, 'PATH': os.pathsep.join([str(launcher.parent), run.env['PATH']]),
        'JAVA_HOME': str(args.java_home), 'GRADLE_USER_HOME': str(args.gradle_user_home),
        'ANDROID_HOME': str(sdk), 'FIXTURE_GRADLE_STATE': str(state), 'FIXTURE_TRUSTED_GRADLE': str(args.gradle),
        'FIXTURE_PRECACHE_RECEIPT': str(witness_data), 'FIXTURE_CACHE_SANDBOX': json.dumps(cache_sandbox),
    }
    run.command('public-flutter-android-maven-precache', [
        install / 'flutter/bin/flutter', '--no-version-check', 'precache', '--android_maven', '--no-universal',
    ], env=precache_env)
    report = json.loads(witness_data.read_text())
    expected_scripts = {'settings.gradle': 'shorebird_android_maven.gradle',
                        'build.gradle': 'resolve_dependencies.gradle.kts'}
    for name, expected in expected_scripts.items():
        script = report['scripts'][str(Path(report['project']) / name)]
        require(expected in script['contents'] and script['cache_writer_write'] == 'denied',
                f'Precache did not protect its actual {name}')
    require(not Path(report['project']).exists(), 'Flutter did not remove its temporary precache project')


def gradle_gate(args, run, install, catalog, store, state, environment):
    flutter = install / 'flutter'
    gradle = flutter / 'packages/flutter_tools/gradle'
    project = run.output / 'Android consumer' / 'android'
    project.mkdir(parents=True)
    template = gradle.parent / 'templates/app/android.tmpl/settings.gradle.kts.tmpl'
    settings = '\n'.join(line for line in template.read_text().splitlines() if '{{' not in line)
    put(project / 'settings.gradle.kts', settings + '\n')
    put(project / 'local.properties', f'flutter.sdk={flutter}\n')
    (project / 'app').mkdir()
    identifier = catalog['toolchain_id']
    version = identifier[7:]
    upstream = catalog['upstream_engine_revision']
    put(project / 'build.gradle', f"""
plugins {{ id 'java-library' }}
dependencies {{
    implementation 'io.flutter:flutter_embedding_release:1.0.0-sb.{version}'
    implementation 'io.flutter:flutter_embedding_profile:1.0.0-{upstream}'
}}
tasks.register('resolveGraph', Sync) {{
    from configurations.runtimeClasspath
    into layout.buildDirectory.dir('selected')
}}
""")
    signed = {row['path']: row for row in catalog['artifacts']}
    custom = store / toolchain_base(identifier)
    jars, expected_maven = {}, {}
    for module in MAVEN_MODULES:
        for ext in ('pom', 'jar'):
            route = maven_route(module, ext, custom=True)
            relative = materialize_route(route, catalog['engine_revision'], identifier)
            file = custom / relative
            observed = digest(file)
            require(observed == {name: signed[route][name] for name in ('sha256', 'size')},
                    f'Unexpected staged Maven {file}')
            expected_maven[relative] = observed
            if ext == 'jar':
                jars[file.name] = observed
    official = f'flutter_embedding_profile-1.0.0-{upstream}.jar'
    official_path = f'io/flutter/flutter_embedding_profile/1.0.0-{upstream}/{official}'
    jars[official] = digest(run.output / 'official/download.flutter.io' / official_path)

    gradle_env = {**environment, 'JAVA_HOME': str(args.java_home), 'GRADLE_USER_HOME': str(args.gradle_user_home)}
    command = [args.gradle, '--project-dir', project, '--no-daemon', '--console=plain', '--info']
    versions = run.command('gradle-version', [args.gradle, '--version'], env=gradle_env)
    gradle_version = re.search(r'^Gradle (\S+)$', versions.stdout, re.MULTILINE)[1]
    start = len(run.requests)
    result = run.command('gradle-direct-signed-maven', [*command, 'resolveGraph'], cwd=project, env=gradle_env)
    require(str(flutter / 'bin/flutter') in result.stdout and 'shorebird-resolve-artifacts --android-maven' in result.stdout,
            'Direct Gradle did not log its installed Flutter resolver')
    official_requests = routes(run, 'official-runtime', start)
    require(f'/download.flutter.io/{official_path}' in official_requests and
            f'/download.flutter.io/{official_path.removesuffix(".jar")}.pom' in official_requests and
            all('_release' not in path for path in official_requests),
            f'Direct Gradle did not fetch the upstream JAR and POM from the official origin: {official_requests}')
    custom_requests = routes(run, 'custom-runtime', start)
    require(set(custom_requests) == {f'/{toolchain_base(identifier)}/{name}' for name in expected_maven},
            f'Unexpected signed Maven requests: {custom_requests}')
    report = json.loads(run.command('public-hidden-maven-resolver-offline',
                                    [flutter / 'bin/flutter', 'shorebird-resolve-artifacts', '--android-maven',
                                     '--offline'], cwd=project, env=environment, offline=True).stdout)
    repository = Path(report['repository_path'])
    require(repository.resolve().is_relative_to(flutter), 'Maven resolver returned an unexpected path')
    require(report['custom_version'] == f'1.0.0-sb.{version}'
            and report['upstream_engine_revision'] == upstream, 'Maven resolver returned unexpected versions')
    local_maven = {str(repository / name.removeprefix('download.flutter.io/')):
                   digest(repository / name.removeprefix('download.flutter.io/')) for name in expected_maven}
    require(list(local_maven.values()) == list(expected_maven.values()), 'Verified local Maven content differs')
    pom = Path(next(name for name in local_maven if name.endswith('.pom')))
    put(pom, '<tamperedFixture/>')
    start = len(run.requests)
    result = run.command('gradle-direct-signed-maven-offline', [*command, 'resolveGraph', '--offline'],
                         cwd=project, env=gradle_env)
    require('shorebird-resolve-artifacts --android-maven --offline' in result.stdout,
            'Warm Gradle did not check its signed resolver in offline mode')
    require(len(run.requests) == start, 'Offline Gradle fetched Maven artifacts')
    require(digest(pom) == local_maven[str(pom)], 'Gradle reused the tampered Maven POM')
    selected = {file.name: digest(file) for file in (project / 'build/selected').iterdir()}
    require(selected == jars, 'Gradle selected unexpected JAR digests')
    require((gradle / '.gradle').resolve() == state and (state / 'buildOutputCleanup').is_dir(),
            'Gradle did not use its caller-owned state mapping')
    plugin_key = hashlib.sha256('\0'.join((str(flutter), str(project), gradle_version)).encode()).hexdigest()
    classes = sorted((args.gradle_user_home / 'caches/shorebird-flutter-plugin' / plugin_key).glob(
        'build/classes/**/FlutterAppPluginLoaderPlugin.class'))
    require(classes, 'Gradle did not compile the included loader into caller-owned storage')
    put(run.output / 'gradle.json', canonical_json({
        'settings': str(project / 'settings.gradle.kts'), 'sdk': str(flutter),
        'included_settings': str(gradle / 'settings.gradle.kts'), 'include_state': str(state),
        'included_build': digest(gradle / 'build.gradle.kts'), 'gradle_version': gradle_version,
        'resolver': str(flutter / 'bin/flutter'), 'plugin_classes': {str(file): digest(file) for file in classes},
        'selected_jars': selected, 'verified_local_maven': local_maven, 'official_jar': official_path,
    }))


def stage_official_create_inputs(args, output, install):
    internal = install / 'flutter/bin/internal'
    fonts_route = (internal / 'material_fonts.version').read_text().strip()
    require(re.fullmatch(r'flutter_infra_release/flutter/fonts/[a-f0-9]{40}/fonts\.zip', fonts_route),
            'The installed Material Fonts input is not a portable official cache route')
    fonts = output / fonts_route
    fonts.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(args.material_fonts_zip, fonts)
    fonts_digest = digest(fonts)
    require(fonts_digest['sha256'] == args.material_fonts_sha256,
            'Material Fonts fixture bytes differ from the supplied SHA-256')
    inputs = {fonts_route: fonts_digest}
    if sys.platform == 'darwin':
        expected_usb = set()
        for name in ('libimobiledevice', 'libusbmuxd', 'libplist', 'openssl', 'libimobiledeviceglue', 'ios-deploy'):
            version = (internal / f'{name}.version').read_text().strip()
            require(re.fullmatch(r'[a-f0-9]{40}', version), f'Invalid installed iOS USB version for {name}')
            expected_usb.add(f'flutter_infra_release/ios-usb-dependencies/arm64_x86_64/{name}/{version}/{name}.zip')
        usb = json.loads(args.ios_usb_manifest.read_text())
        require(isinstance(usb, dict) and usb.keys() == expected_usb,
                'Official iOS USB fixture manifest differs from the installed version inputs')
        for route, pin in sorted(usb.items()):
            path = output / route
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(args.ios_usb_manifest.parent / route, path)
            require(digest(path) == pin, f'Official iOS USB fixture bytes differ for {route}')
            inputs[route] = pin
    return inputs


def android_plugin_gate(args, run, install, environment):
    if args.android_sdk is None:
        return 'Unrun. No complete host Android SDK and pinned Gradle input was supplied.'
    flutter = install / 'flutter/bin/flutter'
    official_inputs = stage_official_create_inputs(args, run.output / 'official', install)
    project = run.output / 'managed android app'
    environment = {
        **environment, 'ANDROID_HOME': str(args.android_sdk), 'JAVA_HOME': str(args.java_home),
        'GRADLE_USER_HOME': str(args.gradle_user_home),
    }
    start = len(run.requests)
    run.command('public-flutter-create-android', [
        flutter, '--no-version-check', 'create', '--platforms=android', '--no-pub',
        '--project-name=managed_runtime_app', project,
    ], env=environment)
    requests = run.requests[start:]
    official_gets = {request['path'] for request in requests if
                     request['origin'] == 'official-runtime' and request['method'] == 'GET' and request['status'] == 200}
    expected = {'/' + route for route in official_inputs}
    require(expected <= official_gets and not expected.intersection(routes(run, 'custom-runtime', start)),
            f'Flutter create did not fetch the source-pinned inputs exclusively from its official origin: '
            f'{sorted(expected - official_gets)}')
    android = project / 'android'
    require((android / 'app/build.gradle.kts').is_file(), 'Create did not emit the Android app Gradle project')
    put(android / 'local.properties', f'sdk.dir={args.android_sdk}\nflutter.sdk={install / "flutter"}\n')
    require(not (android / 'gradlew').exists(), 'Managed create injected a wrapper into the project')
    with (android / 'gradle.properties').open('a') as properties:
        properties.write('\nandroid.builder.sdkDownload=false\n')
    with (android / 'app/build.gradle.kts').open('a') as build:
        build.write('\ndependencyLocking { lockAllConfigurations() }\n')
    run.command('android-template-gradle-version', [args.android_gradle, '--version'], env=environment)
    result = run.command('android-plugin-generate-lockfiles', [
        args.android_gradle, '--project-dir', android, '--no-daemon', '--console=plain', '--info',
        'generateLockfiles', '--write-locks',
    ], cwd=android, env=environment)
    require(str(flutter) in result.stdout and 'shorebird-resolve-artifacts --android-maven' in result.stdout and
            ':app:dependencies' in result.stdout, 'Android lockfile task did not run bounded resolution')
    lock = android / 'app/gradle.lockfile'
    require(lock.is_file() and 'io.flutter:' in lock.read_text(), 'Gradle did not write a Flutter dependency lock')
    put(run.output / 'android-plugin.json', canonical_json({
        'android_sdk': str(args.android_sdk), 'native_gradle': str(args.android_gradle),
        'lockfile': str(lock), 'lockfile_content': digest(lock), 'public_sdk': str(install / 'flutter'),
        'official_create_inputs': official_inputs,
    }))
    return 'Configured the native Android Gradle plugin and wrote dependency locks'


def runtime(args, run, install, catalog, store, independent, state, host):
    profile = catalog['security_profile']
    flutter = install / 'flutter/bin/flutter'
    dart = install / 'flutter/bin/dart'
    cli = install / 'bin/shorebird'
    workspace = run.output / 'runtime project'
    cache_sandbox, sandbox_result = cache_writer_probe(run, install, state)
    put(workspace / 'pubspec.yaml', "name: managed_runtime_fixture\npublish_to: none\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\n")
    put(workspace / 'shorebird.yaml', 'app_id: managed-fixture\nbase_url: https://updates.example.invalid\n')
    # The CLI discovers its installation by walking up from Platform.script.
    # This caller-supplied probe is independent of the shipped entrypoint.
    probe = put(install / 'bin/cache/managed_toolchain_runtime.dart',
                (SCRIPTS / 'testdata/managed_toolchain_runtime.dart').read_bytes())
    package_probe = SCRIPTS / 'testdata/managed_toolchain_package_probe.dart'

    def dart_probe(tool, script, *arguments):
        return [dart, '--disable-dart-dev', f'--packages={install / installer.CONFIGS[tool]}', script, *arguments]

    with socket.socket() as proxy_check:
        proxy_check.settimeout(1)
        require(proxy_check.connect_ex(('127.0.0.1', 8080)) != 0, 'Default compatibility proxy port is in use')
    alternate = run.output / 'unused-origin'
    alternate.mkdir()
    with (run.origin('custom-runtime', store) as custom,
          run.origin('official-runtime', run.output / 'official') as official,
          run.origin('pub-decoy', alternate) as pub):
        online_env = {'SHOREBIRD_ARTIFACT_BASE_URL': custom, 'FLUTTER_STORAGE_BASE_URL': official,
                      'PUB_HOSTED_URL': pub, 'SHOREBIRD_HOSTED_URL': 'https://updates.example.invalid',
                      'AUTH_SERVICE_URL': 'https://auth.example.invalid'}
        offline_env = {**online_env, 'SHOREBIRD_ARTIFACT_OFFLINE': '1'}
        flutter_version = run.command('public-flutter-version', [flutter, '--version', '--machine'],
                                      cwd=workspace, env=offline_env, offline=True)
        version = json.loads(flutter_version.stdout)
        require(version['frameworkRevision'] == args.flutter_revision and
                version['engineRevision'] == catalog['engine_revision'], 'Public Flutter selected another revision')
        dart_version = run.command('public-dart-version', [dart, '--version'],
                                   cwd=workspace, env=offline_env, offline=True)
        installed_dart = json.loads((run.output / 'installation.json').read_text())['dart_version']
        require(dart_version_banner(dart_version) == installed_dart,
                'Public Dart did not launch the pinned native VM')
        cli_version = run.command('public-shorebird-version', [cli, '--version', '--verbose'],
                                  cwd=workspace, env=offline_env, offline=True)
        require(all(value in cli_version.stdout for value in
                    (args.flutter_version, args.flutter_revision, catalog['engine_revision'])),
                'Public Shorebird version did not report the installed Flutter and engine')
        paths = {
            'cli': (cli, 'third_party/flutter/bin/internal/shared.sh', 'bin/internal',
                    'packages/shorebird_cli/bin/shorebird.dart'),
            'flutter': (flutter, 'flutter/bin/internal/shared.sh', 'flutter/bin/internal',
                        'flutter/packages/flutter_tools/bin/flutter_tools.dart'),
        }
        for tool, (entry, helper, internal, program) in paths.items():
            result = run.command(f'trace-public-{tool}', ['/bin/bash', '-x', entry, '--version'],
                                 cwd=workspace, env=offline_env, offline=True)
            native = install / 'flutter/bin/cache/dart-sdk/bin/dart'
            commands = [shlex.split(line.lstrip('+ ')) for line in result.stderr.splitlines()
                        if re.match(r'^\++ (?:source|perl|exec) ', line)]
            loaded = {(command, path) for command, path, *_ in commands}
            helper_spellings = {str(install / helper)}
            if tool == 'cli':
                helper_spellings.add(str(install / 'bin/..' / helper))
            require(any(('source', path) in loaded and Path(path).resolve() == install / helper
                        for path in helper_spellings)
                    and ('source', str(install / internal / 'shorebird_bootstrap.sh')) in loaded
                    and ('perl', str(install / internal / 'shorebird_sdk_members.pl')) in loaded,
                    f'{tool} trace did not load all selected helpers')
            require(any(command == 'exec' and path == str(native) and str(install / program) in args
                        and f'--packages={install / installer.CONFIGS[tool]}' in args
                        for command, path, *args in commands), f'{tool} did not exec the selected VM and packages')
        for tool in ('cli', 'flutter'):
            run.command(f'public-dart-{tool}-package-probe', dart_probe(tool, package_probe, tool, install, custom),
                        cwd=workspace, env=offline_env, offline=True)
        require(not any(Path(run.env['PUB_CACHE']).iterdir()), 'Tool bootstrapping used the ambient empty Pub cache')

        def resolve_tool(name):
            return [flutter, '--no-version-check', 'shorebird-resolve-artifacts', '--tool', name, '--host', host]

        resolve = resolve_tool('patch')
        start = len(run.requests)
        patch = json.loads(run.command('public-hidden-patch-resolver', resolve, cwd=workspace,
                                       env=online_env, sandbox=cache_sandbox).stdout)
        catalog_digest = digest(install / 'flutter/bin/internal' / CATALOG_V4)['sha256']
        require(patch['toolchain_id'] == catalog['toolchain_id'] and patch['catalog_sha256'] == catalog_digest
                and patch['host'] == host, 'Hidden resolver selected a different catalog or host')
        executable = resolved_file(patch, install / 'flutter')
        version_base = toolchain_base(catalog['toolchain_id'])
        patch_route = f'/{version_base}/tools/patch-{host}.zip'
        patch_pin = next(row for row in catalog['artifacts'] if row['path'] == f'tools/patch-{host}.zip')
        patch_index = f'/{version_base}/members/{patch_pin["members"]["sha256"]}.tsv'
        require(sorted(routes(run, 'custom-runtime', start)) == sorted([patch_route, patch_index]),
                'Cold patch resolver did not fetch the archive and its signed member index')
        warm_patch = json.loads(run.command('public-hidden-patch-resolver-offline', [*resolve, '--offline'],
                                           cwd=workspace, env=offline_env, offline=True).stdout)
        require(warm_patch == patch, 'Warm resolver returned different bytes')
        engine_route = ENGINE_PREFIX + 'flutter_patched_sdk_product.zip'
        engine_zip = store / version_base / materialize_route(engine_route, catalog['engine_revision'],
                                                              catalog['toolchain_id'])
        engine_pin = next(row for row in catalog['artifacts'] if row['path'] == engine_route)
        resolve_engine = resolve_tool('flutter-product-platform-dill')
        start = len(run.requests)
        engine = json.loads(run.command('public-hidden-engine-resolver', resolve_engine, cwd=workspace,
                                        env=online_env, sandbox=cache_sandbox).stdout)
        engine_member = resolved_file(engine, install / 'flutter')
        with zipfile.ZipFile(engine_zip) as archive:
            original = archive.read('flutter_patched_sdk_product/platform_strong.dill')
        require(engine_member.read_bytes() == original, 'Engine member differs from its signed archive')
        require(set(routes(run, 'custom-runtime', start)) == {
                    '/' + engine_zip.relative_to(store).as_posix(),
                    f'/{version_base}/members/{engine_pin["members"]["sha256"]}.tsv',
                }, 'Engine resolver requested unexpected artifacts')
        put(engine_member, b'changed signed engine member\n')
        repaired = json.loads(run.command('public-hidden-engine-resolver-reverified',
                                          [*resolve_engine, '--offline'], cwd=workspace,
                                          env=offline_env, offline=True).stdout)
        require(engine == repaired and engine_member.read_bytes() == original, 'Offline engine member was not repaired')
        poison = poison_old_inputs(run, install, catalog)
        warm_env = {**offline_env, **poison}
        poisoned_cli = run.command('public-shorebird-version-poisoned', [cli, '--version', '--verbose'],
                                   cwd=workspace, env=warm_env, offline=True)
        poisoned_flutter = run.command('public-flutter-version-poisoned', [flutter, '--version', '--machine'],
                                       cwd=workspace, env=warm_env, offline=True)
        require(poisoned_cli.stdout == cli_version.stdout and json.loads(poisoned_flutter.stdout) == version,
                'Poisoned caches changed public tool output')
        diff = workspace / 'result diff'
        patch_args = ['release artifact', 'patched artifact', str(diff)]
        patch_probe = dart_probe('cli', probe, 'patch', install, *patch_args)
        run.command('real-cli-patch-executable', patch_probe, cwd=workspace, env=warm_env, offline=True)
        require(diff.read_text().splitlines() == [str(executable), *patch_args], 'Patch argv or resolved path changed')

        diff.unlink()
        marker = workspace / 'poisoned patch ran'
        put(executable, f'#!/bin/sh\ntouch {shlex.quote(str(marker))}\nexit 92\n')
        run.command('real-cli-patch-executable-reverified', patch_probe, cwd=workspace, env=warm_env, offline=True)
        require(not marker.exists() and digest(executable) == {key: patch[key] for key in ('sha256', 'size')}
                and diff.read_text().splitlines() == [str(executable), *patch_args],
                'Tampered patch member executed or did not repair from the signed cached payload')

        key_ids = json.loads((run.output / 'installation.json').read_text())['key_ids']
        for outcome, name in (('valid', 'release-trust.json'), ('tampered', 'tampered-release-trust.json')):
            release_env = {**warm_env, 'SHOREBIRD_RELEASE_TRUST': str(independent / name),
                           'SHOREBIRD_BUILD_MANIFEST_SIGNER': str(workspace / 'missing external signer'),
                           'SHOREBIRD_BUILD_MANIFEST_SIGNER_KEY_ID': key_ids['build-manifest']}
            result = run.command(f'real-cli-release-trust-{outcome}',
                                 dart_probe('cli', probe, 'release', install, outcome),
                                 cwd=workspace, env=release_env, offline=True)
            require(str(flutter) in result.stdout + result.stderr and
                    f'release {outcome} preflight passed' in result.stdout,
                    'Release did not exercise its installed Flutter trust preflight')
            if outcome == 'tampered':
                require('delegations signature' in result.stdout + result.stderr,
                        'Release did not diagnose the tampered delegation signature')

        gradle_env = {'SHOREBIRD_ARTIFACT_BASE_URL': custom, 'FLUTTER_STORAGE_BASE_URL': official,
                      'PUB_HOSTED_URL': pub, 'PUB_CACHE': poison['PUB_CACHE']}
        gradle_gate(args, run, install, catalog, store, state, gradle_env)
        precache_gate(args, run, install, catalog, state, gradle_env, cache_sandbox)
        require(not routes(run, 'pub-decoy', 0), 'A tool requested an artifact from the Pub override')

        old_config = put(workspace / 'untrusted package config.json', '{}')
        changed_inputs = (
            ('shorebird-source', 'packages/shorebird_cli/bin/shorebird.dart', b'bad CLI source\n', cli),
            ('flutter-source', 'flutter/packages/flutter_tools/bin/flutter_tools.dart', b'bad Flutter source\n', flutter),
            ('flutter-dependency', 'tool-packages/flutter/package_config/lib/package_config.dart',
             b'bad package source\n', flutter),
            ('redirected-config', installer.CONFIGS['cli'], old_config, cli),
            ('sdk-executable', 'flutter/bin/cache/dart-sdk/bin/dart', b'#!/bin/sh\nexit 92\n', dart),
            ('sdk-snapshot', 'flutter/bin/cache/dart-sdk/bin/snapshots/dart2bytecode.dart.snapshot',
             b'bad Dart snapshot\n', dart),
        )
        for name, path, replacement, entry in changed_inputs:
            with replace_for_probe(install / path, replacement, workspace / 'pristine member'):
                result = run.command(f'refuse-{name}', ['/bin/bash', '-x', entry, '--version'],
                                     cwd=workspace, env=warm_env, offline=True,
                                     failure='Installed toolchain verification failed')
                require(path in result.stderr and ' exec ' not in result.stderr,
                        f'{name} missed the changed member or reached Dart dispatch before refusing')
        extra = put(install / 'tool-packages/flutter/package_config/extra-fixture.dart', 'extra unlisted member\n')
        try:
            run.command('refuse-extra-package-member', [flutter, '--version'], cwd=workspace,
                        env=warm_env, offline=True, failure='Installed toolchain verification failed')
        finally:
            extra.unlink()

        receipt = {
            'profile': profile, 'toolchain_id': catalog['toolchain_id'], 'catalog_sha256': catalog_digest,
            'public_cli': str(cli), 'public_flutter': str(flutter), 'public_dart': str(dart),
            'configs': {tool: str(install / path) for tool, path in installer.CONFIGS.items()},
            'sdk': str(dart.parent / 'cache/dart-sdk'), 'patch_report': patch, 'patch_argv': patch_args,
            'engine_member': engine,
            'requests': len(run.requests), 'offline_public_runtime': 'OS network denial',
            'offline_gradle': 'Gradle offline mode and controlled origin request counts',
            'cache_writer_boundary': sandbox_result,
        }
        put(run.output / 'runtime.json', canonical_json(receipt))
        receipt['android_plugin'] = android_plugin_gate(args, run, install, gradle_env)
        put(run.output / 'runtime.json', canonical_json(receipt))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('workspace-revision', 'cli-revision', 'flutter-revision', 'dependency-sha256', 'flutter-version'):
        parser.add_argument(f'--{option}', required=True)
    for option in ('output', 'graph-summary', 'dependency-zip', 'flutter-lock', 'dart-sdk',
                   'gradle', 'gradle-user-home', 'java-home'):
        parser.add_argument(f'--{option}', type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument('--native-sdk-archive', type=lambda value: Path(value).resolve())
    parser.add_argument('--native-sdk-sha256')
    parser.add_argument('--android-sdk', type=lambda value: Path(value).resolve())
    parser.add_argument('--android-gradle', type=lambda value: Path(value).resolve())
    parser.add_argument('--material-fonts-zip', type=lambda value: Path(value).resolve())
    parser.add_argument('--material-fonts-sha256')
    parser.add_argument('--ios-usb-manifest', type=lambda value: Path(value).resolve(),
                        help='measured official iOS USB fixture manifest for macOS universal create')
    args = parser.parse_args()
    try:
        require(bool(args.native_sdk_archive) == bool(args.native_sdk_sha256),
                'Provide both the prepared native SDK archive and its SHA-256')
        android_inputs = (args.android_sdk, args.android_gradle, args.material_fonts_zip, args.material_fonts_sha256)
        require(all(android_inputs) or not any(android_inputs),
                'Provide the host Android SDK, pinned Gradle, and measured official Material Fonts ZIP together')
        require(sys.platform != 'darwin' or bool(args.android_sdk) == bool(args.ios_usb_manifest),
                'On macOS provide the official iOS USB fixture manifest together with the Android inputs')
        bundles._locked_packages(args.flutter_lock)
        args.output.mkdir(parents=True)
        host = bundles._sdk_host()
        require(sys.platform in ('darwin', 'linux'), 'Run this fixture on a native POSIX host')
        run = Run(args.output)
        runtime(args, run, *distribution(args, run, host), host)
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        parser.exit(1, f'Managed toolchain fixture: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
