#!/usr/bin/env python3
"""Publish and measure signed protocol 3 mixed AOT patches on one provisioned iPad."""

import argparse
import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import plistlib
import re
import secrets
import shutil
import signal
import socket
import sys
import tempfile
import threading
import time
import uuid

SCRIPTS = Path(__file__).resolve().parents[1]
BENCH = SCRIPTS.parent / 'testapps/patch_perf_bench'
sys.path[:0] = [str(SCRIPTS), str(BENCH / 'tool')]
import p4_lifecycle as p4
from p4_lifecycle import digest, json_file, require, wire
from validate_frames import validate

if __package__:
    from . import direct, lan
else:
    import direct, lan

MEASURED = ('V0', 'P0', 'P1', 'P2')
PHASES = ('release', 'install', *MEASURED, 'offline', 'prior', 'base', 'tamper', 'recovery', 'summary')
OBSERVATIONS = {0: (1, 3), 1: (1, 3), 2: (2, 3), 3: (1, 4), 4: (4, 3)}
VARIANTS = {1: 'unchanged', 2: 'kernel-tag', 3: 'chip-weight', 4: 'tamper-test'}
KERNEL = 'return 1; // KERNEL_TAG'
WEIGHT = 'int get weight => 3;'
PUBLISHER_PATHS = ('cli', 'managed_install')
INPUTS = (*PUBLISHER_PATHS, 'selection', 'signer_trust', 'trust_dir', 'transfer_store', 'local_scope', 'server_bin')


def write(path, value):
    tmp = path.with_suffix('.tmp')
    p4.write_private(tmp, (json.dumps(value, indent=2, allow_nan=False) + '\n').encode())
    tmp.replace(path)


def single(items, description):
    values = list(items)
    require(len(values) == 1, f'Expected one {description}, got {len(values)}')
    return values[0]


def manual_options(state, profile, identities):
    team, bundle = state['team'], state['bundle']
    entitlements = profile['Entitlements']
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    require(profile['TeamIdentifier'] == [team] and 'iOS' in profile['Platform']
            and state['device'] in profile['ProvisionedDevices'] and not profile.get('ProvisionsAllDevices')
            and profile['CreationDate'] <= now < profile['ExpirationDate']
            and entitlements.get('get-task-allow', False) is False
            and entitlements['application-identifier'] in
            {prefix + '.' + bundle for prefix in profile['ApplicationIdentifierPrefix']},
            'Profile does not authorize this team, bundle, device and distribution')
    profile_id = profile['UUID']
    require(str(uuid.UUID(profile_id)) == profile_id.lower(), 'Invalid profile UUID')
    available = set(re.findall(r'^\s*\d+\) ([0-9A-F]{40}) "(?:Apple|iPhone) Distribution:', identities, re.M))
    authorized = {hashlib.sha1(cert).hexdigest().upper() for cert in profile['DeveloperCertificates']}
    identity = single(authorized & available, 'matching local distribution identity')
    return dict(method='release-testing', destination='export', signingStyle='manual', teamID=team,
                signingCertificate=identity, provisioningProfiles={bundle: profile_id},
                manageAppVersionAndBuildNumber=False, stripSwiftSymbols=True)


def copy_app(work, state, options):
    app = work / 'app'
    app.mkdir()
    for folder in ('lib', 'ios', 'tool'):
        shutil.copytree(BENCH / folder, app / folder, ignore=shutil.ignore_patterns(
            'build', 'Pods', 'ephemeral', 'Generated.xcconfig', 'flutter_export_environment.sh',
            '.symlinks', 'xcuserdata', '__pycache__', '.DS_Store'))
    for name in ('pubspec.yaml', 'pubspec.lock'):
        shutil.copyfile(BENCH / name, app / name)
    require('version: ' + p4.VERSION in (app / 'pubspec.yaml').read_text().splitlines(),
            'Unexpected benchmark release version')
    project = app / 'ios/Runner.xcodeproj/project.pbxproj'
    source = project.read_text()
    team, bundle = state['team'], state['bundle']
    require(re.fullmatch(r'[A-Z0-9]{10}', team) and
            re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+', bundle), 'Invalid team or bundle identifier')
    require(options['method'] in ('release-testing', 'ad-hoc') and options['teamID'] == team,
            'Supply device-limited distribution export options for this team')
    (work / 'ExportOptions.plist').write_bytes(plistlib.dumps(options))
    source = source.replace('43FN6K7B4C', team).replace('org.tonycloud.patchPerfBench', bundle)
    if state.get('profile_sha256'):
        profile_id = options['provisioningProfiles'][bundle]
        block = f'PRODUCT_BUNDLE_IDENTIFIER = {bundle};'
        require(source.count(block) == 3, 'Unexpected Runner target configuration')
        source = source.replace(block, block + f"""
                CODE_SIGN_STYLE = Manual;
                "CODE_SIGN_IDENTITY[sdk=iphoneos*]" = "Apple Distribution";
                PROVISIONING_PROFILE_SPECIFIER = "{profile_id}";""")
    project.write_text(source)
    shutil.copyfile(app / 'lib/kernel.dart', work / 'base.dart')


def edit(source, number):
    require(source.count(KERNEL) == source.count(WEIGHT) == 1, 'Benchmark edit points changed')
    if number in (2, 4):
        return source.replace(KERNEL, f'return {number}; // KERNEL_TAG')
    if number == 3:
        return source.replace(WEIGHT, 'int get weight => 4;')
    require(number == 1, 'Unexpected patch')
    return source


def verify_observation(state, result, boot, target, grant, *, tamper=False):
    require('error' not in result and result['variant'] == state['variant'], 'Wrong build or failed observation')
    uuid.UUID(result['run'])
    require(all(old['run'] != result['run'] for old in state['launches'].values()), 'Repeated launch')
    for name, pattern in (('install_id', r'[A-Za-z0-9_-]{24}'), ('client_id_hash', r'[a-f0-9]{64}')):
        value = result[name]
        require(isinstance(value, str) and re.fullmatch(pattern, value) and state.get(name, value) == value,
                f'Installation changed or missing {name}')
    require((result['kernel_tag'], result['chip_weight']) == OBSERVATIONS[boot],
            'Dart behavior differs from the booted patch')
    status = result['selection']
    require(status['version'] == 3 and result['running'] == boot and result['next'] == target
            and status['current']['patch_number'] == (str(boot) if boot else None)
            and status['next_boot']['patch_number'] == (str(target) if target else None),
            'Unexpected current or next patch')
    p4.Lifecycle.check_installed_grant(result, grant)
    require(status['next_boot']['digest'] == grant[1], 'Next boot has a different grant')
    if boot:
        active = result['activation']
        require(active and active['patch_number'] == boot and active['main_succeeded'] is True
                and active['selection_id'] > 0 and active['linked_entries'] > 0
                and active['linked_entries'] == state['patches'][VARIANTS[boot]]['linked_entries'],
                'Missing mixed-mode activation or linked entry mismatch')
    else:
        require(result['activation'] is None, 'Base must not have a patch activation')
    if tamper:
        require(target == 0 and status['next_reason'] in ('content_unavailable', 'quarantined'),
                'Modified transport did not leave the device on base')
    else:
        require(status['next_reason'] == ('ready' if target else 'selected_base'), 'Unexpected next boot reason')
    if result['action'] in ('sample', 'probe'):
        require(status['current']['digest'] == grant[1] and status['restart_required'] is False,
                'Cold launch did not use its durable signed grant')
    if result['action'] == 'sample':
        validate(result, result['run'])
        for group, expected in (('micro', 6), ('transitions', 3)):
            require(len(result[group]) == expected, f'Incomplete {group} sample')
            for metric in result[group].values():
                require(metric['n'] >= 5 and 0 < metric['median'] <= metric['p90'] < math.inf,
                        f'Invalid {group} timing')


def needs_release(rows, work):
    if rows:
        row = single(rows, 'benchmark release')
        require(row['version'] == p4.VERSION and row['selection_protocol'] == 3, 'Unexpected release')
        status = (row.get('platforms') or {}).get('ios', {}).get('status')
        require(status in (None, 'draft', 'active'), 'Unexpected release status')
        if status == 'active' or (status == 'draft' and (work / 'release-approval/final-hosts.json').is_file()):
            return False
    require(not (work / 'approved-release.json').exists() and not (work / 'published.ipa').exists(),
            'Cannot rebuild a previously measured release')
    return True


class FixtureApi(p4.Api):
    """Reuse an exact request ID after interruption between an API mutation and its receipt."""

    def __init__(self, work, *args):
        super().__init__(*args)
        self.work = work
        self.lock = threading.Lock()

    def send(self, method, route, body=None, **options):
        if method == 'PUT' and '/installation-bindings/' in route:
            name, generated = 'enrollment', {'request_id'}
        elif method == 'POST' and route.endswith('/selections'):
            name = 'assignment-' + wire.H(wire.canonical_json([route, body['expected_epoch'], body['variant_id']]))
            generated = {'request_id', 'entitlement_revision', 'not_before'}
        else:
            return super().send(method, route, body, **options)

        with self.lock:
            path = self.work / (name + '.request.json')
            if path.exists():
                saved = json_file(path)
                original = saved['body']
                require(saved['route'] == route and original.keys() == body.keys() and
                        all(original[k] == body[k] for k in body.keys() - generated),
                        'Cannot reuse a request for a different device or grant')
                # P4 verifies the receipt against the same request object after this call.
                body.update(original)
            else:
                write(path, dict(route=route, body=body))
            return super().send(method, route, body, **options)


class Cycle(p4.Lifecycle):
    def __init__(self, work, state, *, resume=False, build_diagnostics=False):
        params = {name: Path(state['inputs'][name]) for name in INPUTS}
        args = argparse.Namespace(**params, database='sqlite', runtime='ios-aot-link', java_home=None,
                                  build_diagnostics=build_diagnostics, build_timeout=state['timeout'])
        super().__init__(args, work, resume=resume)
        self.state = state
        self.platform, self.runtime_profile, self.fixture_name = 'ios', args.runtime, 'iPad'
        self.env['HOME'] = str(Path.home())
        self.env['SHOREBIRD_ORIGIN_MODE'] = 'split'
        self.env['SHOREBIRD_ARTIFACT_BASE_URL'] = p4.WARMED_ARTIFACT_ORIGIN
        self.receipt = state['receipt']
        self.patches = state['patches']
        require(not p4.provision.git_work_tree_containing(args.trust_dir), 'Disposable trust belongs outside Git')
        self.store = p4.provision.Store.open(args.trust_dir, create=False, mode='production')
        self.publisher = direct.Publisher(args, state, self.store)
        self.selected = self.publisher.selection
        self.cli = self.publisher.executable()
        self.release_pin_path = work / 'admitted-p4-root.json'
        self.release_trust_path = work / 'admitted-p4-release-trust.json'
        p4.write_private(self.release_pin_path, self.publisher.pin)
        p4.write_private(self.release_trust_path, self.publisher.bundle)
        self.config = work / 'service-v3.json'
        self.server_bin = args.server_bin

    def command(self, name, command, **options):
        # The issuer invokes release-package-verify as a subprocess of its own.
        if command[0] == self.cli or name == 'independent-update-authority-approval':
            self.publisher.executable()
        return super().command(name, command, **options)

    def close(self):
        self.cleanup()

    def save(self):
        write(self.work / 'cycle.json', self.state)

    def start_proxy(self, port=None, *, offline=False):
        server = p4.tls_server(self.tls['ip-leaf.pem'], self.tls['ip-leaf-key.pem'])
        self.proxy = p4.Recorder(self.go_port, self.client_tls, server,
                                 self.state['port'] if port is None else port,
                                 host=lan.address(self.state['host']), handler=lan.DeviceProxy)
        self.proxy.launch = None
        self.proxy.offline = offline
        self.proxy_thread = threading.Thread(target=self.proxy.serve_forever, daemon=True)
        self.proxy_thread.start()

    def stop_proxy(self):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.proxy_thread.join(timeout=10)
        self.proxy = self.proxy_thread = None

    def profile_options(self, path):
        require(path.is_file() and path.stat().st_size <= 4 << 20, 'Specify a provisioned ad hoc profile')
        data = path.read_bytes()
        decoded = self.command('read-distribution-profile', ['/usr/bin/security', 'cms', '-D'],
                               capture=True, input=data)
        identities = self.command('distribution-identities',
                                  ['/usr/bin/security', 'find-identity', '-v', '-p', 'codesigning'], capture=True)
        options = manual_options(self.state, plistlib.loads(decoded), identities.decode())
        self.state.update(profile_sha256=wire.H(data), signer_sha1=options['signingCertificate'])
        return options

    def check_issuer_dependencies(self):
        # Match the issuer script's import path and credential-filtered environment.
        try:
            self.command('issuer-dependencies',
                         [p4.PYTHON, '-c', 'import yaml; from cryptography.hazmat.primitives.asymmetric import ec'],
                         cwd=SCRIPTS, env=self.verifier_env, timeout=30)
        except p4.LifecycleError as error:
            raise p4.LifecycleError(
                f'{error}. Check PyYAML and cryptography with {p4.PYTHON}. '
                'Use python3 -m venv --copies on external APFS and retry prepare with fresh WORK.') from None

    def prepare(self, options):
        revision = self.command(
            'server-revision', ['git', 'rev-parse', 'HEAD'],
            cwd=p4.ROOT / 'shorebird-server', capture=True).decode().strip()
        self.prepare_service_inputs(revision, tls_factory=lambda path: lan.issue_tls(path, self.state['host']))
        # The key files must survive the separate prepare/run invocations.
        self.private_inputs.clear()
        self.bootstrap_service()
        self.check_issuer_dependencies()
        with socket.socket() as offline:
            offline.bind((self.state['host'], self.state['offline_port']))
            self.state['offline_port'] = offline.getsockname()[1]
        self.state['offline_origin'] = f"https://{self.state['host']}:{self.state['offline_port']}"
        self.state.update(port=self.port, origin=self.origin, app_id=self.app_id)
        private = dict(api_token=self.api.token, native_master=self.native_master, subject_ref=self.subject_ref,
                       patch_key=self.patch_key, online_key=self.online_key, jwt=self.server_env['JWT_SECRET'])
        write(self.work / 'private.json', private)
        copy_app(self.work, self.state, options)
        self.state['lock_sha256'] = digest(self.project / 'pubspec.lock')
        self.write_yaml()
        for name in ('samples', 'transitions'):
            (self.work / name).mkdir()
        self.save()

    def restore(self):
        state = self.state
        private = json_file(self.work / 'private.json')
        require(digest(self.server_bin) == self.receipt['inputs']['server_sha256'], 'Go server changed')
        self.tls = {name: self.work / name for name in
                    ('ip-leaf.pem', 'ip-leaf-key.pem', 'update-ca.pem', 'update-ca.der')}
        require(digest(self.tls['update-ca.der']) == self.receipt['inputs']['update_ca_sha256']
                and digest(self.tls['ip-leaf.pem']) == self.receipt['inputs']['update_leaf_pem_sha256'],
                'TLS identity changed')
        self.client_tls = p4.tls_client(self.tls['update-ca.pem'])
        self.port, self.go_port = state['port'], p4.tcp_port()
        self.origin, self.app_id = state['origin'], state['app_id']
        self.app_route = '/api/v1/apps/' + self.app_id
        self.patch_key, self.online_key = private['patch_key'], private['online_key']
        self.native_master, self.subject_ref = private['native_master'], private['subject_ref']
        self.server_env = dict(self.env, DB_DRIVER='sqlite', STORAGE_DRIVER='local',
                               STORAGE_LOCAL_DIR=str(self.work / 'blob-store'), DB_PATH=str(self.work / 'p4.db'),
                               SERVER_HOST='127.0.0.1', SERVER_PORT=str(self.go_port), SERVER_SELF_UPDATE='off',
                               JWT_SECRET=private['jwt'], SERVER_BASE_URL=self.origin,
                               DEFAULT_ADMIN_EMAIL='p4-fixture@example.invalid',
                               DEFAULT_ADMIN_PASSWORD=secrets.token_urlsafe(24),
                               SERVER_TLS_CERT_FILE=str(self.tls['ip-leaf.pem']),
                               SERVER_TLS_KEY_FILE=str(self.tls['ip-leaf-key.pem']),
                               SHOREBIRD_SELECTION_V3_CONFIG=str(self.config))
        require(json_file(self.config) == self.service_document(self.app_id), 'Service authorization changed')
        self.start_proxy()
        self.start_server()
        self.api = FixtureApi(self.work, self.go_port, self.client_tls, private['api_token'])
        self.configure_publisher()
        if 'release' in state['completed']:
            self.release_route = self.app_route + '/releases/' + str(self.checked_release('active')['id'])
            self.read_authority()
            require(self.authority.signed.digest == state['delegation_sha256'], 'Release authority changed')
        if 'client_id_hash' in state:
            self.installation = state['client_id_hash']
            self.current_grant = tuple(state['current_grant'])
        self.write_yaml()
        shutil.copyfile(self.work / 'base.dart', self.project / 'lib/kernel.dart')

    def write_yaml(self, license_type=None):
        settings = p4.source_settings(self.app_id, self.origin, self.tls['update-ca.der'].read_bytes(), license_type)
        settings.update(aot_patch_runtime_mode=self.runtime_profile, selection_protocol=3)
        (self.project / 'shorebird.yaml').write_text(''.join(f'{k}: {json.dumps(v)}\n' for k, v in settings.items()))

    def defines(self):
        return ('--dart-define=BENCH_VARIANT=' + self.state['variant'],
                '--dart-define=BENCH_CA=' + p4.b64(self.tls['update-ca.der'].read_bytes()), '--', '--no-pub')

    def require_lock(self):
        require(digest(self.project / 'pubspec.lock') == self.state['lock_sha256'],
                'Benchmark dependency lock changed')

    def release(self):
        self.require_lock()
        self.command('resolve-benchmark-dependencies',
                     [self.cli, '--flutter', 'pub', 'get', '--enforce-lockfile'], cwd=self.project)
        self.require_lock()
        approval = self.work / 'release-approval'
        approval.mkdir(exist_ok=True)
        rows = self.api.send('GET', self.app_route + '/releases')['releases']
        if needs_release(rows, self.work):
            if any(approval.iterdir()):
                approval.rename(self.work / ('incomplete-approval-' + uuid.uuid4().hex))
                approval.mkdir()
            self.cli_run('stock-release', 'release', 'ios', '--codesign', '--authority-work-dir', str(approval),
                         '--export-options-plist=' + str(self.work / 'ExportOptions.plist'), *self.defines())
            rows = self.api.send('GET', self.app_route + '/releases')['releases']
        self.require_lock()
        status = single(rows, 'benchmark release')['platforms']['ios']['status']
        require(status in ('draft', 'active'), 'Unexpected release status')
        staged = self.checked_release(status)
        self.receipt['release_id'] = staged['id']
        self.release_route = self.app_route + '/releases/' + str(staged['id'])
        ipa = self.work / 'published.ipa'
        finalize = ('release-finalize', '--platform', 'ios', '--release-version', p4.VERSION, '--arch', p4.ARCH,
                    '--final-host', f'ios={ipa}', '--authority-work-dir', str(approval))
        hosts = json_file(approval / 'final-hosts.json')
        host = Path(hosts.get('ios/aarch64', hosts.get('ios', '')))
        require(host.is_absolute() and host.suffix == '.ipa' and
                (host == ipa or host.resolve().is_relative_to(self.project)),
                'Expected the signed distribution IPA')
        if not ipa.exists():
            shutil.copyfile(host, ipa)
        require(digest(host) == digest(ipa), 'Distribution changed before approval')
        self.state['ipa_sha256'] = digest(ipa)
        self.inspect_distribution(ipa)
        if status == 'draft':
            envelope = self.work / 'approved-release.json'
            if not envelope.exists():
                self.authority_sign(approval, envelope, draft=True)
            self.cli_run('stock-release-finalize', *finalize, '--authority-envelope', str(envelope))
        self.checked_release('active')
        self.read_authority()
        self.state['delegation_sha256'] = self.authority.signed.digest
        compiled = (self.work / 'compiled.yaml').read_bytes()
        wire.verify_package_yaml(compiled, self.release_pin(), self.authority.release, self.target,
                                 int(time.time()), minimum=self.selected['min_delegations_version'], production=True)
        policy = wire._compiled_yaml(compiled.split(b'\nshorebird_build_manifest: ', 1)[0])
        require(policy['aot_patch_runtime_mode'] == 'ios-aot-link' and policy['auto_update'] is False
                and policy['update_service_ca_der'] == p4.b64(self.tls['update-ca.der'].read_bytes())
                and policy['base_url'] == self.origin and policy['app_id'] == self.app_id
                and policy['toolchain_id'] == self.selected['toolchain_id']
                and 'aot_patch_license_type' not in policy, 'Wrong installed policy')

    def inspect_distribution(self, ipa):
        with tempfile.TemporaryDirectory(dir=self.work) as directory:
            self.command('extract-ipa', ['/usr/bin/ditto', '-x', '-k', ipa, directory])
            app = single((Path(directory) / 'Payload').glob('*.app'), 'exported app')
            identity = self.command('verify-ipa', [p4.PYTHON, self.project / 'tool/verify_distribution.py', app,
                                    '--team', self.state['team'], '--bundle', self.state['bundle']], capture=True)
            self.state['identity'] = json.loads(identity)
            info = plistlib.loads((app / 'Info.plist').read_bytes())
            require(f"{info['CFBundleShortVersionString']}+{info['CFBundleVersion']}" == p4.VERSION,
                    'IPA release version differs')
            profile = plistlib.loads(self.command('verify-device', ['/usr/bin/security', 'cms', '-D', '-i',
                                         app / 'embedded.mobileprovision'], capture=True))
            require(self.state['device'] in profile['ProvisionedDevices'], 'Device UDID absent from profile')
            require(digest(app / 'embedded.mobileprovision') == self.state['profile_sha256'],
                    'Exported distribution used a different provisioning profile')
            prefix = Path(directory) / 'certificate-'
            self.command('verify-signing-identity', ['/usr/bin/codesign', '-d', f'--extract-certificates={prefix}', app])
            signer = Path(str(prefix) + '0').read_bytes()
            require(hashlib.sha1(signer).hexdigest().upper() == self.state['signer_sha1']
                    and signer in profile['DeveloperCertificates'], 'IPA signer differs from the approved profile')
            self.state['identity']['certificate_sha256'] = wire.H(signer)
            engine = app / 'Frameworks/Flutter.framework/Flutter'
            self.state['engine_sha256'] = digest(engine)
            shutil.copyfile(single(app.rglob('shorebird.yaml'), 'signed configuration'), self.work / 'compiled.yaml')

    def install(self):
        ipa = self.work / 'published.ipa'
        require(digest(ipa) == self.state['ipa_sha256'], 'IPA changed after approval')
        require(not self.state.get('install_started'), 'Installation outcome uncertain. Check the iPad before resuming.')
        self.state['install_started'] = True
        self.save()
        self.command('install-distribution', ['xcrun', 'devicectl', 'device', 'install', 'app', '--timeout', '120',
                                            '--device', self.state['device'], ipa], timeout=150)

    def rows(self):
        items = self.api.send('GET', self.release_route + '/patches')['patches']
        require(len({row['patch_number'] for row in items}) == len(items), 'Duplicate patch numbers')
        return {row['patch_number']: row for row in items}

    def publish(self, number):
        variant = VARIANTS[number]
        if variant in self.patches:
            return
        self.require_lock()
        journal = self.work / ('publish-' + variant)
        rows = self.rows()
        history = journal / 'publication.json'
        require(set(rows) - {number} == set(range(1, number)), 'Unexpected publication history')
        # Reservation creates a draft row. The CLI journal can resume missing uploads,
        # promotion and mapping without reserving a new patch number.
        if number in rows:
            require(history.is_file() and 'request:reserve' in json_file(history),
                    'Existing patch has no matching publication journal')
        if number not in rows or 'receipt:map:' + p4.ARCH not in json_file(history):
            base = (self.work / 'base.dart').read_text()
            kernel = self.project / 'lib/kernel.dart'
            kernel.write_text(edit(base, number))
            self.write_yaml('paid')
            try:
                self.cli_run('stock-patch-' + variant, 'patch', 'ios', '--release-version', p4.VERSION,
                             '--track', 'stable', '--variant', variant, '--publication-work-dir', str(journal),
                             '--codesign', '--export-options-plist=' + str(self.work / 'ExportOptions.plist'),
                             *self.defines())
            finally:
                kernel.write_text(base)
                self.write_yaml()
            rows = self.rows()
        self.require_lock()
        row = rows[number]
        require(not row['is_rolled_back'] and set(rows) == set(range(1, number + 1))
                and any(a['platform'] == 'ios' and a['arch'] == p4.ARCH for a in row['artifacts']),
                'Expected the new iOS patch on the admitted release')
        publication = json_file(history)
        require(publication['receipt:reserve']['patch_id'] == str(row['patch_id'])
                and publication['receipt:reserve']['patch_number'] == str(number)
                and 'receipt:promote' in publication and 'receipt:map:' + p4.ARCH in publication,
                'Patch was not promoted and mapped by the admitted publisher')
        envelope = publication['envelopes'][p4.ARCH]
        signed = wire.verify_statement(envelope, self.authority, int(time.time()))
        payload = signed.payload
        require(payload['patch_number'] == str(number) and payload['variant_id'] == variant
                and payload['license_type'] == 'paid' and payload['target_id'] == self.target_id
                and payload['signer_key_id'] == self.patch_key[0]['key_id']
                and payload['format'] == 'ios-aot-link-vmcode-v1'
                and payload['encryption'] == 'transport-aes-256-gcm', 'Unexpected signed iOS statement')
        build = self.project / 'build'
        for kind, path in [('artifact', build / 'out.vmcode'), ('transport', journal / ('transport-' + p4.ARCH))]:
            require(payload[kind] == {'size': str(path.stat().st_size), 'sha256': digest(path)},
                    f'Signed {kind} differs from local bytes')
        report = json_file(build / 'out.link_report.json', limit=128 << 20)
        require(0 < report['linked_entries'] <= report['patch_entries']
                and 0 < report['linked_code_bytes'] <= report['patch_code_bytes'],
                'No linked release code in patch')
        write(journal / 'link_report.json', report)
        self.patches[variant] = dict(patch_id=row['patch_id'], patch_number=number,
                                     statement_sha256=signed.digest, artifact=payload['artifact'],
                                     transport=payload['transport'], **{k: report[k] for k in (
                                         'link_percent', 'linked_entries', 'unlinked_entries',
                                         'linked_code_bytes', 'patch_code_bytes')})
        self.save()

    def rollback(self, number):
        variant = VARIANTS[number]
        row = self.rows()[number]
        require(row['patch_id'] == self.patches[variant]['patch_id'], 'Patch identity changed')
        if not row['is_rolled_back']:
            self.set_patch_eligibility(variant, 'rollback')

    def assign_patch(self, label, number):
        if label in self.state['assignments']:
            return
        variant = VARIANTS[number]
        self.assign(variant)
        grant, grant_hash = self.current_grant
        require(grant['statement_sha256'] == self.patches[variant]['statement_sha256']
                and grant['descriptor']['target']['patch_number'] == str(number)
                and grant['descriptor']['offline_valid_until'] is None, 'Assignment differs from publication')
        self.state['assignments'][label] = grant_hash
        self.state['current_grant'] = self.current_grant
        self.save()

    def observe_check(self, result, traffic, target, tamper):
        number = 4 if tamper else target
        grant, grant_hash, query = self.check(traffic, 'patch' if number else 'base')
        require(query['client_id_hash'] == result['client_id_hash'] and traffic.statuses('check') == [200],
                'Device did not make one authenticated check for this installation')
        if not number:
            require(result['update_status'] in (0, 1) and not traffic.statuses('redeem')
                    and not traffic.statuses('delivery'), 'Unexpected base check or key redemption')
        else:
            require((grant, grant_hash) == self.current_grant
                    and grant['statement_sha256'] == self.patches[VARIANTS[number]]['statement_sha256'],
                    'Signed selection differs from assigned patch')
            delivery = wire.open_signed('online-selection', traffic.selection['selection']).payload['delivery']
            require(delivery['encryption'] is not None and 200 in traffic.statuses('delivery')
                    and not any(self.proxy.storage_authorization), 'Missing private encrypted delivery')
            if tamper:
                corruption = getattr(traffic, 'corruption', None)
                require(result['update_status'] == -1 and corruption
                        and corruption['original'] == delivery['wire']['sha256']
                        and str(corruption['size']) == delivery['wire']['size']
                        and corruption['original'] != corruption['altered'],
                        'Missing rejection of modified signed delivery')
                self.state['corruption'] = corruption
            else:
                require(result['update_status'] == 1 and 200 in traffic.statuses('challenge')
                        and 200 in traffic.statuses('redeem'), 'Missing signed installation and key redemption')
        self.current_grant = grant, grant_hash

    def launch(self, label, action, boot, target=None, *, tamper=False):
        if label in self.state['launches']:
            return
        print(f'Launching {label}', flush=True)
        target = boot if target is None else target
        provision = None
        if action == 'enroll':
            self.account_session = secrets.token_urlsafe(32)
            provision = dict(url=self.origin + p4.BIND, session=self.account_session)
            self.proxy.bind_installation = self.bind
        launch = lan.Launch(label, action, provision)
        traffic = p4.DeviceTraffic('corrupt-delivery' if tamper and action == 'check' else None)
        self.proxy.current = traffic
        self.proxy.launch = launch
        url = f"https://{self.state['host']}:{self.proxy.server_port}"
        try:
            self.command('cold-launch-' + label, [
                'xcrun', 'devicectl', 'device', 'process', 'launch', '--timeout', '30',
                '--device', self.state['device'], '--terminate-existing', self.state['bundle'],
                '--', '--bench-url', url, '--bench-token', launch.token,
            ], env=dict(self.env, DEVICECTL_CHILD_BENCH_URL=url, DEVICECTL_CHILD_BENCH_TOKEN=launch.token),
                timeout=45)
            require(launch.ready.wait(300), 'No matching iPad receipt. Check local network permission and unlock.')
        finally:
            self.proxy.bind_installation = self.proxy.launch = None
        result = launch.result
        require('error' not in result, f'Device action failed for {label}')
        if action == 'check':
            self.observe_check(result, traffic, target, tamper)
        elif action == 'enroll':
            require(result['enrolled'] is True and getattr(self, 'binding', None)
                    and traffic.statuses('challenge') == [200] and traffic.statuses('redeem') == [200],
                    'Missing installation enrollment or key proof')
            self.state['binding_revision'] = self.binding['binding_revision']
        else:
            require(not set(traffic.attempts).difference({'events'}), 'Unexpected updater traffic during cold run')
        verify_observation(self.state, result, boot, target, self.current_grant, tamper=tamper)
        self.installation = result['client_id_hash']
        self.state.update(install_id=result['install_id'], client_id_hash=self.installation,
                          current_grant=self.current_grant)
        folder = 'samples' if action == 'sample' else 'transitions'
        path = self.work / folder / f'{label}.json'
        write(path, result)
        record = {k: result[k] for k in ('run', 'running', 'next', 'kernel_tag', 'chip_weight', 'activation')}
        self.state['launches'][label] = dict(**record, result_sha256=digest(path), operations=traffic.operations,
                                             grant_sha256=self.current_grant[1])
        self.save()

    def offline(self):
        self.stop_proxy()
        self.stop(self.server)
        with socket.socket() as guard:
            guard.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            guard.bind((self.state['host'], self.port))
            self.start_proxy(self.state['offline_port'], offline=True)
            for host, port in ((self.state['host'], self.port), ('127.0.0.1', self.go_port)):
                with socket.socket() as probe:
                    probe.settimeout(3)
                    require(probe.connect_ex((host, port)) != 0, 'Updater service remained reachable')
            self.launch('offline_boot', 'probe', 3)
        self.stop_proxy()
        self.start_proxy()
        self.start_server()

    def recovery(self):
        launches = self.state['launches']
        path = self.work / 'transitions/tamper_boot.json'
        record = launches['tamper_boot']
        with path.open('rb') as stream:
            data = stream.read(p4.CONTROL_MAX + 1)
        require(len(data) <= p4.CONTROL_MAX and wire.H(data) == record['result_sha256'],
                'Observation changed for tamper_boot')
        receipt = json.loads(data)
        status = receipt['selection']
        require(status['next_reason'] == 'content_unavailable',
                'Recovery requires content_unavailable. A quarantined patch cannot be retried.')
        assigned = self.state['assignments']['tamper']
        require(receipt['run'] == record['run'] and receipt['action'] == 'probe'
                and receipt['running'] == receipt['next'] == 0 and status['patch_number'] == '4'
                and assigned == record['grant_sha256'] == status['grant_sha256'],
                'Expected a cold base boot with the original tamper grant')
        # A completed removal has already replaced the durable grant with BASE.
        if 'recovery_remove' not in launches:
            require(self.current_grant[1] == assigned, 'Recovery requires the original tamper grant')
        self.launch('recovery_download', 'check', 0, 4)
        self.launch('recovery_boot', 'probe', 4)
        require(launches['recovery_download']['grant_sha256'] == launches['recovery_boot']['grant_sha256']
                == assigned, 'Recovery changed the original tamper grant')
        self.rollback(4)
        self.launch('recovery_remove', 'check', 4, 0)
        self.launch('recovery_base', 'probe', 0)

    def phase_run(self, phase):
        if phase in ('release', 'install', 'offline', 'recovery'):
            getattr(self, phase)()
        elif phase in MEASURED:
            number = MEASURED.index(phase)
            if not number:
                print('Keep the iPad unlocked and allow local network access when prompted.', flush=True)
                self.launch('base_check', 'check', 0)
            else:
                self.publish(number)
                self.assign_patch(phase, number)
                self.launch(f'{phase}_download', 'check', number - 1, number)
            for i in range(1, 4):
                self.launch(f'{phase}_run{i}', 'sample', number)
            if not number:
                self.launch('enrollment', 'enroll', 0)
        elif phase == 'prior':
            self.rollback(3)
            self.launch('prior_remove', 'check', 3, 0)
            self.assign_patch('prior', 2)
            self.launch('prior_download', 'check', 0, 2)
            self.launch('prior_boot', 'probe', 2)
        elif phase == 'base':
            self.rollback(2)
            self.rollback(1)
            self.launch('base_remove', 'check', 2, 0)
            self.launch('base_boot', 'probe', 0)
        elif phase == 'tamper':
            self.publish(4)
            self.assign_patch('tamper', 4)
            self.launch('tamper_reject', 'check', 0, 0, tamper=True)
            self.launch('tamper_boot', 'probe', 0, tamper=True)
        elif phase == 'summary':
            self.summarize()

    def run(self, through):
        self.restore()
        for phase in PHASES[:PHASES.index(through) + 1]:
            if phase in self.state['completed']:
                continue
            if phase == 'recovery' and 'summary' in self.state['completed']:
                # Older runs summarized the twelve samples immediately after tamper.
                self.state['completed'].remove('summary')
                self.save()
            self.phase = phase
            self.phase_run(phase)
            self.state['completed'].append(phase)
            self.save()
            print(f'Completed {phase}', flush=True)

    def summarize(self):
        samples = self.work / 'samples'
        names = {f'{phase}_run{i}' for phase in MEASURED for i in range(1, 4)}
        require({p.stem for p in samples.glob('*.json')} == names, 'Expected exactly 12 measured launches')
        for name, record in self.state['launches'].items():
            folder = samples if name in names else self.work / 'transitions'
            require(digest(folder / f'{name}.json') == record['result_sha256'], f'Observation changed for {name}')
        meta = {name: self.state[name] for name in (
            'producer', 'app_id', 'identity', 'ipa_sha256', 'engine_sha256', 'delegation_sha256',
            'patches', 'assignments', 'corruption', 'launches')}
        write(self.work / 'metadata.json', dict(meta, release_version=p4.VERSION, selection_protocol=3))
        report = self.command('aggregate', [p4.PYTHON, self.project / 'tool/aggregate.py', samples,
                              self.work / 'summary.json', '--meta', self.work / 'metadata.json'], capture=True)
        variants = json_file(self.work / 'summary.json')['variants']
        require(set(variants) == set(MEASURED) and all(
            row['runs'] == 3 and set(row['metrics']) == set(variants['V0']['metrics'])
            and all(metric['runs_used'] == 3 for metric in row['metrics'].values()) for row in variants.values()),
            'Incomplete benchmark aggregation')
        p4.write_private(self.work / 'summary.md', report)
        print(f'Results in {self.work}/summary.json and {self.work}/summary.md')


def verify_resume_pins(args, state):
    require(all(str(getattr(args, name)) == state['inputs'][name] for name in PUBLISHER_PATHS)
            and args.cli_sha256 == state['cli_sha256'] and args.cli_requirement == state['cli_requirement'],
            'Operator pins differ from the original signed CLI deployment')


def main():
    os.umask(0o077)

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    setup = commands.add_parser('prepare', help='initialize new private work directory outside Git')
    run = commands.add_parser('run', help='continue from the last completed phase')
    for command in (setup, run):
        command.add_argument('--work', type=Path, required=True)
        for name in INPUTS if command is setup else PUBLISHER_PATHS:
            command.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
        command.add_argument('--cli-sha256', required=True, help='independent signed CLI SHA-256')
        command.add_argument('--cli-requirement', required=True, help='independent Developer ID requirement')
    setup.add_argument('--device', required=True, help='provisioned physical device UDID')
    setup.add_argument('--host', required=True, type=lan.address)
    setup.add_argument('--port', type=int, default=0)
    setup.add_argument('--offline-port', type=int, default=0)
    setup.add_argument('--bundle', default='org.tonycloud.patchPerfBench')
    setup.add_argument('--team', default='43FN6K7B4C')
    setup.add_argument('--profile', type=Path, required=True, help='installed ad hoc distribution profile')
    setup.add_argument('--build-timeout', type=int, default=3600)
    run.add_argument('--through', choices=PHASES, default='summary')
    run.add_argument('--build-diagnostics', action='store_true',
                     help='save private failure categories and compiler locations for the first failed '
                          'release or patch in WORK/build-diagnostics.json without storing command output')
    args = parser.parse_args()
    work = args.work.absolute()
    if args.command == 'prepare':
        work = p4.fresh_dir(work)
    require(work.is_dir() and not work.is_symlink() and work.stat().st_uid == os.geteuid()
            and work.stat().st_mode & 0o077 == 0 and not p4.provision.git_work_tree_containing(work),
            'Use a private work directory outside Git')
    with (work / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.command == 'prepare':
            require(args.cli.is_absolute() and args.managed_install.is_absolute(),
                    'Supply absolute paths from the independent signed iOS deployment receipt')
            state = dict(inputs={name: str(getattr(args, name).absolute()) for name in INPUTS},
                         cli_sha256=args.cli_sha256, cli_requirement=args.cli_requirement,
                         host=args.host, port=args.port,
                         offline_port=args.offline_port, device=args.device, bundle=args.bundle,
                         team=args.team, timeout=args.build_timeout, variant='S' + secrets.token_hex(8),
                         patches={}, receipt={}, assignments={}, launches={}, completed=[])
            with contextlib.closing(Cycle(work, state)) as cycle:
                cycle.prepare(cycle.profile_options(args.profile))
                print(f'Prepared {work} for {args.bundle} at {cycle.origin}')
                print(f"Offline control origin {state['offline_origin']}")
        else:
            state = json_file(work / 'cycle.json')
            verify_resume_pins(args, state)
            with contextlib.closing(Cycle(work, state, resume=True, build_diagnostics=args.build_diagnostics)) as cycle:
                cycle.run(args.through)


if __name__ == '__main__':
    main()
