#!/usr/bin/env python3
"""Exercise paid Android transitions and repair with a direct APK and loopback Go API."""

from __future__ import annotations

import argparse
from contextlib import contextmanager, redirect_stdout
from contextvars import ContextVar
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

import p4_lifecycle as p4
from p4_lifecycle import ROOT, require
import p6_android_engine as engine
import p6_android_repair as repair
from validate_hardening_contracts import toolchain_id
import verify_p6_acceptance_gate as gate

IMAGE = 'system-images;android-34;google_apis;arm64-v8a'
TARGET = 'android-arm64:hardened'
MODULES = ('dart-sdk', 'depot_tools', 'flutter', 'shorebird', 'shorebird-server', 'updater')
INPUTS = ('fixture', 'trust_dir', 'android_sdk', 'java_home', 'server_bin', 'patch_tool',
          'payload', 'dart_sdk', 'android_resources', 'flutter_packages', 'app_packages', 'kotlinc')
REPAIR = 'p6-android-repair.json'
RECEIPT = 'p6-android-fixture.json'
REPORT = 'p6-android-gate.json'
OPERATIONS = ('authority', 'check', 'delivery', 'challenge', 'redeem')
ENROLL_OPERATIONS = ('authority', 'authority', 'challenge', 'redeem')
CHALLENGE_PHASES = ('account-binding', 'assign-first', 'assign-second', 'assign-lower', 'reassign-first')
CHALLENGE_DEADLINE = ContextVar('challenge_deadline', default=None)
NEXT_REASONS = ('ready', 'not_yet_valid', 'no_authorization', 'expired', 'selected_base',
                'quarantined', 'key_unavailable', 'content_unavailable')


def volume_root(path):
    while path.parent != path and path.parent.stat().st_dev == path.stat().st_dev:
        path = path.parent
    return path


VOLUME = volume_root(ROOT)


def direct(path, *, root=None):
    """Reject links before following them, including links in a parent directory."""
    root = VOLUME if root is None else root
    require(path.is_absolute() and path.is_relative_to(root) and '..' not in path.parts
            and not any(part.casefold() == 'application support' for part in path.parts),
            'Use direct paths on the workspace volume outside Application Support')
    current = root
    device = root.stat().st_dev
    for part in path.relative_to(root).parts:
        current /= part
        entry = current.lstat()
        require(entry.st_dev == device and not stat.S_ISLNK(entry.st_mode),
                'A supplied path crosses volumes or contains a link')
    return path


def validate_paths(args):
    require(os.geteuid() != 0 and VOLUME != Path('/'), 'Use a non-root login on a separate workspace volume')
    for name in INPUTS:
        direct(getattr(args, name))
    strip = args.llvm_strip
    direct(strip.parent)
    if strip.is_symlink():
        require(os.readlink(strip) == 'llvm-objcopy', 'Unexpected llvm-strip link')
        direct(strip.with_name('llvm-objcopy'))
    else:
        direct(strip)
    if args.database == 'postgres':
        require(args.postgres_bin is not None, 'PostgreSQL requires --postgres-bin')
        for name in ('initdb', 'postgres', 'pg_isready'):
            path = args.postgres_bin / name
            root = next((base for base in (Path('/opt/homebrew'), Path('/usr/local'))
                         if path.is_relative_to(base)), VOLUME)
            direct(path, root=root)
    direct(args.work_dir.parent)
    require(args.work_dir.name.casefold() not in ('', '..', 'application support'),
            'Expected a fresh private output directory')
    if os.path.lexists(args.work_dir):
        direct(args.work_dir)
    require(not p4.provision.git_work_tree_containing(args.work_dir), 'Work directory belongs outside Git')
    return p4.fresh_dir(args.work_dir)


def check_tools(run):
    groups = (
        (run.sdk, ('platform-tools/adb', 'emulator/emulator', 'emulator/netsimd', 'cmdline-tools/latest/bin/avdmanager')),
        (run.build_tools, ('aapt', 'aapt2', 'd8', 'apksigner', 'zipalign')),
        (run.java_home, ('bin/java', 'bin/javac', 'bin/keytool')),
        (run.dart_sdk, ('bin/dart', 'bin/dartaotruntime')),
        (run.payload, ('tools/gen_snapshot',)),
    )
    for directory, names in groups:
        for name in names:
            path = direct(directory / name)
            require(path.is_file() and os.access(path, os.X_OK), 'Incomplete fixture toolchain')
    for name in ('apksigner.jar', 'd8.jar'):
        require(direct(run.build_tools / 'lib' / name).is_file(), 'Incomplete SDK build tools')


def checked_fixture(path, archive_sha256, identity):
    require(re.fullmatch('sha256:[0-9a-f]{64}', identity), 'Expected an independent hardened toolchain ID')
    archive = direct(path.with_name(path.name + '.zip'))
    require(p4.digest(archive) == archive_sha256, 'Fixture archive differs from the supplied digest')
    version = '1.0.0-sb.' + identity.removeprefix('sha256:')
    files = {'args.gn', 'manifest.json', 'toolchain_security.json'}
    for module in engine.MODULES:
        for ext in ('jar', 'pom'):
            files.add(f'download.flutter.io/io/flutter/{module}/{version}/{module}-{version}.{ext}')
    with zipfile.ZipFile(archive) as package:
        require(sorted(package.namelist()) == sorted(files | {'SHA256SUMS'}) and
                sum(row.file_size for row in package.infolist()) <= 512 * 1024**2,
                'Unexpected Android fixture archive layout')
        for name in package.namelist():
            require(p4.digest(direct(path / name)) == p4.wire.H(package.read(name)),
                    'Extracted fixture differs from its verified archive')
    manifest = p4.json_file(path / 'manifest.json')
    require(manifest['testing_only'] is True and manifest['toolchain_id'] == identity
            and manifest['maven_version'] == version and manifest['gitlinks'] == manifest['heads']
            and set(manifest['gitlinks']) == set(MODULES)
            and re.fullmatch('[0-9a-f]{40}', manifest['workspace_revision']),
            'Expected the testing-only ARM64 engine and its source revisions')
    return manifest


def configure_avd(run):
    android = run.android
    path = direct(run.work / 'avds' / (android.avd + '.avd') / 'config.ini')
    values = dict(line.split('=', 1) for line in path.read_text().splitlines() if '=' in line)
    require(values['image.sysdir.1'].rstrip('/') == IMAGE.replace(';', '/'),
            'AVD manager selected a different system image')
    values.update({'hw.sdCard': 'no', 'hw.camera.back': 'none', 'hw.camera.front': 'none',
                   'hw.ramSize': '2048', 'disk.dataPartition.size': '1536M',
                   'hw.lcd.width': '720', 'hw.lcd.height': '1280', 'hw.lcd.density': '320'})
    path.write_text(''.join(f'{key}={value}\n' for key, value in values.items()))


def confirm_closed(run, port):
    # lsof reports a clean no-match with status 1 and no output.
    result = subprocess.run([run.lsof, '-nP', '-a', f'-iTCP:{port}', '-sTCP:LISTEN', '-Fpn'],
                            cwd=run.work, env=run.env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=5, check=False)
    require(result.returncode == 1 and not result.stdout and not result.stderr,
            'Could not confirm closure of an owned fixture listener')


def netsim_idle(run):
    # netsimd can detach from the emulator's process group and flush its state after QEMU exits.
    helper = direct(run.sdk / 'emulator/netsimd')
    result = subprocess.run([run.lsof, '-nP', '-a', '-d', 'txt', '-Fp', helper],
                            cwd=run.work, env=run.env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=5, check=False)
    if result.returncode == 1 and not result.stdout and not result.stderr:
        return True
    require(result.returncode == 0 and not result.stderr
            and re.fullmatch(rb'(?:p[1-9][0-9]*\n(?:ftxt\n)*)+', result.stdout),
            'Could not inspect the staged network simulator')
    return False


def wait_netsim_idle(run):
    deadline = time.monotonic() + 60
    quiet_since = None
    while time.monotonic() < deadline:
        if netsim_idle(run):
            if quiet_since is None:
                quiet_since = time.monotonic()
            elif time.monotonic() - quiet_since >= 2:
                return
        else:
            quiet_since = None
        time.sleep(0.4)
    raise p4.LifecycleError('Network simulator did not become idle')


class Android(p4.Android):
    def __init__(self, run):
        super().__init__(run)
        self.app_uid = None
        self.pids = []
        self.nonces = set()

    def transport_owned(self, process):
        require(process.poll() is None, 'Owned emulator exited')
        port = self.console + 1
        rows = self.run.command('inspect-emulator-transport', [
            self.run.lsof, '-nP', '-a', f'-iTCP:{port}', '-sTCP:LISTEN', '-Fpn',
        ], capture=True, check=False, timeout=5).splitlines()
        names = {row for row in rows if row.startswith(b'n')}
        return ({row for row in rows if row.startswith(b'p')} == {f'p{process.pid}'.encode()}
                and f'n127.0.0.1:{port}'.encode() in names
                and names <= {f'n127.0.0.1:{port}'.encode(), f'n[::1]:{port}'.encode()})

    def command(self, *args, **kwargs):
        require(self.transport_owned(self.process), 'Emulator no longer owns the private ADB transport')
        return super().command(*args, **kwargs)

    def open(self):
        super().open()
        require(self.run.receipt['host']['api_level'] == 34 and
                self.command('check-user-mode', 'shell', 'id', '-u', capture=True).strip() == b'2000',
                'Expected an unprivileged Android API 34 emulator shell')

    def install(self, apk, initial=False):
        super().install(apk, initial=initial)
        package = self.command('installed-path', 'shell', 'pm', 'path', p4.PACKAGE, capture=True).strip()
        require(re.fullmatch(rb'package:/data/app/[A-Za-z0-9./_~=+-]+/base.apk', package),
                'Expected a single installed APK')
        digest = self.command('installed-digest', 'shell', 'sha256sum', package[8:].decode(), capture=True)
        require(digest.split()[0].decode() == p4.digest(apk), 'Installed APK differs from the signed package')

    def start(self, action):
        nonce, pid = super().start(action)
        # pidof identified this package. Match its process owner to the package manager on each cold start.
        process = self.command('application-uid', 'shell', 'ps', '-p', pid, '-o', 'PID,UID', capture=True)
        rows = [row.split() for row in process.splitlines()]
        require(len(rows) == 2 and rows[0] == [b'PID', b'UID'] and len(rows[1]) == 2
                and rows[1][0] == pid.encode() and rows[1][1].isdigit(), 'Missing application process UID')
        uid = int(rows[1][1])
        packages = self.command('package-uid', 'shell', 'cmd', 'package', 'list', 'packages', '-U',
                                '--user', '0', p4.PACKAGE, capture=True)
        require(10000 <= uid <= 19999 and self.app_uid in (None, uid) and int(pid) not in self.pids
                and packages.strip() == f'package:{p4.PACKAGE} uid:{uid}'.encode(),
                'Expected a fresh process under the same ordinary Android application UID')
        self.app_uid = uid
        require(re.fullmatch('[0-9a-f]{32}', nonce) and nonce not in self.nonces,
                'Expected a unique Android launch nonce')
        self.nonces.add(nonce)
        self.pids.append(int(pid))
        return nonce, pid

    def confirm_adb_stopped(self):
        try:
            if self.adb_process is not None:
                confirm_closed(self.run, self.adb_port)
            if self.process is not None:
                for port in (self.console, self.console + 1):
                    confirm_closed(self.run, port)
        finally:
            if self.process is not None:
                try:
                    wait_netsim_idle(self.run)
                except (OSError, subprocess.TimeoutExpired, p4.LifecycleError):
                    print('Could not confirm network simulator shutdown', file=sys.stderr)
                    raise


class Fixture(p4.Lifecycle):
    def __init__(self, args, work):
        super().__init__(args, work)
        self.receipt = {'inputs': {}, 'stages': []}
        self.transitions = []
        self.publications = {}
        self.challenge_timings = []
        self.challenge_lock = threading.Lock()
        self.installed_evidence = 'direct-android-fixture'
        self.fixture_name = 'Android repair'
        for name in (*INPUTS, 'llvm_strip'):
            setattr(self, name, getattr(args, name))
        self.sdk, self.trust = self.android_sdk, self.trust_dir
        self.build_tools = self.sdk / 'build-tools' / args.android_build_tools
        home = Path(self.env['HOME'])
        (home / 'Library/Caches/TemporaryItems/avd/running').mkdir(parents=True)
        self.env.update(
            PATH=f'{self.java_home}/bin:{self.build_tools}:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin',
            LANG='en_US.UTF-8', LC_ALL='en_US.UTF-8', CFFIXED_USER_HOME=str(home),
            ANDROID_EMULATOR_HOME=str(self.android_home), ADB_MDNS='0',
            ANDROID_HOME=str(self.sdk), ANDROID_SDK_ROOT=str(self.sdk),
            GOENV='off', GOTOOLCHAIN='local', PGPASSFILE=str(home / 'unused-pgpass'),
            GIT_OPTIONAL_LOCKS='0', PYTHONNOUSERSITE='1', PYTHONDONTWRITEBYTECODE='1')
        self.env.pop('USER', None)
        self.env.pop('LOGNAME', None)

    def command(self, name, command, **kwargs):
        # The recorder thread's deadline covers both lsof ownership checks and the ADB clock read.
        deadline = CHALLENGE_DEADLINE.get()
        if deadline is not None:
            remaining = deadline - time.monotonic()
            require(remaining > 0, 'Challenge clock check timed out')
            kwargs['timeout'] = min(remaining, kwargs.get('timeout') or 5)
        return super().command(name, command, **kwargs)

    def spawn(self, name, argv, env=None):
        if name == 'private-adb-foreground':
            configure_avd(self)
            argv = [*argv[:-2], '--one-device', self.android.avd, 'server', 'nodaemon']
        if name == 'emulator':
            require(netsim_idle(self), 'The staged network simulator is already in use')
            env = dict(self.env, ANDROID_ADB_SERVER_PORT=str(self.android.adb_port))
            argv = [*argv, '-no-metrics', '-no-cache', '-cores', '2',
                    '-wifi-user-mode-options', 'restrict=on', '-network-user-mode-options', 'restrict=on']
        process = super().spawn(name, argv, env)
        if name == 'emulator':
            self.android.process = process
            p4.wait_for(lambda: self.android.transport_owned(process), 45, 'Missing owned emulator transport')
        return process

    def cleanup(self):
        super().cleanup()
        if self.server is not None:
            confirm_closed(self, self.go_port)
        if self.proxy is not None:
            confirm_closed(self, self.proxy.server_port)
        if hasattr(self, 'pg_port'):
            confirm_closed(self, self.pg_port)

    def sources(self, manifest):
        def git(path, *argv):
            return self.command('fixture-source', ['git', *argv], cwd=path, capture=True).decode().strip()

        source = {}
        for name in ('', *MODULES):
            path = direct(ROOT / name)
            head = git(path, 'rev-parse', 'HEAD')
            dirty = bool(git(path, 'status', '--porcelain', '--untracked-files=normal'))
            source[name or 'workspace'] = dict(head=head, dirty=dirty)
            if name:
                require(head == git(ROOT, 'rev-parse', 'HEAD:' + name) == manifest['gitlinks'][name]
                        == git(ROOT, 'rev-parse', manifest['workspace_revision'] + ':' + name),
                        'Fixture source revision differs from the checkout gitlinks')
        identity = p4.catalog.checkout_build_identity(ROOT, 'hardened', None)
        identity['fork']['workspace']['revision'] = manifest['workspace_revision']
        require(toolchain_id(identity) == self.args.toolchain_id and
                identity['toolchain']['engine_revision'] == manifest['engine_key'],
                'Fixture toolchain identity differs from its pinned source and engine')
        return source

    def preflight(self):
        self.preflight_issuer_python()
        self.lsof = shutil.which('lsof', path=self.env['PATH'])
        require(self.lsof, 'Missing lsof for private listener checks')
        check_tools(self)
        image = self.sdk / IMAGE.replace(';', '/')
        for name in ('kernel-ranchu', 'system.img', 'vendor.img', 'ramdisk.img', 'userdata.img', 'source.properties'):
            direct(image / name)
        require({'SystemImage.Abi=arm64-v8a', 'SystemImage.TagId=google_apis', 'AndroidVersion.ApiLevel=34'}
                <= set((image / 'source.properties').read_text().splitlines()), 'Unexpected Android system image')
        manifest = checked_fixture(self.fixture, self.args.fixture_archive_sha256, self.args.toolchain_id)
        self.manifest = manifest
        self.receipt['workspace_source'] = self.sources(manifest)
        security = self.fixture / 'toolchain_security.json'
        self.release_pin_path = direct(self.trust / 'p4-root.json')
        self.release_trust_path = direct(self.trust / 'p4-release-trust.json')
        engine.verify_security(security, p4.b64(self.release_pin_path.read_bytes()), self.args.toolchain_id)
        for child in self.trust.rglob('*'):
            direct(child)
        self.store = p4.provision.Store.open(self.trust, create=False, mode='production')
        for key in self.store.state['keys']:
            require((self.trust / key['file']).is_relative_to(self.trust / 'keys'),
                    'Expected disposable keys inside the trust directory')
            direct(self.trust / key['file'])
        require(self.release_pin_path.read_bytes() == self.release_pin()
                and p4.json_file(self.release_trust_path) == self.store.bundle(),
                'Disposable trust differs from the supplied test root and bundle')
        self.selected = dict(p4.json_file(security), flutter_revision=manifest['gitlinks']['flutter'])
        p4.release_trust.verify_bundle(self.store.bundle(), self.release_pin(),
                                       self.selected['min_delegations_version'], production=True)
        self.prepare_service_inputs(manifest['gitlinks']['shorebird-server'])

    def prepare_app(self):
        import p6_android_apk

        (self.project / 'lib').mkdir(parents=True)
        shutil.copyfile(direct(p4.FIXTURE / 'lib/main.dart'), self.project / 'lib/main.dart')
        p4.write_private(self.project / 'pubspec.yaml', p4.ANDROID_PUBSPEC.encode())
        self.write_account_config(self.project / 'lib/account_config.dart')
        self.write_yaml()
        with (self.project / 'shorebird.yaml').open('a') as output:
            output.write('selection_protocol: 3\n')
        artifacts = p6_android_apk.build(self)
        self.distribution, self.flutter = artifacts.apk, artifacts.verifier
        self.keystore, self.keystore_password = artifacts.keystore, artifacts.password
        self.signer_cert = artifacts.signer_sha256
        self.verifier_env['SHOREBIRD_ANDROID_SIGNING_CERT_SHA256'] = self.signer_cert
        self.receipt['inputs']['apk_signer_certificate_sha256'] = self.signer_cert
        self.receipt['apk'] = {'sha256': p4.digest(self.distribution)}
        self.payload_hashes = {'base_sha256': p4.digest(artifacts.base), 'paid_sha256': p4.digest(artifacts.paid),
                               'paid_second_sha256': p4.digest(artifacts.paid_second),
                               'packaged_engine_sha256': p4.digest(artifacts.engine)}
        return artifacts

    def initial_base(self):
        # Go creates this grant during the first check. Wait for its signed start time
        # before the recorder forwards the original response to the updater.
        checked = None

        def wait_for_grant(query, response):
            nonlocal checked
            traffic = self.proxy.current
            require(checked is None and traffic.query is query and traffic.selection is response,
                    'Unexpected initial BASE check')
            grant, digest, request = self.check(traffic, 'base')
            self.wait_device_time(int(grant['descriptor']['not_before']))
            checked = grant, digest, request

        require(self.proxy.authorize_delivery is None, 'Initial BASE requires an unused recorder callback')
        self.proxy.authorize_delivery = wait_for_grant
        try:
            event, traffic = self.launch('update', 'base', ui=True)
        finally:
            self.proxy.authorize_delivery = None
        require(checked is not None, 'Initial BASE grant was not verified and ready on the device')
        grant, digest, query = checked
        self.installation = query['client_id_hash']
        self.current_grant = grant, digest
        p4.check_clean_base(event, traffic)
        self.record_transition('clean-base', event, traffic)

    def enroll(self):
        self.proxy.bind_installation = self.bind
        try:
            event, traffic = self.launch('enroll', 'base', ui=True)
        finally:
            self.proxy.bind_installation = None
        require(event['result'] is True and getattr(self, 'binding', None) and
                event['provider']['signing'] and not event['provider']['wrapping'] and
                traffic.statuses('challenge') == [200] and traffic.statuses('redeem') == [200],
                'Provider enrollment did not prove the authorized binding')
        return event, traffic

    def assign(self, variant, *, until=None, denied=False):
        super().assign(variant, until=until, denied=denied)
        if denied:
            return
        self.wait_device_time(int(self.current_grant[0]['descriptor']['not_before']))

    def device_time(self, name, timeout):
        raw = self.android.command(name, 'shell', 'date', '+%s', capture=True, timeout=timeout)
        if not re.fullmatch(rb'(0|[1-9][0-9]{0,11})(?:\r?\n)?', raw) or int(raw) > p4.wire.MAX_TIME:
            self.clock_issue = 'invalid-device-time'
            raise p4.LifecycleError('Android returned an invalid UTC timestamp')
        return int(raw)

    def wait_device_time(self, not_before):
        # The service and emulator read separate clocks. Poll the clock without retrying a mutation or update.
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            self.clock_issue = 'device-time-unavailable'
            if self.device_time('grant-device-time', 5) >= not_before:
                self.clock_issue = None
                return
            time.sleep(0.4)
        self.clock_issue = 'grant-not-yet-valid-on-device'
        raise p4.LifecycleError('Android clock did not reach the assigned grant start time')

    def before_challenge(self, request, reply):
        phase = self.phase if self.phase in CHALLENGE_PHASES else 'unexpected'
        # The recorder handles requests concurrently. Keep the first failure as the
        # last diagnostic and reject subsequent requests without polling or logging.
        with self.challenge_lock:
            require(not self.challenge_timings or self.challenge_timings[-1]['outcome'] == 'ready',
                    'A previous challenge failed')
            self.check_challenge_window(phase, request, reply)

    def check_challenge_window(self, phase, request, reply):
        start = time.monotonic()
        deadline = start + 10
        token = CHALLENGE_DEADLINE.set(deadline)
        timing = dict(phase=phase, initial_delta_seconds=None, final_delta_seconds=None,
                      polls=0, outcome='invalid-context')
        try:
            index = len(self.challenge_timings)
            require(index < len(CHALLENGE_PHASES) and CHALLENGE_PHASES[index] == phase and
                    getattr(self, 'binding', None), 'Unexpected challenge or missing installation binding')
            challenge = p4.wire.challenge_matches(reply, request, self.origin, self.binding['binding_revision'],
                                                  int(time.time()))
            enroll = phase == 'account-binding'
            grant, digest = self.current_grant
            expected = dict(action='enroll' if enroll else 'native-key', app_id=self.app_id,
                            release_version=p4.VERSION, target_id=self.target_id, client_id_hash=self.installation,
                            installation_key_id=self.binding['installation_key_id'], generation=self.authority.generation,
                            epoch='0' if enroll else grant['descriptor']['epoch'], grant_sha256=None if enroll else digest)
            require(all(challenge[k] == value for k, value in expected.items()), 'Challenge context changed')
            # Go grants exactly 60 seconds. The updater rejects even a one-second future challenge.
            expiry = int(challenge['expires_at'])
            while (remaining := deadline - time.monotonic()) > 0:
                timing['outcome'] = 'device-time-unavailable'
                timing['polls'] += 1
                device = self.device_time('challenge-device-time', min(remaining, 5))
                delta = device - (expiry - 60)
                if timing['initial_delta_seconds'] is None:
                    timing['initial_delta_seconds'] = delta
                timing['final_delta_seconds'] = delta
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if device >= expiry or int(time.time()) >= expiry:
                    timing['outcome'] = 'expired'
                    raise p4.LifecycleError('Challenge expired before forwarding')
                if delta >= 0:
                    timing['outcome'] = 'ready'
                    return
                time.sleep(min(remaining, 0.2))
            timing['outcome'] = 'timeout'
            raise p4.LifecycleError('Device clock did not reach the challenge window')
        finally:
            CHALLENGE_DEADLINE.reset(token)
            end = time.monotonic()
            timing['elapsed_ms'] = int((end - start) * 1000)
            if timing['outcome'] == 'device-time-unavailable':
                if getattr(self, 'clock_issue', None) == 'invalid-device-time':
                    timing['outcome'] = 'invalid-device-time'
                elif end >= deadline:
                    timing['outcome'] = 'timeout'
            self.challenge_timings.append(timing)
            print('Android challenge timing ' + json.dumps(timing, sort_keys=True), file=sys.stderr, flush=True)

    def require_challenge_windows(self):
        with self.challenge_lock:
            require(tuple(item['phase'] for item in self.challenge_timings) == CHALLENGE_PHASES and
                    all(item['outcome'] == 'ready' for item in self.challenge_timings),
                    'Expected enrollment and four paid challenge windows')

    @staticmethod
    def grant_identity(assigned):
        grant, digest = assigned
        return {'generation': grant['generation'], 'epoch': grant['descriptor']['epoch'],
                'grant_sha256': digest, 'patch_number': grant['descriptor']['target']['patch_number']}

    @staticmethod
    def check_exchange(traffic, operations):
        require(traffic.attempts == list(operations) and traffic.operations == [(op, 200) for op in operations],
                'Unexpected device exchange, order or HTTP status')

    def failure_diagnostic(self):
        allowed = p4.ANDROID_UPDATE_FAILURES.union(p4.ANDROID_FAILURES, {
            'app-pid-unavailable', 'fixture-api-failed', 'enrollment-failed', 'update-failed'})
        details = {'phase': self.phase, 'updater': sorted(self.android_failures & allowed)}
        if getattr(self, 'clock_issue', None):
            details['clock'] = self.clock_issue
        if self.challenge_timings:
            details['challenge_timings'] = self.challenge_timings
        if self.proxy is not None:
            traffic = self.proxy.current
            details['http'] = {
                op: {'attempts': traffic.attempts.count(op),
                     'statuses': [s for s in traffic.statuses(op) if type(s) is int and 100 <= s <= 599][:8]}
                for op in OPERATIONS
            }
        if hasattr(self, 'paid_checks'):
            details['paid'] = self.paid_checks
        print('Android fixture diagnostic ' + json.dumps(details, sort_keys=True), file=sys.stderr, flush=True)

    def check(self, traffic, expected=None):
        grant, digest, query = super().check(traffic, expected)
        previous = self.transitions[-1]['selection'] if self.transitions else None
        prior = {'generation': self.authority.generation, 'delegation_sha256': self.authority.signed.digest,
                 'epoch': previous['epoch'] if previous else '0',
                 'grant_sha256': previous['grant_sha256'] if previous else None}
        require(query['prior'] == prior and query['channel'] == 'stable' and
                grant['target_id'] == self.target_id and grant['descriptor']['offline_valid_until'] is None,
                'Device request lost the preceding grant or changed the published target')
        if grant['descriptor']['target']['kind'] == 'patch':
            require(grant['installation_key_id'] == self.binding['installation_key_id'],
                    'Signed selection changed the enrolled installation key')
        return grant, digest, query

    def synchronize(self, traffic, expected=None):
        assigned = self.current_grant
        grant = super().synchronize(traffic, expected)
        if expected == 'patch' and hasattr(self, 'paid_checks'):
            self.paid_checks.update(
                verified_check=True, assignment_matches=self.current_grant == assigned,
                unbounded=grant['descriptor']['offline_valid_until'] is None,
                checked_patch_matches=grant['descriptor']['target']['patch_number']
                == str(self.patches[self.paid_variant]['patch_number']))
        return grant

    def check_paid_update(self, variant, assigned, event, traffic, key_checks, *, activated=None):
        self.paid_variant = variant
        provider = event.get('provider') or {}
        selection = event.get('selection') or {}
        reason = selection.get('next_reason')
        result = event.get('result')
        self.paid_checks = {
            'verified_check': False, 'next_matches': event['next'] == self.patches[variant]['patch_number'],
            'redeemed': 200 in traffic.statuses('redeem'), 'wrapping': bool(provider.get('wrapping')),
            'wrapped_entries': provider.get('wrapped_entries', 0) >= 1,
            'selection_matches': all(selection.get(k) == v for k, v in self.grant_identity(assigned).items()),
            'selection_ready': reason == 'ready', 'next_reason': reason if reason in NEXT_REASONS else None,
            'result': result if type(result) is int and -1 <= result <= 4 else None,
        }
        super().check_paid_update(variant, assigned, event, traffic, key_checks, activated=activated)
        statement = p4.wire.verify_statement(traffic.selection['statement'], self.authority, int(time.time()))
        published = self.publications[variant]
        require(statement.digest == assigned[0]['statement_sha256'] == published['statement_sha256'] and
                statement.payload['artifact']['sha256'] == published['artifact_sha256'] and
                statement.payload['transport']['sha256'] == published['transport_sha256'] and
                statement.payload['license_type'] == 'paid' and statement.payload['variant_id'] == variant and
                statement.payload['signer_key_id'] == self.patch_key[0]['key_id'],
                'Device check differs from the signed paid image')
        require(type(event['result']) is int and event['result'] == 1 and reason == 'ready',
                'Paid update did not install the assigned image')
        self.check_exchange(traffic, OPERATIONS)
        return statement.payload

    def record_transition(self, stage, event, traffic, *, assigned=None, statement=None, eligibility=None):
        offline = stage.startswith('offline-')
        if offline:
            self.check_exchange(traffic, ())
        elif stage == 'enroll':
            self.check_exchange(traffic, ENROLL_OPERATIONS)
        elif not assigned:
            self.check_exchange(traffic, OPERATIONS[:2])
        grant, digest = self.current_grant
        descriptor = grant['descriptor']
        self.check_installed_grant(event, self.current_grant)
        number = descriptor['target']['patch_number']
        require(event['integrity']['outcome'] == 'passed' and event['rendered_content'] == event['content']
                and event['next'] == int(number or 0) and
                event['selection']['next_reason'] == ('ready' if number else 'selected_base'),
                'Android admission, UI or next selection differs from the verified grant')
        previous = self.transitions[-1] if self.transitions else None
        if offline or stage == 'rollforward':
            require(event['selection'] == previous['selection'] and event['provider'] == previous['provider'],
                    'Installed selection or provider metadata changed without an assignment')
        if offline:
            require(event['result'] is None and event['running'] == event['next'],
                    'Expected an offline cold boot of the selected image')
        if assigned or stage == 'rollback':
            require(int(descriptor['epoch']) > int(previous['selection']['epoch']) and
                    digest != previous['selection']['grant_sha256'], 'Expected a fresh higher-epoch grant')
        binding = getattr(self, 'binding', None)
        scope = {'target_id': grant['target_id'], 'generation': grant['generation'],
                 'delegation_sha256': grant['delegation_sha256'], 'client_id_hash': self.installation,
                 'binding_revision': binding['binding_revision'] if binding else None,
                 'binding_sha256': p4.wire.H(p4.wire.canonical_json(binding['installation_key_id'])) if binding else None}
        if stage not in ('clean-base', 'enroll'):
            require(scope == previous['scope'] and event['provider']['signing'] == previous['provider']['signing'],
                    'Authority, installation or enrolled signing metadata changed')
        signed = prior = None
        if 'check' in traffic.attempts:
            prior = traffic.query['request']['prior']
            signed = {**self.grant_identity(self.current_grant), 'variant_id': descriptor['variant_id'],
                      'license_type': descriptor['license_type'], 'statement_sha256': grant['statement_sha256'],
                      'artifact_sha256': descriptor['target']['artifact_hash'],
                      'transport_sha256': statement['transport']['sha256'] if statement else None,
                      'patch_signer_key_id': statement['signer_key_id'] if statement else None}
        self.transitions.append({
            'stage': stage, 'offline': offline, 'scope': scope, 'app_uid': self.android.app_uid,
            **{name: event[name] for name in ('content', 'rendered_content', 'running', 'next', 'result',
                                              'selection', 'provider', 'nonce', 'process_id', 'app_data_sha256')},
            'integrity': event['integrity']['outcome'], 'service_attempts': traffic.attempts,
            'service_operations': traffic.operations, 'prior': prior, 'signed_check': signed,
            'assignment': self.grant_identity(assigned) if assigned else None, 'eligibility': eligibility,
        })

    def offline_boot(self, stage, content):
        event = self.cold_offline(content)
        self.record_transition(stage, event, self.proxy.current)
        return event

    def paid_step(self, stage, variant, from_content, offline_stage):
        self.assign(variant)
        assigned = self.current_grant
        event, traffic = self.launch('update', from_content, ui=True)
        statement = self.check_paid_update(variant, assigned, event, traffic, None)
        self.record_transition(stage, event, traffic, assigned=assigned, statement=statement)
        self.assert_storage_credentials()
        return self.offline_boot(offline_stage, variant)

    def change_eligibility(self, action):
        import p6_android_publisher as publisher

        previous = self.current_grant
        receipt = publisher.eligibility(self, 'paid-first', action)
        rollback = action == 'rollback'
        if rollback:
            # The server stamps its replacement BASE grant inside the rollback transaction.
            self.wait_device_time(int(time.time()))
        event, traffic = self.launch('update', 'paid-first' if rollback else 'base', ui=True)
        self.synchronize(traffic, 'base')
        require(type(event['result']) is int and event['result'] == (1 if rollback else 0) and
                (rollback or self.current_grant == previous),
                'Rollback must select BASE and rollforward must preserve that same BASE grant')
        self.record_transition(action, event, traffic, eligibility=receipt)
        if rollback:
            self.offline_boot('offline-base', 'base')

    def run(self):
        import p6_android_publisher as publisher

        self.preflight()
        with self.stage('database-and-loopback-service'):
            self.start_database()
            self.bootstrap_service()
        with self.stage('signed-base-and-api-release'):
            artifacts = self.prepare_app()
            publisher.release(self, artifacts)
            self.installed_yaml = self.verify_android_yaml(self.distribution, expected=artifacts.yaml.read_bytes())
        with self.stage('installed-base'):
            self.host = self.android = Android(self)
            self.android.open()
            self.android.reverse(self.port)
            self.host.install(self.distribution, initial=True)
            self.initial_base()
        with self.stage('paid-api-publication'):
            for variant in ('paid-first', 'paid-second'):
                self.publications[variant] = publisher.publish(self, artifacts, variant)
            require(self.patches['paid-first']['patch_number'] < self.patches['paid-second']['patch_number'],
                    'Expected the second paid image to have a higher patch number')
        with self.stage('account-binding'):
            require(self.proxy.before_challenge is None, 'Expected an unused challenge callback')
            self.proxy.before_challenge = self.before_challenge
            self.record_transition('enroll', *self.enroll())
        with self.stage('assign-first'):
            self.paid_step('assign-first', 'paid-first', 'base', 'offline-first')
        with self.stage('assign-second'):
            self.paid_step('assign-second', 'paid-second', 'paid-first', 'offline-second')
        with self.stage('assign-lower'):
            self.paid_step('assign-lower', 'paid-first', 'paid-second', 'offline-lower')
        with self.stage('rollback'):
            self.change_eligibility('rollback')
        with self.stage('rollforward'):
            self.change_eligibility('rollforward')
        with self.stage('reassign-first'):
            recovered = self.paid_step('reassign-first', 'paid-first', 'base', 'offline-regrant')
            self.require_challenge_windows()
            self.proxy.before_challenge = None
        with self.stage('paid-repair'):
            result = repair.exercise(self, recovered, p4.tamper_auto_update)
            require(result['engine_sha256'] == self.payload_hashes['packaged_engine_sha256'],
                    'Repair measured a different engine')
            require(self.grant_identity(self.current_grant) == result['installed_grant'],
                    'Repair used a different grant from the authenticated delivery')
            return result

    def summary(self, evidence):
        database = self.receipt['database_runtime']
        return {
            'schema': 'open-shorebird.p6-android-fixture', 'version': 2,
            'scope': 'Direct test APK, local Go API, disposable keys and ARM64 emulator only.',
            'cleanup': evidence['cleanup'], 'database': {k: v for k, v in database.items() if k != 'path'},
            'source': self.receipt['workspace_source'], 'fixture_revision': self.manifest['workspace_revision'],
            'fixture_engine_sha256': self.manifest['libflutter_sha256'],
            'fixture_archive_sha256': self.args.fixture_archive_sha256, 'toolchain_id': self.args.toolchain_id,
            'server_build': self.receipt['inputs']['server_build'],
            'server_sha256': self.receipt['inputs']['server_sha256'],
            'app_id': self.app_id, 'patch_signer_key_id': self.patch_key[0]['key_id'],
            'root_sha256': p4.wire.H(self.release_pin()), 'patch_tool_sha256': p4.digest(self.patch_tool),
            'apk_sha256': evidence['artifact_sha256'], **self.payload_hashes,
            'apk_size': self.target['primary']['size'], 'manifest_sha256': self.target['manifest_sha256'],
            'publications': list(self.publications.values()), 'transitions': self.transitions,
            'app_uid': self.android.app_uid, 'process_ids': self.android.pids,
            'distinct_processes': len(set(self.android.pids)),
            'installed_grant': evidence['installed_grant'],
            'statement_sha256': evidence['unsigned_statement_probe']['statement_sha256'],
            'repair_sha256': p4.wire.H(p4.wire.canonical_json(evidence) + b'\n'),
        }


@contextmanager
def isolated(env):
    # Issuer subprocesses and the binary inventory also use Python's process environment.
    original, temp = dict(os.environ), tempfile.tempdir
    try:
        os.environ.clear()
        os.environ.update(env)
        tempfile.tempdir = env['TMPDIR']
        yield
    finally:
        os.environ.clear()
        os.environ.update(original)
        tempfile.tempdir = temp


def execute(args):
    from p6_android_transition_evidence import check_transitions

    output = validate_paths(args)
    with tempfile.TemporaryDirectory(dir=output, prefix='r-') as scratch:
        run = Fixture(args, Path(scratch))
        with isolated(run.env):
            try:
                evidence = run.run()
            except Exception:
                run.failure_diagnostic()
                raise
            finally:
                run.cleanup()
    evidence['cleanup'] = 'complete'
    summary = run.summary(evidence)
    with tempfile.TemporaryDirectory(dir=output, prefix='gate-') as staging:
        path = Path(staging)
        p4.write_json(path / REPAIR, evidence)
        with redirect_stdout(io.StringIO()):
            status = gate.main(['--require-in-place-repair', '--lifecycle', f'{TARGET}={path / REPAIR}',
                                '--output', str(path / REPORT)])
        report = p4.json_file(path / REPORT)
        target = report['targets'][TARGET]
        require(status == 0 and report['valid'] and target['lifecycle_passed'] and target['export_surface_passed']
                and target['in_place_repair_data_preserved'] and target['tier'] == 'emulator-or-vm-dev-keys',
                'P6 Android repair replay failed')
        p4.write_json(path / RECEIPT, summary)
        check_transitions(p4.json_file(path / RECEIPT), p4.json_file(path / REPAIR))
        for name in (REPORT, RECEIPT, REPAIR):
            os.link(path / name, output / name)


def parser():
    options = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in (*INPUTS, 'work_dir', 'llvm_strip'):
        options.add_argument('--' + name.replace('_', '-'), required=True, type=Path)
    options.add_argument('--database', required=True, choices=('sqlite', 'postgres'))
    options.add_argument('--postgres-bin', type=Path)
    options.add_argument('--fixture-archive-sha256', required=True)
    options.add_argument('--toolchain-id', required=True)
    options.set_defaults(runtime='native-aot', android_image=IMAGE, android_build_tools='36.0.0',
                         boot_timeout=240, observation_timeout=90, build_timeout=1800, build_diagnostics=True)
    return options


def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)

    def interrupt(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        execute(args)
    except KeyboardInterrupt:
        return 130
    except Exception as error:
        trace, frames = error.__traceback__, []
        while trace:
            source = Path(trace.tb_frame.f_code.co_filename)
            if source.parent == ROOT / 'scripts':
                frames.append(f'{source.name}:{trace.tb_lineno}')
            trace = trace.tb_next
        print(f'Android paid fixture failed ({type(error).__name__}, {", ".join(frames)})', file=sys.stderr)
        return 1
    print(f'Android paid fixture passed ({args.database})')
    return 0


if __name__ == '__main__':
    sys.exit(main())
