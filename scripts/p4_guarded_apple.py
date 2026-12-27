"""Disposable macOS P4 fixture for the signed, user-owned interpreter mount."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import cache
import mmap
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

from hardened_lifecycle import parse_integrity
import p4_apple_lifecycle as apple
from p4_apple_lifecycle import TEAM, need, require, sha256, wire

ROOT = apple.ROOT
LIVE = ROOT / 'testapps/p4_live'
EXAMPLE = ROOT / 'testapps/license_flavor_patch_test'
APP_NAME = 'p4_live.app'
BUNDLE_ID = 'org.tonycloud.shorebird-macos-ffi.e787d0300001'
WILDCARD = BUNDLE_ID.rpartition('.')[0] + '.*'
STATE = {'arch': 'arm64', 'bundle_id': BUNDLE_ID}
RUNNER = 'Contents/MacOS/p4_live'
ENGINE = 'Contents/Frameworks/FlutterMacOS.framework/Versions/A/FlutterMacOS'
MACOS_FILES = (
    'Flutter/Flutter-Debug.xcconfig', 'Flutter/Flutter-Release.xcconfig',
    'Flutter/GeneratedPluginRegistrant.swift', 'Runner.xcodeproj/project.pbxproj',
    'Runner.xcodeproj/xcshareddata/xcschemes/Runner.xcscheme',
    'Runner.xcworkspace/contents.xcworkspacedata',
    'Runner/AppDelegate.swift', 'Runner/Base.lproj/MainMenu.xib',
    'Runner/Configs/AppInfo.xcconfig', 'Runner/Configs/Debug.xcconfig',
    'Runner/Configs/Release.xcconfig', 'Runner/Configs/Warnings.xcconfig',
    'Runner/DebugProfile.entitlements', 'Runner/Info.plist', 'Runner/MainFlutterWindow.swift',
    'RunnerTests/RunnerTests.swift', 'Runner/Assets.xcassets/AppIcon.appiconset/Contents.json',
    *(f'Runner/Assets.xcassets/AppIcon.appiconset/app_icon_{size}.png'
      for size in (16, 32, 64, 128, 256, 512, 1024)),
)
FIXTURE_FILES = (
    'scripts/hardened_lifecycle.py',
    'scripts/p4_guarded_apple.py', 'scripts/p4_apple_lifecycle.py', 'scripts/p4_apple_host_sign.py',
    'scripts/macos_engine_code_digest.py', 'testapps/p4_dalimaster/macos/P4Observation.swift',
    'testapps/p4_live/macos/Observation.swift.template', 'testapps/p4_live/macos/main.dart.inc',
    'testapps/p4_live/macos/pubspec.lock',
    'testapps/license_flavor_patch_test/tool/macos_interpreter_e2e.py',
    *(f'testapps/license_flavor_patch_test/macos/{name}' for name in MACOS_FILES),
)


@cache
def _guard():
    # The standalone diagnostic imports sibling modules by name.
    sys.path.insert(0, str(EXAMPLE / 'tool'))
    try:
        import macos_interpreter_e2e
        return macos_interpreter_e2e
    finally:
        sys.path.pop(0)


def direct(path):
    guard = _guard()
    path = guard.check_path(path)
    require(path.is_absolute() and '..' not in path.parts, 'Expected an absolute, direct fixture path')
    guard.require_direct_path(Path(path.anchor), path)
    return path


@contextmanager
def native_tools(scratch, operation):
    from p4_apple_host_sign import NativeTools
    with tempfile.TemporaryDirectory(prefix=f'p4-{operation}-', dir=direct(scratch)) as directory:
        try:
            yield NativeTools(Path(directory))
        except subprocess.TimeoutExpired:
            raise apple.AppleError(f'Disposable Apple {operation} command timed out') from None


def verify_engine_binary(binary: Path, pin: str, scratch: Path):
    guard = _guard()
    guard.require_user()
    guard.require_engine_pin(pin)
    direct(binary)
    with binary.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as image:
        require(image[:8] == bytes.fromhex('cffaedfe0c000001') and
                all(image.find(value.encode() + b'\0') >= 0
                    for value in (guard.STORAGE_KEY, guard.STORAGE_MODE)),
                'Expected the thin ARM64 isolated-storage FlutterMacOS engine')
    with native_tools(scratch, 'engine') as native:
        measured = native.code_digest(binary)
    require(measured == pin, 'FlutterMacOS differs from the independently pinned engine')
    return measured


def profile_claims(profile, signer, now):
    entitlements = profile['Entitlements']
    identifier = entitlements['com.apple.application-identifier']
    require(profile.get('TeamIdentifier') == [TEAM] and
            entitlements.get('com.apple.developer.team-identifier', TEAM) == TEAM and
            isinstance(identifier, str), 'Unexpected disposable profile team')
    prefix, _, bundle = identifier.partition('.')
    require(bundle in (BUNDLE_ID, WILDCARD) and prefix in profile['ApplicationIdentifierPrefix'],
            'The profile must authorize the disposable App ID or its scoped wildcard')
    _, profile_id, certificate = apple.profile_claims(profile, signer, now, bundle_id=bundle)
    return prefix + '.' + BUNDLE_ID, profile_id, certificate


def native_observer(group, run_id, app_id, previous, canary_parent):
    require(re.fullmatch(r'[A-Z0-9]{10}\.' + re.escape(BUNDLE_ID), group) and
            re.fullmatch(r'[a-f0-9]{32}', run_id) and str(uuid.UUID(app_id)) == app_id,
            'Invalid disposable observation identity')
    template = (LIVE / 'macos/Observation.swift.template').read_text()
    for token, value in {'GROUP': group, 'RUN_ID': run_id, 'APP_ID': app_id, 'BUNDLE_ID': BUNDLE_ID,
                         'CANARY_PARENT_SHA256': wire.H(str(direct(canary_parent)).encode()),
                         'PREVIOUS': base64.b64encode(previous).decode()}.items():
        template = template.replace('__' + token + '__', value)
    shared = (apple.TEMPLATE / 'macos/P4Observation.swift').read_text()
    anchor = '  private func query(_ kind: CFString)'
    require(shared.count(anchor) == 1, 'The P4 provider query changed')
    provider = shared[shared.index(anchor):]
    # WithSigningKey qualifies the marker alias with the installation scope
    # before constructing both the signing tag and the wrapped-key service.
    provider = apple.replace_once(provider, '    var key = query(kSecClassKey)',
                                  '    try confirmAlias(alias, cleanup: cleanup)\n'
                                  '    let scopedAlias = scope + ":" + alias\n    var key = query(kSecClassKey)')
    for namespace in ('install', 'key-cache'):
        prefix = f'"open-shorebird.{namespace}.v3:" + '
        provider = apple.replace_once(provider, prefix + 'alias', prefix + 'scopedAlias')
    provider = apple.replace_once(provider, '      result["marker_present"] = true', '''
      guard SecItemCopyMatching(key as CFDictionary, nil) == errSecItemNotFound,
            SecItemCopyMatching(passwords as CFDictionary, nil) == errSecItemNotFound else {
        throw ObservationError.keychain
      }
      result["marker_present"] = true''')
    return template + provider


def prepare_project(project, version, account_file, observer, entitlements):
    project.mkdir(mode=0o700)
    macos = project / 'macos'
    for name in MACOS_FILES:
        destination = macos / name
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(EXAMPLE / 'macos' / name, destination)
    for name in ('Runner.xcodeproj/project.pbxproj', 'Runner.xcodeproj/xcshareddata/xcschemes/Runner.xcscheme'):
        path = macos / name
        source = path.read_text().replace('license_flavor_patch_test', 'p4_live')
        path.write_text(_guard().normalize_macos_minimum(source) if name.endswith('.pbxproj') else source)
    runner = macos / 'Runner'
    (runner / 'Configs/AppInfo.xcconfig').write_text(
        f'PRODUCT_NAME = p4_live\nPRODUCT_BUNDLE_IDENTIFIER = {BUNDLE_ID}\n')
    with (runner / 'Configs/Release.xcconfig').open('a') as release:
        release.write('\nENABLE_HARDENED_RUNTIME = YES\n')
    (runner / 'Release.entitlements').write_bytes(plistlib.dumps(entitlements))
    info = runner / 'Info.plist'
    claims = plistlib.loads(info.read_bytes())
    claims[_guard().STORAGE_KEY] = _guard().STORAGE_MODE
    info.write_bytes(plistlib.dumps(claims))
    window = runner / 'MainFlutterWindow.swift'
    source = apple.replace_once(window.read_text(), '    let flutterViewController = FlutterViewController()', '''
    guard let observation = P4Observation() else { exit(2) }
    do { try observation.begin() } catch { exit(2) }
    let flutterViewController = FlutterViewController()''')
    source = apple.replace_once(source, '    super.awakeFromNib()',
                                '    observation.attach(to: flutterViewController)\n    super.awakeFromNib()')
    window.write_text(source + '\n' + observer)
    lib = project / 'lib'
    lib.mkdir(mode=0o700)
    baseline = (LIVE / 'lib/main.dart').read_text()
    require(baseline.count('Future<void> main()') == 1, 'Expected the shared P4 Dart updater ABI')
    (lib / 'main.dart').write_text("import 'package:flutter/rendering.dart';\n" +
                                   baseline.partition('Future<void> main()')[0] +
                                   (LIVE / 'macos/main.dart.inc').read_text())
    shutil.move(account_file, lib / 'account_config.dart')
    shutil.copyfile(LIVE / 'macos/pubspec.lock', project / 'pubspec.lock')
    (project / 'pubspec.yaml').write_text(f'''name: p4_live
publish_to: none
version: {version}
environment:
  sdk: ^3.11.0-0
dependencies:
  flutter:
    sdk: flutter
flutter:
  uses-material-design: true
  assets:
    - shorebird.yaml
''')


class GuardedApple(apple.DaliMaster):
    observation_tag = b'P4_LIVE '
    observation_name = 'P4 Live'
    stop_before_refusal_evidence = True

    def __init__(self, run):
        super().__init__(run)
        self.launched = self.closing = False
        self.previous = b''

    def check_user(self):
        _guard().require_user()
        require(sys.platform == 'darwin' and platform.machine() == _guard().target_architecture(STATE)['machine']
                and os.getuid() == self.uid == os.stat('/dev/console').st_uid,
                'Use the same foreground user for the disposable macOS app')

    @property
    def login_keychain(self):
        # The publisher's private HOME has no login keychain search list.
        # Give only the two identity-consuming commands an explicit keychain.
        return direct(self.home / 'Library/Keychains/login.keychain-db')

    def preflight(self):
        import pwd
        from p4_apple_host_sign import PROFILE_MAX, read_file, valid_digest
        args = self.run.args
        try:
            self.uid = os.getuid()
            self.check_user()
            self.home = direct(Path(pwd.getpwuid(self.uid).pw_dir))
            need(self.home.stat().st_uid == self.uid, 'Expected the foreground account home')
            self.container = self.home / 'Library/Containers' / BUNDLE_ID
            self.storage = self.container / 'Data' / _guard().EVIDENCE_RELATIVE
            self.engine_pin = _guard().require_engine_pin(args.engine_code_sha256)
            self.signer_sha1 = (args.apple_identity or '').upper()
            need(re.fullmatch(r'[0-9A-F]{40}', self.signer_sha1) and args.apple_profile and
                 valid_digest(args.apple_profile_sha256) and valid_digest(args.apple_leaf_sha256),
                 'Provide the independently pinned disposable Developer ID identity, profile and leaf')
            self.profile = read_file(direct(args.apple_profile), PROFILE_MAX)
            self.profile_digest = wire.H(self.profile)
            need(self.profile_digest == args.apple_profile_sha256, 'Disposable profile pin mismatch')
            cms = self.run.command('verify-disposable-developer-id-profile', [
                '/usr/bin/openssl', 'smime', '-verify', '-noverify', '-inform', 'DER',
            ], input=self.profile, capture=True)
            self.group, _, self.certificate = profile_claims(
                plistlib.loads(cms), self.signer_sha1, datetime.now(timezone.utc).replace(tzinfo=None))
            need(self.certificate == args.apple_leaf_sha256, 'Developer ID certificate pin mismatch')
            identities = self.run.command('check-disposable-developer-id-identity', [
                '/usr/bin/security', 'find-identity', '-v', '-p', 'codesigning', self.login_keychain,
            ], capture=True)
            identity = (rb'^\s*\d+\) ' + self.signer_sha1.encode() +
                        rb' "Developer ID Application: .+ \(' + TEAM.encode() + rb'\)"$')
            need(re.search(identity, identities, re.M), 'Selected Developer ID identity is unavailable')
            self.previous = self.clean_slot()
        except apple.AppleInputError:
            raise
        except (apple.AppleError, OSError, ValueError, TypeError, KeyError, plistlib.InvalidFileException) as exc:
            raise apple.AppleInputError('Disposable Apple signing, user or isolated storage preflight failed') from exc
        self.run.receipt['host'] = {
            'platform': apple.PLATFORM, 'abi': apple.HOST, 'environment': 'guarded foreground login',
            'uid': self.uid, 'macos_version': platform.mac_ver()[0], 'bundle_id': BUNDLE_ID,
            'team': TEAM, 'app_group': self.group, 'storage_mode': _guard().STORAGE_MODE,
        }
        self.run.receipt['apple_disposable'] = {
            'distribution': 'Developer ID Application', 'certificate_sha256': self.certificate,
            'provisioning_profile_sha256': self.profile_digest, 'engine_code_sha256': self.engine_pin,
        }

    @property
    def entitlements(self):
        return {**_guard().APP_ENTITLEMENTS, 'com.apple.application-identifier': self.group,
                'com.apple.developer.team-identifier': TEAM}

    def prepare(self, version, account_file):
        self.check_user()
        project = self.run.project
        observer = native_observer(self.group, self.run_id, self.run.app_id, self.previous, self.run.work.parent)
        prepare_project(project, version, account_file, observer, self.entitlements)
        lock_digest = sha256(LIVE / 'macos/pubspec.lock')
        self.run.apple_managed_command('resolve-disposable-p4-flutter-dependencies',
                                       [self.run.flutter, 'pub', 'get', '--enforce-lockfile'], cwd=project)
        require(sha256(project / 'pubspec.lock') == lock_digest, 'Disposable Flutter package lock changed')
        self.source_snapshot = self.native_source_snapshot()
        self.run.receipt['apple_disposable'].update(
            native_inputs_sha256=self.source_snapshot, pubspec_lock_sha256=lock_digest)

    def native_source_snapshot(self):
        project = self.run.project
        files = ('pubspec.yaml', 'pubspec.lock', 'macos/Runner/Release.entitlements',
                 *('macos/' + name for name in MACOS_FILES))
        return wire.H(wire.canonical_json([[name, sha256(direct(project / name))] for name in files]))

    def layout(self, app):
        from p4_apple_host_sign import APP_FRAMEWORK, FLUTTER_FRAMEWORK
        guard = _guard()
        self.check_user()
        require(direct(app).name == APP_NAME and app.is_relative_to(self.run.work),
                'Expected a disposable macOS application in the private work directory')
        for file in guard.owned_entries(app):
            if file.is_symlink():
                target = guard.check_path(os.readlink(file))
                require(not target.is_absolute() and '..' not in target.parts,
                        'Unexpected link in the disposable application')
        _, executable = guard.app_identity(self.run.work, STATE, app)
        require(executable == app / RUNNER, 'Unexpected disposable executable')
        layout = {'.': RUNNER, FLUTTER_FRAMEWORK: ENGINE}
        for framework in (APP_FRAMEWORK, FLUTTER_FRAMEWORK):
            root = direct(app / framework)
            binary = guard.contained(root, root / root.stem)
            require(binary.is_file() and (framework != FLUTTER_FRAMEWORK or binary == app / ENGINE),
                    'Unexpected application framework layout')
            layout[framework] = str(binary.relative_to(app))
        require(set(guard.code_inventory(app)) == {app / file for file in layout.values()},
                'Unexpected nested code in the disposable app')
        return layout

    def verify_code(self, app, layout):
        for binary in layout.values():
            arch = self.run.command('check-disposable-slice', ['/usr/bin/lipo', '-archs', app / binary],
                                    capture=True)
            require(arch.strip() == b'arm64', 'Every disposable executable must be thin ARM64')
        dependencies = self.run.command('inspect-disposable-engine-link',
                                        ['/usr/bin/otool', '-L', app / RUNNER], capture=True)
        links = [line.strip().split(b' (', 1)[0] for line in dependencies.splitlines()
                 if b'FlutterMacOS.framework/' in line]
        require(len(links) == 1 and links[0] in (b'@rpath/FlutterMacOS.framework/Versions/A/FlutterMacOS',
                                                b'@rpath/FlutterMacOS.framework/FlutterMacOS'),
                'The disposable Runner must link the inspected FlutterMacOS framework')
        return verify_engine_binary(app / ENGINE, self.engine_pin, self.run.work)

    def sign_app(self, app, *, tampered=False):
        from p4_apple_host_sign import APP_FRAMEWORK
        layout = self.layout(app)
        self.verify_code(app, layout)
        profile = direct(app / apple.PROFILE)
        if profile.exists():
            require(sha256(profile) == self.profile_digest, 'Foreign provisioning profile in fixture')
        else:
            with profile.open('xb') as stream:
                stream.write(self.profile)
        with native_tools(self.run.work, 'sign') as native:
            entitlements = native.scratch / 'app.plist'
            entitlements.write_bytes(plistlib.dumps(self.entitlements))
            order = [APP_FRAMEWORK] if tampered else sorted(set(layout) - {'.'})
            for name in [*order, '.']:
                options = ['--entitlements', entitlements] if name == '.' else []
                native.run('codesign', '--force', '--sign', self.signer_sha1, '--keychain', self.login_keychain,
                           '--options', 'runtime', '--timestamp', *options, app / name)

    def verify_signed_app(self, app):
        from p4_apple_host_sign import verify_signatures
        layout = self.layout(app)
        pins = {'profile_sha256': self.profile_digest, 'leaf_sha256': self.certificate}
        with native_tools(self.run.work, 'verify') as native:
            verify_signatures(app, layout, native, pins, self.entitlements)
            for name in set(layout) - {'.'}:
                claims = native.run('codesign', '-d', '--xml', '--entitlements', '-', app / name,
                                    merge_stderr=False).stdout
                require(not claims or plistlib.loads(claims) == {}, 'Unexpected nested executable entitlements')
        return {'engine_code_sha256': self.verify_code(app, layout), 'hardened_runtime': True,
                'executable_sha256': sha256(app / RUNNER), 'packaged_yaml_sha256': sha256(app / apple.PACKAGED_YAML)}

    def tampered(self, original):
        from p4_apple_host_sign import mutate_policy
        self.verify_signed_app(original)
        parent = self.run.work / 'tampered'
        parent.mkdir(mode=0o700)
        app = parent / APP_NAME
        self.run.command('copy-disposable-admission-control', ['/usr/bin/ditto', original, app])
        self.verify_signed_app(app)
        policy = app / apple.PACKAGED_YAML
        policy.write_bytes(mutate_policy(policy.read_bytes()))
        self.sign_app(app, tampered=True)
        self.verify_signed_app(app)
        return app

    def read_control(self, name):
        from p4_apple_host_sign import read_file
        path = direct(self.storage / name)
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == self.uid and info.st_nlink == 1,
                'Expected a private, direct fixture control file')
        return read_file(path, 512)

    def storage_identity(self, *, prelaunch=False):
        require(self.container == self.home / 'Library/Containers' / BUNDLE_ID and
                self.storage == self.container / 'Data' / _guard().EVIDENCE_RELATIVE,
                'Unexpected disposable storage path')
        direct(self.container)
        pin = getattr(self.run.args, 'apple_empty_shell', None)
        try:
            shell = self.container.lstat()
        except FileNotFoundError:
            require(prelaunch and pin is None, 'Missing disposable app container')
            return None
        require(stat.S_ISDIR(shell.st_mode) and shell.st_uid == self.uid,
                'Foreign disposable app container')
        if pin is not None:
            require(pin == f'{self.uid}:{shell.st_dev}:{shell.st_ino}',
                    'Disposable app container differs from the approved shell')
        # The OS can create the container before main. Only a pinned shell
        # with no fixture directory is eligible for a fresh claim.
        for path in (self.container / 'Data', self.storage.parent, self.storage):
            try:
                info = path.lstat()
            except FileNotFoundError:
                require(prelaunch and pin is not None, 'Missing disposable storage ownership evidence')
                return None
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == self.uid and info.st_dev == shell.st_dev,
                    'Foreign or redirected disposable app storage')
        require(not prelaunch or pin is None, 'Approved shell already contains disposable app storage')
        return shell.st_dev, shell.st_ino, info.st_dev, info.st_ino

    def clean_slot(self):
        identity = self.storage_identity(prelaunch=True)
        if identity is None:
            return b''
        require({item.name for item in self.storage.iterdir()} == {'p4-clean'},
                'Existing disposable container lacks exclusive cleanup evidence')
        marker = self.read_control('p4-clean')
        fields = marker.decode('ascii').splitlines()
        require(len(fields) == 7 and fields[0] == 'p4-clean-v1' and
                fields[1] == str(self.uid) and fields[2] == self.group and
                fields[3] == ','.join(map(str, identity)) and str(uuid.UUID(fields[4])) == fields[4] and
                all(re.fullmatch(r'[0-9a-f]{32}', field) for field in fields[5:]) and
                fields[5] != self.run_id and fields[4] != getattr(self.run, 'app_id', None),
                'Stale or invalid disposable cleanup marker')
        return marker

    def owner(self):
        identity = self.storage_identity()
        expected = f'{self.run_id}\n{self.uid}\n{self.group}\n{self.run.app_id}\n{self.first_nonce}\n'.encode()
        require(self.read_control('p4-owner') == expected and
                self.container_inode in (None, identity), 'Disposable storage ownership changed')
        direct(self.payload / 'installation-v3' / self.run.app_id / 'installation')
        direct(self.storage / 'p4-alias')
        return identity

    @property
    def payload(self):
        return self.storage / 'shorebird/shorebird_updater' / self.run.app_id

    def install(self, app, initial=False):
        require(not self.closing, 'Disposable app cleanup already began')
        measurements = self.verify_signed_app(app)
        if initial or app == self.original:
            require(measurements == self.run.receipt['apple_disposable']['distribution_measurements'],
                    'The signed release changed after publication')
        if initial:
            require(not self.launched and self.clean_slot() == self.previous,
                    'Disposable storage changed after preflight')
            self.original = app
        else:
            self.owner()
        self.installed = measurements
        self.app = app

    @contextmanager
    def sandbox_canary(self, nonce):
        # Keep the probe on the checked external volume, outside the app's cwd and bundle.
        work = direct(self.run.work)
        directory = work.parent / ('.p4-sandbox-' + nonce)
        require(work.stat().st_dev == work.parent.stat().st_dev and not directory.is_relative_to(self.home),
                'Expected a separate external directory for the sandbox probe')
        directory.mkdir(mode=0o700)
        folder = directory.lstat()
        path = directory / 'canary'
        try:
            require(stat.S_ISDIR(folder.st_mode) and stat.S_IMODE(folder.st_mode) == 0o700
                    and folder.st_uid == self.uid, 'Expected a private sandbox probe directory')
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'r+b') as probe:
                original = os.fstat(probe.fileno())

                def verify_access():
                    current = direct(path).lstat()
                    require(os.path.samestat(original, current) and stat.S_ISREG(current.st_mode)
                            and stat.S_IMODE(current.st_mode) == 0o600 and current.st_uid == self.uid
                            and current.st_nlink == 1 and current.st_size == 0,
                            'Expected an unchanged, private sandbox probe')
                    # Reopen by name as the caller to exclude an ordinary permissions failure.
                    with os.fdopen(os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK), 'r+b') as check:
                        require(os.path.samestat(original, os.fstat(check.fileno())), 'Sandbox probe changed')

                try:
                    verify_access()
                    yield path
                    verify_access()
                finally:
                    require(os.path.samestat(original, direct(path).lstat()), 'Sandbox probe was replaced')
                    path.unlink()
        finally:
            require(os.path.samestat(folder, direct(directory).lstat()), 'Sandbox probe directory was replaced')
            directory.rmdir()

    def wait_for_sandbox(self, nonce, action):
        pid = self.process.pid
        expected = (f'P4_SANDBOX {nonce} {pid} {self.uid} {action} {BUNDLE_ID} '
                    f'{_guard().STORAGE_MODE} container=verified read=EPERM write=EPERM').encode()

        def confirmed():
            raw = self.read_launch_log()
            require(self.owns_process(pid), 'Disposable app exited before sandbox confirmation')
            require(len(raw) <= 4 * 1024 * 1024 and self.observation_tag not in raw
                    and raw.count(b'P4_SANDBOX') <= 1, 'Unexpected output before sandbox confirmation')
            for row in raw.split(b'\n')[:-1]:
                if b'P4_SANDBOX' in row:
                    require(row == expected, 'Invalid disposable sandbox confirmation')
                    return True
            return False

        require(self.run.wait_for(confirmed, self.run.args.observation_timeout,
                                  'Disposable sandbox confirmation timed out'),
                'Missing disposable sandbox confirmation')

    def start(self, action):
        self.check_user()
        require(self.app is not None and self.closing == (action == 'cleanup') and
                action in ('update', 'probe', 'enroll', 'refused-update', 'cleanup'),
                'Refusing an unexpected disposable launch')
        self.stop_app()
        require(self.verify_signed_app(self.app) == self.installed,
                'The signed disposable application changed after installation')
        nonce = uuid.uuid4().hex
        if self.launched:
            self.owner()
        else:
            require(action == 'update' and self.clean_slot() == self.previous,
                    'Refusing a first launch into an unverified container')
            self.first_nonce = nonce
        self.launch_log = self.run.work / ('launch-' + nonce + '.log')
        try:
            with self.sandbox_canary(nonce) as canary:
                command = [self.app / RUNNER, '--p4-live', self.run_id, nonce, action, self.run.app_id, canary]
                with self.launch_log.open('xb') as output:
                    self.process = subprocess.Popen(
                        command, cwd=self.run.work, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                        stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
                self.launched = True
                self.run.processes.append(self.process)
                self.wait_for_sandbox(nonce, action)
            self.run.event('guarded-apple-launch', nonce=nonce, process_id=self.process.pid, action=action,
                           engine_code_sha256=self.engine_pin, storage_mode=_guard().STORAGE_MODE,
                           sandbox_policy='signed-app-sandbox-v1', uid=self.uid, bundle_id=BUNDLE_ID,
                           container_verified=True, outside_read_denied=True, outside_write_denied=True)
            # Swift cannot claim storage or create the engine until the caller has verified the probe.
            self.process.stdin.write(b'\x01')
            self.process.stdin.close()
        except BaseException:
            if self.process is not None:
                self.process.stdin.close()
                self.stop_app()
            raise
        return nonce, self.process.pid

    def report(self, started, phase, *, ui=False):
        raw, log = self.read_observation(started, self.run.wait_for)
        require(raw['content'] in ('base', 'paid-first', 'paid-second') and
                all(type(raw[key]) is int and raw[key] >= 0 for key in ('running', 'next')) and
                raw['result'] in (None, True, False, -1, 0, 1, 2, 3, 4) and
                raw['data_marker'] == self.first_nonce and (not ui or raw['rendered'] is True),
                'Missing P4 content, rendering or persistent fixture data')
        provider = apple.validate_provider(raw['provider'], self.group)
        require(provider is not None, 'Missing native Keychain observation')
        self.saw_installation_key |= bool(provider['signing'])
        integrity = parse_integrity(log)
        require(raw.get('admitted') is True, 'Native macOS startup admission did not return ok')
        require(integrity['outcome'] in ('passed', 'unknown'),
                'Native macOS admission conflicts with a logged refusal')
        integrity.update(outcome='passed', source='shorebird_integrity_status')
        details = {name: raw[name] for name in ('nonce', 'content', 'running', 'next', 'result')}
        details.update(integrity=integrity, provider=provider,
                       selection=self.run.validate_status(raw['selection']), process_id=started[1],
                       app_data_sha256=wire.H(self.first_nonce.encode()))
        if raw['rendered'] is True:
            details['rendered_content'] = raw['content']
        self.run.event('app-observation', phase=phase, **details)
        return details

    def remove_payload(self, nonce):
        identity = self.owner()
        require(shutil.rmtree.avoids_symlink_attacks, 'Fixture removal requires fd-based traversal')
        if self.payload.exists():
            for item in _guard().owned_entries(self.payload):
                info = item.lstat()
                require(info.st_uid == self.uid and (stat.S_ISDIR(info.st_mode) or
                        (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)), 'Foreign updater payload')
            shutil.rmtree(self.payload)
        for path in (self.payload.parent, self.storage / 'shorebird'):
            if path.exists():
                path.rmdir()
        alias = self.storage / 'p4-alias'
        if alias.exists():
            require(re.fullmatch(rb'[a-f0-9]{64}', self.read_control('p4-alias')), 'Invalid provider alias')
            alias.unlink()
        require(self.owner() == identity and {item.name for item in self.storage.iterdir()} == {'p4-owner'},
                'Unexpected files remain in the isolated fixture')
        marker = (f'p4-clean-v1\n{self.uid}\n{self.group}\n' + ','.join(map(str, identity)) +
                  f'\n{self.run.app_id}\n{self.run_id}\n{nonce}\n').encode()
        with (self.storage / 'p4-clean').open('xb') as output:
            output.write(marker)
        (self.storage / 'p4-owner').unlink()
        require(self.read_control('p4-clean') == marker and self.storage_identity() == identity,
                'Could not verify disposable cleanup evidence')

    def cleanup(self):
        self.stop_app()
        if not self.launched:
            return
        self.closing = True
        try:
            self.check_user()
            self.owner()
            self.app = self.original
            self.installed = self.run.receipt['apple_disposable']['distribution_measurements']
            try:
                started = self.start('cleanup')
                raw, _ = self.read_observation(started, self.run.wait_for)
                require(self.confirm_cleanup(raw) and
                        (raw.get('marker_present') is True or not (self.storage / 'p4-alias').exists()),
                        'Exact disposable Keychain cleanup was not confirmed')
            finally:
                self.stop_app()
            self.remove_payload(started[0])
        except (ValueError, KeyError, TypeError) as exc:
            raise apple.AppleError('Could not verify disposable fixture cleanup') from exc
        self.run.event('owned-guarded-apple-state-removed', uid=self.uid, bundle_id=BUNDLE_ID,
                       app_group=self.group, run_id_sha256=wire.H(self.run_id.encode()),
                       storage_mode=_guard().STORAGE_MODE, keychain_verified=True, container_preserved=True,
                       cleanup_nonce=started[0], app_id=self.run.app_id)

    def cleanup_files(self):
        def remove_tree(path):
            try:
                _guard().remove_private_tree(direct(path))
            except ValueError as exc:
                raise apple.AppleError('Unexpected path in private disposable artifacts') from exc

        candidates = (self.run.project, self.run.work / APP_NAME,
                      *(self.run.work / name for name in ('tampered', 'blob-store', 'release-approval',
                                                          'tmp', 'config', 'cache', 'data', 'pub-cache')))
        return [('remove-private-disposable-artifacts', lambda path=path: remove_tree(path))
                for path in candidates if path.is_dir() and not path.is_symlink()]
