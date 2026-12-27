"""The isolated DaliMaster host and publisher key service for the P4 matrix."""

from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid

from apple_boot_data import AppleVolumeError, BootVolumes
import artifact_catalog as catalog
import install_toolchain
import selection_v3 as wire

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / 'testapps/p4_dalimaster'
SOURCE_REVISION = '4e515e0e02ec3fbd00beec6cab15c76bbf0682a8'
SOURCE_LOGIN = 'tonylu'
NORMAL_CHECKOUT = Path('/Users/tonylu/StudioProjects/dalimaster')
BUNDLE_ID = 'org.tonycloud.dalimaster.dalimaster'
TEAM = '43FN6K7B4C'
APP_NAME = 'dalimaster.app'
PLATFORM = 'macos'
RUNTIME = 'interpreter-full'
HOST = 'darwin-arm64'
LIBUSB = 'Contents/Frameworks/libusb-1.0.0.dylib'
PACKAGED_YAML = 'Contents/Frameworks/App.framework/Resources/flutter_assets/shorebird.yaml'
PROFILE = 'Contents/embedded.provisionprofile'
PROVIDER_PATH = '/p4-fixture/artifact-key'
IMMUTABLE_LAYOUT = 'shorebird-apple-immutable-v1'
STATE_LEAF = install_toolchain.APPLE_STATE
PROVIDER_FIELDS = {
    'app_id', 'release_version', 'target_id', 'client_id_hash',
    'installation_key_id', 'binding_revision', 'entitlement_revision',
    'statement_sha256', 'artifact_sha256', 'requested_key_id',
}
FORBIDDEN_ENTITLEMENTS = {
    'com.apple.security.get-task-allow', 'get-task-allow',
    'com.apple.security.cs.allow-jit',
    'com.apple.security.cs.allow-unsigned-executable-memory',
    'com.apple.security.cs.disable-executable-page-protection',
    'com.apple.security.cs.disable-library-validation',
    'com.apple.security.cs.allow-dyld-environment-variables',
}
# codesign treats a requirement without a leading '=' as a file path.
DEVELOPER_ID = (
    '=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
    'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
    'and certificate leaf[subject.OU] = "' + TEAM + '"'
)


class AppleError(RuntimeError):
    pass


class AppleInputError(AppleError):
    pass


def require(condition, reason):
    if not condition:
        raise AppleError(reason)


def need(condition, reason):
    if not condition:
        raise AppleInputError(reason)


def sha256(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


@dataclass(frozen=True)
class ManagedAppleCache:
    root: Path
    build_uid: int
    enrolled: bytes
    inventory: bytes
    names: frozenset[str]

    @classmethod
    def open(cls, root, toolchain_id, *, volumes=None):
        root = root.absolute()
        need(root.name == HOST and root.parent.name == toolchain_id.removeprefix('sha256:'),
             'Select the canonical Apple host slot under its managed toolchain ID')
        build_uid = os.geteuid()
        need(build_uid > 0 and build_uid == os.getuid(), 'Run the Apple lifecycle as the enrolled nonroot build UID')
        try:
            if volumes is None:
                volumes = BootVolumes.live()
            cls.verify_ancestors(root, volumes)
            install_toolchain._assert_apple_permissions(root, 0, build_uid, volumes=volumes)
            authority_path = root / install_toolchain.CACHE_AUTHORITY
            enrolled = volumes.read_file(authority_path, 4097)
            need(len(enrolled) <= 4096, 'Invalid canonical Apple cache-authority receipt')
            document = catalog.strict_loads(enrolled)
            need(isinstance(document, dict) and set(document) == {'schema_version', 'layout', 'build_uid'} and
                 type(document['schema_version']) is int and document['schema_version'] == 1 and
                 document['layout'] == IMMUTABLE_LAYOUT and
                 enrolled == catalog.canonical_json(document),
                 'Invalid canonical Apple cache-authority receipt')
            need(type(document['build_uid']) is int and document['build_uid'] == build_uid,
                 'Run the Apple lifecycle as the enrolled nonroot build UID')
            inventory_path = root / install_toolchain.MANIFEST
            inventory = volumes.read_file(inventory_path)
            rows = inventory.decode().splitlines()
            names = frozenset(row.split('\t', 3)[-1] for row in rows)
            require(len(names) == len(rows) and {
                install_toolchain.CACHE_AUTHORITY, 'bin/shorebird', 'flutter/bin/flutter',
            } <= names, 'Protected Apple inventory omits its authority or launchers')
            cache = cls(root, build_uid, enrolled, inventory, names)
            cache.verify_contents(volumes)
            return cache
        except (AppleVolumeError, install_toolchain.InstallError) as error:
            raise AppleError(str(error)) from None

    def verify(self):
        need(self.build_uid == os.getuid() == os.geteuid(),
             'Managed Apple commands require the enrolled nonroot UID')
        try:
            volumes = BootVolumes.live()
            self.verify_ancestors(self.root, volumes)
            install_toolchain._assert_apple_permissions(self.root, 0, self.build_uid, volumes=volumes)
            self.verify_contents(volumes)
        except (AppleVolumeError, install_toolchain.InstallError) as error:
            raise AppleError(str(error)) from None

    def verify_contents(self, volumes):
        authority = self.root / install_toolchain.CACHE_AUTHORITY
        inventory = self.root / install_toolchain.MANIFEST
        launchers = [self.root / name for name in ('bin/shorebird', 'flutter/bin/flutter')]
        require(all(not path.is_symlink() and path.is_file() and os.access(path, os.X_OK)
                    for path in launchers), 'Managed Apple stock launchers must be protected executables')
        require(volumes.read_file(authority, len(self.enrolled) + 1) == self.enrolled and
                volumes.read_file(inventory, len(self.inventory) + 1) == self.inventory and
                install_toolchain._manifest(self.root, set(self.names), mutable=install_toolchain.APPLE_MUTABLE,
                                            volumes=volumes) == self.inventory,
                'Protected Apple installation inventory changed')

    @staticmethod
    def verify_ancestors(root, volumes):
        volumes.require_path(root, directory=True)
        require(all(parent.lstat().st_uid == 0 for parent in (root, *root.parents)),
                'The root installer must control the ancestors of the protected Apple slot')
        install_toolchain._protect_parent(root, verify_windows_acl=False)

    def evidence(self):
        return {
            'layout': IMMUTABLE_LAYOUT, 'installer_uid': 0, 'build_uid': self.build_uid,
            'real_uid': os.getuid(), 'effective_uid': os.geteuid(),
            'canonical_install': str(self.root), 'mutable_state': str(self.root / STATE_LEAF),
            'protected_inventory_sha256': wire.H(self.inventory),
            'cache_authority_sha256': wire.H(self.enrolled),
        }


def replace_once(text, old, new):
    require(text.count(old) == 1, 'Pinned DaliMaster overlay anchor changed')
    return text.replace(old, new, 1)


def exclude_fixture_web_ble(project):
    """The macOS fixture uses the pinned Pigeon backend for Bluetooth."""
    path = project / 'packages/universal_ble/lib/src/universal_ble.dart'
    require(path.is_file() and path.resolve() == project.resolve() / path.relative_to(project),
            'Expected the pinned universal_ble source inside the fixture')
    # The signed compiler rejects the external JS _NativeBluetooth|getAvailability
    # even though the browser branch is unreachable on macOS.
    source = replace_once(path.read_bytes().decode('utf-8'),
                          "import 'package:universal_ble/src/universal_ble_web/universal_ble_web.dart';\n", '')
    source = replace_once(source, '    if (kIsWeb) return UniversalBleWeb.instance;\n', '')
    native_selector = (
        '  static UniversalBlePlatform _defaultPlatform() {\n'
        '    if (defaultTargetPlatform == TargetPlatform.linux) {\n'
        '      return UniversalBleLinux.instance;\n'
        '    }\n'
        '    return UniversalBlePigeonChannel.instance;\n'
        '  }\n'
    )
    require(source.count(native_selector) == 1, 'Pinned universal_ble native backend selection changed')
    path.write_bytes(source.encode('utf-8'))


def bind_fixture_podhelper(source):
    require_prefix = "require File.expand_path(File.join('packages', 'flutter_tools', 'bin', 'podhelper'), "
    original = require_prefix + 'flutter_root)\n'
    admitted = require_prefix + 'selected_flutter_root)\n'
    binding = (
        'selected_flutter_root = flutter_root\n'
        "managed_flutter_root = ENV['SHOREBIRD_MANAGED_FLUTTER_ROOT']\n"
        'if managed_flutter_root && selected_flutter_root != managed_flutter_root\n'
        "  raise 'The generated FLUTTER_ROOT must match the admitted Apple installation.'\n"
        'end\n' + admitted
    )
    lines = source.splitlines(keepends=True)
    loaders = [index for index, line in enumerate(lines)
               if not line.lstrip().startswith('#') and re.search(r'\b(?:require(?:_relative)?|load)\b', line)]
    require(len(loaders) == 1, 'Expected one CocoaPods helper load in the pinned DaliMaster Podfile')
    index = loaders[0]
    binding_lines = binding.splitlines(keepends=True)
    if lines[index + 1 - len(binding_lines):index + 1] == binding_lines:
        return source
    require(lines[index] == original, 'Unexpected CocoaPods helper load in the pinned DaliMaster Podfile')
    lines[index] = binding
    return ''.join(lines)


def remove_fixture_crashlytics_upload(source):
    # The pinned Xcode project also has an unreferenced FlutterFire phase.
    # Follow Runner's build phases so only its active upload is removed.
    object_id = r'[0-9A-F]{24}'
    objects = re.finditer(
        rf'^\t\t(?P<id>{object_id})(?: /\* (?P<comment>[^\n]*) \*/)? = \{{\n'
        r'(?P<body>(?:\t{3}[^\n]*\n)*)\t\t\};\n',
        source, re.M,
    )
    by_id = {}
    for obj in objects:
        require(obj['id'] not in by_id, 'Duplicate Xcode project object in the DaliMaster fixture')
        by_id[obj['id']] = obj
    runners = [obj['body'] for obj in by_id.values()
               if '\t\t\tisa = PBXNativeTarget;\n' in obj['body'] and '\t\t\tname = Runner;\n' in obj['body']]
    require(len(runners) == 1, 'Expected one Runner target in the DaliMaster fixture')
    phase_lists = re.findall(r'^\t{3}buildPhases = \(\n((?:\t{4}[^\n]*\n)*)\t{3}\);$', runners[0], re.M)
    require(len(phase_lists) == 1, 'Unexpected Runner build phase list in the DaliMaster fixture')
    references = list(re.finditer(
        rf'^\t{{4}}(?P<id>{object_id})(?: /\* (?P<comment>[^\n]*) \*/)?,\n', phase_lists[0], re.M,
    ))
    require(len(references) == len(phase_lists[0].splitlines()) and
            all(ref['id'] in by_id for ref in references),
            'Unexpected Runner build phase reference in the DaliMaster fixture')

    markers = ('upload-crashlytics-symbols', 'Crashlytics/run', 'Crashlytics/upload-symbols')
    uploads = [(ref, by_id[ref['id']]) for ref in references
               if any(marker in ref[0] or marker in by_id[ref['id']][0] for marker in markers)]
    if not uploads:
        return source
    require(len(uploads) == 1, 'Expected one Runner Crashlytics upload phase in the DaliMaster fixture')
    ref, phase = uploads[0]
    title = 'FlutterFire: "flutterfire upload-crashlytics-symbols"'
    name = f'\t\t\tname = {json.dumps(title)};\n'
    script = re.search(r'^\t{3}shellScript = "([^\n]*)";$', phase['body'], re.M)
    require(ref['comment'] == phase['comment'] == title and name in phase['body'] and
            '\t\t\tisa = PBXShellScriptBuildPhase;\n' in phase['body'] and script is not None and
            script[1].count(r'\nflutterfire upload-crashlytics-symbols ') == 1 and ' --platform=macos ' in script[1],
            'Unexpected Runner Crashlytics upload phase in the DaliMaster fixture')
    require(len(re.findall(rf'\b{phase["id"]}\b', source)) == 2,
            'Runner Crashlytics upload phase has additional references in the DaliMaster fixture')
    return replace_once(replace_once(source, ref[0], ''), phase[0], '')


def profile_claims(profile, signer_sha1, now, *, bundle_id=BUNDLE_ID):
    raw = profile.get('Entitlements', {})
    identifier = raw.get('com.apple.application-identifier')
    require(isinstance(identifier, str) and
            re.fullmatch(r'[A-Z0-9]{10}\.' + re.escape(bundle_id), identifier) and
            profile.get('Platform') == ['OSX'] and profile.get('ProvisionsAllDevices') is True and
            not profile.get('ProvisionedDevices') and TEAM in profile.get('TeamIdentifier', ()) and
            not any(raw.get(name) for name in FORBIDDEN_ENTITLEMENTS) and
            profile['CreationDate'] <= now < profile['ExpirationDate'],
            'Expected a current Developer ID profile claiming the concrete macOS App ID')
    certificates = [cert for cert in profile['DeveloperCertificates']
                    if hashlib.sha1(cert).hexdigest().upper() == signer_sha1]
    require(len(certificates) == 1, 'Provisioning profile does not authorize the selected signing certificate')
    profile_id = profile.get('UUID')
    require(isinstance(profile_id, str) and
            re.fullmatch(r'[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}', profile_id),
            'Invalid Apple provisioning profile UUID')
    return identifier, profile_id, wire.H(certificates[0])


def require_isolation(login):
    import pwd
    need(platform.system() == 'Darwin' and platform.machine() == 'arm64',
         'The Apple P4 row requires an ARM64 macOS host')
    need(login and login != SOURCE_LOGIN, 'Specify a dedicated macOS login distinct from the DaliMaster owner')
    uid = os.getuid()
    account = pwd.getpwuid(uid)
    need(uid >= 501 and uid == os.geteuid() and account.pw_name == login and
         os.stat('/dev/console').st_uid == uid,
         'Run from the dedicated foreground WindowServer login as that user')
    if NORMAL_CHECKOUT.exists():
        need(NORMAL_CHECKOUT.stat().st_uid != uid,
             'The original DaliMaster checkout belongs to this login')
    home = Path(account.pw_dir).resolve()
    need(home != NORMAL_CHECKOUT.parents[1] and home.stat().st_uid == uid,
         'The dedicated account must use its own OS home directory')
    container = home / 'Library/Containers' / BUNDLE_ID
    need(not os.path.lexists(container), 'The dedicated login already has a DaliMaster app container')
    return uid, home


def clean_source(run, source):
    def git(*args, cwd=source):
        return run.command('read-pinned-dalimaster-source', ['git', *args], cwd=cwd, capture=True)

    need(source.is_dir() and not source.is_relative_to(run.work) and not run.work.is_relative_to(source),
         'Supply the independent clean DaliMaster source checkout')
    need(git('rev-parse', 'HEAD').strip().decode() == SOURCE_REVISION and
         not git('status', '--porcelain', '--untracked-files=normal', '--ignore-submodules=none'),
         'DaliMaster checkout must be clean at the pinned source revision')
    rows = []
    for record in git('ls-tree', '-rz', 'HEAD').split(b'\0'):
        if record.startswith(b'160000 commit '):
            meta, path = record.decode().split('\t', 1)
            rows.append((Path(path), meta.split()[-1]))
    need(rows, 'Pinned DaliMaster path dependency gitlinks are missing')
    for relative, revision in rows:
        child = source / relative
        need(child.is_dir() and git('rev-parse', 'HEAD', cwd=child).strip().decode() == revision and
             not git('status', '--porcelain', '--untracked-files=normal', '--ignore-submodules=none', cwd=child),
             'DaliMaster requires every pinned gitlink at its clean recorded revision')
    return rows


@dataclass
class ResolutionHold:
    statement: str
    entered: threading.Event = field(default_factory=threading.Event)
    resume: threading.Event = field(default_factory=threading.Event)


@dataclass
class ArtifactKeys:
    token: str = field(default_factory=lambda: secrets.token_urlsafe(32), repr=False)
    # Statements are verified under the release authority before insertion.
    published: dict = field(default_factory=dict, repr=False)
    authorized: dict | None = field(default=None, repr=False)
    deadline: int = field(default=0, repr=False)
    requests: int = 0
    matching: list[tuple[int, str]] = field(default_factory=list)
    returned: list[str] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    hold: ResolutionHold | None = field(default=None, repr=False)

    def remember(self, verified, key_id, secret):
        statement = verified.payload
        require(statement['artifact_key_id'] == key_id and
                statement['platform'] == PLATFORM and statement['runtime_profile'] == RUNTIME and
                statement['encryption'] == 'artifact-aes-256-gcm' and len(secret) == 32,
                'Stock interpreter statement differs from the publisher key association')
        association = {
            'app_id': statement['release']['app_id'],
            'release_version': statement['release']['release_version'],
            'target_id': statement['target_id'],
            'statement_sha256': verified.digest,
            'artifact_sha256': statement['artifact']['sha256'],
            'requested_key_id': key_id,
        }
        with self.lock:
            require(verified.digest not in self.published, 'Interpreter statement was already registered')
            self.published[verified.digest] = association, secret

    def authorize(self, query, grant, binding, statement, deadline):
        with self.lock:
            record = self.published.get(statement.digest)
            require(record is not None and grant['statement_sha256'] == statement.digest and
                    query['app_id'] == record[0]['app_id'] and
                    query['release_version'] == record[0]['release_version'] and
                    grant['target_id'] == record[0]['target_id'] and
                    grant['installation_key_id'] == binding['installation_key_id'] and
                    grant['descriptor']['target']['artifact_hash'] == record[0]['artifact_sha256'] and
                    grant['descriptor']['target']['artifact_key_id'] == record[0]['requested_key_id'],
                    'Delivery does not match the published key and bound installation')
            self.authorized = {
                **record[0],
                'client_id_hash': query['client_id_hash'],
                'installation_key_id': binding['installation_key_id'],
                'binding_revision': binding['binding_revision'],
                'entitlement_revision': grant['descriptor']['entitlement_revision'],
            }
            caps = (grant['descriptor']['offline_valid_until'], statement.payload['offline_expires_at'])
            self.deadline = min([deadline, *(int(cap) for cap in caps if cap is not None)])

    def clear_authorization(self):
        with self.lock:
            self.authorized = None

    def record_request(self):
        with self.lock:
            self.requests += 1

    def checkpoint(self):
        with self.lock:
            return self.requests, len(self.matching), len(self.returned)

    def activity_since(self, previous):
        with self.lock:
            return self.requests - previous[0], self.matching[previous[1]:], self.returned[previous[2]:]

    def record_key_response(self, statement):
        with self.lock:
            self.returned.append(statement)

    @contextmanager
    def hold_resolution(self, statement):
        with self.lock:
            require(self.hold is None, 'Publisher key-service barrier is already active')
            barrier = self.hold = ResolutionHold(statement)
        try:
            yield barrier
        finally:
            barrier.resume.set()
            with self.lock:
                self.hold = None

    def wait_after_resolution(self, statement):
        with self.lock:
            hold = self.hold
        if hold is None or hold.statement != statement:
            return True
        hold.entered.set()
        return hold.resume.wait(20)

    def resolve(self, authorization, body):
        with self.lock:
            if (not hmac.compare_digest(authorization, 'Bearer ' + self.token) or
                    type(body) is not dict or set(body) != PROVIDER_FIELDS or body != self.authorized or
                    time.time() >= self.deadline):
                self.matching.append((403, ''))
                return 403, b''
            statement = body['statement_sha256']
            self.matching.append((200, statement))
            return 200, self.published[statement][1]


class KeyHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def parse_request(self):
        self.server.keys.record_request()
        return super().parse_request()

    def do_POST(self):
        self.connection.settimeout(10)
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if (self.path != PROVIDER_PATH or not 0 < size <= 8192 or
                    self.headers.get('Transfer-Encoding') or
                    self.headers.get('Content-Type') != 'application/json'):
                self.send_error(400)
                return
            body = wire.decode(self.rfile.read(size), 8192)
            status, result = self.server.keys.resolve(self.headers.get('Authorization', ''), body)
            if status == 200 and not self.server.keys.wait_after_resolution(body['statement_sha256']):
                status, result = 504, b''
            self.send_response(status)
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(result)))
            self.end_headers()
            self.wfile.write(result)
            self.wfile.flush()
            if status == 200:
                self.server.keys.record_key_response(body['statement_sha256'])
        except (ValueError, wire.WireError, OSError):
            self.close_connection = True


class KeyListener(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, keys, tls, port=0):
        self.keys = keys
        super().__init__(('127.0.0.1', port), KeyHandler)
        self.socket = tls.wrap_socket(self.socket, server_side=True)
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    def handle_error(self, _request, _address):
        pass

    def stop(self):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=10)
        require(not self.thread.is_alive(), 'Publisher TLS listener did not stop')


LAUNCH_FAILURES = {
    'engine-init': (b'failed to initialize flutter engine', b'failed to load aot data from'),
    'engine-run': (b'failed to run an initialized engine', b'could not launch engine with configuration'),
    'interpreter-refusal': (b'could not begin bundled interpreter selection',
                            b'could not map bundled interpreter replacement base',
                            b'shorebird interpreter installation rejected', b'shorebird integrity check failed',
                            b'incomplete bundled replacement base configuration', b'bundled replacement base hash mismatch',
                            b'selected interpreter update does not match the bundled profile'),
    'isolate-startup': (b'could not create root isolate', b'could not prepare isolate',
                        b'could not run the run main dart entrypoint', b'could not invoke the main entrypoint'),
    'dart-exception': (b'unhandled exception:',),
    'flutter-channel': (b'failed to send message to flutter engine on channel',
                        b'no implementation found for method', b'unable to establish connection on channel'),
}


class DaliMaster:
    observation_tag = b'P4_DALIMASTER '
    observation_name = 'DaliMaster'
    stop_before_refusal_evidence = False

    def __init__(self, run):
        self.run = run
        self.keys = ArtifactKeys()
        self.artifact_key_ids = {variant: 'p4-' + uuid.uuid4().hex for variant in ('paid-first', 'paid-second')}
        self.listener = None
        self.process = None
        self.app = None
        self.container_inode = None
        self.run_id = uuid.uuid4().hex
        self.data_marker = None
        self.saw_installation_key = False

    def interpreter_policy(self):
        # Comparison builds retain the release's default key ID. V3 grants
        # select the actual key for each signed paid artifact.
        return {
            'aot_patch_runtime_mode': 'dart-bytecode-interpreter',
            'aot_patch_full_replacement': True,
            'aot_patch_base_flavor_id': 'free',
            'aot_patch_base_license_type': 'free',
            'aot_patch_key_id': self.artifact_key_ids['paid-first'],
        }

    def preflight_runtime(self):
        self.uid, self.home = require_isolation(self.run.args.apple_isolated_user)
        self.container = self.home / 'Library/Containers' / BUNDLE_ID
        return {'environment': 'dedicated foreground login', 'uid': self.uid,
                'macos_version': platform.mac_ver()[0]}

    def preflight(self):
        args = self.run.args
        need(platform.system() == 'Darwin' and platform.machine() == 'arm64',
             'The Apple P4 publisher requires ARM64 macOS')
        runtime = self.preflight_runtime()
        need(args.dalimaster_source is not None and args.apple_profile is not None and
             args.apple_identity is not None and args.local_scope is not None,
             'Provide the pinned DaliMaster checkout, installed Developer ID profile and identity, and Apple scope')
        self.signer_sha1 = args.apple_identity.upper()
        need(re.fullmatch(r'[0-9A-F]{40}', self.signer_sha1), 'Use the Developer ID identity certificate SHA-1')
        self.source = args.dalimaster_source
        self.gitlinks = clean_source(self.run, self.source)
        signing_session = getattr(args, 'apple_signing_session', None)
        if signing_session:
            from p4_apple_host_sign import GuestSigning, PROFILE_MAX, read_file, valid_digest
            need(80 not in os.getgroups() and os.getgid() != 80,
                 'External Apple signing requires a dedicated non-admin build account')
            need(valid_digest(args.apple_profile_sha256) and valid_digest(args.apple_leaf_sha256),
                 'Supply the independently pinned public provisioning profile and certificate')
            profile_bytes = read_file(args.apple_profile, PROFILE_MAX)
            self.profile_digest = wire.H(profile_bytes)
            need(self.profile_digest == args.apple_profile_sha256, 'The public profile differs from its pin')
            document = self.run.command('verify-pinned-public-developer-id-profile', [
                '/usr/bin/openssl', 'smime', '-verify', '-noverify', '-inform', 'DER',
            ], capture=True, input=profile_bytes)
        else:
            need(args.apple_profile.is_file() and args.apple_profile.stat().st_size <= 4 * 1024 * 1024,
                 'Supply the installed macOS Developer ID provisioning profile')
            identities = self.run.command('read-local-code-signing-identities',
                                          ['/usr/bin/security', 'find-identity', '-v', '-p', 'codesigning'],
                                          capture=True, check=False)
            identity = (rb'^\s*\d+\) ' + self.signer_sha1.encode() +
                        rb' "Developer ID Application: .+ \(' + TEAM.encode() + rb'\)"$')
            need(re.search(identity, identities, re.M) is not None,
                 'Selected Developer ID signing identity is unavailable in this login')
            document = self.run.command('decode-installed-developer-id-profile',
                                         ['/usr/bin/security', 'cms', '-D', '-i', args.apple_profile],
                                         capture=True, check=False)
            self.profile_digest = sha256(args.apple_profile)
        from datetime import datetime, timezone
        try:
            claims = plistlib.loads(document)
            require(type(claims) is dict, 'Expected a provisioning profile claim dictionary')
            require(not signing_session or claims.get('TeamIdentifier') == [TEAM],
                    'The public profile differs from the pinned signing team')
            self.group, self.profile_id, self.certificate = profile_claims(
                claims, self.signer_sha1, datetime.now(timezone.utc).replace(tzinfo=None),
            )
        except (AppleError, KeyError, TypeError, ValueError, plistlib.InvalidFileException) as exc:
            raise AppleInputError('A current macOS Developer ID profile must authorize this identity and concrete App ID') from exc
        self.external_signing = None
        if signing_session:
            need(self.certificate == args.apple_leaf_sha256, 'The public certificate differs from its pin')
            if not args.preflight_only:
                self.external_signing = GuestSigning(self.run, signing_session, self.profile_digest, self.certificate)
        self.run.receipt['host'] = {
            'platform': PLATFORM, 'abi': HOST, **runtime,
            'bundle_id': BUNDLE_ID, 'team': TEAM, 'app_group': self.group,
        }
        self.run.receipt['dalimaster'] = {
            'source_revision': SOURCE_REVISION,
            'gitlinks': {str(relative): sha for relative, sha in self.gitlinks},
            'distribution': 'Developer ID Application',
            'certificate_sha256': self.certificate,
            'provisioning_profile_sha256': self.profile_digest,
        }

    def start_key_service(self, tls):
        if self.listener is None:
            self.listener = KeyListener(self.keys, tls, getattr(self, 'key_port', 0))
            self.key_port = self.listener.server_port

    def stop_key_service(self):
        if self.listener is not None:
            self.listener.stop()
            self.listener = None

    def connect_runtime(self, _port):
        pass

    def disconnect_runtime(self):
        pass

    def validate_runtime(self):
        pass

    def go_provider_config(self, ca_der):
        return {
            'interpreter_provider_url': f'https://127.0.0.1:{self.key_port}' + PROVIDER_PATH,
            'interpreter_provider_token': self.keys.token,
            'interpreter_provider_ca_der': ca_der,
        }

    def _archive_source(self, directory, destination):
        archive = self.run.work / 'source-snapshot.tar'
        try:
            self.run.command('snapshot-tracked-dalimaster-source',
                             ['git', 'archive', '--format=tar', '-o', archive, 'HEAD'], cwd=directory)
            destination.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tarfile.open(archive, 'r:') as bundle:
                bundle.extractall(destination, filter='data')
        finally:
            archive.unlink(missing_ok=True)

    def prepare(self, version, account_file):
        project = self.run.project
        self._archive_source(self.source, project)
        for relative, _revision in self.gitlinks:
            self._archive_source(self.source / relative, project / relative)
        exclude_fixture_web_ble(project)
        # Preserve the app entry point and wrap the existing root after normal
        # startup. Both published variants use the exact same Dart source tree.
        app_main = project / 'lib/app_main.dart'
        source = app_main.read_text()
        source = "import 'p4_support/observation.dart';\n" + source
        source = replace_once(source, 'runApp(EasyLocalization(', 'runApp(P4Observation(app: EasyLocalization(')
        source = replace_once(source, 'child: MyApp(prefs: prefs),\n      )));',
                              'child: MyApp(prefs: prefs),\n      ))));')
        app_main.write_text(source)
        support = project / 'lib/p4_support'
        support.mkdir(mode=0o700)
        shutil.copyfile(TEMPLATE / 'lib/observation.dart', support / 'observation.dart')
        baseline = (ROOT / 'testapps/p4_live/lib/main.dart').read_text()
        abi = baseline.split('final class _UpdateResult', 1)[1].split('Future<void> main()', 1)[0]
        (support / 'p4_updater_abi.dart').write_text("part of 'observation.dart';\n\nfinal class _UpdateResult" + abi)
        shutil.move(account_file, support / 'account_config.dart')
        libusb_source = project / 'lib/manufacturing/swd/libusb_host_io.dart'
        with libusb_source.open('a') as output:
            output.write('\n' + (TEMPLATE / 'lib/libusb_probe.dart.inc').read_text())
        pubspec = project / 'pubspec.yaml'
        pubspec.write_text(replace_once(pubspec.read_text(), '\nversion: 1.0.0+3\n', f'\nversion: {version}\n'))
        self._configure_xcode(project)
        podfile = project / 'macos/Podfile'
        podfile_source = podfile.read_bytes().decode('utf-8')
        bound_podfile = bind_fixture_podhelper(podfile_source)
        if bound_podfile != podfile_source:
            podfile.write_bytes(bound_podfile.encode('utf-8'))
        self.lock_digest = sha256(project / 'pubspec.lock')
        self.run.apple_managed_command('resolve-pinned-dalimaster-pub-dependencies',
                                       [self.run.flutter, 'pub', 'get', '--enforce-lockfile'], cwd=project)
        require(sha256(project / 'pubspec.lock') == self.lock_digest,
                'DaliMaster package lock changed while resolving the fixture')
        self.source_snapshot = self.native_source_snapshot()
        self.run.receipt['dalimaster']['native_inputs_sha256'] = self.source_snapshot
        self.run.receipt['dalimaster']['pubspec_lock_sha256'] = self.lock_digest

    def _configure_xcode(self, project):
        runner = project / 'macos/Runner'
        entitlements = runner / 'Release.entitlements'
        document = plistlib.loads(entitlements.read_bytes())
        for prohibited in FORBIDDEN_ENTITLEMENTS:
            document.pop(prohibited, None)
        document['com.apple.application-identifier'] = self.group
        document['com.apple.developer.team-identifier'] = TEAM
        entitlements.write_bytes(plistlib.dumps(document))
        project_file = project / 'macos/Runner.xcodeproj/project.pbxproj'
        source = remove_fixture_crashlytics_upload(project_file.read_text())
        anchor = 'CODE_SIGN_ENTITLEMENTS = Runner/Release.entitlements;\n\t\t\t\tCODE_SIGN_STYLE = Automatic;'
        sign = '\n\t\t\t\t'.join((
            'CODE_SIGN_ENTITLEMENTS = Runner/Release.entitlements;',
            'CODE_SIGN_STYLE = Manual;',
            f'CODE_SIGN_IDENTITY = "{self.signer_sha1}";',
            f'DEVELOPMENT_TEAM = {TEAM};',
            'ENABLE_HARDENED_RUNTIME = YES;',
        ))
        source = replace_once(source, anchor, sign)
        start = source.index(sign)
        end = source.index('name = Release;', start)
        block = replace_once(source[start:end], 'PROVISIONING_PROFILE_SPECIFIER = "";',
                             f'PROVISIONING_PROFILE_SPECIFIER = "{self.profile_id}";')
        project_file.write_text(source[:start] + block + source[end:])
        window = runner / 'MainFlutterWindow.swift'
        source = replace_once(window.read_text(), '    super.awakeFromNib()',
                              '    P4Observation()?.attach(to: flutterViewController)\n\n    super.awakeFromNib()')
        window.write_text(source + '\n' + (TEMPLATE / 'macos/P4Observation.swift').read_text())

    def native_source_snapshot(self):
        project = self.run.project
        paths = (
            'macos/Runner', 'macos/Runner.xcodeproj/project.pbxproj', 'macos/ThirdParty',
            'macos/Podfile', 'pubspec.lock', 'packages', 'dali_cpp',
        )
        completed = []
        # Includes path dependency sources. Ignore only generated state external
        # to the tracked inputs used to create the original snapshot.
        excluded = {'.dart_tool', 'build', '.DS_Store', '.git', '.flutter-plugins-dependencies'}
        for relative in paths:
            path = project / relative
            members = [path] if path.is_file() else sorted(path.rglob('*'))
            for member in members:
                suffix = member.relative_to(project)
                if any(component in excluded for component in suffix.parts):
                    continue
                if member.is_symlink():
                    completed.append([str(suffix), 'link', os.readlink(member)])
                elif member.is_file():
                    completed.append([str(suffix), 'file', sha256(member)])
        return wire.H(wire.canonical_json(completed))

    def verify_signed_app(self, app):
        require(app.is_dir() and not app.is_symlink() and app.name == APP_NAME,
                'Expected the signed DaliMaster .app bundle')
        info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
        require(info.get('CFBundleIdentifier') == BUNDLE_ID and info.get('CFBundleExecutable') == 'dalimaster',
                'Finished host is not the expected DaliMaster app')
        self.run.command('verify-final-developer-id-host', [
            '/usr/bin/codesign', '--verify', '--deep', '--strict', '--test-requirement', DEVELOPER_ID, app,
        ])
        entitlements = self.run.command('inspect-signed-dalimaster-entitlements',
                                        ['/usr/bin/codesign', '-d', '--xml', '--entitlements', '-', app],
                                        capture=True)
        claims = plistlib.loads(entitlements)
        require(claims.get('com.apple.application-identifier') == self.group and
                claims.get('com.apple.developer.team-identifier') == TEAM and
                claims.get('com.apple.security.app-sandbox') is True and
                claims.get('com.apple.security.network.client') is True and
                claims.get('com.apple.security.device.usb') is True and
                not any(claims.get(name) for name in FORBIDDEN_ENTITLEMENTS),
                'Signed DaliMaster app does not enforce fixture group isolation and hardened execution')
        executable = app / 'Contents/MacOS/dalimaster'
        library = app / LIBUSB
        cached = self.run.command('confirm-arm64-only-final-host', ['/usr/bin/lipo', '-archs', executable], capture=True)
        require(cached.strip() == b'arm64', 'Final DaliMaster executable must be thin ARM64')
        require(sha256(app / PROFILE) == self.profile_digest, 'Final bundle used a different provisioning profile')
        # codesign reports the runtime flag via stderr. Read the bounded display
        # directly and emit only the derived verdict. Extract the public leaf
        # separately because the profile can authorize multiple certificates.
        signer = self.run.command('check-dalimaster-signature-flags', [
            '/bin/sh', '-c', 'exec /usr/bin/codesign -d --verbose=4 "$1" 2>&1', 'codesign-display', app,
        ], capture=True)
        require(b'TeamIdentifier=' + TEAM.encode() + b'\n' in signer and
                re.search(rb'^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*\bruntime\b[^)]*\)', signer, re.M),
                'Final DaliMaster executable lacks authenticated Hardened Runtime')
        self.run.command('verify-same-team-bundled-libusb', [
            '/usr/bin/codesign', '--verify', '--strict', '--test-requirement', DEVELOPER_ID, library,
        ])
        usb_signer = self.run.command('inspect-bundled-arm64-libusb-code-directory', [
            '/bin/sh', '-c', 'exec /usr/bin/codesign -d --architecture arm64 --verbose=4 "$1" 2>&1',
            'codesign-display', library,
        ], capture=True)
        usb_code = re.search(rb'^CDHash=([0-9a-f]{40})$', usb_signer, re.M)
        require(usb_code is not None, 'Bundled libusb has no signed ARM64 code directory')
        with tempfile.TemporaryDirectory(prefix='p4-apple-cert-', dir=self.run.work) as directory:
            prefix = Path(directory) / 'leaf-'
            self.run.command('extract-verified-dalimaster-certificate', [
                '/usr/bin/codesign', '-d', f'--extract-certificates={prefix}', app,
            ])
            cert = Path(str(prefix) + '0')
            require(sha256(cert) == self.certificate, 'Finished host did not use the selected profile certificate')
        return {'hardened_runtime': True, 'executable_sha256': sha256(executable),
                'libusb_sha256': sha256(library), 'libusb_arm64_cdhash': usb_code[1].decode(),
                'packaged_yaml_sha256': sha256(app / PACKAGED_YAML)}

    def verify_comparison(self, built, installed, target, release, pin, floor):
        compiled = (built / PACKAGED_YAML).read_bytes()
        marker = b'\nshorebird_build_manifest: '
        current = wire._compiled_yaml(compiled.split(marker, 1)[0])
        base = wire._compiled_yaml(installed.split(marker, 1)[0])
        hash_field = 'aot_patch_base_snapshot_hash'
        current_hash = current.pop(hash_field)
        base.pop(hash_field)
        require(current == base, 'Interpreter comparison build changed the installed updater policy')
        baseline = current['aot_patch_replacement_base']
        require(Path(baseline).name == baseline and
                sha256((built / PACKAGED_YAML).with_name(baseline)) == current_hash,
                'Comparison base was not measured from the stock app assets')
        match = re.search(br'(?m)^shorebird_build_manifest: v2\.([A-Za-z0-9_-]+)\.', compiled)
        require(match is not None, 'Interpreter comparison build did not emit a hardened manifest')
        manifest_digest = wire.H(wire.unb64(match[1].decode(), 16 * 1024, url=True))
        record = wire.verify_package_yaml(
            compiled, pin, release,
            {**target, 'base_artifact_hash': current_hash, 'manifest_sha256': manifest_digest},
            int(time.time()), minimum=floor, production=True,
        )
        return {'comparison_base_sha256': current_hash, 'manifest_sha256': manifest_digest,
                'signer_key_id': record.manifest['signer_key_id']}

    def tampered(self, original):
        parent = self.run.work / 'tampered'
        parent.mkdir(mode=0o700)
        app = parent / APP_NAME
        if getattr(self, 'external_signing', None):
            self.external_signing.exchange('tampered', original, app, self.verify_signed_app)
            return app
        self.run.command('copy-isolated-dalimaster-for-admission-control', ['/usr/bin/ditto', original, app])
        yaml = app / PACKAGED_YAML
        content = yaml.read_bytes()
        require(content.count(b'\nauto_update: false\n') == 1,
                'Expected one update policy line in the signed DaliMaster app')
        yaml.write_bytes(content.replace(b'\nauto_update: false\n', b'\nauto_update: true\n', 1))
        self.run.command('sign-macos-admission-control', [
            '/usr/bin/codesign', '--force', '--sign', self.signer_sha1, '--options', 'runtime', '--timestamp',
            '--preserve-metadata=identifier,entitlements', app,
        ])
        self.verify_signed_app(app)
        return app

    def install(self, app, initial=False):
        self.verify_signed_app(app)
        self.app = app
        if initial:
            require(self.container_inode is None and not os.path.lexists(self.container),
                    'App container appeared before the first authorized launch')
            self.original = app

    def stop_app(self):
        if self.process:
            self.run.stop(self.process)
        self.process = None
        if getattr(self, 'launch_log', None):
            self.launch_log.unlink(missing_ok=True)
            self.launch_log = None

    def owner(self):
        marker = self.container / 'Data/Library/Application Support/open-shorebird-p4-dalimaster-owner'
        expected = f'{self.run_id}\n{self.uid}\n{self.group}\n{self.run.app_id}\n'.encode()
        try:
            stats = self.container.lstat()
            if self.container.is_symlink() or stats.st_uid != self.uid or not self.container.is_dir():
                return None
            if (marker.resolve() != marker or marker.stat().st_uid != self.uid or
                    marker.stat().st_size != len(expected) or marker.read_bytes() != expected):
                return None
            return stats.st_dev, stats.st_ino
        except OSError:
            return None

    def start(self, action):
        self.stop_app()
        require(os.geteuid() == self.uid and os.stat('/dev/console').st_uid == self.uid,
                'Fixture launch must use the same interactive isolated OS account')
        if self.container_inode is None:
            require(not os.path.lexists(self.container) or self.owner() is not None,
                    'Cannot launch into an unowned DaliMaster container')
        else:
            require(self.owner() == self.container_inode, 'Fixture container identity changed')
        require(self.app is not None, 'Install a verified distribution app before launch')
        env = {name: self.run.env[name] for name in ('PATH', 'LANG', 'LC_ALL') if name in self.run.env}
        nonce = uuid.uuid4().hex
        self.launch_log = self.run.work / ('launch-' + nonce + '.log')
        executable = self.app / 'Contents/MacOS/dalimaster'
        with self.launch_log.open('xb') as output:
            self.process = subprocess.Popen(
                [executable, '--p4-dalimaster', self.run_id, nonce, action, self.run.app_id],
                cwd=self.run.work, env=env, stdin=subprocess.DEVNULL, stdout=output,
                stderr=subprocess.STDOUT, start_new_session=True,
            )
        self.run.processes.append(self.process)
        return nonce, self.process.pid

    def read_observation(self, started, wait):
        nonce, pid = started
        last_log = b''
        empty_nonce_failure = False
        timeout = f'{self.observation_name} observation timed out'

        def diagnose(reason):
            if not getattr(self.run.args, 'build_diagnostics', False):
                return
            # Reuse the bounded observation sample. A guest read would issue another remote command.
            text = last_log.lower()
            categories = [label for label, markers in LAUNCH_FAILURES.items()
                          if any(marker in text for marker in markers)]
            if empty_nonce_failure:
                categories.append('p4-empty-nonce')
            try:
                self.run.event('macos-launch-failure', categories=[reason, *categories])
            except OSError:
                pass  # Preserve the launch failure if the event log cannot be written.

        def observed():
            nonlocal last_log, empty_nonce_failure
            raw = self.read_launch_log()
            require(len(raw) <= 4 * 1024 * 1024, 'App observation log exceeds its capture limit')
            last_log = raw
            for row in reversed(raw.splitlines()):
                if self.observation_tag + b'{' not in row:
                    continue
                event = json.loads(row.split(self.observation_tag, 1)[1])
                if event.get('nonce') == '' and event.get('failed') is True:
                    empty_nonce_failure = True
                if event.get('nonce') == nonce:
                    require('failed' not in event, f'{self.observation_name} observation or native FFI probe failed')
                    return event, raw.decode('utf-8', 'replace')
            if not self.owns_process(pid):
                diagnose('early-exit')
                raise AppleError(f'Signed {self.observation_name} process exited before its observation')
            return None

        try:
            result = wait(observed, self.run.args.observation_timeout, timeout)
        except Exception as error:
            if error.args == (timeout,):
                diagnose('timeout')
            raise
        if not self.owns_process(pid):
            diagnose('early-exit')
            raise AppleError(f'Signed {self.observation_name} exited after emitting its observation')
        inode = self.owner()
        require(inode is not None and self.container_inode in (None, inode),
                'Signed fixture did not establish ownership of its isolated container')
        self.container_inode = inode
        return result

    def owns_process(self, pid):
        return self.process is not None and self.process.poll() is None and self.process.pid == pid

    def read_launch_log(self):
        with self.launch_log.open('rb') as stream:
            return stream.read(4 * 1024 * 1024 + 1)

    def refused_start(self, started):
        from hardened_lifecycle import parse_integrity
        nonce, pid = started
        child = self.process if self.stop_before_refusal_evidence else None

        def refused():
            raw = self.read_launch_log()
            require(len(raw) <= 4 * 1024 * 1024 and self.observation_tag + b'{' not in raw,
                    'Refused full interpreter unexpectedly reached the app entry point')
            outcome = parse_integrity(raw.decode('utf-8', 'replace'))
            return outcome if outcome['outcome'] != 'unknown' else None

        result = self.run.wait_for(refused, self.run.args.observation_timeout,
                                   'Tampered final host did not report admission refusal')
        if self.stop_before_refusal_evidence:
            require(child is not None and child is self.process and child.pid == pid,
                    'Refused launch no longer matches the tracked process')
            # Keep the log until shutdown output has been checked. stop_app unlinks it.
            self.run.stop(child)
            require(child.poll() is not None, 'Refused process did not exit')
            self.process = None
            final = refused()
            require(result['outcome'] == 'refused' and final == result,
                    'Admission refusal was missing or changed during shutdown')
        self.run.event('macos-interpreter-startup-refusal', nonce=nonce, process_id=pid,
                       integrity=result, dart_observation=False)
        return result

    def report(self, started, phase, *, ui=False):
        from hardened_lifecycle import parse_integrity
        run = self.run
        raw, log = self.read_observation(started, run.wait_for)
        provider = raw['provider']
        require(raw['content'] in {'base', 'paid-first', 'paid-second'} and
                type(raw['running']) is int and raw['running'] >= 0 and
                type(raw['next']) is int and raw['next'] >= 0 and
                raw['result'] in (None, True, False, -1, 0, 1, 2, 3, 4),
                'Unexpected signed DaliMaster app observation')
        ffi = raw['ffi']
        require(set(ffi) == {'regex_positive', 'regex_negative', 'libusb_loaded', 'libusb_enumerated',
                            'libusb_device_count'} and
                all(ffi[field] is True for field in ffi if field != 'libusb_device_count') and
                type(ffi['libusb_device_count']) is int and ffi['libusb_device_count'] >= 0,
                'DaliMaster did not exercise SQLite callbacks and the actual bundled libusb scanner')
        require(not ui or raw['rendered'] is True, 'DaliMaster did not paint its expected content marker')
        data = raw['data_marker']
        require(isinstance(data, str) and re.fullmatch(r'[0-9a-f]{32}', data),
                'DaliMaster persisted-data marker is missing')
        if self.data_marker is None:
            self.data_marker = data
        require(self.data_marker == data, 'DaliMaster persisted data changed between launches')
        details = {name: raw[name] for name in ('nonce', 'content', 'running', 'next', 'result')}
        details.update(integrity=parse_integrity(log), provider=validate_provider(provider, self.group),
                       ffi=ffi, selection=run.validate_status(raw['selection']), process_id=started[1],
                       app_data_sha256=wire.H(data.encode()))
        self.saw_installation_key |= bool(provider and provider['signing'])
        if raw['rendered'] is True:
            details['rendered_content'] = raw['content']
        run.event('app-observation', phase=phase, **details)
        return details

    def cleanup(self):
        self.stop_app()
        if not os.path.lexists(getattr(self, 'container', '/p4-no-container')):
            return
        # If any piece of ownership cannot be confirmed, preserve the container.
        require(self.app is not None and self.owner() is not None and
                self.container_inode in (None, self.owner()),
                'DaliMaster app container ownership was not established')
        self.app = self.original
        try:
            raw, _ = self.read_observation(self.start('cleanup'), self.run.wait_for)
            require(self.confirm_cleanup(raw) and self.owner() == self.container_inode,
                    'Exact fixture Keychain cleanup did not complete')
        finally:
            self.stop_app()
        require(shutil.rmtree.avoids_symlink_attacks, 'Container removal requires fd-based traversal')
        shutil.rmtree(self.container)
        require(not os.path.lexists(self.container), 'The isolated fixture app container could not be removed')
        self.run.event('owned-dalimaster-state-removed', uid=self.uid, bundle_id=BUNDLE_ID,
                       app_group=self.group, run_id_sha256=wire.H(self.run_id.encode()))

    def confirm_cleanup(self, raw):
        return raw.get('cleanup') is True and (
            not self.saw_installation_key or raw.get('marker_present') is True
        )

    def cleanup_files(self):
        # Account sessions are compiled into the executable. Remove app
        # archives, staged storage and build scratch even after a failed run.
        candidates = (
            self.run.project, self.run.work / APP_NAME, self.run.work / 'tampered',
            self.run.work / 'blob-store', self.run.work / 'release-approval',
            self.run.work / 'tmp', self.run.work / 'config', self.run.work / 'cache',
            self.run.work / 'data',
        )
        actions = [('remove-private-dalimaster-artifacts', lambda path=path: shutil.rmtree(path))
                   for path in candidates if path.is_dir()]
        if getattr(self, 'external_signing', None):
            actions.append(('remove-private-apple-signing-spool', self.external_signing.cleanup))
        return actions


def validate_provider(provider, expected_group):
    if provider is None:
        return None
    require(set(provider) == {'store', 'group', 'signing', 'wrapping', 'wrapped_entries'} and
            provider['store'] == 'AppleDataProtectionKeychain' and provider['group'] == expected_group and
            provider['signing'] in ([], ['secure_enclave_reported'], ['device_local_keychain']) and
            provider['wrapping'] in ([], ['device_local_keychain']) and
            type(provider['wrapped_entries']) is int and provider['wrapped_entries'] >= 0 and
            bool(provider['wrapped_entries']) == bool(provider['wrapping']),
            'Unexpected macOS installation-provider observation')
    return provider
