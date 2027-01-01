#!/usr/bin/env python3
"""Run a disposable P4 stock publisher, Go service and installed host lifecycle."""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import zipfile

from apple_boot_data import AppleVolumeError, BootVolumes
import artifact_catalog as catalog
import artifact_routes
import install_toolchain
import p4_apple_lifecycle as apple
from p4_dalimaster_guest import ParallelsDaliMaster
import p4_local_scope
from p4_publisher_home import PublisherHome
import p4_signed_macos as signed_macos
import provision_release_keys as provision
import release_trust
import selection_v3 as wire
from hardened_lifecycle import parse_integrity

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'testapps/p4_live'
TLS = ROOT / 'testdata/first-party-tls'
TLS_MANIFEST = '2ba26538b3675cca7fa83b71b8cd0b482e96732b94b3865119f894d5648c89d0'
PACKAGE = 'dev.open_shorebird.p4_live'
ARCH = 'aarch64'
VERSION = '1.0.0+1'
ANDROID_PUBSPEC = f'''name: p4_live
publish_to: none
version: {VERSION}
environment:
  sdk: '>=3.6.0 <4.0.0'
dependencies:
  flutter:
    sdk: flutter
flutter:
  assets:
    - shorebird.yaml
'''
CONTROL_MAX = 4 * 1024 * 1024
TRANSFER_MAX = 2 * 1024 * 1024 * 1024
CA_YAML = 'update_service_ca_der'
WARMED_ARTIFACT_ORIGIN = 'https://p4-build-artifacts.invalid'
# Python locates pyvenv.cfg relative to the invoked executable, including symlinks.
PYTHON = Path(sys.executable).absolute()


class LifecycleError(Exception):
    pass


class InputRequired(LifecycleError):
    pass


def require(condition, reason):
    if not condition:
        raise LifecycleError(reason)


def b64(data):
    return base64.b64encode(data).decode('ascii')


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


def write_json(path, doc):
    write_private(path, wire.canonical_json(doc) + b'\n')


def json_file(path, limit=CONTROL_MAX, *, volumes=None):
    if volumes is not None:
        data = volumes.read_file(path, limit + 1)
        require(len(data) <= limit, 'Expected bounded JSON input')
        return json.loads(data)
    require(path.is_file() and path.stat().st_size <= limit, 'Expected bounded JSON input')
    return json.loads(path.read_bytes())


def fresh_dir(path):
    # Permit a caller's empty mktemp directory. Reject symlinks and retained runs.
    if not path.exists():
        path.mkdir(mode=0o700)
    require(path.is_dir() and not path.is_symlink() and path.stat().st_uid == os.geteuid()
            and path.stat().st_mode & 0o077 == 0 and not any(path.iterdir()),
            'Work directory must be empty, private and owned by the caller')
    return path.resolve()


def tcp_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def emulator_port():
    for _ in range(50):
        port = 5554 + 2 * secrets.randbelow(16)
        try:
            with socket.socket() as first, socket.socket() as second:
                first.bind(('127.0.0.1', port))
                second.bind(('127.0.0.1', port + 1))
            return port
        except OSError:
            continue
    raise LifecycleError('No free Android emulator console and ADB port pair')


def wait_for(check, seconds, reason):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.4)
    raise LifecycleError(reason)


def signer(role, path):
    provision.check_key_file(path)
    return [str(PYTHON), str(ROOT / 'scripts/release_trust.py'), 'sign',
            '--key', str(path), '--signer-role', role]


def prepare_trust(path):
    path = fresh_dir(path)
    if provision.git_work_tree_containing(path):
        raise LifecycleError('Use a private trust directory outside Git checkouts')
    command = [str(PYTHON), str(ROOT / 'scripts/provision_release_keys.py'),
               'init', '--private-dir', str(path), '--production', '--root-keys',
               '2', '--threshold', '2', '--skip-github']
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=90, check=False)
    require(result.returncode == 0, 'Disposable production-shaped trust setup failed')
    store = provision.Store.open(path, create=False, mode='production')
    write_private(path / 'p4-root.json', store.pin_bytes())
    write_json(path / 'p4-release-trust.json', store.bundle())
    write_json(path / 'p4-producer-pins.json', provision.compute_pins(store))
    print(path / 'p4-producer-pins.json')


def fixture_tls(work):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    manifest = (TLS / 'manifest.json').read_bytes()
    require(hashlib.sha256(manifest).hexdigest() == TLS_MANIFEST, 'P4 TLS corpus manifest digest differs')
    pins = json.loads(manifest)['files_sha256']

    def verified(name):
        relative = f'certificates/{name}'
        data = (TLS / relative).read_bytes()
        require(hashlib.sha256(data).hexdigest() == pins[relative], 'P4 TLS corpus bytes differ')
        return data

    # Darwin rejects the long-lived corpus leaves. Keep the pinned roots and
    # issue a fresh server identity for each loopback listener role.
    now = datetime.now(timezone.utc)
    files = {}
    for root, leaf in (('update-ca', 'ip-leaf'), ('provider-ca', 'provider-ip-leaf')):
        files[root + '.pem'] = verified(root + '.pem')
        files[root + '.der'] = verified(root + '.der')
        issuer = x509.load_pem_x509_certificate(files[root + '.pem'])
        signer = serialization.load_pem_private_key(verified(root + '-key.pem'), password=None)
        require(issuer.public_bytes(serialization.Encoding.DER) == files[root + '.der']
                and issuer.public_key().public_numbers() == signer.public_key().public_numbers(),
                'P4 TLS issuer certificate and key differ')
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, '127.0.0.1')]))
                .issuer_name(issuer.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(hours=23, minutes=55))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None),
                               critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address('127.0.0.1'))]),
                               critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()),
                               critical=False)
                .sign(signer, hashes.SHA256()))
        files[leaf + '.pem'] = cert.public_bytes(serialization.Encoding.PEM)
        files[leaf + '-key.pem'] = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    require(files['update-ca.der'] != files['provider-ca.der'], 'TLS roots must differ')
    paths = {name: work / name for name in files}
    for name, data in files.items():
        write_private(paths[name], data)
    return paths


@dataclass(frozen=True)
class AppleOperatorAuthority:
    cache: apple.ManagedAppleCache | signed_macos.SignedMacOSCache
    selection_sha256: str
    root_pin: bytes
    release_bundle: bytes


def installed_producer(args, store):
    for name in ('managed_install', 'selection', 'transfer_store', 'signer_trust'):
        if getattr(args, name) is None:
            raise InputRequired('Managed install, independent selection, signer trust and offline transfer store are required')
    apple_authority = None
    disposable = getattr(args, 'apple_disposable', False)
    volumes = None
    if args.runtime == 'interpreter':
        if args.local_scope is None:
            raise InputRequired('Supply the independently provisioned --local-scope for the Apple producer')
        p4_local_scope.require_host(apple.HOST)
        root = args.managed_install.absolute()
        if disposable:
            signed_macos.check_independent_inputs(args)
        else:
            volumes = BootVolumes.live()
            apple.ManagedAppleCache.verify_ancestors(root, volumes)
        inputs = {'volumes': volumes, 'transfer': args.transfer_store, 'managed_root': root.parent.parent}

        def read_authority(path):
            if disposable:
                return install_toolchain._read(path, 64 * 1024)
            return p4_local_scope.read_apple_authority(path, 64 * 1024, **inputs)

        selection_bytes = read_authority(args.selection)
        selected = install_toolchain.parse_selection(selection_bytes)
        scope_bytes = p4_local_scope.read_independent_scope(
            args.local_scope, installer_uid=os.geteuid() if disposable else 0, **inputs)
        scope = p4_local_scope.parse_scope(scope_bytes)
        require(scope['scope'] == p4_local_scope.APPLE_SCOPE,
                'Managed Apple interpreter closure requires its independently supplied protected scope')
        signer_policy = read_authority(args.signer_trust)
        bundle = install_toolchain._read(args.trust_dir / 'p4-release-trust.json', 32 * 1024)
        p4_local_scope.validate_scope_binding(scope, selected, signer_policy, bundle)
        root_pin = base64.b64decode(selected['release_root'], validate=True)
        require(root_pin == store.pin_bytes() == install_toolchain._read(args.trust_dir / 'p4-root.json', 64 * 1024),
                'Producer and disposable release root differ')
        if disposable:
            managed_cache = signed_macos.SignedMacOSCache.open(args, selected, scope_bytes)
        else:
            managed_cache = apple.ManagedAppleCache.open(root, selected['toolchain_id'], volumes=volumes)
        require_installed_scope(root, scope_bytes, volumes=volumes, inventory=managed_cache.inventory)
        apple_authority = AppleOperatorAuthority(managed_cache, wire.H(selection_bytes), root_pin, bundle)
    else:
        selected = install_toolchain._selection(args.selection)
        root = args.managed_install.resolve()
        root_pin = store.pin_bytes()
    local = json_file(root / '.shorebird-install/selection.json', volumes=volumes)
    require(local == selected, 'Installed closure differs from independent selection')
    floor = selected['min_delegations_version']
    profile = selected['security_profile']
    require(profile == 'hardened' and selected['diversification_profile_id'] is None,
            'This host requires the selected hardened production profile')
    require(selected['release_root'] == b64(root_pin), 'Producer and disposable release root differ')
    internal = root / 'bin/internal'
    desc = json_file(internal / 'toolchain_security.json', volumes=volumes)
    require(desc['development_exceptions'] is False and all(
        desc.get(key) == selected[key] for key in ('security_profile', 'toolchain_id', 'release_root',
                                                 'min_delegations_version', 'diversification_profile_id')),
        'Managed producer security descriptor differs')
    require((root / install_toolchain.MANIFEST).is_file() and
            (root / 'bin/shorebird').is_file() and (root / 'flutter/bin/flutter').is_file(),
            'Managed producer closure is incomplete')
    if args.runtime == 'native-aot':
        require((root / install_toolchain.GRADLE_STATE).exists(), 'Managed Android Gradle state enrollment required')
        bundle = install_toolchain._read(args.trust_dir / 'p4-release-trust.json', 32 * 1024)
        signer_policy = install_toolchain._read(args.signer_trust, 64 * 1024)
    trust = release_trust.verify_bundle(bundle, root_pin, floor,
                                         production=True, strict_history=True,
                                         at=release_trust.now_text())
    relative = Path('shorebird/toolchains') / selected['toolchain_id'].split(':')[1]
    transfer = args.transfer_store / relative
    picked = transfer / install_toolchain.CATALOG
    sig = transfer / (install_toolchain.CATALOG + '.sig')
    if apple_authority is None:
        require(digest(picked) == selected['catalog_sha256'] and
                digest(internal / install_toolchain.CATALOG) == digest(picked) and
                digest(internal / sig.name) == digest(sig),
                'Verified store and installed catalog bytes differ')
        catalog_bytes, signature = picked.read_bytes(), sig.read_bytes()
    else:
        catalog_bytes = install_toolchain._read(picked, 8 * 1024 * 1024)
        signature = install_toolchain._read(sig, 16 * 1024)
        read_installed = volumes.read_file if volumes else install_toolchain._read
        require(wire.H(catalog_bytes) == selected['catalog_sha256'] and
                read_installed(internal / picked.name, len(catalog_bytes) + 1) == catalog_bytes and
                read_installed(internal / sig.name, len(signature) + 1) == signature,
                'Verified store and installed catalog bytes differ')
    signed_catalog, _ = catalog.verify_catalog(
        catalog_bytes, signature, catalog.strict_loads(signer_policy),
        release_trust=trust, profile=profile, engine_revision=selected['engine_revision'],
        upstream_engine_revision=selected['upstream_engine_revision'],
        toolchain_id=selected['toolchain_id'], catalog_sha256=selected['catalog_sha256'],
        diversification_profile_id=selected['diversification_profile_id'],
    )
    if apple_authority is None:
        scope = installed_local_scope(root, args.local_scope, args.transfer_store, selected, signer_policy, bundle)
    if scope is not None:
        p4_local_scope.require_host(scope['host'])
        p4_local_scope.validate_catalog(signed_catalog, scope)
        inventory = apple_authority.cache.inventory if apple_authority else None
        installed_local_record(root, transfer, selected, signed_catalog, scope, volumes=volumes, inventory=inventory)
    if apple_authority is not None:
        if disposable:
            managed_cache.check_producer(transfer, selected, scope_bytes, signed_catalog, signer_policy, bundle)
        require(not os.path.lexists(root / install_toolchain.GRADLE_STATE),
                'Apple interpreter closure must not carry Android Gradle enrollment')
    elif scope is not None:
        require(scope['scope'] == p4_local_scope.SCOPE, 'Android fixture requires its native managed scope')
    return root, selected, signed_catalog, scope, apple_authority


def installed_local_scope(root, independent_scope, transfer, selected, signer_policy, bundle):
    scope_path = root / p4_local_scope.SCOPE_PATH
    if independent_scope is None:
        if os.path.lexists(scope_path):
            raise InputRequired('Supply the independently provisioned --local-scope for this managed producer')
        return None
    managed_root = root.parent.parent if root.parent.name == selected['toolchain_id'][7:] else root
    scope_bytes = p4_local_scope.read_independent_scope(independent_scope, transfer=transfer,
                                                       managed_root=managed_root, installer_uid=root.lstat().st_uid)
    scope = p4_local_scope.parse_scope(scope_bytes)
    require_installed_scope(root, scope_bytes)
    p4_local_scope.validate_scope_binding(scope, selected, signer_policy, bundle)
    return scope


def require_installed_scope(root, scope_bytes, *, volumes=None, inventory=None):
    scope_path = root / p4_local_scope.SCOPE_PATH
    if volumes is None:
        require(scope_path.is_file() and not scope_path.is_symlink() and
                install_toolchain._read(scope_path, p4_local_scope.MAX_SCOPE) == scope_bytes,
                'Installed local producer scope differs from the independent scope')
        require_installed_member(root, p4_local_scope.SCOPE_PATH)
    else:
        require(volumes.read_file(scope_path, p4_local_scope.MAX_SCOPE + 1) == scope_bytes,
                'Installed local producer scope differs from the independent scope')
        require_inventory_snapshot_member(inventory, p4_local_scope.SCOPE_PATH, scope_bytes)


def require_installed_member(root, member):
    row = install_toolchain._member_row(root, member).encode()
    with (root / install_toolchain.MANIFEST).open('rb') as manifest:
        require(sum(line == row for line in manifest) == 1,
                f'{member} is missing from the managed installation inventory')


def require_inventory_snapshot_member(inventory, member, data):
    row = f'F\t{len(data)}\t{wire.H(data)}\t{member}'.encode()
    require(inventory.splitlines().count(row) == 1, f'{member} is missing from the managed installation inventory')


def installed_local_record(root, transfer, selected, signed_catalog, scope, *, volumes=None, inventory=None):
    installed = root / p4_local_scope.RECORD_PATH
    supplied = transfer / p4_local_scope.RECORD_FILE
    require(staged_artifact_file(supplied),
            'Local producer record is missing from the managed install or transfer store')
    if volumes is None:
        require(staged_artifact_file(installed), 'Local producer record is missing from the managed install or transfer store')
        record = install_toolchain._read(installed, p4_local_scope.MAX_RECORD)
    else:
        record = volumes.read_file(installed, p4_local_scope.MAX_RECORD + 1)
    require(install_toolchain._read(supplied, p4_local_scope.MAX_RECORD) == record,
            'Local producer record differs between the managed install and transfer store')
    if volumes is None:
        require_installed_member(root, p4_local_scope.RECORD_PATH)
    else:
        require_inventory_snapshot_member(inventory, p4_local_scope.RECORD_PATH, record)
    p4_local_scope.validate_record(record, selected, signed_catalog, scope)


def artifact_origin(value):
    parsed = urllib.parse.urlsplit(value)
    require(parsed.scheme == 'https' and parsed.hostname and parsed.username is None and parsed.password is None
            and not parsed.query and not parsed.fragment and not any(ch.isspace() for ch in value)
            and parsed.hostname not in ('localhost', '127.0.0.1', '::1'),
            'Build artifact dependencies need an independent HTTPS origin without credentials')
    return value.rstrip('/')


def staged_artifact_routes(root, signed_catalog):
    toolchain_id = signed_catalog['toolchain_id']
    prefix = artifact_routes.toolchain_base(toolchain_id)
    catalog_name = install_toolchain.CATALOG
    allowed = {catalog_name, catalog_name + '.sig'}
    for item in signed_catalog['artifacts']:
        if item['class'] == 'custom-toolchain':
            allowed.add(artifact_routes.materialize_route(item['path'], item['revision'], toolchain_id))
            if item['members'] is not None:
                allowed.add(f'members/{item["members"]["sha256"]}.tsv')
    return {f'/{prefix}/{name}': root / prefix / name for name in allowed}


def staged_artifact_file(path):
    return path.is_file() and path.resolve() == path


class StagedArtifactHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def serve_archive(self):
        path = self.server.artifacts.get(self.path)
        if 'Authorization' in self.headers:
            self.server.authorization_seen = True
            self.send_error(403)
            return
        if path is None or not staged_artifact_file(path):
            self.send_error(404)
            return
        try:
            with path.open('rb') as source:
                self.server.downloads += int(self.command == 'GET')
                self.send_response(200)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Length', str(os.fstat(source.fileno()).st_size))
                self.end_headers()
                if self.command == 'GET':
                    shutil.copyfileobj(source, self.wfile, 128 * 1024)
        except OSError:
            self.close_connection = True

    do_GET = do_HEAD = serve_archive


@contextmanager
def staged_artifact_origin(root, signed_catalog):
    # The production resolver still verifies the catalog, every fetched
    # archive and member index. This listener serves their bytes only.
    with ThreadingHTTPServer(('127.0.0.1', 0), StagedArtifactHandler) as server:
        server.artifacts = staged_artifact_routes(root, signed_catalog)
        server.downloads = 0
        server.authorization_seen = False
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}', server
        finally:
            server.shutdown()
            thread.join()


def tls_client(pem):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(pem))
    return context


def tls_server(chain, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(chain, key)
    return context


class Api:
    def __init__(self, port, context, token=None):
        self.port = port
        self.context = context
        self.token = token

    def send(self, method, route, body=None, *, expected=(200,), authenticated=True):
        conn = http.client.HTTPSConnection('127.0.0.1', self.port, timeout=30, context=self.context)
        headers = {'Accept': 'application/json'}
        if authenticated and self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        raw = None
        if body is not None:
            headers['Content-Type'] = 'application/json'
            raw = wire.canonical_json(body)
        try:
            conn.request(method, route, body=raw, headers=headers)
            response = conn.getresponse()
            data = response.read(CONTROL_MAX + 1)
            require(response.status in expected and len(data) <= CONTROL_MAX,
                    f'Go API {method} returned HTTP {response.status}')
            return json.loads(data) if data else {}
        finally:
            conn.close()


CHECK = '/api/v1/patches/check'
CHALLENGE = '/api/v1/patches/key-challenges'
REDEEM = '/api/v1/patches/key-redemptions'
AUTHORITY = '/api/v1/patches/update-authority'
EVENTS = '/api/v1/patches/events'
BIND = '/p4-fixture/account/bind'


@dataclass
class DeviceTraffic:
    mutation: str | None = None
    held_authority: dict | None = None
    selection: dict | None = None
    refused_selection: dict | None = None
    first_query: dict | None = None
    query: dict | None = None
    redemption: dict | None = None
    redemption_denial: str | None = None
    operations: list[tuple[str, int]] = field(default_factory=list)
    attempts: list[str] = field(default_factory=list)
    held_authority_served: bool = False
    unsigned_statement_served: bool = False
    race_entered: threading.Event = field(default_factory=threading.Event)
    race_resume: threading.Event = field(default_factory=threading.Event)

    def statuses(self, operation):
        return [status for name, status in self.operations if name == operation]


class Recorder(ThreadingHTTPServer):
    """A loopback TLS fault boundary. Normal bytes flow to and from the Go TLS listener."""

    daemon_threads = True

    def __init__(self, upstream, client, server, port=0, *, host='127.0.0.1', handler=None):
        self.upstream = upstream
        self.client = client
        self.current = DeviceTraffic()
        self.storage_authorization: list[bool] = []
        self.bind_installation = None
        self.authorize_delivery = None
        self.before_challenge = None
        super().__init__((host, port), handler or Proxy)
        self.socket = server.wrap_socket(self.socket, server_side=True)

    def handle_error(self, _request, _address):
        # Exceptions can carry transport bytes or bearer headers.
        pass


class Proxy(BaseHTTPRequestHandler):
    server: Recorder
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def send_bytes(self, status, data):
        self.send_response(status)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def forward(self):
        traffic = self.server.current
        conn = None
        try:
            path = urllib.parse.urlsplit(self.path).path
            if path.startswith(('/storage/dl/', '/storage/upload/')):
                self.server.storage_authorization.append('Authorization' in self.headers)
            size = int(self.headers.get('Content-Length', '0'))
            if size < 0 or size > TRANSFER_MAX or self.headers.get('Transfer-Encoding'):
                self.send_bytes(413, b'{}')
                return
            if path in (BIND, CHECK, CHALLENGE, REDEEM, AUTHORITY):
                if size > (256 * 1024 if path == CHECK else 8192):
                    self.send_bytes(413, b'{}')
                    return
                request = self.rfile.read(size)
                if path == BIND:
                    callback = self.server.bind_installation
                    if callback is None:
                        self.send_bytes(403, b'{}')
                    else:
                        status, reply = callback(self.headers.get('Authorization', ''), request)
                        self.send_bytes(status, wire.canonical_json(reply))
                    return
            else:
                request = None
            delivery = path.startswith('/storage/dl/releases/immutable-v3/') and (
                '/deliveries/' in path or '/transports/' in path)
            label = {CHECK: 'check', CHALLENGE: 'challenge', REDEEM: 'redeem',
                     AUTHORITY: 'authority', EVENTS: 'events'}.get(path)
            if delivery:
                label = 'delivery'
            if label:
                traffic.attempts.append(label)
            if delivery and traffic.mutation == 'missing-delivery':
                traffic.operations.append(('delivery', 404))
                self.send_bytes(404, b'{}')
                return
            if path == REDEEM and traffic.mutation == 'entitlement-race':
                parsed = json.loads(request)
                if parsed['challenge']['action'] != 'enroll':
                    traffic.race_entered.set()
                    if not traffic.race_resume.wait(30):
                        self.send_bytes(504, b'{}')
                        return
            conn = http.client.HTTPSConnection('127.0.0.1', self.server.upstream,
                                               timeout=300, context=self.server.client)
            conn.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
            for name in ('Authorization', 'Content-Length', 'Content-Type', 'Accept',
                         'Cache-Control', 'Range', 'User-Agent'):
                if self.headers.get(name) is not None:
                    conn.putheader(name, self.headers[name])
            conn.putheader('Host', self.headers['Host'])
            conn.endheaders()
            left = size
            if request is not None:
                conn.send(request)
            else:
                while left:
                    part = self.rfile.read(min(left, 1024 * 1024))
                    if not part:
                        raise OSError('Truncated request')
                    conn.send(part)
                    left -= len(part)
            response = conn.getresponse()
            if label:
                traffic.operations.append((label, response.status))
            if path == AUTHORITY and response.status == 200 and traffic.held_authority is not None:
                # Leave the former, still authentic root-signed head in place
                # until the check carries the independently signed revocation.
                traffic.held_authority_served = True
                self.send_bytes(200, wire.canonical_json(traffic.held_authority))
                return
            if path == REDEEM and response.status == 200 and traffic.mutation == 'capture-enrollment':
                # Keep the request in RAM for the one replay probe. No body is written to evidence.
                traffic.redemption = json.loads(request)
            if path == REDEEM and response.status == 403:
                data = response.read(8193)
                require(len(data) <= 8192, 'Go redemption error exceeds device limit')
                parsed = json.loads(data)
                code = parsed.get('code')
                if code in ('entitlement_denied', 'challenge_invalid', 'key_unavailable'):
                    traffic.redemption_denial = code
                self.send_bytes(response.status, data)
                return
            if path == CHECK and response.status == 200:
                body = response.read(256 * 1024 + 1)
                require(len(body) <= 256 * 1024, 'Go check response exceeds device limit')
                parsed = json.loads(body)
                if parsed.get('version') == 3:
                    traffic.query, traffic.selection = json.loads(request), parsed
                    if traffic.first_query is None:
                        traffic.first_query = traffic.query
                    if self.server.authorize_delivery and traffic.mutation not in (
                            'wrong-signer', 'downgrade', 'revocation-without-selection',
                            'revocation-with-forged-selection', 'missing-delivery'):
                        self.server.authorize_delivery(traffic.query, parsed)
                    if traffic.mutation in ('wrong-signer', 'revocation-with-forged-selection'):
                        altered = wrong_signer(parsed)
                        traffic.refused_selection = altered['selection']
                        body = wire.canonical_json(altered)
                    if traffic.mutation == 'revocation-without-selection':
                        body = wire.canonical_json({k: v for k, v in parsed.items() if k != 'selection'})
                    if traffic.mutation == 'downgrade':
                        body = b'{"patch_available":false}'
                    if traffic.mutation == 'unsigned-statement':
                        statement = parsed.get('statement')
                        require(isinstance(statement, dict) and statement.get('signatures'),
                                'Expected a signed patch statement')
                        body = wire.canonical_json({**parsed, 'statement': {**statement, 'signatures': []}})
                self.send_bytes(response.status, body)
                if traffic.mutation == 'unsigned-statement' and parsed.get('version') == 3:
                    traffic.unsigned_statement_served = True
                return
            challenge_body = None
            if path == CHALLENGE and response.status == 200 and self.server.before_challenge is not None:
                challenge_body = response.read(8193)
                require(len(challenge_body) <= 8192, 'Go challenge exceeds device limit')
                reply = wire.validate('challenge-response', wire.decode(challenge_body, 8192))
                self.server.before_challenge(wire.decode(request, 8192), reply)
            self.send_response(response.status)
            for name in ('Content-Type', 'Content-Length', 'Content-Range', 'Accept-Ranges',
                         'Cache-Control', 'Location', 'ETag', 'Last-Modified'):
                if response.getheader(name) is not None:
                    self.send_header(name, response.getheader(name))
            self.send_header('Connection', 'close')
            self.end_headers()
            if self.command != 'HEAD':
                if challenge_body is None:
                    self.stream_response(response, traffic, delivery)
                else:
                    self.wfile.write(challenge_body)
            self.close_connection = True
        except (OSError, ValueError, LifecycleError, apple.AppleError, wire.WireError, http.client.HTTPException):
            self.close_connection = True
        finally:
            if conn is not None:
                conn.close()

    def stream_response(self, response, traffic, delivery):
        shutil.copyfileobj(response, self.wfile, 128 * 1024)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = forward


def wrong_signer(response):
    # This deliberately unauthorized key has no fixture signing role.
    seed = secrets.token_bytes(32)
    key_id = release_trust.key_id(catalog.ed25519_public_key(seed))
    payload = wire.open_signed('online-selection', response['selection']).payload
    raw = wire.canonical_json({**payload, 'signer_key_id': key_id})
    message = release_trust.signed_message(wire.DOMAINS['online-selection'], raw)
    return {**response, 'selection': {
        'payload': b64(raw),
        'signatures': [{'key_id': key_id, 'signature': b64(catalog.ed25519_sign(seed, message))}],
    }}


def tamper_auto_update(data):
    # Keep the signed origin reachable so accidental control I/O is observable.
    require(b'shorebird_build_manifest:' in data, 'APK has no signed fixture YAML')
    changed, count = re.subn(rb'^auto_update: false$', b'auto_update: true', data, flags=re.M)
    require(count == 1, 'Expected one signed auto-update setting to mutate')
    return changed


def mutate_apk_configuration(original, output):
    yaml = 'assets/flutter_assets/shorebird.yaml'
    affected = 0
    with zipfile.ZipFile(original) as source, zipfile.ZipFile(output, 'w') as target:
        for member in source.infolist():
            if member.filename.startswith('META-INF/') and member.filename.rsplit('.', 1)[-1] in (
                    'SF', 'RSA', 'DSA', 'EC', 'MF'):
                continue
            data = source.read(member)
            if member.filename == yaml:
                data = tamper_auto_update(data)
                affected += 1
            target.writestr(member, data)
    require(affected == 1, 'Expected one signed auto-update setting to mutate')


def read_android_yaml(archive_path):
    name = 'assets/flutter_assets/shorebird.yaml'
    if archive_path.suffix == '.aab':
        name = 'base/' + name
    with zipfile.ZipFile(archive_path) as archive:
        matches = [entry for entry in archive.infolist() if entry.filename == name]
        require(len(matches) == 1 and matches[0].file_size <= wire.YAML,
                'Expected one bounded compiled policy in the Android package')
        return archive.read(matches[0])


def source_settings(app_id, origin, ca_der, license_type=None, *, interpreter_policy=None):
    settings = {
        'app_id': app_id, 'base_url': origin, 'auto_update': False,
        CA_YAML: b64(ca_der), 'patch_verification': 'strict',
        'patch_response_verification': 'required',
        'aot_patch_app_build_id': VERSION, 'aot_patch_runtime_mode': 'native-aot',
    }
    if interpreter_policy is not None:
        settings.update(interpreter_policy)
    if license_type is not None:
        settings['aot_patch_license_type'] = license_type
    return settings


ANDROID_FAILURES = {
    'updater-initialization-refused': (b'Updater initialization refused (',),
    'authority-error': (b'Missing installed authority', b'Missing installed update authority',
                        b'Installed authority expired', b'Missing or invalid authority journal'),
    'check-error': (b'Error checking for update:',),
    'provisioning-error': (b'Error beginning installation enrollment:', b'Error completing installation enrollment:',
                           b'Provisioning response requires no-store', b'Binding receipt key mismatch',
                           b'Binding receipt authority changed'),
    'loader-error': (b'Native loader refused authenticated source', b'Native loader proved image invalid',
                     b'Could not duplicate native boot source', b'java.lang.UnsatisfiedLinkError', b'dlopen failed:'),
}


ANDROID_UPDATE_FAILURES = frozenset({
    'update-transport', 'update-service-ca', 'update-malformed', 'update-trust-unverified',
    'update-expired', 'update-trust-invalid', 'update-signer', 'update-scope',
    'update-authority-conflict', 'update-authority-rollback', 'update-authority-missing',
    'update-journal-clock', 'update-journal', 'update-lock-unsupported', 'update-unknown',
    'update-challenge', 'update-key-unavailable', 'update-binding',
})


def android_findings(buf):
    tail = buf[-BUILD_TAIL_BYTES:]
    findings = {label for label, markers in ANDROID_FAILURES.items() if any(marker in tail for marker in markers)}
    for row in tail.splitlines():
        _, marker, code = row.partition(b'P4_UPDATE ')
        if marker:
            findings.update(label for label in ANDROID_UPDATE_FAILURES if code == label.encode('ascii'))
    return findings


class Android:
    def __init__(self, run):
        self.run = run
        self.sdk = run.args.android_sdk
        self.adb = self.sdk / 'platform-tools/adb'
        self.emulator = self.sdk / 'emulator/emulator'
        self.avdmanager = self.sdk / 'cmdline-tools/latest/bin/avdmanager'
        self.tools = self.sdk / 'build-tools' / run.args.android_build_tools
        self.adb_port = tcp_port()
        self.adb_spec = f'tcp:{self.adb_port}'
        self.adb_process = None
        self.console = emulator_port()
        self.serial = f'127.0.0.1:{self.console + 1}'
        self.avd = f'p4_live_{uuid.uuid4().hex[:10]}'
        self.reversed = None
        self.process = None
        self.data_marker = None

    def command(self, name, *argv, timeout=40, capture=False, check=True, scoped=True):
        require(self.owns_listener(), 'ADB foreground process no longer owns the private loopback listener')
        prefix = [self.adb, '-L', self.adb_spec]
        if scoped:
            prefix += ['-s', self.serial]
        return self.run.command(name, [*prefix, *argv], timeout=timeout, capture=capture, check=check)

    def open(self):
        for tool in (self.adb, self.emulator, self.avdmanager, self.tools / 'apksigner', self.tools / 'zipalign'):
            require(tool.is_file(), 'Android SDK executables are incomplete')
        self.run.env.update(ADB_SERVER_SOCKET=self.adb_spec, ADB_MDNS_AUTO_CONNECT='0',
                            ADB_LOCAL_TRANSPORT_MAX_PORT='0',
                            ANDROID_SDK_ROOT=str(self.sdk),
                            ANDROID_HOME=str(self.sdk), ANDROID_AVD_HOME=str(self.run.work / 'avds'))
        (self.run.work / 'avds').mkdir(mode=0o700)
        self.run.command('create-avd', [self.avdmanager, 'create', 'avd', '-n', self.avd, '-k',
                                        self.run.args.android_image], input=b'no\n')
        self.adb_process = self.run.spawn('private-adb-foreground',
                                          [self.adb, '-L', self.adb_spec, 'server', 'nodaemon'])
        wait_for(self.owns_listener, 10, 'Foreground ADB process did not acquire the private loopback listener')
        self.run.event('owned-adb-listener', pid=self.adb_process.pid,
                       endpoint=f'127.0.0.1:{self.adb_port}', credentials='SDK-managed ADB authentication')
        self.process = self.run.spawn('emulator', [
            self.emulator, '-avd', self.avd, '-port', str(self.console),
            '-no-window', '-no-audio', '-no-snapshot', '-no-boot-anim', '-wipe-data',
            '-accel', 'on', '-gpu', 'swiftshader',
        ])

        def connected():
            status = self.process.poll()
            require(status is None, f'Disposable Android emulator exited ({status})')
            self.command('connect-owned-avd-transport', 'connect', self.serial, check=False, timeout=10, scoped=False)
            name = self.command('confirm-avd-transport', 'shell', 'getprop', 'ro.boot.qemu.avd_name',
                                capture=True, check=False, timeout=10).strip()
            if not name:
                return False
            require(name.decode() == self.avd, 'ADB transport is outside this run')
            return True

        wait_for(connected, self.run.args.boot_timeout, 'ADB did not attach to the disposable AVD transport')

        def booted():
            status = self.process.poll()
            require(status is None, f'Disposable Android emulator exited ({status})')
            complete = self.command('boot-completed', 'shell', 'getprop', 'sys.boot_completed',
                                    capture=True, check=False, timeout=10).strip() == b'1'
            if not complete:
                return False
            framework = self.command('boot-package-manager', 'shell', 'cmd', 'package', 'path', 'android',
                                     capture=True, check=False, timeout=10)
            return framework.startswith(b'package:')

        wait_for(booted, self.run.args.boot_timeout, 'Disposable Android emulator did not boot')
        arch = self.command('android-runtime-abi', 'shell', 'getprop', 'ro.product.cpu.abi', capture=True)
        require(arch.strip() == b'arm64-v8a', 'Live host must execute the Android ARM64 target')
        sdk = self.command('android-runtime-api', 'shell', 'getprop', 'ro.build.version.sdk', capture=True)
        require(sdk.strip().isdigit(), 'Android SDK version unavailable')
        self.run.receipt['host'] = {'platform': 'android', 'abi': 'arm64-v8a',
                                    'api_level': int(sdk), 'environment': 'emulator', 'avd': self.avd,
                                    'image': self.run.args.android_image, 'renderer': 'swiftshader',
                                    'acceleration': 'on', 'adb_transport': 'private loopback TCP'}

    def reverse(self, port):
        if self.reversed is None:
            self.command('connect-private-loopback', 'reverse', '--no-rebind', f'tcp:{port}', f'tcp:{port}')
            self.reversed = port

    def offline(self):
        if self.reversed:
            self.command('disconnect-private-loopback', 'reverse', '--remove', f'tcp:{self.reversed}')
            self.reversed = None

    def owns_listener(self):
        if self.adb_process is None or self.adb_process.poll() is not None:
            return False
        return adb_listener_owner(self.listener_report(), self.adb_process.pid, self.adb_port)

    def listener_report(self):
        return self.run.command('inspect-private-adb-listener', [
            self.run.lsof, '-nP', '-a', f'-iTCP:{self.adb_port}', '-sTCP:LISTEN', '-Fpn',
        ], capture=True, check=False, timeout=5)

    def confirm_adb_stopped(self):
        if self.adb_process is not None:
            require(not self.listener_report(), 'Private ADB port still has a listener after shutdown')

    def install(self, apk, initial=False):
        args = ['install', str(apk)] if initial else ['install', '-r', str(apk)]
        result = self.command('install-release-apk' if initial else 'replace-fixture-apk',
                              *args, timeout=120, capture=True)
        require(b'Success' in result.splitlines(), 'Android package installation failed')

    def start(self, action):
        self.run.android_failures.clear()
        self.command('cold-stop-app', 'shell', 'am', 'force-stop', PACKAGE)
        nonce = uuid.uuid4().hex
        out = self.command('cold-start-app', 'shell', 'am', 'start', '-W',
                           '-n', f'{PACKAGE}/.MainActivity', '--es', 'p4_nonce', nonce,
                           '--es', 'p4_action', action, capture=True, timeout=60)
        require(b'Status: ok' in out, 'Android activity did not launch')
        try:
            pid = self.command('app-process-id', 'shell', 'pidof', '-s', PACKAGE, capture=True).strip()
            require(pid.isdigit(), 'Android fixture process did not stay up')
        except LifecycleError:
            if self.run.args.build_diagnostics:
                self.run.android_failures.add('app-pid-unavailable')
            raise
        return nonce, pid.decode('ascii')

    def report(self, process, phase, *, ui=False):
        event, _ = self.observation(process, phase, ui=ui)
        return event

    def observation(self, process, phase, *, ui=False, since=None):
        nonce, pid = process
        boundary = ('-T', since) if since is not None else ()

        def marker():
            buf = self.command('read-app-observation', 'logcat', '-d', '--pid', pid, *boundary,
                               capture=True, check=False)
            if self.run.args.build_diagnostics:
                self.run.android_failures.update(android_findings(buf))
            for row in reversed(buf.splitlines()):
                if b'P4_LIVE {' in row:
                    event = json.loads(row.split(b'P4_LIVE ', 1)[1])
                    if event.get('nonce') == nonce:
                        if self.run.args.build_diagnostics:
                            if 'failed' in event:
                                self.run.android_failures.add('fixture-api-failed')
                            elif event.get('result') is False:
                                self.run.android_failures.add('enrollment-failed')
                            elif event.get('result') in (-1, 2, 3):
                                self.run.android_failures.add('update-failed')
                        require('failed' not in event, 'Flutter fixture public API failed')
                        text = buf.decode('utf-8', 'replace')
                        event['integrity'] = parse_integrity(text)
                        return event, text
            return None

        observed, text = wait_for(marker, self.run.args.observation_timeout, 'Flutter fixture observation timed out')
        provider = observed['provider']
        require(observed['content'] in ('base', 'paid-first', 'paid-second') and
                type(observed['running']) is int and type(observed['next']) is int and
                observed['result'] in (None, True, False, -1, 0, 1, 2, 3, 4) and
                (provider is None or provider['store'] == 'AndroidKeyStore'), 'Unexpected Flutter fixture observation')
        public = {name: observed[name] for name in ('content', 'running', 'next', 'result', 'integrity')}
        public['provider'] = validate_provider(provider) if provider else None
        public['selection'] = validate_status(observed['selection'])
        public['process_id'] = int(pid)
        public['nonce'] = nonce
        marker = observed.get('data_marker')
        require(isinstance(marker, str) and re.fullmatch(r'[0-9a-f]{32}', marker),
                'Fixture could not read its persisted app data')
        if self.data_marker is None:
            self.data_marker = marker
        require(marker == self.data_marker, 'Persisted app data changed between launches')
        public['app_data_sha256'] = wire.H(marker.encode('ascii'))
        if ui:
            remote_file = f'/data/local/tmp/p4-live-view-{nonce}.xml'

            def shown():
                self.command('inspect-rendered-app', 'shell', 'uiautomator', 'dump', remote_file, check=False)
                raw = self.command('read-rendered-app', 'shell', 'cat', remote_file, capture=True, check=False)
                return ('P4 content: ' + public['content']).encode() in raw

            try:
                wait_for(shown, 20, 'Expected content is absent from Android UI')
            finally:
                self.command('remove-rendered-app-snapshot', 'shell', 'rm', '-f', remote_file, check=False)
            public['rendered_content'] = public['content']
        self.run.event('app-observation', phase=phase, **public)
        return public, text

    def tampered(self, original):
        unsigned = self.run.work / 'tampered-unsigned.apk'
        mutate_apk_configuration(original, unsigned)
        return self.sign_replacement(unsigned, 'tampered')

    def sign_replacement(self, unsigned, name):
        aligned = self.run.work / f'{name}-aligned.apk'
        apk = self.run.work / f'{name}.apk'
        self.run.command('align-tampered-apk', [self.tools / 'zipalign', '-P', '16', '-f', '4', unsigned, aligned])
        self.run.command('sign-tampered-apk', [
            self.tools / 'apksigner', 'sign', '--ks', self.run.keystore,
            '--ks-pass', 'file:' + str(self.run.keystore_password),
            '--ks-key-alias', 'p4-live', '--out', apk, aligned,
        ])
        require(self.apk_signer(apk) == self.run.signer_cert, 'Mutated APK changed signer identity')
        return apk

    def apk_signer(self, apk):
        info = self.run.command('verify-distribution-apk-signer', [
            self.tools / 'apksigner', 'verify', '--print-certs', apk,
        ], capture=True)
        signers = re.findall(rb'^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$', info, re.M)
        require(len(signers) == 1, 'APK must have one verified disposable signer')
        return signers[0].decode('ascii').lower()


KEY_STORAGE_CLASSES = {
    'software', 'secure_hardware_reported', 'trusted_environment_reported',
    'strongbox_reported', 'unknown_secure_reported', 'unknown',
}


def validate_provider(provider):
    result = {'store': 'AndroidKeyStore'}
    for field_name in ('signing', 'wrapping'):
        values = provider[field_name]
        require(type(values) is list and len(values) <= 8 and all(x in KEY_STORAGE_CLASSES for x in values),
                'Invalid provider storage-class observation')
        result[field_name] = values
    count = provider['wrapped_entries']
    require(type(count) is int and count >= 0, 'Invalid provider wrapping-object count')
    result['wrapped_entries'] = count
    return result


def check_clean_base(event, traffic):
    require(event['integrity']['outcome'] == 'passed', 'Clean BASE startup admission did not pass')
    require(type(event['result']) is int and event['result'] == 0, 'Clean BASE check expected SHOREBIRD_NO_UPDATE')
    require(not event['provider']['signing'] and not event['provider']['wrapping']
            and not event['provider']['wrapped_entries'], 'Clean BASE created installation keys')
    require(not {'challenge', 'redeem'}.intersection(traffic.attempts)
            and not traffic.statuses('challenge') and not traffic.statuses('redeem'),
            'Clean BASE requested installation key provisioning')


def adb_listener_owner(report, pid, port):
    entries = report.splitlines()
    return ({line for line in entries if line.startswith(b'p')} == {f'p{pid}'.encode()}
            and {line for line in entries if line.startswith(b'n')} == {f'n127.0.0.1:{port}'.encode()})


def validate_status(status):
    if status is None:
        return None
    require(set(status) == {'version', 'generation', 'epoch', 'grant_sha256', 'patch_number', 'next_reason'}
            and status['version'] == 3
            and all(isinstance(status[field], str) and re.fullmatch(r'0|[1-9][0-9]{0,18}', status[field])
                    for field in ('generation', 'epoch'))
            and (status['grant_sha256'] is None or re.fullmatch(r'[0-9a-f]{64}', status['grant_sha256']))
            and (status['patch_number'] is None or re.fullmatch(r'[1-9][0-9]{0,9}', status['patch_number']))
            and status['next_reason'] in {
                'no_authorization', 'expired', 'not_yet_valid', 'selected_base', 'quarantined',
                'key_unavailable', 'ready', 'content_unavailable',
            }, 'Unexpected protocol-3 device selection status')
    return status


BUILD_TAIL_BYTES = 64 * 1024
BUILD_FAILURES = {
    'disk-full': r'no space left on device|disk quota exceeded',
    'permission-denied': r'permission denied|operation not permitted',
    'missing-file': r'no such file or directory|filenotfoundexception',
    'network': r'failed host lookup|connection refused|connection timed out|unknownhostexception',
    'tls': r'certificate_verify_failed|handshakeexception|sslhandshakeexception|pkix path building failed',
    'authentication': r'unauthorized|forbidden|authentication failed|not logged in',
    'toolchain-verification': r'toolchain verification failed',
    'pub-resolution': r'version solving failed|pub get failed|failed to update packages',
    'bytecode-dependencies': r'failed to resolve pinned bytecode dependencies',
    'dart-package': r"couldn.t resolve the package|not found: .package:",
    'dart-symbol': r'undefined name|method not found|isn.t defined for the type|type .{1,80} not found',
    'dart-type': r"can.t be assigned to|isn.t a subtype of",
    'dart-kernel': r'target kernel_snapshot_program failed|kernel snapshot failed',
    'aot-snapshot': r'failed to build the (?:arm64|x64) aot snapshot|gen_snapshot failed',
    'cocoapods': r'error running pod install|cocoapods could not find|cocoapods not installed',
    'apple-signing': r'codesign failed|failed to codesign|code sign error|no signing certificate|requires a provisioning profile',
    'flutter-framework-copy': (r'failed to copy flutter framework|failed to copy framework \(exit\b'
                               r'|failed to make the copied flutter\.framework writable'
                               r'|failed to codesign [^\n]{1,1024}/flutter\.framework/flutter\b'),
    'ios-archive': r'\*\* archive failed \*\*|failed to build ios app|failed to build ipa\b',
    'apple-linker': r'undefined symbols for architecture|linker command failed|ld: (?:library|framework) not found',
    'xcode-script': r'phasescriptexecution failed',
    'xcode-build': r'\*\* build failed \*\*|failed to build macos app|xcodebuild: error',
    'missing-macos-app': r'unable to find the \.app directory',
    'gradle-java': r'java/gradle incompatibility|unsupported class file major version|requires java',
    'gradle-daemon': r'unable to start gradle daemon|gradle build daemon disappeared',
    'gradle-dependencies': r'could not resolve all (?:files|dependencies|artifacts)|could not find .{1,80}\.pom',
    'gradle-task': r'execution failed for task|gradle task .{1,80} failed',
    'android-build': r'failed to build (?:apk|aab)|gradle build failed to produce',
    'cli-build': r'failed to build (?:release|patch) artifacts',
}


LAUNCH_FAILURES = {
    'device-locked': (r'\bdevice(?: is| was| remains)? locked\b|\bdeviceislocked\b'
                      r'|\bunlock (?:the |your )?device\b|\bpasscode locked\b'
                      r'|\bdevice\b[^\n]{0,120}\bmust be unlocked\b'
                      r'|\bfbsopenapplicationerrordomain\b\s{1,8}(?:code\s{0,4}=\s{0,4}|error )7\b'
                      r'[\s\S]{0,192}?(?<!not )\b' r'locked\b'),
    'device-unavailable': (r'device (?:is )?(?:unavailable|offline|disconnected|not connected|not found)'
                           r'|no (?:matching )?devices? (?:found|available)|unable to find (?:a |the )?device'
                           r'|failed to connect to (?:the )?device'),
    'launch-denied': r'request (?:was )?denied|requestdenied|launch (?:was )?denied|not allowed to launch',
    'app-not-installed': r'(?:app|application) (?:is )?not installed|applicationnotfound|not installed on (?:the )?device',
    'developer-mode-disabled': r'developer mode (?:is )?(?:disabled|not enabled)|developermodedisabled',
    'launch-timeout': r'timed out|timeout expired',
}


def build_findings(tail, operation=None):
    # Error messages can echo any input, including credentials in source snippets.
    # Emit only fixed categories and compiler coordinates, never matched messages or paths.
    text = re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]', b'', tail).decode('utf-8', 'replace').lower()
    if operation == 'cold-launch':
        return {'categories': [label for label, pattern in LAUNCH_FAILURES.items() if re.search(pattern, text)],
                'locations': []}
    categories = [label for label, pattern in BUILD_FAILURES.items() if re.search(pattern, text)]
    locations = []
    for match in re.finditer(
            r'\.(dart|swift|m|mm|h|c|cpp|kt|java|gradle|gradle\.kts):([1-9][0-9]{0,5})'
            r'(?::([1-9][0-9]{0,4}))?:\s*(?:fatal )?error\b', text):
        extension, line, column = match.groups()
        location = f'*.{extension}:{line}' + (f':{column}' if column else '')
        if location not in locations:
            locations.append(location)
        if len(locations) == 12:
            break
    return {'categories': categories, 'locations': locations}


def observe_build(child, timeout, work, operation):
    tails = {'stdout': bytearray(), 'stderr': bytearray()}
    deadline = time.monotonic() + timeout
    try:
        with child.stdout, child.stderr, selectors.DefaultSelector() as pipes:
            for name, tail in tails.items():
                pipes.register(getattr(child, name), selectors.EVENT_READ, tail)
            while pipes.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(child.args, timeout)
                ready = pipes.select(min(remaining, 0.25))
                # A Gradle daemon may inherit a pipe after the CLI exits.
                if not ready and child.poll() is not None:
                    break
                for key, _ in ready:
                    block = os.read(key.fd, 16384)
                    if not block:
                        pipes.unregister(key.fd)
                        continue
                    key.data.extend(block)
                    del key.data[:-BUILD_TAIL_BYTES]
            child.wait(timeout=max(0, deadline - time.monotonic()))
    finally:
        if child.returncode != 0:
            report = {'operation': operation, 'exit_code': child.returncode,
                      **{name: build_findings(tail, operation) for name, tail in tails.items()}}
            write_diagnostics(work / 'build-diagnostics.json', report)


def write_diagnostics(path, report):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(wire.canonical_json(report) + b'\n')
    except OSError:
        # Diagnostics must not replace the original failure or overwrite an existing file.
        pass


class Lifecycle:
    disposable = False
    apple_name = apple.APP_NAME
    wait_for = staticmethod(wait_for)
    validate_status = staticmethod(validate_status)

    def __init__(self, args, work, *, resume=False):
        self.args = args
        self.work = work
        self.project = work / 'app'
        self.log = work / 'events.ndjson'
        self.receipt = {
            'schema': 'open-shorebird.p4-lifecycle-receipt', 'version': 1,
            'database': args.database, 'runtime': args.runtime,
            'evidence_class': 'stock-publisher-and-installed-host', 'stages': [],
            'live_gate': 'open',
            'observations': str(self.log),
        }
        self.env = {name: os.environ[name] for name in ('PATH', 'LANG', 'LC_ALL', 'USER', 'LOGNAME')
                    if name in os.environ}
        for name, relative in {'XDG_CONFIG_HOME': 'config', 'XDG_CACHE_HOME': 'cache',
                               'XDG_DATA_HOME': 'data', 'PUB_CACHE': 'pub-cache',
                               'GRADLE_USER_HOME': 'gradle-home', 'TMPDIR': 'tmp'}.items():
            path = work / relative
            path.mkdir(mode=0o700, exist_ok=resume)
            self.env[name] = str(path)
        self.android_home = self.publisher_home = None
        self.disposable = getattr(args, 'apple_disposable', False)
        if self.disposable:
            self.publisher_home = PublisherHome(work)
            self.env.update(HOME=str(self.publisher_home.home), TMP=self.env['TMPDIR'], TEMP=self.env['TMPDIR'],
                            SHOREBIRD_ORIGIN_MODE='split', SHOREBIRD_ARTIFACT_OFFLINE='1',
                            SHOREBIRD_ARTIFACT_BASE_URL='https://local.invalid')
        if args.runtime == 'native-aot':
            home = work / 'home'
            home.mkdir(mode=0o700)
            # Older SDK tools and ADB look under HOME even with ANDROID_USER_HOME set.
            self.android_home = home / '.android'
            self.android_home.mkdir(mode=0o700)
            tmp = self.env['TMPDIR']
            # JVMs launched by Gradle also need explicit properties. HotSpot's
            # shared performance counters can otherwise write to the system temp directory.
            options = shlex.join([f'-Duser.home={home}', f'-Djava.io.tmpdir={tmp}', '-XX:-UsePerfData'])
            self.env.update(HOME=str(home), ANDROID_USER_HOME=str(self.android_home),
                            TMP=tmp, TEMP=tmp, JAVA_TOOL_OPTIONS=options)
        if args.java_home:
            self.env['JAVA_HOME'] = str(args.java_home.resolve())
            self.env['PATH'] = self.env.get('PATH', '') + os.pathsep + str(args.java_home / 'bin')
        self.env.update(CI='true', BOT='true', FLUTTER_SUPPRESS_ANALYTICS='true',
                        DART_SUPPRESS_ANALYTICS='true', GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CONFIG_SYSTEM=os.devnull)
        self.processes = []
        self.private_inputs = []
        self.proxy = self.proxy_thread = self.android = self.server = None
        self.android_failures = set()
        self.apple = self.host = None
        self.apple_cache = None
        self.platform = apple.PLATFORM if args.runtime == 'interpreter' else 'android'
        self.runtime_profile = apple.RUNTIME if self.platform == apple.PLATFORM else 'native-aot'
        if self.disposable:
            self.fixture_name, self.installed_evidence = 'P4 Live', 'installed-macos-disposable'
        elif self.platform == apple.PLATFORM:
            self.fixture_name, self.installed_evidence = 'DaliMaster', 'installed-macos-dalimaster'
        else:
            self.fixture_name, self.installed_evidence = 'Android', 'installed-android'
        self.patches = {}
        self.status = 'blocked'
        self.phase = 'input-validation'

    def event(self, name, **data):
        if self.log is None:
            return
        row = wire.canonical_json({'type': name, **data}) + b'\n'
        fd = os.open(self.log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'ab') as f:
            f.write(row)

    def command(self, name, command, *, cwd=None, env=None, capture=False, check=True, input=None,
                timeout=None, diagnose_build=None):
        cwd = cwd or self.work
        args = list(map(str, command))
        launch = (name.startswith('cold-launch-')
                  and args[:5] == ['xcrun', 'devicectl', 'device', 'process', 'launch'])
        if launch and self.args.build_diagnostics and not capture and input is None:
            diagnose_build = 'cold-launch'
        self.event('command-start', step=name, argv=args[:5] if launch else display_argv(args), cwd=str(cwd))
        try:
            child = subprocess.Popen(args, cwd=cwd, env=env if env is not None else self.env,
                                     stdin=subprocess.DEVNULL if input is None else subprocess.PIPE,
                                     stdout=subprocess.PIPE if capture or diagnose_build else subprocess.DEVNULL,
                                     stderr=subprocess.PIPE if diagnose_build else subprocess.DEVNULL,
                                     start_new_session=True)
            try:
                if diagnose_build:
                    observe_build(child, timeout or self.args.build_timeout, self.work, diagnose_build)
                    output = None
                else:
                    output, _ = child.communicate(input, timeout=timeout or self.args.build_timeout)
            finally:
                self.stop(child)
        except (OSError, subprocess.TimeoutExpired):
            self.event('command-finish', step=name, status='unavailable')
            if not check:
                return b''
            raise LifecycleError(f'{name} did not complete') from None
        self.event('command-finish', step=name, status=child.returncode)
        if check:
            require(child.returncode == 0, f'{name} exited {child.returncode}')
        return output or b''

    def spawn(self, name, argv, env=None):
        command = list(map(str, argv))
        self.event('service-start', step=name, argv=display_argv(command), cwd=str(self.work))
        child = subprocess.Popen(command, cwd=self.work, env=env if env is not None else self.env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        self.processes.append(child)
        return child

    @staticmethod
    def stop(child):
        if child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGTERM)
                child.wait(timeout=5)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)

    @contextmanager
    def stage(self, name, evidence=None):
        self.phase = name
        self.android_failures.clear()
        if evidence is None:
            evidence = self.installed_evidence
        row = {'name': name, 'evidence_class': evidence, 'status': 'running'}
        self.receipt['stages'].append(row)
        self.event('stage-start', phase=name)
        try:
            yield row
        except BaseException:
            row['status'] = 'failed'
            if self.args.build_diagnostics and self.android_failures:
                self.write_android_diagnostics()
            raise
        else:
            row['status'] = 'passed'
        finally:
            self.event('stage-finish', phase=name, status=row['status'])

    def write_android_diagnostics(self):
        categories = self.android_failures.copy()
        if self.proxy:
            traffic = self.proxy.current
            # A successful HTTP response alone cannot prove a verification failure.
            if 200 in traffic.statuses('authority') and 'check' not in traffic.attempts:
                categories.add('authority-ok-no-check')
            for operation, category in (('authority', 'authority-http-error'), ('check', 'check-http-error'),
                                        ('challenge', 'provisioning-http-error'), ('redeem', 'provisioning-http-error')):
                if any(status >= 400 for status in traffic.statuses(operation)):
                    categories.add(category)
        write_diagnostics(self.work / 'android-diagnostics.json', {'categories': sorted(categories)})

    def preflight_issuer_python(self):
        # Python 3.10 lacks -P. Exclude the working directory added by -c.
        try:
            self.command('check-issuer-python', [
                PYTHON, '-c', 'import sys; sys.path[:] = [p for p in sys.path if p]; '
                'import yaml; from cryptography import x509; '
                'from cryptography.hazmat.primitives.asymmetric import ec',
            ], timeout=30)
        except LifecycleError:
            raise InputRequired('The issuer Python environment requires PyYAML and cryptography') from None

    def preflight(self):
        if self.args.database == 'postgres' and self.args.postgres_bin is None:
            raise InputRequired('PostgreSQL requires native initdb, pg_isready and postgres binaries')
        if self.publisher_home:
            self.publisher_home.attach()
            self.event('publisher-home-mounted', filesystem='apfs', ownership=True)
        self.preflight_issuer_python()
        if self.platform == apple.PLATFORM:
            if self.disposable:
                import p4_guarded_apple as guarded
                host = guarded.GuardedApple
                self.apple_name = guarded.APP_NAME
            else:
                if not (self.args.apple_isolated_user or self.args.apple_vm_ssh):
                    raise InputRequired('Provide an existing dedicated macOS login or authenticated Parallels guest SSH target')
                host = ParallelsDaliMaster if self.args.apple_vm_ssh else apple.DaliMaster
            self.apple = self.host = host(self)
        else:
            self.preflight_android()
        if self.args.trust_dir is None or self.args.server_bin is None:
            raise InputRequired('Disposable trust and the real Go server binary are required')
        trust_dir = self.args.trust_dir.resolve()
        require(not provision.git_work_tree_containing(trust_dir), 'Private trust belongs outside Git')
        self.store = provision.Store.open(trust_dir, create=False, mode='production')
        if not self.apple:
            require((trust_dir / 'p4-root.json').read_bytes() == self.store.pin_bytes(),
                    'Expected the independently prepared disposable root')
        self.install, self.selected, self.signed_catalog, scope, authority = installed_producer(self.args, self.store)
        if self.apple:
            if self.args.build_artifact_origin or self.args.official_artifact_origin:
                raise InputRequired('Run the verify-only Apple closure without Android artifact-origin overrides')
            self.apple_cache = authority.cache
            self.apple_release_root = authority.root_pin
            self.release_pin_path = self.work / 'admitted-p4-root.json'
            self.release_trust_path = self.work / 'admitted-p4-release-trust.json'
            write_private(self.release_pin_path, authority.root_pin)
            write_private(self.release_trust_path, authority.release_bundle)
            self.receipt['apple_cache_authority'] = self.apple_cache.evidence()
            self.apple.preflight()
            if not self.disposable:
                import pwd
                self.env['HOME'] = pwd.getpwuid(os.getuid()).pw_dir
        else:
            self.release_pin_path = self.store.dir / 'p4-root.json'
            self.release_trust_path = self.args.trust_dir / 'p4-release-trust.json'
            self.external_artifact_origin = (artifact_origin(self.args.build_artifact_origin)
                                             if self.args.build_artifact_origin else None)
            self.env.update(SHOREBIRD_ORIGIN_MODE='split',
                            SHOREBIRD_ARTIFACT_BASE_URL=WARMED_ARTIFACT_ORIGIN)
            if self.args.official_artifact_origin:
                self.env['FLUTTER_STORAGE_BASE_URL'] = artifact_origin(self.args.official_artifact_origin)
        self.cli = self.apple_cache.cli if self.disposable else self.install / 'bin/shorebird'
        self.flutter = self.install / 'flutter/bin/flutter'
        fixture_files = (
            'scripts/p4_apple_lifecycle.py', 'testapps/p4_dalimaster/lib/observation.dart',
            'testapps/p4_dalimaster/lib/libusb_probe.dart.inc',
            'testapps/p4_dalimaster/macos/P4Observation.swift',
            'scripts/p4_dalimaster_guest.py', 'testapps/p4_dalimaster/macos/p4_guest.zsh',
        ) if self.apple else ('testapps/p4_live/android/MainActivity.kt',)
        if self.disposable:
            fixture_files = ('scripts/p4_signed_macos.py', 'scripts/p4_publisher_home.py',
                             'scripts/signed_ios_launcher.py', 'scripts/signed_ios_overlay.py', *guarded.FIXTURE_FILES)
        self.receipt['inputs'] = {
            'toolchain': {key: self.selected[key] for key in (
                'toolchain_id', 'catalog_sha256', 'security_profile', 'diversification_profile_id',
                'engine_revision', 'upstream_engine_revision', 'dart_sdk_revision',
                'flutter_revision', 'cli_revision', 'min_delegations_version',
            )},
            'independent_selection_sha256': authority.selection_sha256 if authority else digest(self.args.selection),
            'root_sha256': wire.H(self.release_pin()),
            'release_trust_sha256': wire.H(authority.release_bundle) if authority else digest(self.release_trust_path),
            'fixture_source_sha256': {
                name: digest(ROOT / name) for name in (
                    'scripts/p4_lifecycle.py', 'scripts/selection_v3.py', 'scripts/selection_v3_issue.py',
                    'testapps/p4_live/lib/main.dart', *fixture_files,
                )
            },
        }
        if scope is not None:
            self.receipt['inputs']['producer_scope'] = {
                'sha256': wire.H(catalog.canonical_json(scope)),
                **{name: scope[name] for name in ('scope', 'provenance', 'host', 'target', 'producer_record_sha256')},
            }
        for directory in ('', 'shorebird', 'flutter', 'dart-sdk', 'updater', 'shorebird-server'):
            path = ROOT / directory
            head = self.command('source-revision', ['git', 'rev-parse', 'HEAD'], cwd=path, capture=True)
            status = self.command('source-worktree', ['git', 'status', '--porcelain', '--untracked-files=normal'],
                                  cwd=path, capture=True)
            self.receipt.setdefault('workspace_source', {})[directory or 'workspace'] = {
                'head': head.decode().strip(), 'dirty': bool(status),
            }
        self.prepare_service_inputs(self.receipt['workspace_source']['shorebird-server']['head'])

    def release_pin(self):
        return self.apple_release_root if self.apple else self.store.pin_bytes()

    def preflight_android(self):
        if any(getattr(self.args, field_name) is None for field_name in
               ('trust_dir', 'server_bin', 'android_sdk', 'android_build_tools', 'java_home')):
            raise InputRequired('Android requires disposable trust, Go server binary, Android SDK/build tools and JDK')
        self.lsof = shutil.which('lsof', path=self.env.get('PATH'))
        if self.lsof is None:
            raise InputRequired('lsof must be available to verify ownership of the local ADB listener')
        if self.args.gradle_bin:
            path = self.args.gradle_bin
            require(path.name == 'gradle' and path.is_file() and os.access(path, os.X_OK),
                    'Expected a trusted local Gradle executable named gradle')
            self.env['PATH'] = str(path.parent) + os.pathsep + self.env.get('PATH', '')
        self.gradle = shutil.which('gradle', path=self.env.get('PATH'))
        if self.gradle is None:
            raise InputRequired('Managed Flutter create requires compatible local Gradle on PATH or --gradle-bin')

    def read_go_build_info(self):
        go_tool = shutil.which('go', path=self.env.get('PATH'))
        if go_tool is None:
            raise InputRequired('Go tooling is required to inspect the supplied server binary provenance')
        env = self.env
        if self.disposable:
            # On macOS the Go CLI uses HOME for telemetry even with an isolated XDG_CONFIG_HOME.
            # Reading embedded build metadata needs neither a config directory nor a toolchain download.
            env = {key: value for key, value in self.env.items() if key not in ('HOME', 'XDG_CONFIG_HOME')}
            env.update(GOENV='off', GOTOOLCHAIN='local')
        return self.command('go-server-build-info', [go_tool, 'version', '-m', self.server_bin],
                            env=env, capture=True)

    def prepare_service_inputs(self, server_revision, *, tls_factory=None):
        self.server_bin = self.args.server_bin.resolve()
        require(self.server_bin.is_file() and os.access(self.server_bin, os.X_OK), 'Go server binary is unavailable')
        provenance = server_build_info(self.read_go_build_info())
        require(provenance['vcs_revision'] == server_revision,
                'Supplied server binary has a different server source revision')
        self.private_inputs.extend(self.work / name for name in ('ip-leaf-key.pem', 'provider-ip-leaf-key.pem'))
        self.tls = (tls_factory or fixture_tls)(self.work)
        self.client_tls = tls_client(self.tls['update-ca.pem'])
        self.config = self.work / 'service-v3.json'
        self.private_inputs.append(self.config)
        self.go_port = tcp_port()
        self.receipt.setdefault('inputs', {}).update({
            'server_build': provenance,
            'server_sha256': digest(self.server_bin),
            'update_ca_sha256': digest(self.tls['update-ca.der']),
            'update_leaf_pem_sha256': digest(self.tls['ip-leaf.pem']),
        })
        if tls_factory is None:
            self.receipt['inputs'].update({
                'tls_fixture_manifest_sha256': TLS_MANIFEST,
                'interpreter_provider_ca_sha256': digest(self.tls['provider-ca.der']),
                'interpreter_provider_leaf_pem_sha256': digest(self.tls['provider-ip-leaf.pem']),
                'tls': 'loopback HTTPS, isolated roots and hostname verification',
            })
        self.native_master = b64(secrets.token_bytes(32))
        self.account_session = secrets.token_urlsafe(32)
        self.subject_ref = str(uuid.uuid4())
        self.admin = 'p4-fixture@example.invalid'
        self.admin_password = secrets.token_urlsafe(24)
        self.server_env = dict(self.env, DB_DRIVER=self.args.database, STORAGE_DRIVER='local',
                        STORAGE_LOCAL_DIR=str(self.work / 'blob-store'), DB_PATH=str(self.work / 'p4.db'),
                        SERVER_HOST='127.0.0.1', SERVER_PORT=str(self.go_port), SERVER_SELF_UPDATE='off',
                        DEFAULT_ADMIN_EMAIL=self.admin, DEFAULT_ADMIN_PASSWORD=self.admin_password,
                        JWT_SECRET=secrets.token_urlsafe(48),
                        SERVER_TLS_CERT_FILE=str(self.tls['ip-leaf.pem']),
                        SERVER_TLS_KEY_FILE=str(self.tls['ip-leaf-key.pem']),
                        SHOREBIRD_SELECTION_V3_CONFIG=str(self.config))
        self.patch_key = self.make_key('patch-artifact')
        self.online_key = self.make_key('online-selection')
        self.receipt['inputs']['patch_artifact_key_id'] = self.patch_key[0]['key_id']
        self.receipt['inputs']['initial_online_selection_key_id'] = self.online_key[0]['key_id']

    def prepare_build_dependencies(self):
        toolchain_id = self.selected['toolchain_id']
        catalog_sha256 = self.selected['catalog_sha256']
        marker = self.install / 'bin/internal/shorebird_install.tsv'
        if getattr(self, 'apple', None):
            marker_data = (install_toolchain._read(marker, 512) if self.disposable else
                           BootVolumes.live().read_file(marker, 513))
            require(len(marker_data) <= 512, 'Invalid managed producer host')
            installed = marker_data.decode().strip().split('\t')
        else:
            installed = marker.read_text().strip().split('\t')
        require(len(installed) == 2 and installed[0] == toolchain_id and
                re.fullmatch(r'(darwin|linux)-(arm64|x64)', installed[1]), 'Invalid managed producer host')
        host = installed[1]
        if getattr(self, 'apple', None):
            require(host == apple.HOST, 'The macOS fixture requires the managed darwin-arm64 producer')
            self.prepare_apple_build_dependencies()
            return
        resolver = [self.flutter, '--no-version-check', 'shorebird-resolve-artifacts']
        precache = [self.flutter, '--no-version-check', 'precache', '--android_gen_snapshot']
        source = (nullcontext((self.external_artifact_origin, None)) if self.external_artifact_origin
                  else staged_artifact_origin(self.args.transfer_store, self.signed_catalog))
        with source as (warm_origin, mirror):
            warming = {**self.env, 'SHOREBIRD_ARTIFACT_BASE_URL': warm_origin}
            self.event('build-artifact-warm-source', origin=warm_origin, local_transfer_store=mirror is not None)
            self.command('warm-host-patch-tool', [*resolver, '--tool', 'patch', '--host', host], env=warming)
            self.command('warm-android-release-maven', [*resolver, '--android-maven'], env=warming)
            self.command('warm-android-engine-and-universal-artifacts', precache, env=warming)
            if mirror is not None:
                require(not mirror.authorization_seen, 'Build artifact request included an Authorization header')
                self.event('build-artifact-mirror', staged_object_downloads=mirror.downloads)

        patch = json.loads(self.command('verify-host-patch-tool',
                                       [*resolver, '--tool', 'patch', '--host', host, '--offline'], capture=True))
        maven = json.loads(self.command('verify-android-release-maven',
                                       [*resolver, '--android-maven', '--offline'], capture=True))
        require(all(report.get('toolchain_id') == toolchain_id and
                    report.get('catalog_sha256') == catalog_sha256 for report in (patch, maven))
                and patch.get('host') == host
                and maven.get('upstream_engine_revision') == self.selected['upstream_engine_revision'],
                'Stock build dependency resolver returned a different pinned identity')
        self.command('verify-android-engine-artifact-cache', precache)
        gradle_info = self.command('local-gradle-version', [self.gradle, '--version'], capture=True)
        gradle_version = re.search(rb'^Gradle ([0-9.]+)$', gradle_info, re.M)
        require(gradle_version is not None, 'Could not identify the selected local Gradle version')
        self.receipt['build_dependencies'] = {
            'warm_source': 'verified local transfer store' if mirror is not None else warm_origin,
            'live_custom_origin': WARMED_ARTIFACT_ORIGIN,
            'official_maven': artifact_origin(maven['official_maven_url']), 'host': host,
            'patch_tool_sha256': patch['sha256'], 'catalog_sha256': catalog_sha256,
            'gradle_version': gradle_version[1].decode('ascii'),
            'resolver': 'stock hardened Flutter with verified catalog and offline custom tool checks',
        }

    def prepare_apple_build_dependencies(self):
        resolver = [self.flutter, '--no-version-check', 'shorebird-resolve-artifacts']
        tools = {}
        for tool, target in (('patch', ()), ('macos-full-engine', ('--target', 'arm64')),
                             ('macos-full-gen-snapshot', ('--target', 'arm64'))):
            report = json.loads(self.apple_managed_command(
                'verify-managed-apple-' + tool,
                [*resolver, '--tool', tool, '--host', apple.HOST, *target, '--offline'],
                capture=True,
            ))
            require(all(report.get(key) == self.selected[key] for key in ('toolchain_id', 'catalog_sha256')) and
                    report.get('host') == apple.HOST, 'Apple resolver returned an unexpected managed tool')
            path = Path(report['path'])
            require(path.is_absolute(), 'Verified Apple tool path must be absolute')
            canonical = path.resolve(strict=True)
            require(canonical.is_relative_to(self.install), 'Verified Apple tool is outside its canonical installation')
            require(canonical.relative_to(self.install).as_posix() in self.apple_cache.names and
                    canonical.stat().st_size == report['size'] and digest(canonical) == report['sha256'],
                    'Verified Apple tool differs from its protected inventory')
            tools[tool] = {'canonical_path': str(canonical), 'size': report['size'], 'sha256': report['sha256']}
        if self.disposable:
            import p4_guarded_apple as guarded
            engine = tools['macos-full-engine']
            engine['code_sha256'] = guarded.verify_engine_binary(
                Path(engine['canonical_path']), self.args.engine_code_sha256, self.work / 'tmp')
        self.apple_managed_command('verify-managed-apple-interpreter-cache',
                                   [self.flutter, '--no-version-check', 'precache', '--macos', '--offline'])
        self.receipt['build_dependencies'] = {
            'resolution': 'offline verify-only', 'host': apple.HOST, 'tools': tools,
            'catalog_sha256': self.selected['catalog_sha256'], 'engine_archive_route': p4_local_scope.APPLE_ROUTE,
        }

    def apple_managed_command(self, name, command, **options):
        require(self.apple_cache is not None, 'Managed Apple cache verification is required before build commands')
        self.apple_cache.verify()
        if self.disposable and command[0] == self.flutter:
            command = [self.cli, '--flutter', *command[1:]]
        try:
            return self.command(name, command, **options)
        finally:
            self.apple_cache.verify()
            self.event('protected-apple-inventory-verified', step=name, **self.apple_cache.evidence())

    def make_key(self, role):
        seed = secrets.token_bytes(32)
        private = self.work / f'{role}-{uuid.uuid4().hex}.pem'
        write_private(private, provision.private_pem(seed).encode())
        self.private_inputs.append(private)
        public = catalog.ed25519_public_key(seed)
        return ({
            'key_id': release_trust.key_id(public), 'public_key': b64(public),
            'not_before': str(int(time.time()) - 120), 'not_after': str(int(time.time()) + 86400),
        }, signer(role, private))

    def start_database(self):
        if self.args.database != 'postgres':
            self.receipt['database_runtime'] = {'driver': 'sqlite', 'path': str(self.work / 'p4.db')}
            if version := self.receipt['inputs']['server_build'].get('sqlite_module_version'):
                self.receipt['database_runtime']['module'] = f'modernc.org/sqlite {version}'
            return
        pg_bin = self.args.postgres_bin.resolve()
        self.pg_data = self.work / 'postgres'
        self.pg_sock = self.work / 'pg-socket'
        self.pg_sock.mkdir(mode=0o700)
        require(len(os.fsencode(self.pg_sock)) <= 80, 'Use a shorter work path for the private PostgreSQL socket')
        self.pg_port = tcp_port()
        self.pg_bin = pg_bin
        pwfile = self.work / 'pg-password'
        password = secrets.token_urlsafe(32)
        write_private(pwfile, password.encode() + b'\n')
        self.private_inputs.append(pwfile)
        version = self.command('postgres-version', [pg_bin / 'postgres', '--version'], capture=True)
        self.command('postgres-initdb', [pg_bin / 'initdb', '-D', self.pg_data, '--username', 'p4_live',
                                         '--auth', 'scram-sha-256', '--pwfile', pwfile,
                                         '--no-instructions', '--locale', 'C'])
        config = self.pg_data / 'postgresql.auto.conf'
        with config.open('a') as f:
            f.write("listen_addresses = '127.0.0.1'\n")
            f.write("unix_socket_directories = '" + str(self.pg_sock).replace("'", "''") + "'\n")
            f.write(f'port = {self.pg_port}\n')
        postgres = self.spawn('postgres', [pg_bin / 'postgres', '-D', self.pg_data])

        def pg_ready():
            require(postgres.poll() is None, 'Disposable PostgreSQL process exited')
            response = self.command('postgres-readiness', [pg_bin / 'pg_isready', '-h', self.pg_sock,
                                                          '-p', self.pg_port, '-U', 'p4_live'],
                                    timeout=4, capture=True, check=False)
            return response.endswith(b' - accepting connections\n')

        wait_for(pg_ready, 30, 'Disposable PostgreSQL server did not accept connections')
        self.server_env['DATABASE_URL'] = (f'postgres://p4_live:{password}@127.0.0.1:{self.pg_port}'
                                    '/postgres?sslmode=disable')
        self.receipt['database_runtime'] = {'driver': 'postgres', 'version': version.decode('ascii').strip(),
                                            'mode': 'private throwaway server'}

    def start_server(self):
        if self.server is not None:
            self.stop(self.server)
        self.server = self.spawn('go-service', [self.server_bin], env=self.server_env)
        probe = Api(self.go_port, self.client_tls)

        def ready():
            require(self.server.poll() is None, 'Go service exited during initialization')
            try:
                return probe.send('GET', '/health')
            except (OSError, http.client.HTTPException, LifecycleError):
                return False

        health = wait_for(ready, 30, 'Go service readiness timed out')
        require(health.get('status') == 'ok' and health['backend'] == {
            'database': self.args.database, 'storage': 'Local filesystem',
        }, 'Go health reports a different database driver or storage adapter')
        self.event('go-health', status='ready', **health['backend'])

    def service_document(self, app_id=None):
        key_source = self.apple.go_provider_config(b64(self.tls['provider-ca.der'].read_bytes())) if self.apple else {
            'native_master': self.native_master,
        }
        return {
            'audience': self.origin,
            'apps': {} if app_id is None else {app_id: {
                'root': b64(self.release_pin()),
                'minimum_build_delegations': self.selected['min_delegations_version'],
                'releases': {VERSION: {'online_key_id': self.online_key[0]['key_id'],
                                       'signer': self.online_key[1], **key_source}},
            }},
        }

    def start_proxy(self, port=0):
        self.proxy = Recorder(self.go_port, self.client_tls,
                              tls_server(self.tls['ip-leaf.pem'], self.tls['ip-leaf-key.pem']), port)
        self.proxy_thread = threading.Thread(target=self.proxy.serve_forever, daemon=True)
        try:
            if self.apple:
                # No accept loop or TLS handshake runs until the guest has
                # confirmed that its reverse listener is exclusively loopback.
                self.host.connect_runtime(self.proxy.server_port)
        except BaseException:
            self.proxy.server_close()
            raise
        self.proxy_thread.start()

    def bootstrap_service(self):
        self.start_proxy()
        if self.apple:
            self.apple.start_key_service(tls_server(self.tls['provider-ip-leaf.pem'],
                                                    self.tls['provider-ip-leaf-key.pem']))
            self.proxy.authorize_delivery = self.authorize_apple_delivery
        self.port = self.proxy.server_port
        self.origin = f'https://{self.proxy.server_address[0]}:{self.port}'
        self.server_env['SERVER_BASE_URL'] = self.origin
        write_json(self.config, self.service_document())
        self.start_server()
        self.api = Api(self.go_port if self.runtime_profile == 'ios-aot-link' else self.port, self.client_tls)
        session = self.api.send('POST', '/auth/token', {'email': self.admin, 'password': self.admin_password},
                                authenticated=False)
        self.api.token = session['token']
        if session.get('must_change_password'):
            self.api.send('PATCH', '/api/v1/users/me/password',
                          {'current_password': self.admin_password, 'new_password': secrets.token_urlsafe(24)},
                          expected=(204,))
        organization = self.api.send('POST', '/api/v1/organizations', {'name': 'Disposable P4 lifecycle'},
                                     expected=(200, 201))
        created = self.api.send('POST', '/api/v1/apps', {'organization_id': organization['id'],
                                                         'display_name': f'P4 installed {self.fixture_name} fixture'},
                                expected=(201,))
        self.app_id = str(uuid.UUID(created['id']))
        self.app_route = '/api/v1/apps/' + self.app_id
        write_json(self.config, self.service_document(self.app_id))
        self.start_server()
        self.configure_publisher()
        self.role_policy = self.policy()
        write_json(self.work / 'update-role-policy.json', self.role_policy)
        self.receipt['app_id'] = self.app_id
        self.receipt['service_origin'] = self.origin
        if self.apple:
            self.host.validate_runtime()

    def configure_publisher(self):
        manifest = self.store.key('build-manifest')
        self.cli_env = {
            **self.env, 'SHOREBIRD_HOSTED_URL': self.origin,
            'AUTH_SERVICE_URL': self.origin + '/auth',
            'SHOREBIRD_PUBLICATION_CA_FILE': str(self.tls['update-ca.pem']),
            'SHOREBIRD_RELEASE_TRUST': str(self.release_trust_path),
            'SHOREBIRD_TOKEN': 'sb_api_' + self.api.token,
            'SHOREBIRD_BUILD_MANIFEST_SIGNER': json.dumps(signer('build-manifest', self.store.dir / manifest['file'])),
            'SHOREBIRD_BUILD_MANIFEST_SIGNER_KEY_ID': manifest['key_id'],
            'SHOREBIRD_PATCH_ARTIFACT_SIGNER': json.dumps(self.patch_key[1]),
            'SHOREBIRD_PATCH_ARTIFACT_SIGNER_KEY_ID': self.patch_key[0]['key_id'],
            'SHOREBIRD_UPDATE_ROLE_POLICY': str(self.work / 'update-role-policy.json'),
        }
        # Do not inherit credentials to the independently invoked package verifier.
        self.verifier_env = {name: value for name, value in self.cli_env.items()
                             if name not in ('SHOREBIRD_TOKEN', 'JWT_SECRET', 'DATABASE_URL', 'DEFAULT_ADMIN_PASSWORD',
                                             'SHOREBIRD_BUILD_MANIFEST_SIGNER', 'SHOREBIRD_PATCH_ARTIFACT_SIGNER')}

    def policy(self, revoked=()):
        return {'expires_at': str(int(time.time()) + 12 * 60 * 60),
                'roles': {'patch-artifact': [self.patch_key[0]], 'online-selection': [self.online_key[0]]},
                'revoked_key_ids': sorted(revoked)}

    def cli_run(self, step, *argv, capture=False, extra_env=None):
        env = self.cli_env if extra_env is None else {**self.cli_env, **extra_env}
        run = self.apple_managed_command if self.apple else self.command
        operation = argv[0] if self.args.build_diagnostics and not capture and argv[0] in ('release', 'patch') else None
        return run(step, [self.cli, *argv], env=env, cwd=self.project, capture=capture, diagnose_build=operation)

    def write_account_config(self, path):
        self.private_inputs.append(path)
        write_private(path, (
            f'const androidUpdateDiagnostics = {json.dumps(self.platform == "android" and self.args.build_diagnostics)};\n'
            f'const accountCa = {json.dumps(b64(self.tls["update-ca.pem"].read_bytes()))};\n'
            f'const accountUrl = {json.dumps(self.origin + BIND)};\n'
            f'const accountSession = {json.dumps(self.account_session)};\n'
        ).encode())

    def prepare_app(self):
        if self.apple:
            self.cli_env['SHOREBIRD_APPLE_TEAM_IDS'] = apple.TEAM
            self.verifier_env['SHOREBIRD_APPLE_TEAM_IDS'] = apple.TEAM
            account = self.work / 'account_config.dart'
            self.write_account_config(account)
            self.apple.prepare(VERSION, account)
            self.write_yaml()
            return
        self.host = self.android = Android(self)
        self.android.open()
        self.cli_env.update({key: self.env[key] for key in
                             ('ADB_SERVER_SOCKET', 'ADB_MDNS_AUTO_CONNECT', 'ADB_LOCAL_TRANSPORT_MAX_PORT', 'ANDROID_SDK_ROOT',
                              'ANDROID_HOME', 'ANDROID_AVD_HOME', 'ANDROID_USER_HOME')})
        self.verifier_env.update({key: self.cli_env[key] for key in
                                  ('ADB_SERVER_SOCKET', 'ADB_MDNS_AUTO_CONNECT', 'ADB_LOCAL_TRANSPORT_MAX_PORT', 'ANDROID_SDK_ROOT',
                                   'ANDROID_HOME', 'ANDROID_USER_HOME')})
        self.command('stock-flutter-create', [self.flutter, 'create', '--platforms=android',
                                                '--org=dev.open_shorebird', '--project-name=p4_live',
                                                '--no-pub', self.project], env=self.cli_env)
        shutil.copy2(FIXTURE / 'lib/main.dart', self.project / 'lib/main.dart')
        shutil.copy2(FIXTURE / 'android/MainActivity.kt',
                     self.project / 'android/app/src/main/kotlin/dev/open_shorebird/p4_live/MainActivity.kt')
        self.write_account_config(self.project / 'lib/account_config.dart')
        write_private(self.project / 'pubspec.yaml', ANDROID_PUBSPEC.encode())
        manifest = self.project / 'android/app/src/main/AndroidManifest.xml'
        xml = manifest.read_text()
        marker = '    <application'
        require(xml.count(marker) == 1, 'Unexpected stock Android manifest template')
        write_private(manifest, xml.replace(marker, '    <uses-permission android:name="android.permission.INTERNET" />\n'
                                            + marker, 1).encode())
        gradle_properties = self.project / 'android/gradle.properties'
        with gradle_properties.open('a') as f:
            f.write('\norg.gradle.daemon=false\n')
        self.keystore = self.work / 'p4-apk.p12'
        self.keystore_password = self.work / 'apk-password'
        self.private_inputs += [self.keystore, self.keystore_password]
        write_private(self.keystore_password, secrets.token_urlsafe(24).encode() + b'\n')
        self.command('generate-disposable-distribution-signer', [
            self.args.java_home / 'bin/keytool', '-genkeypair', '-storetype', 'PKCS12',
            '-keystore', self.keystore, '-storepass:file', self.keystore_password,
            '-keypass:file', self.keystore_password, '-alias', 'p4-live',
            '-keyalg', 'RSA', '-keysize', '3072', '-validity', '30', '-dname', 'CN=P4 Live Fixture',
        ])
        self.keystore.chmod(0o600)
        cert = self.command('read-disposable-signing-certificate', [
            self.args.java_home / 'bin/keytool', '-exportcert', '-keystore', self.keystore,
            '-storepass:file', self.keystore_password, '-alias', 'p4-live',
        ], capture=True)
        require(len(cert) > 500 and cert[0] == 0x30, 'APK signer DER certificate unavailable')
        self.signer_cert = wire.H(cert)
        self.cli_env['SHOREBIRD_ANDROID_SIGNING_CERT_SHA256'] = self.signer_cert
        self.verifier_env['SHOREBIRD_ANDROID_SIGNING_CERT_SHA256'] = self.signer_cert
        gradle = self.project / 'android/app/build.gradle.kts'
        script = gradle.read_text()
        build_types = '    buildTypes {'
        template = 'signingConfig = signingConfigs.getByName("debug")'
        require(script.count(build_types) == 1 and script.count(template) == 1,
                'Unexpected stock Android signing template')
        password = 'file(' + json.dumps(str(self.keystore_password).replace('$', r'\$')) + ').readText().trim()'
        keystore_path = json.dumps(str(self.keystore).replace('$', r'\$'))
        # Gradle reads the password locally from its private file.
        config = f'''    signingConfigs {{
        create("p4Live") {{
            storeFile = file({keystore_path})
            storePassword = {password}
            keyAlias = "p4-live"
            keyPassword = {password}
        }}
    }}
'''
        write_private(gradle, script.replace(build_types, config + build_types, 1)
                      .replace(template, 'signingConfig = signingConfigs.getByName("p4Live")', 1).encode())
        self.receipt['inputs']['apk_signer_certificate_sha256'] = self.signer_cert
        self.write_yaml()
        self.android.reverse(self.port)

    def write_yaml(self, license_type=None):
        settings = source_settings(self.app_id, self.origin, self.tls['update-ca.der'].read_bytes(), license_type,
                                   interpreter_policy=self.apple.interpreter_policy() if self.apple else None)
        yaml = '\n'.join(f'{name}: {json.dumps(value)}' for name, value in settings.items()) + '\n'
        write_private(self.project / 'shorebird.yaml', yaml.encode())

    def verify_android_yaml(self, archive, expected=None):
        compiled = read_android_yaml(archive)
        return self.verify_packaged_yaml(compiled, archive.suffix, expected=expected)

    def verify_packaged_yaml(self, compiled, archive_kind, expected=None):
        if expected is not None:
            require(compiled == expected, 'Compiled patch policy differs from the admitted final host')
        record = wire.verify_package_yaml(
            compiled, self.release_pin(), self.authority.release, self.target,
            int(time.time()), minimum=self.selected['min_delegations_version'], production=True,
        )
        policy = wire._compiled_yaml(compiled.split(b'\nshorebird_build_manifest: ', 1)[0])
        runtime = self.apple.interpreter_policy() if self.apple else {'aot_patch_runtime_mode': 'native-aot'}
        require(all(policy.get(key) == value for key, value in runtime.items()) and
                (not self.apple or policy.get('aot_patch_full_replacement') is True) and
                policy.get(CA_YAML) == b64(self.tls['update-ca.der'].read_bytes()) and
                policy.get('base_url') == self.origin and policy.get('auto_update') is False and
                'aot_patch_license_type' not in policy,
                'Compiled policy differs from this fixture scope')
        self.event(f'verified-compiled-{self.platform}-policy', archive_kind=archive_kind,
                   yaml_sha256=wire.H(compiled), manifest_sha256=self.target['manifest_sha256'],
                   signer_key_id=record.manifest['signer_key_id'])
        return compiled

    def authority_sign(self, request_dir, output, *, draft=False):
        prereq = json_file(request_dir / 'preconditions.json')
        command = [
            PYTHON, ROOT / 'scripts/selection_v3_issue.py', 'issue', '--pin', self.release_pin_path,
            '--trust', request_dir / 'trust.json', '--request', request_dir / 'request.json',
            '--registry-dir', self.work / 'issuer-registry', '--evidence', request_dir / 'evidence.json',
            '--minimum-build-delegations', str(self.selected['min_delegations_version']),
            '--expected-generation', prereq['expected_generation'], '--output', output,
        ]
        if prereq['expected_delegation_sha256'] is not None:
            command += ['--expected-delegation-sha256', prereq['expected_delegation_sha256']]
        if draft:
            verifier = [str(self.cli), 'release-package-verify', '--request-dir', str(request_dir)]
            command += ['--draft-platform', self.platform, '--package-verifier', json.dumps(verifier)]
        for key in self.store.keys('root'):
            external = signer('root', self.store.dir / key['file'])
            command += ['--signer', key['key_id'] + '=' + json.dumps(external)]
        run = self.apple_managed_command if self.apple and draft else self.command
        run('independent-update-authority-approval', command, cwd=self.project, env=self.verifier_env)
        return json_file(output)

    def read_authority(self, previous=None):
        response = self.api.send('GET', self.release_route + '/update-authority')
        self.authority = wire.verify_authority(response['delegation'], response['trust'], self.release_pin(),
                                                int(time.time()), previous=previous, production=True, live=True,
                                                minimum=self.selected['min_delegations_version'])
        require(len(self.authority.targets) == 1, 'Expected one measured live target')
        self.target_id, self.target = next(iter(self.authority.targets.items()))
        require(self.target['platform'] == self.platform and self.target['arch'] == ARCH and
                self.target['runtime_profile'] == self.runtime_profile and
                (not self.apple or (self.target['host_abi_hash'] is not None and
                                    self.target['supplement'] is not None)),
                'Released target differs from the live host and runtime')
        self.receipt['target'] = {'id': self.target_id, **self.target}
        self.event('verified-release-authority', generation=self.authority.generation,
                   delegation_sha256=self.authority.signed.digest, target_id=self.target_id)
        return response

    def checked_release(self, status):
        releases = self.api.send('GET', self.app_route + '/releases')['releases']
        require(len(releases) == 1, 'Expected exactly one release')
        release = releases[0]
        require(release['selection_protocol'] == 3 and release['version'] == VERSION and
                release['id'] == self.receipt.get('release_id', release['id']),
                'Expected the same protocol-3 release')
        # Protocol 3 derives draft status from artifacts before a legacy status row exists.
        platforms = release.get('platforms')
        details = platforms.get(self.platform) if isinstance(platforms, dict) else None
        legacy = release.get('platform_statuses', {})
        require(isinstance(details, dict) and details.get('status') == status and
                isinstance(legacy, dict) and legacy.get(self.platform, status) == status,
                f'Expected {self.platform} release status {status}')
        return release

    def release(self):
        request_dir = self.work / 'release-approval'
        request_dir.mkdir(mode=0o700)
        external = getattr(self.apple, 'external_signing', None)
        if external or self.disposable:
            self.cli_run('stock-interpreter-release', 'release', self.platform, '--stage-only', '--no-codesign',
                         '--', '--target-platform=darwin-arm64', '--no-pub')
        elif self.apple:
            self.cli_run('stock-interpreter-release', 'release', self.platform, '--codesign',
                         '--authority-work-dir', str(request_dir),
                         '--', '--target-platform=darwin-arm64', '--no-pub')
        else:
            self.cli_run('stock-native-release', 'release', 'android', '--artifact', 'apk',
                         '--target-platform', 'android-arm64', '--authority-work-dir', str(request_dir))
        staged = self.checked_release('draft')
        self.release_route = self.app_route + '/releases/' + str(staged['id'])
        self.receipt['release_version'] = VERSION
        self.receipt['release_id'] = staged['id']
        if external or self.disposable:
            built = self.project / 'build/macos/Build/Products/Release' / self.apple_name
            self.distribution = self.work / self.apple_name
            if self.disposable:
                self.apple.sign_app(built)
                self.command('copy-signed-disposable-release', ['/usr/bin/ditto', built, self.distribution])
                self.receipt['apple_disposable']['distribution_measurements'] = self.apple.verify_signed_app(
                    self.distribution)
            else:
                self.receipt['dalimaster']['distribution_measurements'] = external.exchange(
                    'release', built, self.distribution, self.apple.verify_signed_app,
                )
        else:
            hosts = json_file(request_dir / 'final-hosts.json')
            host = Path(hosts.get(f'{self.platform}/{ARCH}', hosts.get(self.platform, '')))
            suffix = '.app' if self.apple else '.apk'
            require(host.is_absolute() and host.resolve().is_relative_to(self.project) and host.suffix == suffix,
                    'Stock release did not report its signed final host')
        if self.apple and not (external or self.disposable):
            self.distribution = self.work / apple.APP_NAME
            self.command('copy-signed-dalimaster-release', ['/usr/bin/ditto', host, self.distribution])
            self.receipt['dalimaster']['distribution_measurements'] = self.apple.verify_signed_app(self.distribution)
        elif not self.apple:
            self.distribution = self.work / 'published-release.apk'
            shutil.copyfile(host, self.distribution)
            require(self.android.apk_signer(self.distribution) == self.signer_cert, 'Release APK signer differs')
        envelope = self.work / 'approved-release.json'
        finalize = ('release-finalize', '--platform', self.platform, '--release-version', VERSION, '--arch', ARCH,
                    '--final-host', f'{self.platform}={self.distribution}', '--authority-work-dir', str(request_dir))
        if external or self.disposable:
            self.cli_run('stock-prepare-external-host-approval', *finalize)
            hosts = json_file(request_dir / 'final-hosts.json')
            require(hosts.get(f'{self.platform}/{ARCH}', hosts.get(self.platform)) == str(self.distribution),
                    'Stock package verifier did not bind the externally signed final host')
            self.checked_release('draft')
        self.authority_sign(request_dir, envelope, draft=True)
        self.cli_run('stock-release-finalize', *finalize, '--authority-envelope', str(envelope))
        self.checked_release('active')
        self.authority_document = self.read_authority()
        if self.apple:
            self.installed_yaml = self.verify_packaged_yaml(
                (self.distribution / apple.PACKAGED_YAML).read_bytes(), '.app',
            )
            require(self.apple.native_source_snapshot() == self.apple.source_snapshot,
                    'Stock release changed the isolated native or pinned dependency source inputs')
        else:
            apk = self.distribution
            self.installed_yaml = self.verify_android_yaml(apk)
            self.receipt['apk'] = {'path': str(apk), 'sha256': digest(apk), 'bytes': apk.stat().st_size}

    def publish(self, variant, content):
        self.write_yaml('paid')
        work = self.work / ('publish-' + variant)
        work.mkdir(mode=0o700)
        external = getattr(self.apple, 'external_signing', None)
        try:
            patch_args = ('patch', self.platform, '--release-version', VERSION, '--track', 'stable', '--variant',
                          variant, '--publication-work-dir', str(work), '--allow-build-flag-diffs',
                          '--dart-define=P4_CONTENT=' + content)
            if self.apple:
                key = secrets.token_bytes(32)
                key_id = self.apple.artifact_key_ids[variant]
                self.cli_run('stock-patch-' + variant, *patch_args,
                             '--no-codesign' if external or self.disposable else '--codesign',
                             '--', '--target-platform=darwin-arm64', '--no-pub',
                             extra_env={'SHOREBIRD_AOT_PATCH_KEY_ID': key_id, 'SHOREBIRD_AOT_PATCH_KEY_HEX': key.hex()})
            else:
                self.cli_run('stock-patch-' + variant, *patch_args)
        finally:
            self.write_yaml()
        if self.apple:
            built = self.project / 'build/macos/Build/Products/Release' / self.apple_name
            if external:
                signed = external.root / variant / apple.APP_NAME

                def verify_comparison_app(app):
                    evidence = self.apple.verify_signed_app(app)
                    require(evidence['libusb_arm64_cdhash'] ==
                            self.receipt['dalimaster']['distribution_measurements']['libusb_arm64_cdhash'],
                            'Apple patch changed the signed ARM64 libusb code')
                    return evidence, self.apple.verify_comparison(
                        app, self.installed_yaml, self.target, self.authority.release, self.release_pin(),
                        self.selected['min_delegations_version'],
                    )

                # The slot directory is created by the exchange before it places the copy.
                measured, record = external.exchange(variant, built, signed, verify_comparison_app)
                shutil.rmtree(signed)
            else:
                if self.disposable:
                    self.apple.sign_app(built)
                measured = self.apple.verify_signed_app(built)
                record = self.apple.verify_comparison(
                    built, self.installed_yaml, self.target, self.authority.release, self.release_pin(),
                    self.selected['min_delegations_version'],
                )
            if self.disposable:
                require(measured['engine_code_sha256'] == self.args.engine_code_sha256 ==
                        self.receipt['apple_disposable']['distribution_measurements']['engine_code_sha256'],
                        'The macOS comparison app has different interpreter code')
            else:
                require(measured['libusb_arm64_cdhash'] ==
                        self.receipt['dalimaster']['distribution_measurements']['libusb_arm64_cdhash'],
                        'Apple patch changed the signed ARM64 libusb code')
            self.event('verified-macos-comparison-policy', **record)
            require(self.apple.native_source_snapshot() == self.apple.source_snapshot,
                    'Apple patch changed the native or pinned dependency source inputs')
        else:
            patch_aab = self.project / 'build/app/outputs/bundle/release/app-release.aab'
            self.verify_android_yaml(patch_aab, expected=self.installed_yaml)
        patches = self.api.send('GET', self.release_route + '/patches')['patches']
        old = {item['patch_id'] for item in self.patches.values()}
        new = [item for item in patches if item['patch_id'] not in old]
        require(len(new) == 1 and any(item['arch'] == ARCH and item['platform'] == self.platform
                                      for item in new[0]['artifacts']),
                'Stock patch did not publish the expected measured target artifact')
        self.patches[variant] = {name: new[0][name] for name in ('patch_id', 'patch_number')}
        if self.apple:
            journal = json_file(work / 'publication.json')
            signed = wire.verify_statement(journal['envelopes'][ARCH], self.authority, int(time.time()))
            require(signed.payload['patch_number'] == str(new[0]['patch_number']) and
                    signed.payload['variant_id'] == variant and signed.payload['license_type'] == 'paid' and
                    signed.payload['signer_key_id'] == self.patch_key[0]['key_id'],
                    'Interpreter statement differs from the independently signed published patch')
            self.apple.keys.remember(signed, key_id, key)
            self.event('verified-interpreter-artifact', variant=variant, statement_sha256=signed.digest,
                       artifact_sha256=signed.payload['artifact']['sha256'],
                       transport_sha256=signed.payload['transport']['sha256'], key_id=key_id,
                       signer_key_id=signed.payload['signer_key_id'])
        self.event('published-patch', variant=variant, **self.patches[variant])

    def cas(self, *, version=False):
        fields = {'expected_generation': self.authority.generation,
                  'expected_delegation_sha256': self.authority.signed.digest, 'request_id': str(uuid.uuid4())}
        if version:
            fields['version'] = 3
        return fields

    def check(self, traffic, expected=None):
        require(traffic.selection is not None and traffic.query is not None, 'Expected live signed check response')
        wire.validate('check-request', traffic.query)
        wire.validate('check-response', traffic.selection)
        query = traffic.query['request']
        outer = traffic.selection
        verified = wire.verify_authority(outer['delegation'], outer['trust'], self.release_pin(),
                                         int(time.time()), production=True, live=True,
                                         minimum=self.selected['min_delegations_version'])
        require(verified.signed.digest == self.authority.signed.digest, 'Device response used unexpected authority')
        selection, statement, outcome = wire.verify_selection(outer['selection'], outer['statement'],
                                                                verified, query, int(time.time()))
        if expected is not None:
            require(outcome == expected, f'Expected live signed {expected} selection')
        grant = selection.payload['grant']
        descriptor = grant['descriptor']
        self.event('signed-device-check', phase=self.phase, generation=grant['generation'], epoch=descriptor['epoch'],
                   grant_sha256=selection.payload['grant_sha256'], request_protocol=traffic.query['selection_protocol'],
                   request_datatypes={key: type(value).__name__ for key, value in query.items()},
                   outcome=outcome, target=descriptor['target']['kind'], patch_number=descriptor['target']['patch_number'],
                   statement_sha256=grant['statement_sha256'],
                   installed_sha256=statement.payload['artifact']['sha256'] if statement else None,
                   signer_key_id=selection.payload['signer_key_id'], operations=traffic.operations)
        return grant, selection.payload['grant_sha256'], query

    def authorize_apple_delivery(self, wrapped_query, response):
        query = wrapped_query['request']
        verified = wire.verify_authority(response['delegation'], response['trust'], self.release_pin(),
                                         int(time.time()), production=True, live=True,
                                         minimum=self.selected['min_delegations_version'])
        require(verified.signed.digest == self.authority.signed.digest,
                'Publisher key service got an unexpected release authority')
        selection, statement, outcome = wire.verify_selection(
            response['selection'], response['statement'], verified, query, int(time.time()),
        )
        if outcome != 'patch':
            self.apple.keys.clear_authorization()
            return
        binding = getattr(self, 'binding', None)
        if statement is not None:
            require(binding is not None and query['client_id_hash'] == self.installation,
                    'The patch check has no matching app-account binding')
        deadline = min(int(selection.payload['issued_at']) + 300, int(verified.signed.payload['expires_at']))
        self.apple.keys.authorize(query, selection.payload['grant'], binding, statement, deadline)

    def bind(self, authorization, raw):
        try:
            if not hmac.compare_digest(authorization, 'Bearer ' + self.account_session):
                return 403, {}
            public = wire.decode(raw, 8192)
            required = {
                'app_id': self.app_id, 'release_version': VERSION, 'target_id': self.target_id,
                'client_id_hash': self.installation, 'generation': self.authority.generation,
                'delegation_sha256': self.authority.signed.digest,
            }
            require(set(public) == {*required, 'installation_key_id', 'public_key'} and
                    all(public[name] == value for name, value in required.items()),
                    'Account enrollment does not match this test installation')
            _, point_id = wire.public_point(public['public_key'])
            require(public['installation_key_id'] == point_id,
                    'Account enrollment public point ID differs')
            if getattr(self, 'binding', None) is not None:
                require(public == self.binding_context, 'Fixture account binding cannot change')
                return 200, self.binding
            request = {**self.cas(), 'target_id': self.target_id, 'subject_ref': self.subject_ref,
                       'entitlement_revision': 'p4-enrollment', 'public_key': public['public_key'],
                       'expected_binding_revision': '0'}
            wire.validate('binding-request', request)
            reply = self.api.send('PUT', self.release_route + '/installation-bindings/' + self.installation,
                                  request, expected=(200, 201))
            wire.validate('binding-response', reply)
            require(reply['request_id'] == request['request_id'] and
                    reply['installation_key_id'] == public['installation_key_id'] and
                    reply['generation'] == request['expected_generation'] and
                    reply['delegation_sha256'] == request['expected_delegation_sha256'],
                    'Binding receipt does not match authenticated account request')
            self.binding_context = public
            self.binding = reply
            self.event('authorized-enrollment', binding_revision=reply['binding_revision'],
                       installation_key_id=reply['installation_key_id'])
            return 200, reply
        except (ValueError, KeyError, TypeError, OSError, LifecycleError, wire.WireError,
                http.client.HTTPException):
            return 403, {}

    def assign(self, variant, *, until=None, denied=False):
        grant, grant_hash = self.current_grant
        body = {**self.cas(version=True), 'target_id': self.target_id,
                'client_id_hash': self.installation, 'channel': 'stable', 'variant_id': variant,
                'entitlement_revision': 'p4-fixture-' + uuid.uuid4().hex,
                'not_before': str(int(time.time())), 'offline_valid_until': str(until) if until is not None else None,
                'expected_epoch': grant['descriptor']['epoch'], 'expected_grant_sha256': grant_hash}
        wire.validate('assignment-request', body)
        receipt = self.api.send('POST', self.release_route + '/selections', body,
                                expected=(403,) if denied else (200, 201))
        if denied:
            require(receipt.get('code') == 'entitlement_denied', 'Unenrolled denial reason differs')
        else:
            wire.validate('assignment-response', receipt)
            require(receipt['request_id'] == body['request_id'] and
                    receipt['grant']['descriptor']['variant_id'] == variant,
                    'Assignment receipt differs from requested entitlement')
            self.current_grant = receipt['grant'], receipt['grant_sha256']
            if self.apple:
                self.apple.keys.clear_authorization()
            self.event('api-assignment', variant=variant, generation=receipt['generation'],
                       epoch=receipt['grant']['descriptor']['epoch'], grant_sha256=receipt['grant_sha256'],
                       offline_valid_until=receipt['grant']['descriptor']['offline_valid_until'])

    def set_patch_eligibility(self, variant, action):
        patch = self.patches[variant]
        patch_id, number = patch['patch_id'], patch['patch_number']
        raw = self.cli_run(f'stock-patch-{action}', 'patches', action, '--app-id', self.app_id,
                           '--release-version', VERSION, '--patch-number', str(number), '--json', capture=True)
        result = json.loads(raw)
        expected = {'app_id': self.app_id, 'release_version': VERSION, 'patch_number': number, 'action': action}
        payload = result['data']
        require(result['status'] == 'success' and all(payload.get(key) == value for key, value in expected.items()),
                'Stock patch action returned a different release or patch')
        receipt = payload['receipt']
        wire.validate('patch-eligibility-response', receipt)
        require(receipt['generation'] == self.authority.generation and
                receipt['delegation_sha256'] == self.authority.signed.digest and
                receipt['patch_id'] == str(patch_id) and receipt['action'] == action,
                'Stock patch action receipt differs from the admitted authority')
        patches = self.api.send('GET', self.release_route + '/patches')['patches']
        recorded = [item for item in patches if item['patch_id'] == patch_id and item['patch_number'] == number]
        rolled_back = action == 'rollback'
        require(len(recorded) == 1 and recorded[0]['is_rolled_back'] is rolled_back,
                'The Go service did not record the stock patch action')
        self.event('stock-patch-eligibility', action=action, patch_id=patch_id,
                   generation=receipt['generation'], request_id=receipt['request_id'])

    def launch(self, action, expected_content, *, fault=None, held_authority=None, ui=False):
        self.proxy.current = DeviceTraffic(fault, held_authority)
        if self.apple:
            self.apple.keys.clear_authorization()
        event = self.host.report(self.host.start(action), self.phase, ui=ui)
        self.observe_launch(event, expected_content)
        return event, self.proxy.current

    def observe_launch(self, event, expected_content):
        expected_patch = 0 if expected_content == 'base' else self.patches[expected_content]['patch_number']
        require(event['content'] == expected_content and event['running'] == expected_patch,
                f'Cold launch did not run expected {expected_content} content')
        self.event('device-traffic-summary', phase=self.phase, attempts=self.proxy.current.attempts,
                   operations=self.proxy.current.operations, fault=self.proxy.current.mutation)

    def android_repair_launch(self, action, expected_content, *, fault=None):
        traffic = self.proxy.current = DeviceTraffic(fault)
        stamp = self.android.command('record-log-boundary', 'shell', 'date', '+%s.%N', capture=True).strip()
        require(re.fullmatch(rb'[0-9]+\.[0-9]{9}', stamp), 'Android log boundary unavailable')
        process = self.android.start(action)
        event, text = self.android.observation(process, self.phase, ui=True, since=stamp.decode('ascii'))
        self.observe_launch(event, expected_content)
        return event, text, traffic

    def synchronize(self, traffic, expected=None):
        grant, digest_value, query = self.check(traffic, expected)
        require(query['client_id_hash'] == self.installation, 'Device installation changed unexpectedly')
        self.current_grant = grant, digest_value
        return grant

    def cold_offline(self, expected_content):
        if self.apple:
            return self.cold_offline_apple(expected_content)
        self.android.offline()
        try:
            event, traffic = self.launch('probe', expected_content, ui=True)
            require(not traffic.attempts, 'Offline observation reached the device service')
            return event
        finally:
            self.android.reverse(self.port)

    def cold_offline_apple(self, expected_content):
        self.host.stop_app()
        self.host.disconnect_runtime()
        old_proxy = self.proxy
        old_proxy.current = DeviceTraffic()
        self.proxy.shutdown()
        self.proxy.server_close()
        self.proxy_thread.join(timeout=10)
        self.stop(self.server)
        self.server = None
        self.apple.stop_key_service()
        self.apple.keys.clear_authorization()
        try:
            for port in (self.port, self.go_port, self.apple.key_port):
                with socket.socket() as probe:
                    probe.settimeout(3)
                    require(probe.connect_ex(('127.0.0.1', port)) != 0,
                            'Owned Apple fixture HTTPS endpoint remained reachable during cold launch')
            event = self.host.report(self.host.start('probe'), self.phase, ui=True)
            require(event['integrity']['outcome'] == 'passed', 'Offline signed macOS app failed startup admission')
            self.observe_launch(event, expected_content)
            self.event('offline-apple-launch', owned_update_and_publisher_services='stopped',
                       process_id=event['process_id'])
            return event
        finally:
            self.start_proxy(self.port)
            self.proxy.bind_installation = old_proxy.bind_installation
            self.proxy.authorize_delivery = old_proxy.authorize_delivery
            self.proxy.storage_authorization = old_proxy.storage_authorization
            self.apple.start_key_service(tls_server(self.tls['provider-ip-leaf.pem'],
                                                    self.tls['provider-ip-leaf-key.pem']))
            self.start_server()
            self.host.validate_runtime()

    def assert_storage_credentials(self):
        recorded = self.proxy.storage_authorization
        require(recorded and not any(recorded), 'Go storage access included an account Authorization header')
        self.event('storage-authorization-observation', requests=len(recorded), authorization_header_seen=False)

    def check_apple_key_service(self, since, *, expected):
        if self.apple:
            attempts, matching, returned = self.apple.keys.activity_since(since)
            if expected is None:
                require(attempts == 0 and not matching and not returned,
                        'Refused update reached the publisher key service')
            else:
                require(attempts == len(matching) == len(returned) > 0 and
                        all(row == (200, expected) for row in matching) and set(returned) == {expected},
                        'Published key was not resolved for the exact approved interpreter statement')
            self.event('publisher-key-requests', phase=self.phase, http_requests=attempts,
                       completed_key_response_statements=returned, authorized_and_denied_resolutions=[
                {'status': status, 'statement_sha256': statement or None} for status, statement in matching
            ], provider_ca_sha256=self.receipt['inputs']['interpreter_provider_ca_sha256'])

    def verify_refused_signer(self, traffic):
        require(traffic.refused_selection is not None, 'Missing deliberately unauthorized selection')
        try:
            wire.verify_selection(traffic.refused_selection, traffic.selection['statement'], self.authority,
                                  traffic.query['request'], int(time.time()))
        except wire.WireError as error:
            require(error.code == 'signer_role', 'Unauthorized selection did not exercise signer-role refusal')
        else:
            raise LifecycleError('Independent verifier accepted an unauthorized selection')

    @staticmethod
    def check_installed_grant(observed, expected):
        grant, grant_hash = expected
        descriptor = grant['descriptor']
        selection = observed.get('selection') or {}
        require(selection.get('generation') == grant['generation'] and
                selection.get('epoch') == descriptor['epoch'] and selection.get('grant_sha256') == grant_hash and
                selection.get('patch_number') == descriptor['target']['patch_number'],
                'Installed durable grant differs from the authenticated assignment')

    def check_paid_update(self, variant, assigned, event, traffic, key_checks, *, activated=None):
        grant = self.synchronize(traffic, 'patch')
        number = self.patches[variant]['patch_number']
        require(self.current_grant == assigned and grant['descriptor']['offline_valid_until'] is None and
                grant['descriptor']['target']['patch_number'] == str(number) and
                event['next'] == number and 200 in traffic.statuses('redeem') and
                event['provider']['wrapping'] and event['provider']['wrapped_entries'] >= 1,
                'Paid update lacks the assigned grant, key redemption or next patch')
        if self.disposable:
            require(type(event['result']) is int and event['result'] == 1 and
                    (event['selection'] or {}).get('next_reason') == 'ready',
                    'Paid macOS update did not install the selected patch')
        if 200 not in traffic.statuses('delivery'):
            # Interpreter ciphertext can outlive its grant. Only a previously activated
            # artifact can satisfy a regrant without a new transfer.
            require(self.disposable and activated is not None and
                    'delivery' not in traffic.attempts and not traffic.statuses('delivery'),
                    'Paid update lacks a successful delivery')
            previous, previous_hash = activated
            require(grant['generation'] == previous['generation'] and assigned[1] != previous_hash and
                    int(grant['descriptor']['epoch']) > int(previous['descriptor']['epoch']) and
                    grant['statement_sha256'] == previous['statement_sha256'] and
                    grant['descriptor']['target'] == previous['descriptor']['target'] and
                    all(traffic.statuses(op) == [200] and traffic.attempts.count(op) == 1
                        for op in ('authority', 'check', 'challenge', 'redeem')),
                    'Paid regrant lacks the activated artifact or a fresh key exchange')
        self.check_apple_key_service(key_checks, expected=grant['statement_sha256'])
        self.check_installed_grant(event, assigned)

    def apply_paid(self, variant, from_content, *, activated=None):
        self.assign(variant)
        assigned = self.current_grant
        key_checks = self.apple.keys.checkpoint() if self.apple else None
        event, traffic = self.launch('update', from_content)
        self.check_paid_update(variant, assigned, event, traffic, key_checks, activated=activated)
        cold, _ = self.launch('probe', variant, ui=True)
        self.check_installed_grant(cold, assigned)
        return assigned

    def rotate(self):
        previous = self.authority
        revoked_key = self.online_key[0]['key_id']
        self.online_key = self.make_key('online-selection')
        policy = self.policy((*previous.revoked, revoked_key))
        req = {
            **policy, 'release': previous.release, 'targets': list(previous.targets.values()),
            'issued_at': str(int(time.time())),
        }
        renewal = self.work / f'renewal-after-generation-{previous.generation}'
        renewal.mkdir(mode=0o700)
        write_json(renewal / 'request.json', req)
        write_json(renewal / 'trust.json', self.authority_document['trust'])
        write_json(renewal / 'evidence.json', {})
        write_json(renewal / 'preconditions.json', {'expected_generation': previous.generation,
                                                   'expected_delegation_sha256': previous.signed.digest})
        envelope = self.authority_sign(renewal, renewal / 'approved.json')
        if self.apple:
            self.host.stop_app()
            self.apple.keys.clear_authorization()
        else:
            self.android.command('stop-app-before-key-rotation', 'shell', 'am', 'force-stop', PACKAGE)
        self.api.send('PUT', self.release_route + '/update-authority',
                      {'expected_generation': previous.generation, 'expected_delegation_sha256': previous.signed.digest,
                       'trust': self.authority_document['trust'], 'delegation': envelope, 'packages': []},
                      expected=(200, 201))
        write_json(self.config, self.service_document(self.app_id))
        self.start_server()
        self.authority_document = self.read_authority(previous)
        require(revoked_key in self.authority.revoked and
                int(self.authority.generation) == int(previous.generation) + 1,
                'Authority rotation did not revoke the old online key')
        self.event('online-signer-revocation', prior_key_id=revoked_key,
                   active_key_id=self.online_key[0]['key_id'], generation=self.authority.generation)

    def observe_revocation(self, fault):
        former_authority = self.authority
        old_head = {field: self.authority_document[field] for field in ('trust', 'delegation')}
        old_grant = self.current_grant
        self.rotate()
        key_checks = self.apple.keys.checkpoint() if self.apple else None
        refused, traffic = self.launch('update', 'paid-first', fault=fault, held_authority=old_head)
        self.check(traffic, 'patch')
        first = traffic.first_query or traffic.query
        require(traffic.held_authority_served and
                first['request']['prior']['generation'] == former_authority.generation and
                first['request']['prior']['grant_sha256'] == old_grant[1],
                'Faulted response was not the first evidence of the new authority')
        if fault == 'revocation-with-forged-selection':
            self.verify_refused_signer(traffic)
        require(refused['result'] == -1 and refused['next'] == 0
                and not {'challenge', 'redeem', 'delivery'}.intersection(traffic.attempts),
                'Invalid revocation selection reached download or provisioning')
        offline = self.cold_offline('base')
        self.check_apple_key_service(key_checks, expected=None)
        state = offline['selection'] or {}
        require(state.get('generation') == self.authority.generation and state.get('epoch') == '0' and
                state.get('grant_sha256') is None and state.get('next_reason') == 'no_authorization',
                'Cold device did not preserve revocation and discard the previous grant')
        self.event('revocation-before-invalid-selection', fault=fault,
                   former_generation=former_authority.generation, generation=self.authority.generation,
                   previous_grant_sha256=old_grant[1], cold_boot='base', provider_callbacks='unobserved')

    def recover_revoked_authority(self, *, missing_variant=None):
        assigned = self.current_grant
        key_checks = self.apple.keys.checkpoint() if missing_variant else None
        recovered, traffic = self.launch('update', 'base')
        if missing_variant:
            self.check_paid_update(missing_variant, assigned, recovered, traffic, key_checks)
            self.check_installed_grant(self.cold_offline(missing_variant), assigned)
            return
        self.synchronize(traffic, 'patch')
        require(200 in traffic.statuses('redeem') and recovered['next'] == self.patches['paid-first']['patch_number'],
                'Current authority and delivery did not recover the paid patch')
        self.check_installed_grant(self.cold_offline('paid-first'), self.current_grant)

    def entitlement_resolution_race(self):
        self.assign('paid-second')
        grant = self.current_grant[0]
        self.proxy.current = traffic = DeviceTraffic('entitlement-race' if not self.apple else None)
        if self.apple:
            statement = grant['statement_sha256']
            checkpoint = self.apple.keys.checkpoint()
            with self.apple.keys.hold_resolution(statement) as held:
                process = self.host.start('update')
                require(held.entered.wait(self.args.observation_timeout),
                        'Go did not reach the authorized publisher key response barrier')
                self.assign('free')
            self.observe_resolution_race(process, traffic)
            self.check_apple_key_service(checkpoint, expected=statement)
            require(traffic.redemption_denial == 'entitlement_denied',
                    'Go did not refuse the completed resolver response for the changed entitlement')
            self.event('entitlement-race', barrier='publisher-key-response', operations=traffic.operations,
                       redemption_status=403, denial_code=traffic.redemption_denial,
                       device_provider_callbacks='unobserved')
        else:
            process = self.host.start('update')
            try:
                require(traffic.race_entered.wait(self.args.observation_timeout),
                        'Provider did not reach the live proof redemption barrier')
                self.assign('free')
            finally:
                traffic.race_resume.set()
            self.observe_resolution_race(process, traffic)
            self.event('entitlement-race', barrier='before-proof-redemption', operations=traffic.operations,
                       redemption_status=403)
        _, base = self.launch('update', 'base')
        self.synchronize(base, 'base')

    def observe_resolution_race(self, process, traffic):
        refused = self.host.report(process, self.phase)
        require(refused['content'] == 'paid-first' and refused['next'] == 0 and
                traffic.statuses('redeem') == [403], 'Stale proof survived the entitlement change')

    def run(self):
        self.preflight()
        with self.stage('verified-build-dependencies', 'stock-managed-flutter'):
            self.prepare_build_dependencies()
        if self.args.preflight_only:
            self.status = 'input-ready'
            self.receipt['evidence_class'] = 'input-validation'
            return
        with self.stage('database-and-https-service', 'actual-go-service'):
            self.start_database()
            self.bootstrap_service()
        with self.stage('stock-release-and-finalize', 'stock-publisher'):
            self.prepare_app()
            self.release()
        with self.stage('clean-installed-signed-base'):
            self.host.install(self.distribution, initial=True)
            event, traffic = self.launch('update', 'base', ui=True)
            grant, grant_hash, query = self.check(traffic, 'base')
            self.current_grant = grant, grant_hash
            self.installation = query['client_id_hash']
            check_clean_base(event, traffic)
        with self.stage('stock-patch-finalization-and-mapping', 'stock-publisher'):
            self.publish('paid-first', 'paid-first')
            self.publish('paid-second', 'paid-second')
            require(self.patches['paid-first']['patch_number'] < self.patches['paid-second']['patch_number'],
                    'Expected independently published increasing patch numbers')
        with self.stage('paid-assignment-before-enrollment', 'authenticated-api-and-installed-host'):
            self.assign('paid-first', denied=True)
            event, traffic = self.launch('update', 'base')
            self.synchronize(traffic, 'base')
            require(event['result'] == 0 and not event['provider']['signing'] and not traffic.statuses('redeem'),
                    'Unenrolled device obtained a key')
        with self.stage('account-binding-and-provider-proof'):
            self.proxy.bind_installation = self.bind
            event, traffic = self.launch('enroll', 'base', fault='capture-enrollment')
            require(event['result'] is True and bool(getattr(self, 'binding', None)) and
                    event['provider']['signing'] and not event['provider']['wrapping'] and
                    traffic.statuses('challenge') == [200] and traffic.statuses('redeem') == [200] and
                    traffic.redemption is not None, 'Provider enrollment did not prove the authorized binding')
            signed = traffic.redemption
            traffic.redemption = None
            require(signed['challenge']['action'] == 'enroll' and
                    signed['challenge']['binding_revision'] == self.binding['binding_revision'],
                    'Enrollment proof scope differs from binding receipt')
            replayed = self.api.send('POST', REDEEM, signed, expected=(403,), authenticated=False)
            require(replayed.get('code') == 'challenge_invalid', 'Previously consumed proof was not refused')
            self.event('enrollment-proof-replay', status=403, code='challenge_invalid')
        with self.stage('invalid-selection-signer-and-protocol'):
            base_grant = self.current_grant
            self.assign('paid-first')
            baseline = event['provider']
            for fault in ('wrong-signer', 'downgrade'):
                key_checks = self.apple.keys.checkpoint() if self.apple else None
                refused, traffic = self.launch('update', 'base', fault=fault)
                self.check(traffic, 'patch')  # Independently verifies the pre-fault response.
                if fault == 'wrong-signer':
                    self.verify_refused_signer(traffic)
                require(refused['result'] == -1 and refused['next'] == 0 and refused['provider'] == baseline and
                        traffic.attempts.count('check') == 1 and
                        not {'challenge', 'redeem', 'delivery'}.intersection(traffic.attempts),
                        'Refused response reached download or key provisioning')
                self.check_installed_grant(refused, base_grant)
                self.check_installed_grant(self.cold_offline('base'), base_grant)
                self.check_apple_key_service(key_checks, expected=None)
            self.event('refusal-observation', provider_callbacks='unobserved',
                       key_metadata='unchanged', provisioning_http_attempts=0)
        with self.stage('paid-patch-reconstruction-and-perpetual-offline'):
            assigned = self.apply_paid('paid-first', 'base')
            self.check_installed_grant(self.cold_offline('paid-first'), assigned)
            self.assert_storage_credentials()
        with self.stage('entitlement-change-during-publisher-key-resolution' if self.apple else
                        'entitlement-change-between-proof-and-redemption'):
            self.entitlement_resolution_race()
        with self.stage('higher-variant-then-authorized-lower-patch'):
            self.apply_paid('paid-second', 'base')
            activated = self.apply_paid('paid-first', 'paid-second')
        with self.stage('stock-rollback-and-rollforward', 'stock-publisher-and-' + self.installed_evidence):
            self.set_patch_eligibility('paid-first', 'rollback')
            _, traffic = self.launch('update', 'paid-first')
            self.synchronize(traffic, 'base')
            self.launch('probe', 'base', ui=True)
            self.set_patch_eligibility('paid-first', 'rollforward')
            activated = self.apply_paid('paid-first', 'base', activated=activated)
        with self.stage('bounded-offline-grant-and-expiry'):
            expiry = int(time.time()) + self.args.offline_window
            self.assign('paid-first', until=expiry)
            _, traffic = self.launch('update', 'paid-first')
            grant = self.synchronize(traffic, 'patch')
            require(grant['descriptor']['offline_valid_until'] == str(expiry) and
                    200 in traffic.statuses('redeem'), 'Bounded grant was not actually provisioned')
            self.cold_offline('paid-first')
            require(time.time() < expiry, 'Bounded grant expired during the positive offline observation')
            wait_for(lambda: time.time() >= expiry + 1, self.args.offline_window + 3,
                     'Bounded expiry did not reach its deadline')
            expired = self.cold_offline('base')
            require((expired['selection'] or {}).get('next_reason') == 'expired',
                    'Offline BASE after deadline lacks observed expiry status')
            _, traffic = self.launch('update', 'base')
            self.synchronize(traffic, 'base')
            self.apply_paid('paid-first', 'base', activated=activated)
        for fault in ('revocation-without-selection', 'revocation-with-forged-selection'):
            with self.stage(fault):
                self.observe_revocation(fault)
                self.recover_revoked_authority()
        with self.stage('higher-generation-revocation-while-delivery-unavailable'):
            # A rotated online key still authorizes the same interpreter bytes.
            # Select the variant pruned after paid-first booted, leaving the
            # device on its previous grant until it sees the new authority.
            restored_variant = 'paid-second' if self.disposable else 'paid-first'
            if self.disposable:
                self.assign(restored_variant)
            self.rotate()
            key_checks = self.apple.keys.checkpoint() if self.disposable else None
            event, traffic = self.launch('update', 'paid-first', fault='missing-delivery')
            self.synchronize(traffic, 'patch')
            require(404 in traffic.statuses('delivery') and event['next'] == 0 and
                    (event['selection'] or {}).get('generation') == self.authority.generation,
                    'New generation did not reach the device while delivery was unavailable')
            cold = self.cold_offline('base')
            if self.disposable:
                require(not {'challenge', 'redeem'}.intersection(traffic.attempts) and
                        self.current_grant[0]['descriptor']['target']['patch_number'] ==
                        str(self.patches[restored_variant]['patch_number']),
                        'Unavailable delivery selected another patch or reached key provisioning')
                for observed in (event, cold):
                    self.check_installed_grant(observed, self.current_grant)
                    require(observed['next'] == 0 and observed['selection']['next_reason'] == 'content_unavailable',
                            'Missing delivery did not preserve the new grant without content')
                self.check_apple_key_service(key_checks, expected=None)
            self.recover_revoked_authority(missing_variant=restored_variant if self.disposable else None)
        signed_package = 'app' if self.apple else 'apk'
        with self.stage(f'tampered-signed-{signed_package}-admission-refusal-and-recovery'):
            tampered = self.host.tampered(self.distribution)
            self.host.install(tampered)
            if self.apple:
                traffic = self.proxy.current = DeviceTraffic()
                integrity = self.host.refused_start(self.host.start('refused-update'))
            else:
                refused, traffic = self.launch('refused-update', 'base', ui=True)
                integrity = refused['integrity']
            require(integrity['outcome'] == 'refused' and
                    integrity['code'] == 'config_digest_mismatch' and not traffic.attempts,
                    'Tampered packaged configuration did not refuse before service operations')
            self.host.install(self.distribution)
            recovered = self.cold_offline(restored_variant)
            if self.disposable:
                self.check_installed_grant(recovered, self.current_grant)
            require(recovered['integrity']['outcome'] == 'passed' and bool(recovered['provider']['signing']),
                    'Restored package did not recover with app data and provider state intact')
        self.assert_storage_credentials()
        if self.args.android_p6_repair:
            import p6_android_repair
            self.phase = 'p6-android-repair'
            # P4's event grammar ends with the original recovery. Only the
            # sanitized lifecycle sidecar records the extra observations.
            previous_log, self.log = self.log, None
            try:
                self.repair_evidence = p6_android_repair.exercise(self, recovered, tamper_auto_update)
            except p6_android_repair.LifecycleError as exc:
                raise LifecycleError(str(exc)) from None
            finally:
                self.log = previous_log
        self.status = 'passed'
        self.receipt['live_gate'] = 'open'
        self.receipt['remaining_matrix'] = 'Requires independent SQLite and PostgreSQL receipts for both runtimes'

    def cleanup(self):
        actions = []
        if self.proxy:
            self.proxy.current.race_resume.set()
            self.proxy.bind_installation = None
        if self.android and self.android.reversed:
            actions.append(('remove-adb-reverse', self.android.offline))
        if self.apple:
            actions.append(('stop-guest-tls-loopback-forward', self.host.disconnect_runtime))
            cleanup = 'remove-owned-disposable-state' if self.disposable else 'remove-owned-dalimaster-state'
            actions.append((cleanup, self.host.cleanup))
            actions.append(('stop-publisher-key-service', self.apple.stop_key_service))
        actions.extend((f'stop-owned-process-{child.pid}', lambda child=child: self.stop(child))
                       for child in reversed(self.processes))
        if self.android:
            actions.append(('confirm-private-adb-stopped', self.android.confirm_adb_stopped))
        if self.android_home:
            actions.append(('remove-private-android-home', lambda: shutil.rmtree(self.android_home)))
        if self.proxy:
            if self.proxy_thread and self.proxy_thread.is_alive():
                actions.append(('stop-fixture-tls-recorder', self.proxy.shutdown))
            actions.append(('close-fixture-tls-socket', self.proxy.server_close))
        actions.extend(('remove-disposable-secret', lambda private=private: private.unlink(missing_ok=True))
                       for private in self.private_inputs)
        if self.apple:
            actions.extend(self.apple.cleanup_files())
        if self.publisher_home:
            actions.append(('remove-owned-publisher-home', lambda: self.publisher_home.close(self.processes)))
        errors = cleanup_actions(actions)
        if errors:
            self.receipt['cleanup_errors'] = errors
            raise LifecycleError('One or more owned resources could not be cleaned up')


def cleanup_actions(actions):
    failed = []
    for name, action in actions:
        try:
            action()
        except (LifecycleError, OSError, RuntimeError, subprocess.TimeoutExpired):
            failed.append(name)
    return failed


def server_build_info(raw):
    rows = raw.decode('utf-8').splitlines()
    tool = re.search(r'\b(go[0-9]+\.[0-9]+(?:\.[0-9]+)?)$', rows[0]) if rows else None
    require(tool is not None and '\tpath\tgithub.com/shorebird-server/cmd/server' in rows,
            'Expected the real Shorebird Go service binary')
    info = {'go_version': tool.group(1)}
    for row in rows[1:]:
        match = re.fullmatch(r'\tbuild\tvcs\.revision=([0-9a-f]{40})', row)
        if match:
            info['vcs_revision'] = match.group(1)
        sqlite = re.match(r'\tdep\tmodernc\.org/sqlite\t(v[0-9.]+)\t', row)
        if sqlite:
            info['sqlite_module_version'] = sqlite.group(1)
        if row in ('\tbuild\tvcs.modified=true', '\tbuild\tvcs.modified=false'):
            info['vcs_modified'] = row.endswith('true')
    require('vcs_revision' in info and info.get('vcs_modified') is False,
            'Go server binary must identify a clean source revision')
    return info


def display_argv(args):
    scrub = {'--bench-token', '--signer', '-storepass:file', '-keypass:file', '--ks-pass', '--pwfile', '-keystore', '--ks', '-i',
             '-D', '--dart-define', '--dart-define-from-file'}
    return ['<private fixture reference>' if (index and args[index - 1] in scrub)
            or item.startswith(('-D', '--dart-define=', '--dart-define-from-file=')) else item
            for index, item in enumerate(args)]


PATH_OPTIONS = ('trust-dir', 'managed-install', 'selection', 'signer-trust', 'transfer-store',
                'server-bin', 'postgres-bin', 'android-sdk', 'java-home', 'gradle-bin',
                'dalimaster-source', 'apple-profile', 'apple-vm-known-hosts', 'apple-vm-ssh-key')


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument('--prepare-trust', type=Path, metavar='PRIVATE_DIR',
                        help='prepare a new disposable operator root and signed build trust')
    result.add_argument('--work-dir', type=Path)
    result.add_argument('--output', type=Path)
    result.add_argument('--database', choices=('sqlite', 'postgres'))
    result.add_argument('--runtime', choices=('native-aot', 'interpreter'))
    for option in PATH_OPTIONS:
        result.add_argument('--' + option, type=lambda path: Path(path).expanduser())
    result.add_argument('--local-scope', type=lambda path: Path(path).expanduser())
    result.add_argument('--preflight-only', action='store_true',
                        help='validate the supplied production closure and fixture inputs without running the lifecycle')
    result.add_argument('--android-build-tools')
    result.add_argument('--android-p6-repair', action='store_true',
                        help='after a successful Android lifecycle, exercise in-place paid patch repair '
                             'and write WORK_DIR/p6-android-repair.json after cleanup')
    runtime = result.add_mutually_exclusive_group()
    runtime.add_argument('--apple-disposable', action='store_true',
                         help='use a signed read-only macOS publisher and a guarded P4 Live app')
    result.add_argument('--apple-empty-shell', metavar='UID:DEV:INO',
                        help='pin an existing empty disposable macOS app container')
    result.add_argument('--cli-sha256', help='independently retained signed macOS launcher SHA-256')
    result.add_argument('--engine-code-sha256', help='independent normalized arm64 FlutterMacOS code SHA-256')
    runtime.add_argument('--apple-isolated-user', help='existing dedicated foreground macOS login')
    runtime.add_argument('--apple-vm-ssh', help='authenticated disposable Parallels guest user@host')
    result.add_argument('--apple-vm-ssh-port', type=int, default=22, help='guest SSH listener port')
    result.add_argument('--apple-identity', help='Developer ID Application certificate SHA-1')
    result.add_argument('--apple-signing-session', help='external Developer ID signing session')
    result.add_argument('--apple-profile-sha256', help='independently pinned public profile digest')
    result.add_argument('--apple-leaf-sha256', help='independently pinned public signing certificate digest')
    result.add_argument('--build-artifact-origin',
                        help='optional Android WebPKI HTTPS warm source instead of the local transfer store')
    result.add_argument('--official-artifact-origin', help='optional Android WebPKI HTTPS official-compatible mirror')
    result.add_argument('--android-image', default='system-images;android-34;google_apis;arm64-v8a')
    result.add_argument('--boot-timeout', type=int, default=240)
    result.add_argument('--build-timeout', type=int, default=1800)
    result.add_argument('--build-diagnostics', action='store_true',
                        help='write private failure categories and compiler locations to WORK_DIR/build-diagnostics.json '
                             'when a stock CLI release, patch build or iOS cold launch fails, and installed Android failure '
                             'categories to WORK_DIR/android-diagnostics.json')
    result.add_argument('--observation-timeout', type=int, default=60)
    result.add_argument('--offline-window', type=int, default=75)
    return result


def main(argv=None):
    options = parser()
    args = options.parse_args(argv)
    os.umask(0o077)
    if args.android_p6_repair and (args.runtime != 'native-aot' or args.prepare_trust or args.preflight_only
                                   or args.android_image != 'system-images;android-34;google_apis;arm64-v8a'):
        options.error('--android-p6-repair requires a full Android ARM64 API 34 native-aot run')
    if args.apple_empty_shell is not None and (not args.apple_disposable or not re.fullmatch(
            r'[1-9][0-9]*:[1-9][0-9]*:[1-9][0-9]*', args.apple_empty_shell)):
        options.error('--apple-empty-shell requires --apple-disposable and a UID:DEV:INO pin')
    if args.apple_disposable:
        try:
            signed_macos.check_paths(args)
        except (apple.AppleError, OSError):
            options.error('use absolute, direct disposable paths outside Application Support')
    else:
        for option in PATH_OPTIONS:
            key = option.replace('-', '_')
            if path := getattr(args, key):
                setattr(args, key, path.resolve())
    if args.apple_disposable:
        pins = (args.cli_sha256, args.engine_code_sha256, args.apple_profile_sha256, args.apple_leaf_sha256)
        if (args.runtime != 'interpreter' or args.prepare_trust or args.apple_signing_session
                or args.dalimaster_source or args.apple_vm_known_hosts or args.apple_vm_ssh_key
                or args.android_sdk or args.java_home or args.gradle_bin or args.android_build_tools
                or args.apple_profile is None or not re.fullmatch('[A-F0-9]{40}', args.apple_identity or '')
                or not all(p4_local_scope.DIGEST.fullmatch(pin or '') for pin in pins)):
            options.error('disposable macOS requires the interpreter, signed CLI and engine pins, '
                          'Developer ID identity, public profile and both signing pins')
    elif args.cli_sha256 is not None or args.engine_code_sha256 is not None:
        options.error('signed macOS launcher and engine pins require --apple-disposable')
    elif args.apple_signing_session is not None:
        from p4_apple_host_sign import valid_digest, valid_session
        if (not valid_session(args.apple_signing_session) or args.runtime != 'interpreter' or
                not args.apple_isolated_user or args.apple_profile is None or args.apple_identity is None or
                not valid_digest(args.apple_profile_sha256) or not valid_digest(args.apple_leaf_sha256) or
                args.prepare_trust):
            options.error('external Apple signing requires the interpreter, dedicated login and pinned public identity')
    elif args.apple_profile_sha256 is not None or args.apple_leaf_sha256 is not None:
        options.error('public signing pins require --apple-signing-session')
    if args.prepare_trust:
        try:
            prepare_trust(args.prepare_trust)
        except (LifecycleError, OSError, provision.ProvisionError, subprocess.TimeoutExpired):
            print('p4-lifecycle: disposable trust preparation failed', file=sys.stderr)
            return 2
        return 0
    if not all((args.work_dir, args.output, args.database, args.runtime)):
        options.error('--work-dir, --output, --database and --runtime are required')
    if args.android_p6_repair and args.output.resolve() == args.work_dir.resolve() / 'p6-android-repair.json':
        options.error('the P4 receipt and the P6 repair output must be separate')
    if min(args.boot_timeout, args.build_timeout, args.observation_timeout) < 1 or args.offline_window < 30:
        options.error('use positive timeouts and an offline interval of at least 30 seconds')
    if os.path.lexists(args.output) or not args.output.parent.is_dir():
        options.error('output must name a new receipt in an existing directory')
    try:
        if args.apple_disposable:
            signed_macos.check_directories(args.work_dir, args.output)
        work = fresh_dir(args.work_dir)
        run = Lifecycle(args, work)
    except (LifecycleError, apple.AppleError, ValueError, OSError):
        print('p4-lifecycle: could not initialize an empty private work directory', file=sys.stderr)
        return 2
    previous_handlers = {}

    def interrupted(_signal, _frame):
        raise KeyboardInterrupt

    for signum in (signal.SIGINT, signal.SIGTERM):
        previous_handlers[signum] = signal.signal(signum, interrupted)
    try:
        run.event('fixture-start', runtime=args.runtime, database=args.database)
        run.run()
    except (InputRequired, apple.AppleInputError) as exc:
        run.receipt.update(reason=str(exc), status='blocked')
    except (LifecycleError, apple.AppleError, AppleVolumeError) as exc:
        run.status = 'failed'
        run.receipt.update(reason=str(exc), failed_stage=run.phase)
    except KeyboardInterrupt:
        run.status = 'interrupted'
    except (OSError, ValueError, KeyError, IndexError, TypeError, http.client.HTTPException,
            provision.ProvisionError, subprocess.TimeoutExpired) as exc:
        # Underlying exception details may carry a process argument, URL or wire bytes.
        run.status = 'failed'
        run.receipt.update(reason=type(exc).__name__, failed_stage=run.phase)
    finally:
        try:
            run.cleanup()
        except (LifecycleError, apple.AppleError, OSError, subprocess.TimeoutExpired):
            run.receipt['cleanup'] = 'failed'
            run.status = 'failed'
        else:
            run.receipt['cleanup'] = 'complete'
        for signum, previous in previous_handlers.items():
            signal.signal(signum, previous)
    run.receipt['status'] = run.status
    run.receipt['live_gate'] = 'open' if run.status == 'passed' else 'closed'
    try:
        with args.output.open('xb') as receipt:
            receipt.write(wire.canonical_json(run.receipt) + b'\n')
        if args.android_p6_repair and run.status == 'passed' and run.receipt['cleanup'] == 'complete':
            with (work / 'p6-android-repair.json').open('xb') as evidence:
                evidence.write(wire.canonical_json({**run.repair_evidence, 'cleanup': 'complete'}) + b'\n')
    except OSError:
        print('p4-lifecycle: could not write the receipt', file=sys.stderr)
        return 2
    print(f'p4-lifecycle: {run.status} ({args.database}, {args.runtime})')
    return {'passed': 0, 'input-ready': 0, 'blocked': 2, 'interrupted': 130, 'failed': 1}[run.status]


if __name__ == '__main__':
    sys.exit(main())
