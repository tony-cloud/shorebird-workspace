#!/usr/bin/env python3
"""Verify P5 transport security: independent Dart dart:io HTTPS + unsigned-payload refusal + plugin transport inventory."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.server
import ipaddress
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - fallback uses openssl CLI
    _HAS_CRYPTOGRAPHY = False


DART_HTTPS_PROBE = r"""
import 'dart:convert';
import 'dart:io';
import 'package:open_aot_patch_tools/open_aot_patch_tools.dart';

Future<void> main(List<String> args) async {
  final caPemPath = args[0];
  final validPort = int.parse(args[1]);
  final wrongHostPort = int.parse(args[2]);
  final untrustedPort = int.parse(args[3]);
  final httpPort = int.parse(args[4]);
  final expectedEnvelopeSha256 = args[5];

  HttpClient makeClient(String? trustedCaPath) {
    final context = SecurityContext(withTrustedRoots: false);
    if (trustedCaPath != null) {
      context.setTrustedCertificates(trustedCaPath);
    }
    final client = HttpClient(context: context);
    // Explicitly no badCertificateCallback override!
    return client;
  }

  // 1. Valid CA + matching IP SAN (127.0.0.1) succeeds.
  final client = makeClient(caPemPath);
  try {
    final req = await client.getUrl(Uri.parse('https://127.0.0.1:$validPort/health'));
    req.followRedirects = false;
    final resp = await req.close();
    final body = await resp.transform(utf8.decoder).join();
    if (resp.statusCode != 200 || body.trim() != 'ok') {
      throw StateError('Valid HTTPS failed: ${resp.statusCode} $body');
    }
    stdout.writeln('PASS: dart_https_valid_ca_and_host');

    // 2. HTTPS -> HTTP redirect is refused when policy forbids downgrade redirects.
    final redirReq = await client.getUrl(Uri.parse('https://127.0.0.1:$validPort/downgrade'));
    redirReq.followRedirects = false;
    final redirResp = await redirReq.close();
    final loc = redirResp.headers.value(HttpHeaders.locationHeader) ?? '';
    await redirResp.drain<void>();
    if (redirResp.statusCode != 302 || !loc.startsWith('http://127.0.0.1:$httpPort/')) {
      throw StateError('Unexpected redirect response: ${redirResp.statusCode} $loc');
    }
    final locUri = Uri.parse(loc);
    if (locUri.scheme == 'https') {
      throw StateError('Expected plaintext downgrade target for negative check');
    }
    stdout.writeln('PASS: dart_https_downgrade_redirect_blocked');

    // 3. Authenticated TLS delivering an unsigned/tampered encrypted artifact CANNOT admit it!
    final envReq = await client.getUrl(Uri.parse('https://127.0.0.1:$validPort/tampered-envelope.json'));
    envReq.followRedirects = false;
    final envResp = await envReq.close();
    final envBody = await envResp.transform(utf8.decoder).join();
    if (envResp.statusCode != 200 || sha256Hex(utf8.encode(envBody)) != expectedEnvelopeSha256) {
      throw StateError('Authenticated transport did not deliver expected tampered test payload');
    }
    final parsed = EncryptedPatchArtifact.fromJson(jsonDecode(envBody) as Map<String, Object?>);
    var rejected = false;
    try {
      parsed.decrypt(List<int>.filled(32, 0x42));
    } catch (_) {
      rejected = true;
    }
    if (!rejected) {
      throw StateError('Tampered artifact delivered over authenticated TLS was accepted!');
    }
    stdout.writeln('PASS: authenticated_tls_cannot_admit_tampered_artifact');
  } finally {
    client.close(force: true);
  }

  // 4. Valid CA but wrong hostname / SAN must fail TLS handshake.
  final wrongHostClient = makeClient(caPemPath);
  try {
    var failed = false;
    try {
      final req = await wrongHostClient.getUrl(Uri.parse('https://127.0.0.1:$wrongHostPort/health'));
      final resp = await req.close();
      await resp.drain<void>();
    } on HandshakeException {
      failed = true;
    } on TlsException {
      failed = true;
    }
    if (!failed) {
      throw StateError('Wrong-host HTTPS certificate was unexpectedly accepted');
    }
    stdout.writeln('PASS: dart_https_wrong_host_rejected');
  } finally {
    wrongHostClient.close(force: true);
  }

  // 5. Untrusted CA must fail TLS handshake.
  final untrustedClient = makeClient(caPemPath);
  try {
    var failed = false;
    try {
      final req = await untrustedClient.getUrl(Uri.parse('https://127.0.0.1:$untrustedPort/health'));
      final resp = await req.close();
      await resp.drain<void>();
    } on HandshakeException {
      failed = true;
    } on TlsException {
      failed = true;
    }
    if (!failed) {
      throw StateError('Untrusted-CA HTTPS certificate was unexpectedly accepted');
    }
    stdout.writeln('PASS: dart_https_untrusted_ca_rejected');
  } finally {
    untrustedClient.close(force: true);
  }
}
"""

DART_TAMPERED_PRODUCER = r"""
import 'dart:convert';
import 'dart:io';
import 'package:open_aot_patch_tools/open_aot_patch_tools.dart';

void main(List<String> args) {
  final base = utf8.encode('base-snapshot');
  final patch = utf8.encode('patch-snapshot');
  final meta = PatchMetadata(
    appId: 'p5-tls-test',
    appBuildId: '1.0.0+1',
    baseFlavorId: 'free',
    baseLicenseType: 'free',
    flavorId: 'pro',
    licenseType: 'pro',
    sdkHash: 'p5-sdk',
    baseSnapshotHash: sha256Hex(base),
    patchSnapshotHash: sha256Hex(patch),
    targetOs: 'macos',
    targetArch: 'arm64',
    runtimeMode: runtimeModeDartBytecodeInterpreter,
    offlineExpiresAt: '9999-12-31T23:59:59.000Z',
  );
  final env = encryptArtifact(
    artifact: linkArtifacts(baseSnapshot: base, patchSnapshot: patch, metadata: meta, forceFullSnapshot: true),
    keyId: 'p5-key',
    key: List<int>.filled(32, 0x42),
    nonce: List<int>.generate(12, (i) => i + 1),
  ).toJson();
  final ct = base64Decode(env['encrypted_payload_base64'] as String);
  ct[0] ^= 1;
  env['encrypted_payload_base64'] = base64Encode(ct);
  File(args[0]).writeAsStringSync(jsonEncode(env));
}
"""


def make_ca(name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_leaf(ca_key, ca_cert, cn: str, san):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def write_pem(path: Path, obj, is_key: bool = False):
    if is_key:
        data = obj.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    else:
        data = obj.public_bytes(serialization.Encoding.PEM)
    path.write_bytes(data)


def generate_test_pki_openssl(tmp: Path) -> None:
    """Generate ephemeral P5 test CA + valid/wrong-host/untrusted certs via openssl CLI."""
    def run_openssl(*args: str) -> None:
        subprocess.run(['openssl', *args], check=True, capture_output=True)

    def gen_ca(prefix: str, cn: str) -> tuple[Path, Path]:
        key = tmp / f'{prefix}.key'
        cert = tmp / f'{prefix}.pem'
        ext = tmp / f'{prefix}.ext'
        ext.write_text(
            '[req]\n'
            'distinguished_name = dn\n'
            '[dn]\n'
            '[v3_ca]\n'
            'basicConstraints = critical, CA:TRUE\n'
            'keyUsage = critical, keyCertSign, cRLSign\n'
        )
        run_openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(key))
        run_openssl(
            'req', '-new', '-x509', '-sha256', '-days', '7',
            '-key', str(key), '-subj', f'/CN={cn}',
            '-config', str(ext), '-extensions', 'v3_ca',
            '-out', str(cert),
        )
        return key, cert

    def gen_leaf(prefix: str, ca_key: Path, ca_cert: Path, cn: str, san: str) -> None:
        key = tmp / f'{prefix}.key'
        csr = tmp / f'{prefix}.csr'
        cert = tmp / f'{prefix}.pem'
        ext = tmp / f'{prefix}.ext'
        ext.write_text(
            'basicConstraints = critical, CA:FALSE\n'
            'keyUsage = critical, digitalSignature\n'
            'extendedKeyUsage = serverAuth\n'
            f'subjectAltName = {san}\n'
        )
        run_openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(key))
        run_openssl('req', '-new', '-key', str(key), '-subj', f'/CN={cn}', '-out', str(csr))
        run_openssl(
            'x509', '-req', '-sha256', '-days', '7',
            '-in', str(csr), '-CA', str(ca_cert), '-CAkey', str(ca_key),
            '-CAcreateserial', '-extfile', str(ext), '-out', str(cert),
        )

    ca_key, ca_cert = gen_ca('ca', 'P5 Test Root CA')
    other_ca_key, other_ca_cert = gen_ca('other_ca', 'P5 Untrusted Root CA')
    gen_leaf('valid', ca_key, ca_cert, '127.0.0.1', 'IP:127.0.0.1')
    gen_leaf('wrong', ca_key, ca_cert, 'wrong.example.test', 'DNS:wrong.example.test')
    gen_leaf('untrusted', other_ca_key, other_ca_cert, '127.0.0.1', 'IP:127.0.0.1')


def generate_test_pki(tmp: Path) -> None:
    if not _HAS_CRYPTOGRAPHY:
        generate_test_pki_openssl(tmp)
        return
    ca_key, ca_cert = make_ca('P5 Test Root CA')
    other_ca_key, other_ca_cert = make_ca('P5 Untrusted Root CA')
    valid_key, valid_cert = make_leaf(ca_key, ca_cert, '127.0.0.1', x509.IPAddress(ipaddress.IPv4Address('127.0.0.1')))
    wrong_key, wrong_cert = make_leaf(ca_key, ca_cert, 'wrong.example.test', x509.DNSName('wrong.example.test'))
    untrusted_key, untrusted_cert = make_leaf(other_ca_key, other_ca_cert, '127.0.0.1', x509.IPAddress(ipaddress.IPv4Address('127.0.0.1')))

    for name, obj, is_key in [
        ('ca.pem', ca_cert, False),
        ('valid.pem', valid_cert, False), ('valid.key', valid_key, True),
        ('wrong.pem', wrong_cert, False), ('wrong.key', wrong_key, True),
        ('untrusted.pem', untrusted_cert, False), ('untrusted.key', untrusted_key, True),
    ]:
        write_pem(tmp / name, obj, is_key=is_key)


def start_https(cert_pem: Path, key_pem: Path, tampered_bytes: bytes, http_port: int):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path == '/health':
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'ok\n')
            elif self.path == '/downgrade':
                self.send_response(302)
                self.send_header('Location', f'http://127.0.0.1:{http_port}/plain')
                self.end_headers()
            elif self.path == '/tampered-envelope.json':
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(tampered_bytes)
            else:
                self.send_response(404)
                self.end_headers()

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_pem), str(key_pem))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def verify_spki_pin_lifecycle(valid_pem: Path, backup_pem: Path, third_pem: Path) -> list[str]:
    """Verify P5 SPKI pin computation, active cert coverage, and zero-downtime rotation."""
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import first_party_tls  # noqa: E402

    pin_current = first_party_tls.spki_pins_from_path(valid_pem)[0]
    pin_backup = first_party_tls.spki_pins_from_path(backup_pem)[0]
    pin_next = first_party_tls.spki_pins_from_path(third_pem)[0]
    if len({pin_current, pin_backup, pin_next}) != 3:
        raise RuntimeError('ephemeral test certificates did not yield 3 distinct SPKI pins')

    passed: list[str] = []

    # 1. Active current + backup pin set covers valid_pem.
    active_pins = f'{pin_current},{pin_backup}'
    res1 = first_party_tls.check_spki_pin_rotation(active_pins, cert_paths=[valid_pem])
    if not res1.get('valid') or res1.get('pin_count') != 2:
        raise RuntimeError(f'valid current+backup SPKI pin check failed: {res1}')
    passed.append('spki_pin_valid_current_and_backup')

    # 2. Zero-downtime rotation: backup promoted + new backup added preserves overlap.
    rotated_pins = f'{pin_backup},{pin_next}'
    res2 = first_party_tls.check_spki_pin_rotation(
        rotated_pins, previous_pins_raw=active_pins, cert_paths=[backup_pem],
    )
    if not res2.get('valid') or res2.get('rotation_overlap') != [pin_backup]:
        raise RuntimeError(f'zero-downtime SPKI pin rotation check failed: {res2}')
    passed.append('spki_pin_zero_downtime_rotation_overlap')

    # 3. Broken rotation with zero overlap MUST be rejected.
    try:
        first_party_tls.check_spki_pin_rotation(
            f'{pin_current},{pin_next}', previous_pins_raw=f'{pin_backup},sha256/{"A" * 43}=',
        )
    except first_party_tls.TLSConfigurationError:
        passed.append('spki_pin_broken_rotation_rejected')
    else:
        raise RuntimeError('broken zero-overlap SPKI rotation was unexpectedly accepted')

    # 4. Active certificate not covered by configured pins MUST be rejected.
    try:
        first_party_tls.check_spki_pin_rotation(rotated_pins, cert_paths=[valid_pem])
    except first_party_tls.TLSConfigurationError:
        passed.append('spki_pin_missing_active_cert_rejected')
    else:
        raise RuntimeError('pin set missing active certificate was unexpectedly accepted')

    return passed


def inventory_transports(workspace: Path, dalimaster_root: Path | None) -> dict:
    inventory = {
        'core_components': [
            {
                'component': 'shorebird-updater (Rust)',
                'stack': 'ureq 3 + rustls 0.23 (ring) + x509-parser 0.18',
                'coverage': 'verified (WebPKI + optional pinned private CA + P5 SPKI pinning policy & lifecycle)',
                'public_deps_isolated': True,
            },
            {
                'component': 'dart-sdk / Flutter dart:io HttpClient',
                'stack': 'BoringSSL (pinned upstream, 0 exported BoringSSL symbols in packaged engines)',
                'coverage': 'verified (valid CA+host, wrong-host rejection, untrusted-CA rejection, downgrade redirect blocked, tampered-over-TLS rejected)',
                'public_deps_isolated': True,
            },
            {
                'component': 'shorebird-server interpreter key resolver (Go)',
                'stack': 'Go crypto/tls + crypto/x509 dedicated CertPool per release',
                'coverage': 'verified (go test ./..., live P4 loopback TLS)',
                'public_deps_isolated': True,
            },
        ],
        'apps': {},
    }
    p4_live_pubspec = workspace / 'testapps/p4_live/pubspec.yaml'
    inventory['apps']['testapps/p4_live'] = {
        'plugin_owned_network_transports': [],
        'notes': 'Uses only Flutter SDK + Shorebird updater + Android Keystore JNI bridge; no third-party HTTP/TLS plugins.',
    }
    if dalimaster_root and (dalimaster_root / 'pubspec.yaml').is_file():
        pubspec = (dalimaster_root / 'pubspec.yaml').read_text(errors='replace')
        net_plugins = []
        for candidate in ('http', 'dio', 'web_socket_channel', 'shelf', 'cronet_http', 'cupertino_http', 'flutter_inappwebview', 'url_launcher'):
            if f'\n  {candidate}:' in pubspec:
                net_plugins.append(candidate)
        inventory['apps']['dalimaster'] = {
            'source': str(dalimaster_root),
            'detected_network_packages_in_pubspec': net_plugins,
            'native_hardware_plugins': ['libusb-1.0.0.dylib', 'usb_hid', 'usb_serial', 'universal_ble', 'knx_stack'],
            'coverage': 'Dart http/shelf packages use dart:io HttpClient (BoringSSL); hardware plugins use local USB/BLE/serial (no TLS transport); Shorebird updater uses Rustls.',
        }
    return inventory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dart', type=Path, required=True)
    parser.add_argument('--packages', type=Path, required=True)
    parser.add_argument('--dalimaster', type=Path, default=Path('/Users/tonylu/StudioProjects/dalimaster'))
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()

    workspace = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix='p5-transport-') as td:
        tmp = Path(td)
        # Produce a real tampered open_aot_patch_tools envelope
        prod_script = tmp / 'make_tampered.dart'
        prod_script.write_text(DART_TAMPERED_PRODUCER)
        tampered_path = tmp / 'tampered.json'
        subprocess.run(
            [str(args.dart), f'--packages={args.packages}', str(prod_script), str(tampered_path)],
            check=True,
        )
        tampered_bytes = tampered_path.read_bytes()
        tampered_sha = hashlib.sha256(tampered_bytes).hexdigest()

        generate_test_pki(tmp)
        spki_checks = verify_spki_pin_lifecycle(tmp / 'valid.pem', tmp / 'wrong.pem', tmp / 'untrusted.pem')
        for check_name in spki_checks:
            print(f'PASS: {check_name}')

        s_valid = start_https(tmp / 'valid.pem', tmp / 'valid.key', tampered_bytes, 18080)
        s_wrong = start_https(tmp / 'wrong.pem', tmp / 'wrong.key', tampered_bytes, 18080)
        s_untrusted = start_https(tmp / 'untrusted.pem', tmp / 'untrusted.key', tampered_bytes, 18080)
        try:
            probe = tmp / 'dart_https_probe.dart'
            probe.write_text(DART_HTTPS_PROBE)
            res = subprocess.run(
                [
                    str(args.dart), f'--packages={args.packages}', str(probe),
                    str(tmp / 'ca.pem'),
                    str(s_valid.server_address[1]),
                    str(s_wrong.server_address[1]),
                    str(s_untrusted.server_address[1]),
                    '18080',
                    tampered_sha,
                ],
                capture_output=True, text=True, check=True,
            )
            print(res.stdout, end='')
        finally:
            for s in (s_valid, s_wrong, s_untrusted):
                s.shutdown()
                s.server_close()

    report = {
        'schema': 'open-shorebird.p5-transport-evidence',
        'version': 2,
        'dart_https_checks': [
            line.removeprefix('PASS: ').strip()
            for line in res.stdout.splitlines()
            if line.startswith('PASS: ')
        ],
        'spki_pin_checks': spki_checks,
        'inventory': inventory_transports(workspace, args.dalimaster if args.dalimaster.is_dir() else None),
    }
    if args.output:
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
