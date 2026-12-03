#!/usr/bin/env python3
"""Produce deterministic, public test inputs for the P4 private CA policy."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID, ObjectIdentifier

CORPUS = Path(__file__).resolve().parents[1] / 'testdata' / 'first-party-tls'
VALIDATION_TIME = '2030-01-01T00:00:00Z'
VALID_FROM = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
VALID_UNTIL = dt.datetime(2050, 1, 1, tzinfo=dt.timezone.utc)
EXPIRED = dt.datetime(2021, 1, 1, tzinfo=dt.timezone.utc)
FUTURE = dt.datetime(2040, 1, 1, tzinfo=dt.timezone.utc)
UPDATE = 'p4-update.example.test'
FOREIGN = 'p4-foreign.example.test'
PROVIDER = 'p4-provider.example.test'
TEST_OID = ObjectIdentifier('2.5.29.125')


def key(name):
    seed = hashlib.sha256(f'Public P4 first-party TLS fixture {name}'.encode()).digest()
    return ec.derive_private_key(int.from_bytes(seed[:31], 'big') + 1, ec.SECP256R1())


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'Public P4 fixture {label}')])


def usage(*, ca=False, leaf=False):
    return x509.KeyUsage(leaf, False, False, False, False, ca, ca, None, None)


def certificate(label, *, issuer=None, signer=None, ca=False, sans=(),
                starts=VALID_FROM, ends=VALID_UNTIL, key_usage=True, purpose=None,
                path_length=None, extras=(), constraints=True):
    serial = int.from_bytes(hashlib.sha256(label.encode()).digest()[:16], 'big') + 1
    builder = (x509.CertificateBuilder().subject_name(name(label)).issuer_name(name(issuer or label))
               .public_key(key(label).public_key()).serial_number(serial)
               .not_valid_before(starts).not_valid_after(ends))
    if constraints:
        builder = builder.add_extension(x509.BasicConstraints(ca, path_length), critical=True)
    if key_usage:
        builder = builder.add_extension(usage(ca=ca and key_usage != 'no-cert-sign', leaf=not ca), critical=True)
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    if purpose:
        builder = builder.add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
    for extension, critical in extras:
        builder = builder.add_extension(extension, critical)
    return builder.sign(key(signer or issuer or label), hashes.SHA256(), ecdsa_deterministic=True)


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def tlv(tag, value):
    # Frame a mutated fixture whose signature still verifies when its DER is parsed.
    length = len(value)
    if length < 128:
        encoded = bytes([length])
    else:
        length_bytes = length.to_bytes((length.bit_length() + 7) // 8, 'big')
        encoded = bytes([0x80 | len(length_bytes)]) + length_bytes
    return bytes([tag]) + encoded + value


def duplicate_extension():
    label = 'duplicate-extension'
    extra = x509.UnrecognizedExtension(TEST_OID, b'\x30\x03\x01\x01\xff')
    cert = certificate(label, ca=True, extras=[(extra, True)])
    oid = bytes.fromhex('0603551d7d')
    assert cert.tbs_certificate_bytes.count(oid) == 1
    tbs = cert.tbs_certificate_bytes.replace(oid, bytes.fromhex('0603551d13'))
    signature = key(label).sign(tbs, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    algorithm = bytes.fromhex('300a06082a8648ce3d040302')
    return tlv(0x30, tbs + algorithm + tlv(0x03, b'\x00' + signature))


def sized_ca(size):
    for variant in range(8):
        for padding in range(size - 430, size - 270):
            extra = x509.UnrecognizedExtension(TEST_OID, tlv(0x04, bytes(padding)))
            data = der(certificate(f'ca-{size}-{variant}', ca=True, extras=[(extra, False)]))
            if len(data) == size:
                return data
    raise RuntimeError(f'Cannot produce fixture of size {size}')


def fixture_files():
    files = {}
    cases = []

    def put(path, contents):
        assert path not in files
        files[path] = contents.encode() if isinstance(contents, str) else contents
        return path

    def case(id, operation, accept=True, **inputs):
        cases.append({'id': id, 'operation': operation, 'inputs': inputs,
                      'expected': 'accept' if accept else 'reject'})

    def material(label, cert, *, with_key=False):
        cert_pem = put(f'certificates/{label}.pem', cert.public_bytes(serialization.Encoding.PEM))
        cert_der = put(f'certificates/{label}.der', der(cert))
        private_pem = None
        if with_key:
            private_pem = put(f'certificates/{label}-key.pem', key(label).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return cert_pem, cert_der, private_pem

    roots = {
        'update-ca': certificate('update-ca', ca=True),
        'provider-ca': certificate('provider-ca', ca=True),
        'expired-ca': certificate('expired-ca', ca=True, ends=EXPIRED),
        'future-ca': certificate('future-ca', ca=True, starts=FUTURE),
    }
    for label, cert in roots.items():
        material(label, cert, with_key=True)
    root = der(roots['update-ca'])
    root_b64 = base64.b64encode(root).decode()

    valid_ca = {
        'valid-root': root,
        'valid-no-key-usage': der(certificate('no-key-usage', ca=True, key_usage=False)),
        'valid-exact-8192': sized_ca(8192),
    }
    rejected_ca = {
        'expired-ca': der(roots['expired-ca']),
        'not-yet-valid': der(roots['future-ca']),
        'no-basic-constraints': der(certificate('missing-constraints', ca=True, constraints=False)),
        'self-issued-leaf': der(certificate('self-issued-leaf')),
        'not-self-issued': der(certificate('intermediate', ca=True, issuer='update-ca')),
        'bad-self-signature': root[:-1] + bytes([root[-1] ^ 1]),
        'self-issued-by-other-key': der(certificate('self-issued-other', ca=True, signer='provider-ca')),
        'no-cert-sign': der(certificate('no-cert-sign', ca=True, key_usage='no-cert-sign')),
        'path-length': der(certificate('path-length', ca=True, path_length=0)),
        'name-constraints': der(certificate('name-constraints', ca=True, extras=[
            (x509.NameConstraints([x509.DNSName(UPDATE)], None), True)])),
        'extended-key-usage': der(certificate('extended-key-usage', ca=True, purpose=ExtendedKeyUsageOID.SERVER_AUTH)),
        'policy-constraints': der(certificate('policy-constraints', ca=True, extras=[
            (x509.PolicyConstraints(require_explicit_policy=0, inhibit_policy_mapping=None), False)])),
        'policy-mappings': der(certificate('policy-mappings', ca=True, extras=[
            (x509.UnrecognizedExtension(ObjectIdentifier('2.5.29.33'), bytes.fromhex('300a300806022a0306022a04')), False)])),
        'inhibit-any-policy': der(certificate('inhibit-any-policy', ca=True, extras=[(x509.InhibitAnyPolicy(0), False)])),
        'unknown-critical': der(certificate('unknown-critical', ca=True, extras=[
            (x509.UnrecognizedExtension(TEST_OID, b'\x05\x00'), True)])),
        'malformed-extension': der(certificate('malformed-extension', extras=[
            (x509.UnrecognizedExtension(ExtensionOID.BASIC_CONSTRAINTS, b'\x05\x00'), True)], constraints=False)),
        'duplicate-extension': duplicate_extension(),
        'truncated-der': root[:-1],
        'trailing-der': root + b'\x05\x00',
        'concatenated-roots': root + der(roots['provider-ca']),
        'non-minimal-length': b'\x30\x83\x00' + root[2:],
        'oversize-decoded': sized_ca(8193),
        'oversize-encoded': sized_ca(8194),
    }
    for label, data in (valid_ca | rejected_ca).items():
        value_file = put(f'ca-values/{label}.txt', base64.b64encode(data))
        case(label, 'ca', label in valid_ca, value_file=value_file)
    case('valid-at-not-before', 'ca', value_file='ca-values/valid-root.txt',
         now=VALID_FROM.isoformat().replace('+00:00', 'Z'))
    case('expired-at-not-after', 'ca', False, value_file='ca-values/expired-ca.txt',
         now=EXPIRED.isoformat().replace('+00:00', 'Z'))
    padded_ca = base64.b64encode(valid_ca['valid-exact-8192']).decode()
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    noncanonical_bits = padded_ca[:-2] + alphabet[alphabet.index(padded_ca[-2]) + 1] + '='
    for label, value in {
        'empty-ca': '',
        'missing-padding': padded_ca.rstrip('='),
        'noncanonical-padding-bits': noncanonical_bits,
        'urlsafe-alphabet': base64.urlsafe_b64encode(root),
        'space-in-base64': root_b64[:20] + ' ' + root_b64[20:],
        'pem': roots['update-ca'].public_bytes(serialization.Encoding.PEM),
        'file-reference': 'certificates/update-ca.der',
        'url-reference': f'https://{UPDATE}/root.der',
    }.items():
        case(label, 'ca', False, value_file=put(f'ca-values/{label}.txt', value))

    base = f'https://{UPDATE}:8443/team/~stable/'
    default_config = (f'base_url: {base}\n' 'security_profile: hardened\n' 'selection_protocol: 3\n'
                      'security_development_exceptions: false\n')
    ca_line = f'update_service_ca_der: {root_b64}\n'
    for label, yaml, valid in [
        ('yaml-valid', default_config + ca_line, True),
        ('yaml-valid-diversified', default_config.replace('hardened', 'hardened-diversified') + ca_line, True),
        ('yaml-absent', default_config, True),
        ('yaml-duplicate', default_config + ca_line * 2, False),
        ('yaml-nested', default_config + 'other:\n  ' + ca_line, False),
        ('yaml-flat-and-nested', default_config + ca_line + 'other:\n  ' + ca_line, False),
        ('yaml-quoted-key', default_config + ca_line.replace('update_service_ca_der:', '"update_service_ca_der":'), False),
        ('yaml-quoted-value', default_config + f'update_service_ca_der: "{root_b64}"\n', False),
        ('yaml-inline', '{' + default_config.replace('\n', ', ') + ca_line.rstrip() + '}\n', False),
        ('yaml-tag', default_config + ca_line.replace(': ', ': !!str '), False),
        ('yaml-anchor', default_config + ca_line.replace(': ', ': &root '), False),
        ('yaml-alias', default_config + f'other: &root {root_b64}\nupdate_service_ca_der: *root\n', False),
        ('yaml-fold', default_config + ca_line.replace(': ', ': >-\n  '), False),
        ('yaml-null', default_config + 'update_service_ca_der: null\n', False),
        ('yaml-empty', default_config + 'update_service_ca_der:\n', False),
        ('yaml-comment', default_config + ca_line.rstrip() + ' # CA\n', False),
        ('yaml-indented', ''.join('  ' + line for line in (default_config + ca_line).splitlines(keepends=True)), False),
        ('yaml-leading-space', default_config + ca_line.replace(': ', ':  '), False),
        ('yaml-trailing-space', default_config + ca_line.rstrip() + ' \n', False),
        ('yaml-legacy', default_config.replace('protocol: 3', 'protocol: 2') + ca_line, False),
        ('yaml-unsupported-profile', default_config.replace('hardened', 'compatibility') + ca_line, False),
        ('yaml-development', default_config.replace('false', 'true') + ca_line, False),
        ('yaml-development-implicit', default_config.replace('security_development_exceptions: false\n', '') + ca_line, False),
        ('yaml-default-base', default_config.split('\n', 1)[1] + ca_line, False),
        ('yaml-invalid-base', default_config.replace('/team/~stable/', '/team/%2e%2e/') + ca_line, False),
    ]:
        case(label, 'yaml', valid, yaml_file=put(f'yaml/{label}.yaml', yaml))

    for label, url, origin, prefix in [
        ('origin-dns', base, f'https://{UPDATE}:8443', '/team/~stable'),
        ('origin-default-port', f'https://{UPDATE}', f'https://{UPDATE}', ''),
        ('origin-root-slash', f'https://{UPDATE}/', f'https://{UPDATE}', ''),
        ('origin-idna', 'https://xn--bcher-kva.example/~v3', 'https://xn--bcher-kva.example', '/~v3'),
        ('origin-ipv4', 'https://127.0.0.1:8443', 'https://127.0.0.1:8443', ''),
        ('origin-ipv6', 'https://[2001:db8::1]:8443/path', 'https://[2001:db8::1]:8443', '/path'),
        ('origin-high-port', f'https://{UPDATE}:65535/z/', f'https://{UPDATE}:65535', '/z'),
    ]:
        case(label, 'origin', base_url=url, origin=origin, prefix=prefix)
    for label, url in {
        'http': f'http://{UPDATE}', 'uppercase-scheme': f'HTTPS://{UPDATE}',
        'user-info': f'https://user@{UPDATE}', 'empty-user-info': f'https://@{UPDATE}',
        'dns-uppercase': f'https://{UPDATE.upper()}', 'dns-trailing-dot': f'https://{UPDATE}.',
        'wildcard': 'https://*.example.test', 'bad-label': 'https://-bad.example.test',
        'empty-label': 'https://a..example.test', 'unicode-dns': 'https://bücher.example.test',
        'escaped-host': 'https://%31%32%37.0.0.1', 'numeric-short': 'https://127.1',
        'numeric-hex': 'https://0x7f000001', 'numeric-hex-tail': 'https://127.0.0.0x1',
        'numeric-single': 'https://2130706433', 'numeric-octal': 'https://0177.0.0.1',
        'ipv6-not-canonical': 'https://[2001:0DB8:0:0:0:0:0:1]',
        'ipv6-zone': 'https://[fe80::1%25eth0]', 'ipv6-missing-brackets': 'https://2001:db8::1',
        'explicit-443': f'https://{UPDATE}:443', 'empty-port': f'https://{UPDATE}:',
        'padded-port': f'https://{UPDATE}:08443', 'zero-port': f'https://{UPDATE}:0',
        'out-of-range-port': f'https://{UPDATE}:65536', 'nonnumeric-port': f'https://{UPDATE}:port',
        'query': f'{base}?x=1', 'empty-query': f'{base}?', 'fragment': f'{base}#x',
        'empty-fragment': f'{base}#', 'backslash': f'https://{UPDATE}\\other',
        'space': f'https://{UPDATE}/team /', 'control': f'https://{UPDATE}/tea\nm',
        'path-dot': f'https://{UPDATE}/team/./test', 'path-dot-dot': f'https://{UPDATE}/team/../test',
        'path-encoded-traversal': f'https://{UPDATE}/team/%2e%2e/test',
        'path-encoded-separator': f'https://{UPDATE}/team%2fother',
        'path-encoded-unreserved': f'https://{UPDATE}/%74eam', 'path-empty': f'https://{UPDATE}//team',
        'path-double-final-slash': f'https://{UPDATE}/team//', 'path-reserved': f'https://{UPDATE}/team:a',
    }.items():
        case(f'origin-{label}', 'origin', False, base_url=url)

    digest = 'a1' * 32
    prefix, origin = '/team/~stable', f'https://{UPDATE}:8443'
    delivery_path = prefix + '/storage/dl/releases/immutable-v3/deliveries/' + digest
    delivery = origin + delivery_path
    external = 'https://storage.example.test/object?grant=external'
    for label, hops, valid, kind in [
        ('native', [delivery + '?opaque=%2f%2e%2e%5C&sig=a%2Bb'], True, 'deliveries'),
        ('interpreter', [delivery.replace('/deliveries/', '/transports/')], True, 'transports'),
        ('private-redirect', [delivery + '?grant=first', delivery + '?grant=second'], True, 'deliveries'),
        ('external', [external], False, 'deliveries'),
        ('same-ca-unrelated-host', [delivery.replace(UPDATE, FOREIGN)], False, 'deliveries'),
        ('wrong-port', [delivery.replace(':8443', ':8444')], False, 'deliveries'),
        ('wrong-digest', [delivery.replace(digest, 'b2' * 32)], False, 'deliveries'),
        ('wrong-kind', [delivery.replace('/deliveries/', '/transports/')], False, 'deliveries'),
        ('different-prefix', [delivery.replace(prefix, '/another-project')], False, 'deliveries'),
        ('prefix-prefix', [delivery.replace(prefix, prefix + '-suffix')], False, 'deliveries'),
        ('encoded-traversal', [origin + '/outside/%2e%2e' + delivery_path], False, 'deliveries'),
        ('dot-traversal', [origin + '/outside/..' + delivery_path], False, 'deliveries'),
        ('encoded-separator', [delivery.replace('/releases/', '/releases%2f')], False, 'deliveries'),
        ('encoded-backslash', [delivery.replace('/releases/', '/releases%5c')], False, 'deliveries'),
        ('extra-slash', [delivery + '/'], False, 'deliveries'),
        ('fragment', [delivery + '#ignored'], False, 'deliveries'),
        ('public-to-private', [external, delivery], False, 'deliveries'),
        ('private-to-public-to-private', [delivery, external, delivery], False, 'deliveries'),
    ]:
        case(f'delivery-{label}', 'delivery', valid, base_url=base, kind=kind, wire_sha256=digest, hops=hops)

    leaf_inputs = {
        'ip-leaf': ('update-ca', [x509.IPAddress(ipaddress.ip_address('127.0.0.1'))], {}),
        'dns-leaf': ('update-ca', [x509.DNSName(UPDATE)], {}),
        'dns-ip-leaf': ('update-ca', [x509.DNSName('127.0.0.1')], {}),
        'foreign-leaf': ('update-ca', [x509.DNSName(FOREIGN)], {}),
        'wrong-ca-leaf': ('provider-ca', [x509.IPAddress(ipaddress.ip_address('127.0.0.1'))], {}),
        'provider-leaf': ('provider-ca', [x509.DNSName(PROVIDER)], {}),
        'provider-ip-leaf': ('provider-ca', [x509.IPAddress(ipaddress.ip_address('127.0.0.1'))], {}),
        'wrong-purpose-leaf': ('update-ca', [x509.DNSName(UPDATE)], {'purpose': ExtendedKeyUsageOID.CLIENT_AUTH}),
        'expired-leaf': ('update-ca', [x509.DNSName(UPDATE)], {'ends': EXPIRED}),
        'future-leaf': ('update-ca', [x509.DNSName(UPDATE)], {'starts': FUTURE}),
        'expired-ca-leaf': ('expired-ca', [x509.DNSName(UPDATE)], {}),
    }
    leaves = {}
    for label, (issuer, sans, options) in leaf_inputs.items():
        kwargs = {'purpose': ExtendedKeyUsageOID.SERVER_AUTH} | options
        cert = certificate(label, issuer=issuer, sans=sans, **kwargs)
        leaves[label] = material(label, cert, with_key=True)
    for label, leaf, ca, host, valid in [
        ('valid-ip', 'ip-leaf', 'update-ca', '127.0.0.1', True),
        ('valid-dns', 'dns-leaf', 'update-ca', UPDATE, True),
        ('valid-provider', 'provider-leaf', 'provider-ca', PROVIDER, True),
        ('valid-provider-ip', 'provider-ip-leaf', 'provider-ca', '127.0.0.1', True),
        ('wrong-ip', 'ip-leaf', 'update-ca', '127.0.0.2', False),
        ('dns-is-not-ip-san', 'dns-ip-leaf', 'update-ca', '127.0.0.1', False),
        ('wrong-name', 'dns-leaf', 'update-ca', FOREIGN, False),
        ('wrong-ca', 'wrong-ca-leaf', 'update-ca', '127.0.0.1', False),
        ('wrong-purpose', 'wrong-purpose-leaf', 'update-ca', UPDATE, False),
        ('expired-leaf', 'expired-leaf', 'update-ca', UPDATE, False),
        ('future-leaf', 'future-leaf', 'update-ca', UPDATE, False),
        ('expired-anchor', 'expired-ca-leaf', 'expired-ca', UPDATE, False),
        ('unrelated-name-when-matched', 'foreign-leaf', 'update-ca', FOREIGN, True),
    ]:
        cert, _, private = leaves[leaf]
        case(f'tls-{label}', 'tls', valid, ca_der_file=f'certificates/{ca}.der', host=host,
             chain_pem_file=cert, key_pem_file=private)

    manifest = {'version': 1, 'validation_time': VALIDATION_TIME, 'cases': cases,
                'files_sha256': {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}}
    files['manifest.json'] = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=CORPUS)
    args = parser.parse_args()
    for path, data in fixture_files().items():
        destination = args.output / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)


if __name__ == '__main__':
    main()
