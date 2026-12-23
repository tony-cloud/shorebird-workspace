"""Policy checks and operator CLI for first-party TLS in selection-v3 configs.

Subcommands:
  spki-pin         Compute canonical `sha256/<44-b64>` SPKI pins from PEM/DER
                   certificates and emit a ready-to-use `update_service_spki_pins`
                   YAML scalar (enforces >=2 distinct pins unless `--single`).
  check-spki-pins  Validate a pin set (2..8 unique canonical pins), verify active
                   certificate coverage (`--cert`), and enforce zero-downtime
                   rotation overlap (`--previous-pins`).
  check-yaml       Validate `update_service_ca_der` and `update_service_spki_pins`
                   in a compiled hardened `shorebird.yaml`.
"""

from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

UPDATE_SERVICE_CA = 'update_service_ca_der'
UPDATE_SERVICE_SPKI_PINS = 'update_service_spki_pins'
SPKI_PIN_PREFIX = 'sha256/'
SPKI_PIN_MIN = 2
SPKI_PIN_MAX = 8
SPKI_PIN_SCALAR_LIMIT = 512
DER_LIMIT = 8192
ENCODED_LIMIT = 10924
AUTHORITY = re.compile(r'(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?')
DNS_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
NUMERIC_TAIL = re.compile(r'(?:[0-9]+|0x[0-9a-f]*)')
PATH_SEGMENT = re.compile(r'[A-Za-z0-9._~-]+')
WIRE_DIGEST = re.compile(r'[0-9a-f]{64}')
INVALID_URL_CHAR = re.compile(r'[\x00-\x20\x7f\\]')


class TLSConfigurationError(ValueError):
    """An opted-in certificate or destination failed admission."""


@dataclass(frozen=True)
class RootCA:
    der: bytes
    not_before: dt.datetime
    not_after: dt.datetime

    def check_time(self, now: dt.datetime) -> None:
        if now.tzinfo is None or not self.not_before <= now < self.not_after:
            raise TLSConfigurationError('CA is outside its validity interval')


def validate_ca(value: str, now: dt.datetime) -> RootCA:
    if not isinstance(value, str) or not 0 < len(value) <= ENCODED_LIMIT or not value.isascii():
        raise TLSConfigurationError('CA must be bounded standard base64')
    try:
        der = base64.b64decode(value, validate=True)
    except binascii.Error:
        raise TLSConfigurationError('CA must be standard padded base64') from None
    if not 0 < len(der) <= DER_LIMIT or base64.b64encode(der).decode('ascii') != value:
        raise TLSConfigurationError('CA must be canonical base64 of one bounded DER certificate')

    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import ExtensionOID, ObjectIdentifier

    permitted_critical = {ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE}
    forbidden_constraints = {
        ExtensionOID.NAME_CONSTRAINTS, ExtensionOID.EXTENDED_KEY_USAGE,
        ExtensionOID.POLICY_CONSTRAINTS, ObjectIdentifier('2.5.29.33'),  # Policy Mappings
        ExtensionOID.INHIBIT_ANY_POLICY,
    }
    try:
        cert = x509.load_der_x509_certificate(der)
        if cert.public_bytes(Encoding.DER) != der:
            raise TLSConfigurationError('CA must contain one complete DER certificate')
        if cert.version != x509.Version.v3 or cert.subject != cert.issuer:
            raise TLSConfigurationError('CA must be a self-issued X.509 v3 root')
        extensions = cert.extensions
        for extension in extensions:
            if extension.oid in forbidden_constraints or (extension.critical and extension.oid not in permitted_critical):
                raise TLSConfigurationError('CA has an extension that a trust anchor cannot enforce')
        ca = extensions.get_extension_for_class(x509.BasicConstraints).value
        if not ca.ca or ca.path_length is not None:
            raise TLSConfigurationError('CA must permit signing without a path length constraint')
        try:
            usage = extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            pass
        else:
            if not usage.key_cert_sign:
                raise TLSConfigurationError('CA key usage must permit certificate signing')
        cert.verify_directly_issued_by(cert)
        root = RootCA(der, cert.not_valid_before_utc, cert.not_valid_after_utc)
    except TLSConfigurationError:
        raise
    except (ValueError, TypeError, x509.InvalidVersion, x509.DuplicateExtension, x509.ExtensionNotFound,
            x509.UnsupportedGeneralNameType, InvalidSignature, UnsupportedAlgorithm):
        raise TLSConfigurationError('invalid DER root certificate, extensions or self-signature') from None
    root.check_time(now)
    return root


@dataclass(frozen=True)
class PrivateBase:
    origin: str
    prefix: str

    def permits_delivery(self, url: str, kind: str, wire_sha256: str) -> bool:
        if kind not in {'deliveries', 'transports'} or not WIRE_DIGEST.fullmatch(wire_sha256):
            return False
        try:
            origin, path = _origin_and_path(url, is_base=False)
        except TLSConfigurationError:
            return False
        expected_path = f'{self.prefix}/storage/dl/releases/immutable-v3/{kind}/{wire_sha256}'
        return origin == self.origin and path == expected_path


def _canonical_host(host: str) -> str:
    if host.startswith('['):
        try:
            return f'[{ipaddress.IPv6Address(host[1:-1]).compressed}]'
        except ValueError:
            raise TLSConfigurationError('invalid IPv6 origin') from None
    try:
        return str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        labels = host.lower().split('.')
        if (len(host) > 253 or NUMERIC_TAIL.fullmatch(labels[-1])
                or any(not DNS_LABEL.fullmatch(label) for label in labels)):
            raise TLSConfigurationError('invalid or ambiguous DNS origin') from None
        return '.'.join(labels)


def _origin_and_path(value: str, *, is_base: bool) -> tuple[str, str]:
    if (not isinstance(value, str) or not value.startswith('https://') or INVALID_URL_CHAR.search(value)
            or any(char.isspace() for char in value) or '#' in value or (is_base and '?' in value)):
        raise TLSConfigurationError('invalid private HTTPS URL')
    try:
        url = urlsplit(value)
    except ValueError:
        raise TLSConfigurationError('invalid private HTTPS URL') from None
    match = AUTHORITY.fullmatch(url.netloc)
    if match is None:
        raise TLSConfigurationError('invalid HTTPS authority')
    host = _canonical_host(match[1])
    port = int(match[2]) if match[2] else 443
    if not 1 <= port <= 65535:
        raise TLSConfigurationError('port is outside 1 through 65535')
    origin = f'https://{host}' + (f':{port}' if port != 443 else '')
    if is_base and origin != f'https://{url.netloc}':
        raise TLSConfigurationError('noncanonical private HTTPS origin')
    return origin, url.path


def parse_base(value: str) -> PrivateBase:
    origin, path = _origin_and_path(value, is_base=True)
    prefix = path.removesuffix('/')
    if prefix and any(segment in {'.', '..'} or not PATH_SEGMENT.fullmatch(segment)
                      for segment in prefix[1:].split('/')):
        raise TLSConfigurationError('invalid private HTTPS path prefix')
    return PrivateBase(origin, prefix)


def _contains_ca(value) -> bool:
    if isinstance(value, dict):
        return UPDATE_SERVICE_CA in value or any(_contains_ca(child) for child in value.values())
    if isinstance(value, list):
        return any(_contains_ca(child) for child in value)
    return False


def validate_compiled_policy(config: bytes, decoded: dict, now: dt.datetime) -> tuple[PrivateBase, RootCA] | None:
    """Validate the opt-in on authenticated bytes and their strict YAML mapping."""
    if any(_contains_ca(value) for value in decoded.values()):
        raise TLSConfigurationError('CA must be a top-level YAML field')
    validate_compiled_spki_pins(config, decoded)
    if UPDATE_SERVICE_CA not in decoded:
        return None
    if (decoded.get('security_profile') not in ('hardened', 'hardened-diversified')
            or type(decoded.get('selection_protocol')) is not int or decoded['selection_protocol'] != 3
            or decoded.get('security_development_exceptions') is not False):
        raise TLSConfigurationError('CA requires hardened protocol 3 with development exceptions disabled')
    value = decoded[UPDATE_SERVICE_CA]
    if not isinstance(value, str) or not 0 < len(value) <= ENCODED_LIMIT or not value.isascii():
        raise TLSConfigurationError('CA must be bounded standard base64')
    expected = f'{UPDATE_SERVICE_CA}: {value}'.encode('ascii')
    if sum(line.removesuffix(b'\r') == expected for line in config.split(b'\n')) != 1:
        raise TLSConfigurationError('CA must use one canonical unindented YAML scalar')
    return parse_base(decoded.get('base_url')), validate_ca(value, now)


def _der_read_tlv(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """Read one DER Tag-Length-Value at offset -> (tag, value_start, value_end, next_offset)."""
    if offset >= len(data):
        raise TLSConfigurationError('truncated DER structure')
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise TLSConfigurationError('truncated DER length')
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        num_bytes = first & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise TLSConfigurationError('invalid DER length encoding')
        if data[offset] == 0:
            raise TLSConfigurationError('non-minimal DER length encoding')
        length = int.from_bytes(data[offset:offset + num_bytes], 'big')
        if length < 0x80:
            raise TLSConfigurationError('non-minimal DER length encoding')
        offset += num_bytes
    end = offset + length
    if end > len(data):
        raise TLSConfigurationError('DER value exceeds buffer')
    return tag, offset, end, end


def _extract_spki_der_stdlib(cert_der: bytes) -> bytes:
    """Extract raw SubjectPublicKeyInfo DER bytes from an X.509 certificate using stdlib only."""
    tag, cert_start, cert_end, next_off = _der_read_tlv(cert_der, 0)
    if tag != 0x30 or next_off != len(cert_der):
        raise TLSConfigurationError('X.509 certificate must be a single DER SEQUENCE')
    tbs_tag, pos, tbs_end, _ = _der_read_tlv(cert_der, cert_start)
    if tbs_tag != 0x30:
        raise TLSConfigurationError('TBSCertificate must be a DER SEQUENCE')
    # Optional explicit [0] version
    if pos < tbs_end and cert_der[pos] == 0xA0:
        _, _, _, pos = _der_read_tlv(cert_der, pos)
    # Skip: serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in range(5):
        _, _, _, pos = _der_read_tlv(cert_der, pos)
    spki_start = pos
    spki_tag, _, _, spki_end = _der_read_tlv(cert_der, spki_start)
    if spki_tag != 0x30 or spki_end > tbs_end:
        raise TLSConfigurationError('SubjectPublicKeyInfo must be a DER SEQUENCE')
    return cert_der[spki_start:spki_end]


def spki_pin_for_cert_der(der: bytes) -> str:
    """Compute canonical `sha256/<base64>` SPKI pin for a DER X.509 certificate."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        cert = x509.load_der_x509_certificate(der)
        spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except ImportError:
        spki_der = _extract_spki_der_stdlib(der)
    return SPKI_PIN_PREFIX + base64.b64encode(hashlib.sha256(spki_der).digest()).decode('ascii')


def validate_spki_pins(value: str) -> tuple[bytes, ...]:
    """Validate operator-configured first-party SPKI pin set (requires current + backup)."""
    if not isinstance(value, str) or not 0 < len(value) <= SPKI_PIN_SCALAR_LIMIT or not value.isascii():
        raise TLSConfigurationError('SPKI pins must be a bounded ASCII comma-separated list')
    parts = value.split(',')
    if not SPKI_PIN_MIN <= len(parts) <= SPKI_PIN_MAX:
        raise TLSConfigurationError(
            f'SPKI pin set requires between {SPKI_PIN_MIN} and {SPKI_PIN_MAX} distinct pins (current + backup)')
    seen: set[bytes] = set()
    digests: list[bytes] = []
    for part in parts:
        if not part.startswith(SPKI_PIN_PREFIX):
            raise TLSConfigurationError('SPKI pin must start with sha256/')
        b64 = part[len(SPKI_PIN_PREFIX):]
        if len(b64) != 44:
            raise TLSConfigurationError('SPKI pin must be 44-character canonical base64 of SHA-256')
        try:
            raw = base64.b64decode(b64, validate=True)
        except binascii.Error:
            raise TLSConfigurationError('SPKI pin is not valid padded base64') from None
        if len(raw) != 32 or base64.b64encode(raw).decode('ascii') != b64:
            raise TLSConfigurationError('SPKI pin must be canonical base64 of 32 bytes')
        if raw in seen:
            raise TLSConfigurationError('SPKI pin set must not contain duplicates')
        seen.add(raw)
        digests.append(raw)
    return tuple(digests)


def validate_compiled_spki_pins(config: bytes, decoded: dict) -> tuple[PrivateBase, tuple[bytes, ...]] | None:
    """Validate optional top-level `update_service_spki_pins` in authenticated hardened YAML."""
    def _contains_pins(val) -> bool:
        if isinstance(val, dict):
            return UPDATE_SERVICE_SPKI_PINS in val or any(_contains_pins(c) for c in val.values())
        if isinstance(val, list):
            return any(_contains_pins(c) for c in val)
        return False

    if any(_contains_pins(val) for val in decoded.values()):
        raise TLSConfigurationError('SPKI pins must be a top-level YAML field')
    if UPDATE_SERVICE_SPKI_PINS not in decoded:
        return None
    if (decoded.get('security_profile') not in ('hardened', 'hardened-diversified')
            or type(decoded.get('selection_protocol')) is not int or decoded['selection_protocol'] != 3
            or decoded.get('security_development_exceptions') is not False):
        raise TLSConfigurationError('SPKI pins require hardened protocol 3 with development exceptions disabled')
    value = decoded[UPDATE_SERVICE_SPKI_PINS]
    if not isinstance(value, str) or not value.isascii():
        raise TLSConfigurationError('SPKI pins must be an ASCII scalar')
    expected = f'{UPDATE_SERVICE_SPKI_PINS}: {value}'.encode('ascii')
    if sum(line.removesuffix(b'\r') == expected for line in config.split(b'\n')) != 1:
        raise TLSConfigurationError('SPKI pins must use one canonical unindented YAML scalar')
    return parse_base(decoded.get('base_url')), validate_spki_pins(value)


_PEM_CERT_RE = re.compile(
    rb'-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n\s]+?)\s*-----END CERTIFICATE-----'
)


def load_cert_ders(raw: bytes) -> list[bytes]:
    """Load one DER certificate or one-or-more PEM certificates from raw bytes."""
    if b'-----BEGIN CERTIFICATE-----' in raw:
        blocks = _PEM_CERT_RE.findall(raw)
        if not blocks:
            raise TLSConfigurationError('PEM input contained no X.509 certificates')
        ders: list[bytes] = []
        for block in blocks:
            cleaned = re.sub(rb'\s+', b'', block)
            try:
                der = base64.b64decode(cleaned, validate=True)
            except binascii.Error as err:
                raise TLSConfigurationError(f'invalid base64 in PEM certificate: {err}') from None
            _extract_spki_der_stdlib(der)
            ders.append(der)
        return ders
    _extract_spki_der_stdlib(raw)
    return [raw]


def _parse_yaml_mapping(raw: bytes) -> dict:
    """Parse YAML mapping via PyYAML when available, or a strict flat-mapping fallback."""
    try:
        import yaml as pyyaml

        class _UniqueKeyLoader(pyyaml.SafeLoader):
            pass

        def _construct_mapping(loader, node, deep=False):
            mapping = {}
            for key_node, value_node in node.value:
                key = loader.construct_object(key_node, deep=deep)
                if key in mapping:
                    raise TLSConfigurationError(f'duplicate YAML key {key!r}')
                mapping[key] = loader.construct_object(value_node, deep=deep)
            return mapping

        _UniqueKeyLoader.add_constructor(
            pyyaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
            _construct_mapping,
        )
        try:
            decoded = pyyaml.load(raw, Loader=_UniqueKeyLoader)
        except pyyaml.YAMLError as err:
            raise TLSConfigurationError(f'malformed YAML: {err}') from None
        if not isinstance(decoded, dict):
            raise TLSConfigurationError('YAML root must be a mapping')
        return decoded
    except ImportError:
        text = raw.decode('utf-8')
        result: dict = {}
        current_nested: dict | None = None
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith('#'):
                continue
            if raw_line[0] in (' ', '\t'):
                if current_nested is None or ':' not in stripped:
                    raise TLSConfigurationError('malformed nested YAML line')
                nk, nv = stripped.split(':', 1)
                current_nested[nk.strip()] = nv.strip()
                continue
            if ':' not in raw_line:
                raise TLSConfigurationError('malformed top-level YAML line')
            k, v = raw_line.split(':', 1)
            key = k.strip()
            val = v.strip()
            if key in result:
                raise TLSConfigurationError(f'duplicate YAML key {key!r}')
            if val == '':
                current_nested = {}
                result[key] = current_nested
            else:
                current_nested = None
                if val == 'true':
                    result[key] = True
                elif val == 'false':
                    result[key] = False
                elif re.fullmatch(r'-?[0-9]+', val):
                    result[key] = int(val)
                elif len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                    result[key] = val[1:-1]
                else:
                    result[key] = val
        return result


def spki_pins_from_path(path: Path) -> list[str]:
    """Return canonical SPKI pins for every certificate in a PEM or DER file."""
    return [spki_pin_for_cert_der(der) for der in load_cert_ders(path.read_bytes())]


def check_spki_pin_rotation(
    pins_raw: str,
    *,
    previous_pins_raw: str | None = None,
    cert_paths: list[Path] | None = None,
) -> dict:
    """Validate pin syntax, optional cert match, and zero-downtime rotation overlap."""
    digests = validate_spki_pins(pins_raw)
    pin_strings = [SPKI_PIN_PREFIX + base64.b64encode(d).decode('ascii') for d in digests]
    pin_set = set(pin_strings)

    overlap: list[str] | None = None
    if previous_pins_raw is not None:
        prev_digests = validate_spki_pins(previous_pins_raw)
        prev_strings = [SPKI_PIN_PREFIX + base64.b64encode(d).decode('ascii') for d in prev_digests]
        overlap = [p for p in pin_strings if p in set(prev_strings)]
        if not overlap:
            raise TLSConfigurationError(
                'rotation has zero SPKI pin overlap with --previous-pins; keep at least one active or backup pin'
            )

    matched_certs: list[dict] = []
    if cert_paths:
        any_match = False
        for path in cert_paths:
            cert_pins = spki_pins_from_path(path)
            matched = [p for p in cert_pins if p in pin_set]
            if matched:
                any_match = True
            matched_certs.append({
                'path': str(path),
                'cert_pins': cert_pins,
                'matched_pins': matched,
            })
        if not any_match:
            raise TLSConfigurationError(
                'none of the supplied --cert certificates match any pin in the configured pin set'
            )

    return {
        'valid': True,
        'pin_count': len(pin_strings),
        'pins': pin_strings,
        'yaml_line': f'{UPDATE_SERVICE_SPKI_PINS}: {",".join(pin_strings)}',
        'rotation_overlap': overlap,
        'certificate_checks': matched_certs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Operator CLI for first-party TLS & SPKI pins.')
    sub = parser.add_subparsers(dest='command', required=True)

    p_pin = sub.add_parser('spki-pin', help='Compute canonical SPKI SHA-256 pins from PEM/DER certs')
    p_pin.add_argument('certs', nargs='+', type=Path, help='One or more PEM/DER certificate files')
    p_pin.add_argument('--single', action='store_true',
                       help='Allow printing a single pin (for inspection; YAML requires >= 2 pins)')
    p_pin.add_argument('--json', action='store_true', dest='as_json')

    p_check = sub.add_parser('check-spki-pins', help='Validate pin set, cert match, and rotation overlap')
    p_check.add_argument('--pins', required=True, help='Comma-separated sha256/<b64> SPKI pins')
    p_check.add_argument('--previous-pins', help='Previous pin set to verify non-empty rotation overlap')
    p_check.add_argument('--cert', action='append', default=[], type=Path,
                         help='Active PEM/DER certificate(s) that must match at least one pin')

    p_yaml = sub.add_parser('check-yaml', help='Validate first-party TLS policy in a compiled shorebird.yaml')
    p_yaml.add_argument('yaml_file', type=Path)
    p_yaml.add_argument('--at', help='RFC3339 UTC validation timestamp (default: now)')

    args = parser.parse_args(argv)
    try:
        if args.command == 'spki-pin':
            entries: list[dict] = []
            ordered_unique: list[str] = []
            seen: set[str] = set()
            for cert_path in args.certs:
                pins = spki_pins_from_path(cert_path)
                entries.append({'path': str(cert_path), 'pins': pins})
                for p in pins:
                    if p not in seen:
                        seen.add(p)
                        ordered_unique.append(p)
            if not args.single and len(ordered_unique) < SPKI_PIN_MIN:
                raise TLSConfigurationError(
                    f'computed only {len(ordered_unique)} distinct pin; supply current + backup certificates '
                    f'(>= {SPKI_PIN_MIN}) or pass --single for inspection'
                )
            if len(ordered_unique) > SPKI_PIN_MAX:
                raise TLSConfigurationError(f'computed {len(ordered_unique)} distinct pins (max {SPKI_PIN_MAX})')
            yaml_value = ','.join(ordered_unique)
            if len(ordered_unique) >= SPKI_PIN_MIN:
                validate_spki_pins(yaml_value)
            result = {
                'pins': ordered_unique,
                'pin_count': len(ordered_unique),
                'yaml_line': f'{UPDATE_SERVICE_SPKI_PINS}: {yaml_value}' if len(ordered_unique) >= SPKI_PIN_MIN else None,
                'inputs': entries,
            }
            if args.as_json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                for p in ordered_unique:
                    print(p)
                if result['yaml_line']:
                    print(result['yaml_line'])
            return 0

        if args.command == 'check-spki-pins':
            result = check_spki_pin_rotation(
                args.pins,
                previous_pins_raw=args.previous_pins,
                cert_paths=args.cert or None,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0

        raw = args.yaml_file.read_bytes()
        decoded = _parse_yaml_mapping(raw)
        now = (
            dt.datetime.fromisoformat(args.at.replace('Z', '+00:00'))
            if args.at
            else dt.datetime.now(dt.timezone.utc)
        )
        ca_result = validate_compiled_policy(raw, decoded, now)
        spki_result = validate_compiled_spki_pins(raw, decoded)
        summary = {
            'valid': True,
            'has_private_ca': ca_result is not None,
            'has_spki_pins': spki_result is not None,
            'spki_pin_count': len(spki_result[1]) if spki_result is not None else 0,
            'origin': (ca_result or spki_result)[0].origin if (ca_result or spki_result) else None,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    except (TLSConfigurationError, OSError, ValueError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
