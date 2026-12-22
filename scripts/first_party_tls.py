"""Policy checks for private TLS in an authenticated selection-v3 configuration."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import datetime as dt
import hashlib
import ipaddress
import re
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


def spki_pin_for_cert_der(der: bytes) -> str:
    """Compute canonical `sha256/<base64>` SPKI pin for a DER X.509 certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    cert = x509.load_der_x509_certificate(der)
    spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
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
