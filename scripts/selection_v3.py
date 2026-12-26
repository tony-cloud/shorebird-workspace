#!/usr/bin/env python3
"""Reference parser and verifier for the selection protocol 3 wire contract."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import release_trust as rt
from selection_v3_schema import (
    ADMISSION, CONTROL, DEFS, DEVICE, DOCUMENTS, INTERPRETER_FORMAT, MAX_TIME,
    INTERPRETER_ENCRYPTION, IOS_AOT_LINK, NATIVE_DEFAULT, NATIVE_ENCRYPTION, NATIVE_FORMATS, PACKAGE,
    PATCH_BLOB, PROFILE_FIELDS, RELEASE_SCOPE, TARGET_SCOPE, TRUST, YAML,
)
from validate_hardening_contracts import canonical_json, validate_build_manifest

DOMAINS = {
    'update-delegation': rt.UPDATE_DELEGATION_DOMAIN,
    'patch-artifact': rt.PATCH_ARTIFACT_DOMAIN,
    'online-selection': rt.ONLINE_SELECTION_DOMAIN,
}
GRANT_DOMAIN = b'open-shorebird.selection-grant.v3:'
DELIVERY_DOMAIN = b'open-shorebird.native-delivery.v3:'
PROOF_DOMAIN = b'open-shorebird.install-proof.v3:'
CACHE_NAMESPACE = 'open-shorebird.key-cache.v3:'
FRESH = {'generation': '0', 'delegation_sha256': None, 'epoch': '0', 'grant_sha256': None}
SCOPE_FIELDS = (*RELEASE_SCOPE, *TARGET_SCOPE, 'client_id_hash')
RELEASE_FIELDS = (*RELEASE_SCOPE, *PROFILE_FIELDS)
Q_TARGET_FIELDS = (*TARGET_SCOPE, 'manifest_sha256')
P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
DEPLOYMENT = {
    'android': 'android-installed-signers', 'ios': 'ios-signed-distribution',
    'linux': 'linux-protected-deployment', 'macos': 'macos-team', 'windows': 'windows-authenticode-engine',
}
DEPLOYMENT_ARCHES = {
    'android': {'arm', 'aarch64', 'x86', 'x86_64'}, 'ios': {'aarch64'},
    'linux': {'aarch64', 'x86_64'}, 'macos': {'aarch64', 'x86_64'}, 'windows': {'aarch64', 'x86_64'},
}
DEVICE_BODIES = {
    'authority-request', 'check-request', 'challenge-request', 'challenge-response',
    'redemption-request', 'enrollment-response', 'key-response',
}
STRING_FORBIDDEN = re.compile(r'[\x00-\x1f\x7f\ud800-\udfff]')
JSON_TOKEN = re.compile(r'-?(?:0|[1-9][0-9]*)|true|false|null')
JSON_SPACE = re.compile(r'[ \r\t\n]*')


class WireError(ValueError):
    """A wire rejection with a stable public code."""

    def __init__(self, code: str, message: str):
        super().__init__(f'{code}: {message}')
        self.code = code


def require(ok, code, message):
    if not ok:
        raise WireError(code, message)


def H(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def unb64(text, maximum, *, exact=None, url=False, code='malformed'):
    require(isinstance(text, str) and len(text) <= 4 * ((maximum + 2) // 3),
            code, 'base64 length')
    try:
        if url:
            raw = base64.b64decode(text + '=' * (-len(text) % 4), altchars=b'-_', validate=True)
        else:
            raw = base64.b64decode(text, validate=True)
    except ValueError:
        raise WireError(code, 'invalid base64') from None
    require((b64url(raw) if url else b64(raw)) == text
            and len(raw) <= maximum and (exact is None or len(raw) == exact),
            code, 'noncanonical base64 or wrong decoded length')
    return raw


def read_limit(path: Path, limit: int) -> bytes:
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, 'malformed', 'input exceeds byte limit')
    return data


class _Tokens:
    """Decode with size, depth, Unicode, duplicate and token checks before mapping."""

    def __init__(self, text: str):
        self.text = text
        self.pos = 0

    def peek(self):
        self.pos = JSON_SPACE.match(self.text, self.pos).end()
        return self.text[self.pos:self.pos + 1]

    def take(self, token):
        require(self.peek() == token, 'malformed', f'expected JSON {token}')
        self.pos += 1

    def string(self):
        self.take('"')
        try:
            value, self.pos = json.decoder.scanstring(self.text, self.pos, True)
        except (ValueError, UnicodeError):
            raise WireError('malformed', 'invalid JSON string') from None
        require(not STRING_FORBIDDEN.search(value), 'malformed', 'invalid Unicode string')
        return value

    def value(self, depth=0):
        token = self.peek()
        if token == '"':
            return self.string()
        if token in ('{', '['):
            require(depth < 16, 'malformed', 'JSON depth exceeds 16')
            return self.container(token, depth + 1)
        match = JSON_TOKEN.match(self.text, self.pos)
        require(match is not None, 'malformed', 'invalid JSON token')
        value = match.group(0)
        self.pos = match.end()
        if value in ('true', 'false', 'null'):
            return {'true': True, 'false': False, 'null': None}[value]
        require(value != '-0' and len(value) <= 19, 'malformed', 'invalid JSON integer')
        return int(value)

    def container(self, token, depth):
        self.take(token)
        close = '}' if token == '{' else ']'
        result = {} if token == '{' else []
        if self.peek() != close:
            while True:
                if token == '{':
                    key = self.string()
                    require(key not in result, 'malformed', 'duplicate JSON member')
                    self.take(':')
                    result[key] = self.value(depth)
                else:
                    result.append(self.value(depth))
                if self.peek() != ',':
                    break
                self.take(',')
        self.take(close)
        return result


def decode(data: bytes, maximum: int, *, canonical=False):
    require(len(data) <= maximum, 'malformed', 'input exceeds JSON byte limit')
    try:
        tokens = _Tokens(data.decode('utf-8'))
    except UnicodeDecodeError:
        raise WireError('malformed', 'invalid UTF-8') from None
    value = tokens.value()
    require(not tokens.peek(), 'malformed', 'trailing JSON data')
    require(not canonical or canonical_json(value) == data, 'malformed', 'noncanonical payload bytes')
    return value


def _shape(value, schema, path):
    if '$ref' in schema:
        return _shape(value, DEFS[schema['$ref'].split('/')[-1]], path)
    if 'anyOf' in schema:
        if value is None:
            return
        return _shape(value, schema['anyOf'][0], path)
    if 'const' in schema:
        expected = schema['const']
        require(type(value) is type(expected) and value == expected, 'malformed', f'{path} literal')
    if 'enum' in schema:
        require(value in schema['enum'], 'malformed', f'{path} enum')
    match schema.get('type'):
        case 'object':
            require(isinstance(value, dict) and set(schema['required']) <= value.keys() <= schema['properties'].keys(),
                    'malformed', f'{path} member set')
            for key, item in value.items():
                _shape(item, schema['properties'][key], f'{path}.{key}')
        case 'array':
            require(isinstance(value, list) and schema['minItems'] <= len(value) <= schema['maxItems'],
                    'malformed', f'{path} array length')
            for item in value:
                _shape(item, schema['items'], f'{path}[]')
        case 'string':
            require(isinstance(value, str) and not STRING_FORBIDDEN.search(value),
                    'malformed', f'{path} string')
            require(schema.get('minLength', 0) <= len(value.encode('utf-8')) <= schema.get('maxLength', CONTROL)
                    and re.fullmatch(schema['pattern'], value) is not None, 'malformed', f'{path} string encoding')


def _pick(value, fields):
    return {name: value[name] for name in fields}


def _profile(value):
    require((value['security_profile'] == 'hardened-diversified') ==
            (value['diversification_profile_id'] is not None), 'scope_mismatch', 'diversification profile')


def _target(value):
    require((value['host_abi_hash'] is not None) == (value['runtime_profile'] == 'interpreter-full'),
            'scope_mismatch', 'runtime host ABI')
    if value['runtime_profile'] == IOS_AOT_LINK:
        require((value['platform'], value['arch']) == ('ios', 'aarch64'),
                'scope_mismatch', 'linked AOT requires iOS aarch64')
        if 'supplement' in value:
            require(value['supplement'] is not None, 'scope_mismatch', 'missing iOS supplement')


def _blob(value, limit):
    require(int(value['size']) <= limit, 'malformed', 'blob size exceeds limit')


def _interval(value, start, end):
    until = value[end]
    require(until is None or int(value[start]) < int(until), 'malformed', 'empty time interval')


def _zero_pair(counter, digest):
    require((counter == '0') == (digest is None), 'malformed', 'invalid zero sentinel')


def _prior(value):
    _zero_pair(value['generation'], value['delegation_sha256'])
    _zero_pair(value['epoch'], value['grant_sha256'])
    require(value['generation'] != '0' or value['epoch'] == '0', 'malformed', 'epoch without generation')


def _ordered(items):
    return sorted(set(items)) == items


def _delegation(value):
    _profile(value['release'])
    _interval(value, 'issued_at', 'expires_at')
    target_keys = []
    for target in value['targets']:
        _target(target)
        if target['runtime_profile'] in NATIVE_FORMATS:
            require(value['release']['security_profile'] == 'hardened', 'scope_mismatch', 'native profile')
        target_keys.append((target['platform'], target['arch']))
        _blob(target['primary'], PACKAGE)
        if target['supplement'] is not None:
            _blob(target['supplement'], PACKAGE)
    require(_ordered(target_keys), 'malformed', 'target list order or uniqueness')
    history = value['role_history']
    require(_ordered([item['key_id'] for item in history]) and _ordered(value['revoked_key_ids']),
            'malformed', 'history or revocation list order or uniqueness')
    reserved = {item['key_id']: item['role'] for item in history}
    revoked = set(value['revoked_key_ids'])
    require(revoked <= reserved.keys(), 'signer_role', 'revoked key missing historical role')
    roles = value['roles']
    require(sum(len(entries) for entries in roles.values()) <= 32, 'malformed', 'total update roles exceed 32 keys')
    for role, entries in roles.items():
        require(_ordered([entry['key_id'] for entry in entries]), 'malformed', 'role key order or uniqueness')
        for entry in entries:
            _interval(entry, 'not_before', 'not_after')
            public = unb64(entry['public_key'], 32, exact=32)
            kid = entry['key_id']
            require(rt.strict_ed25519_point(public) and rt.key_id(public) == kid,
                    'signer_role', 'invalid Ed25519 role key')
            require(reserved.get(kid) == role, 'signer_role', 'incorrect historical key role')
            require(kid not in revoked, 'signer_revoked', 'revoked active role key')


def _encryption(value, native):
    require(value['encryption'] == (NATIVE_ENCRYPTION if native else INTERPRETER_ENCRYPTION)
            and (value['artifact_key_id'] is None) == native, 'scope_mismatch', 'artifact encryption')


def _artifact(value):
    _profile(value['release'])
    _target(value)
    native = value['runtime_profile'] in NATIVE_FORMATS
    _encryption(value, native)
    require(value['format'] == NATIVE_FORMATS.get(value['runtime_profile'], INTERPRETER_FORMAT),
            'scope_mismatch', 'artifact format')
    if native:
        require(value['release']['security_profile'] == 'hardened', 'scope_mismatch', 'native profile')
    else:
        _blob(value['artifact'], PATCH_BLOB)
    _blob(value['transport'], PATCH_BLOB)


def _q(value):
    _target(value)
    _profile(value)
    _prior(value['prior'])
    if value['runtime_profile'] in NATIVE_FORMATS:
        require(value['security_profile'] == 'hardened', 'scope_mismatch', 'native profile')


def _descriptor(value):
    _target(value['scope'])
    _interval(value, 'not_before', 'offline_valid_until')
    target = value['target']
    if target['kind'] == 'base':
        require(target == {'kind': 'base', 'patch_number': None, 'artifact_hash': None,
                           'encryption': 'none', 'artifact_key_id': None}
                and value['variant_id'] == value['license_type'] == 'free',
                'scope_mismatch', 'invalid free BASE')
    else:
        require(target['patch_number'] is not None and target['artifact_hash'] is not None,
                'malformed', 'patch number and hash required')
        _encryption(target, value['scope']['runtime_profile'] in NATIVE_FORMATS)


def _grant(value):
    _descriptor(value['descriptor'])
    base = value['descriptor']['target']['kind'] == 'base'
    require((value['installation_key_id'] is None) == base and (value['statement_sha256'] is None) == base,
            'scope_mismatch', 'grant key or statement binding')


def _url(value):
    try:
        uri = urlsplit(value)
        port = uri.port
    except ValueError:
        raise WireError('malformed', 'invalid HTTPS URL') from None
    require(uri.scheme == 'https' and uri.hostname and '@' not in uri.netloc and '#' not in value
            and '\\' not in value and not any(char.isspace() for char in value)
            and (port is None or port > 0), 'malformed', 'invalid HTTPS URL')
    return uri


def _origin(value):
    uri = _url(value)
    host = uri.hostname
    if ':' in host:
        host = f'[{host}]'
    require(host.isascii() and (':' in host or re.fullmatch(r'[a-z0-9.-]+', host))
            and value == f'https://{host}' + (f':{uri.port}' if uri.port not in (None, 443) else ''),
            'malformed', 'noncanonical challenge audience')


def _delivery(value):
    _url(value['download_url'])
    _blob(value['wire'], PATCH_BLOB + 16)
    fields = value['encryption']
    if fields is not None:
        unb64(fields['key_id'], 12, exact=12, url=True)
        unb64(fields['nonce'], 12, exact=12, url=True)
        unb64(fields['delivery_nonce'], 16, exact=16, url=True)
        unb64(fields['aad'], 1536, url=True)


def _online(value):
    _q(value['request'])
    _grant(value['grant'])
    require(value['grant_sha256'] == grant_digest(value['grant']), 'selection_conflict', 'wrong stable grant digest')
    base = value['grant']['statement_sha256'] is None
    require((value['delivery'] is None) == base, 'artifact_unapproved', 'delivery present only for patch')
    if value['delivery'] is not None:
        _delivery(value['delivery'])


def _challenge(value, issued=False):
    _zero_pair(value['epoch'], value['grant_sha256'])
    enroll = value['action'] == 'enroll'
    require((value['epoch'] == '0') == enroll, 'malformed', 'enrollment epoch sentinel')
    if enroll:
        require(value['requested_key_id'] == value['installation_key_id'],
                'challenge_invalid', 'enrollment requested key binding')
    if value['action'] == 'native-key':
        unb64(value['requested_key_id'], 12, exact=12, url=True)
    if issued:
        _origin(value['audience'])
        unb64(value['nonce'], 32, exact=32)


def validate(kind, value):
    _shape(value, DEFS[kind], '$')
    if kind in ('q', 'check-request'):
        _q(value if kind == 'q' else value['request'])
    elif kind in ('challenge-request', 'challenge', 'challenge-response', 'redemption-request'):
        request = value.get('challenge', value)
        _challenge(request, issued=kind != 'challenge-request')
        if kind == 'redemption-request':
            unb64(value['proof'], 64, exact=64)
    elif kind == 'authority-put':
        _zero_pair(value['expected_generation'], value['expected_delegation_sha256'])
        ids = [item['target_id'] for item in value['packages']]
        require(len(set(ids)) == len(ids), 'malformed', 'duplicate package target ID')
        for item in value['packages']:
            unb64(item['compiled_yaml'], YAML)
    elif kind in ('assignment-request', 'assignment-response'):
        if kind == 'assignment-request':
            _zero_pair(value['expected_epoch'], value['expected_grant_sha256'])
            _interval(value, 'not_before', 'offline_valid_until')
        else:
            _grant(value['grant'])
            require(value['generation'] == value['grant']['generation']
                    and value['delegation_sha256'] == value['grant']['delegation_sha256']
                    and value['grant_sha256'] == grant_digest(value['grant']),
                    'selection_conflict', 'receipt grant context')
    elif kind == 'binding-request':
        public_point(value['public_key'])
    elif kind == 'mapping-request':
        target = value['target']
        if target['kind'] == 'base':
            require(target['patch_number'] is None and target['artifact_hash'] is None
                    and target['artifact_key_id'] is None and target['encryption'] == 'none'
                    and value['license_type'] == 'free', 'scope_mismatch', 'invalid BASE mapping')
        else:
            require(target['patch_number'] is not None and target['artifact_hash'] is not None,
                    'malformed', 'patch mapping number and hash required')
            _encryption(target, target['artifact_key_id'] is None)
    elif kind == 'key-response':
        unb64(value['key'], 32, exact=32)
    elif kind in ('artifact-create-response',):
        _url(value['upload_url'])
    elif kind in ('activation-request', 'activation-response'):
        require(_ordered(value['arches']) and (value['status'] != 'active' or value['arches']),
                'malformed', 'activation arch order or completeness')
    elif kind == 'authority-editor-response':
        ids = [item['target_id'] for item in value['targets']]
        require(len(set(ids)) == len(ids), 'malformed', 'duplicate target association')
    elif kind in SEMANTIC:
        SEMANTIC[kind](value)
    return value


SEMANTIC = {
    'update-delegation': _delegation, 'patch-artifact': _artifact, 'online-selection': _online,
    'release': _profile, 'target': _target, 'prior': _prior, 'descriptor': _descriptor,
    'grant': _grant, 'delivery': _delivery,
}


def body(kind, data):
    limit = ADMISSION if kind == 'authority-put' else DEVICE if kind in DEVICE_BODIES else CONTROL
    return validate(kind, decode(data, limit))


@dataclass(frozen=True)
class Signed:
    kind: str
    raw: bytes
    payload: dict
    signatures: tuple

    @property
    def digest(self):
        return H(self.raw)

    @property
    def message(self):
        return rt.signed_message(DOMAINS[self.kind], self.raw)


def open_signed(kind, document):
    _shape(document, DEFS[f'{kind}-envelope'], '$')
    limit = DOCUMENTS[kind]
    raw = unb64(document['payload'], limit)
    payload = validate(kind, decode(raw, limit, canonical=True))
    signatures = tuple((entry['key_id'], unb64(entry['signature'], 64, exact=64))
                       for entry in document['signatures'])
    ids = [kid for kid, _ in signatures]
    require(_ordered(ids), 'malformed', 'signature key order or uniqueness')
    if kind != 'update-delegation':
        require(ids == [payload['signer_key_id']], 'signer_role', 'role envelope signer mismatch')
    return Signed(kind, raw, payload, signatures)


def target_id(release, target):
    return H(canonical_json({'release': release, 'target': target}))


def grant_digest(grant):
    return H(GRANT_DOMAIN + canonical_json(grant))


def delivery_aad(grant, statement, delivery_nonce):
    return DELIVERY_DOMAIN + canonical_json({
        **_pick(grant, ('target_id', 'installation_key_id', 'generation', 'statement_sha256')),
        'client_id_hash': grant['descriptor']['scope']['client_id_hash'],
        'epoch': grant['descriptor']['epoch'],
        'grant_sha256': grant_digest(grant),
        'transport_sha256': statement['transport']['sha256'],
        'delivery_nonce': delivery_nonce,
    })


def derive_native(master, aad):
    """Only call with authenticated server-built AAD."""
    def derive(prefix):
        return hmac.digest(master, prefix + b'\0' + aad, 'sha256')

    return derive(b'key'), derive(b'nonce')[:12], derive(b'key-id')[:12]


def cache_handle(grant, action, requested_key_id):
    descriptor = grant['descriptor']
    return H(canonical_json({
        **_pick(grant, ('target_id', 'installation_key_id', 'generation', 'statement_sha256')),
        'client_id_hash': descriptor['scope']['client_id_hash'], 'epoch': descriptor['epoch'],
        'grant_sha256': grant_digest(grant), 'action': action, 'requested_key_id': requested_key_id,
    }))


def public_point(value):
    from cryptography.hazmat.primitives.asymmetric import ec
    raw = unb64(value, 65, exact=65)
    require(raw[0] == 4, 'challenge_invalid', 'P-256 uncompressed point required')
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw), 'p256-sha256:' + H(raw)
    except ValueError:
        raise WireError('challenge_invalid', 'invalid P-256 point') from None


def proof_message(challenge):
    return PROOF_DOMAIN + canonical_json(challenge)


def verify_proof(redemption, issued, public, now, *, consumed=False):
    """Pure inputs only. Consumption and live entitlement are caller-owned."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    validate('redemption-request', redemption)
    challenge = redemption['challenge']
    require(challenge == issued and not consumed and now < int(challenge['expires_at']) <= now + 60,
            'challenge_invalid', 'invalid issued challenge context or expiry')
    key, kid = public_point(public)
    require(kid == challenge['installation_key_id'], 'challenge_invalid', 'installation key mismatch')
    proof = unb64(redemption['proof'], 64, exact=64)
    r, s = (int.from_bytes(proof[offset:offset + 32], 'big') for offset in (0, 32))
    require(1 <= r < P256_ORDER and 1 <= s <= P256_ORDER // 2, 'challenge_invalid', 'P-256 scalar encoding')
    try:
        key.verify(encode_dss_signature(r, s), proof_message(challenge), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise WireError('challenge_invalid', 'P-256 proof signature') from None


def challenge_matches(response, request, audience, binding_revision, now):
    validate('challenge-request', request)
    validate('challenge-response', response)
    challenge = response['challenge']
    require(_pick(challenge, request.keys() - {'version'}) == _pick(request, request.keys() - {'version'})
            and challenge['audience'] == audience and challenge['binding_revision'] == binding_revision
            and now < int(challenge['expires_at']) <= now + 60,
            'challenge_invalid', 'challenge does not match pending operation')
    return challenge


def compare_redemption_entitlement(issued, current):
    """Model the final state recheck using provided snapshots of private authorization."""
    require(current.get('allowed') is True and current == issued,
            'entitlement_denied', 'authorized binding or entitlement changed')


def verify_redemption_response(data, challenge, statement_sha256=None):
    if challenge['action'] == 'enroll':
        response = body('enrollment-response', data)
        fields = ('binding_revision', 'installation_key_id')
    else:
        response = body('key-response', data)
        fields = ('installation_key_id', 'generation', 'epoch', 'grant_sha256', 'requested_key_id')
        require(response['statement_sha256'] == statement_sha256,
                'challenge_invalid', 'key response statement binding')
    require(_pick(response, fields) == _pick(challenge, fields), 'challenge_invalid', 'key response context')
    return response


def time_text(seconds):
    require(type(seconds) is int and 0 <= seconds <= MAX_TIME, 'malformed', 'invalid verification time')
    return (EPOCH + dt.timedelta(seconds=seconds)).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _trust(bundle, pin, minimum=1, *, production=True, at=None):
    # V2 keeps its own domains, root-transition counting rules and payload schemas.
    _shape(bundle, DEFS['release-trust'], '$')
    require(len(canonical_json(bundle)) <= TRUST, 'malformed', 'release trust exceeds byte limit')
    decode(pin, TRUST, canonical=True)
    for document in [*bundle['root_chain'], bundle['delegations']]:
        raw = unb64(document['payload'], TRUST)
        decode(raw, TRUST, canonical=True)
    try:
        return rt.verify_bundle(bundle, pin, minimum, at=time_text(at) if at is not None else None,
                                production=production, strict_history=True)
    except rt.TrustError as error:
        raise WireError(error.code, 'release trust verification failed') from None


def _trust_current(trust, now):
    at = EPOCH + dt.timedelta(seconds=now)
    require(at < rt.parse_time(trust.root['expires_at'])
            and rt.parse_time(trust.delegations['issued_at']) <= at < rt.parse_time(trust.delegations['expires_at']),
            'trust_expired', 'issuing root or build delegations outside validity')


def _authority_current(authority, now):
    _trust_current(authority.trust, now)
    document = authority.signed.payload
    require(int(document['issued_at']) <= now < int(document['expires_at']),
            'trust_expired', 'update delegation outside validity')


def _prefix(older, newer):
    require(newer.root_history[:len(older.root_history)] == older.root_history,
            'authority_rollback' if len(newer.root_history) < len(older.root_history) else 'authority_conflict',
            'root lineage changed')
    old_version = older.delegations['version']
    new_version = newer.delegations['version']
    require(old_version <= new_version, 'authority_rollback', 'build delegations version')
    if old_version == new_version:
        require(newer.delegations_payload == older.delegations_payload,
                'authority_conflict', 'equal build delegations version with different payload')


def _remember(history, kid, role):
    require(history.setdefault(kid, role) == role, 'signer_role', 'conflicting historical key role')


def observed_roles(trusts):
    history = {}
    revoked = set()
    for trust in trusts:
        for kid in trust.chain_root_key_ids:
            _remember(history, kid, 'root')
        for role, entries in trust.delegations['roles'].items():
            for entry in entries:
                _remember(history, entry['key_id'], role)
        revoked.update(trust.delegations['revoked_key_ids'])
    return history, revoked


@dataclass(frozen=True)
class Authority:
    signed: Signed
    trust: rt.VerifiedTrust

    @property
    def release(self):
        return self.signed.payload['release']

    @property
    def generation(self):
        return self.signed.payload['generation']

    @property
    def targets(self):
        return {target_id(self.release, target): target for target in self.signed.payload['targets']}

    @property
    def revoked(self):
        return frozenset(self.signed.payload['revoked_key_ids'])

    @property
    def history(self):
        return {item['key_id']: item['role'] for item in self.signed.payload['role_history']}


def verify_authority(document, bundle, pin, now, *, previous=None, observed=(), expected_release=None,
                     production=True, minimum=1, live=False):
    """Authenticate a snapshot and compare observed trust before any target eligibility checks."""
    signed = open_signed('update-delegation', document)
    payload = signed.payload
    trust = _trust(bundle, pin, minimum, production=production)
    require(payload['root_version'] == str(trust.root['version'])
            and payload['root_sha256'] == H(trust.root_payload)
            and payload['build_delegations_version'] == str(trust.delegations['version'])
            and payload['build_delegations_sha256'] == trust.delegations_sha256,
            'trust_unverified', 'update delegation trust binding')
    root_keys = {entry['key_id']: unb64(entry['public_key'], 32, exact=32) for entry in trust.root['keys']}
    require(len(signed.signatures) >= trust.root['threshold'] and all(
        kid in root_keys and rt.strict_ed25519_verify(root_keys[kid], signed.message, signature)
        for kid, signature in signed.signatures), 'trust_unverified', 'update delegation threshold signature')
    issued = int(payload['issued_at'])
    require(issued <= now, 'trust_expired', 'future update delegation')
    _trust_current(trust, issued)
    authority = Authority(signed, trust)
    if live:
        _authority_current(authority, now)
    if expected_release is not None:
        require(expected_release == authority.release, 'scope_mismatch', 'release identity')

    for bundle_trust in observed:
        _prefix(bundle_trust, trust)
    roles, revoked = observed_roles((trust, *observed))
    require(authority.revoked >= revoked, 'signer_revoked', 'omitted build/catalog revocation')
    current_delegates = {entry['key_id'] for entries in trust.delegations['roles'].values() for entry in entries}
    require(not current_delegates & authority.revoked, 'signer_revoked', 'revoked key redelegated by current trust')
    require(all(authority.history.get(kid) == role for kid, role in roles.items()),
            'signer_role', 'observed root/build/catalog role missing or changed')

    if previous is not None:
        require(authority.release == previous.release, 'scope_mismatch', 'release changed across generations')
        generation = int(authority.generation)
        require(generation >= int(previous.generation), 'authority_rollback', 'older generation')
        require(generation != int(previous.generation) or signed.raw == previous.signed.raw,
                'authority_conflict', 'same generation with different payload')
        _prefix(previous.trust, trust)
        require(all(authority.targets.get(kid) == target for kid, target in previous.targets.items()),
                'scope_mismatch', 'previous target removed or changed')
        require(previous.history.items() <= authority.history.items(), 'signer_role', 'role history was shortened')
        require(previous.revoked <= authority.revoked, 'signer_revoked', 'revocation history was shortened')
    return authority


def registration(authority, request, previous, package_ids, draft_platforms, *, known_associations=None):
    """Reference append/CAS predicate. Caller must provide the actual locked state."""
    validate('authority-put', request)
    if previous is not None and previous.signed.raw == authority.signed.raw:
        known = known_associations or {}
        require(all(known.get(item['target_id']) == _pick(item, ('release_artifact_id', 'supplement_artifact_id'))
                    and item['target_id'] in package_ids for item in request['packages']),
                'authority_conflict', 'retry differs from immutable package association')
        return 'retry'
    require(request['expected_generation'] == (previous.generation if previous else '0') and
            request['expected_delegation_sha256'] == (previous.signed.digest if previous else None),
            'authority_conflict', 'registration CAS')
    require(int(authority.generation) == (int(previous.generation) + 1 if previous else 1),
            'authority_conflict', 'registration must advance exactly one generation')
    targets = authority.targets
    appended = targets.keys() - (previous.targets.keys() if previous else set())
    require(set(package_ids) == appended == {item['target_id'] for item in request['packages']},
            'scope_mismatch', 'new target evidence incomplete')
    require(all(targets[kid]['platform'] in draft_platforms for kid in appended),
            'scope_mismatch', 'target append requires a draft platform')
    require(all((package['supplement_artifact_id'] is None) ==
                (targets[package['target_id']]['supplement'] is None) for package in request['packages']),
            'scope_mismatch', 'target supplement association')
    return 'append' if appended else 'renew'


def verify_editor_authority(data, pin, now, **options):
    response = body('authority-editor-response', data)
    authority = verify_authority(response['delegation'], response['trust'], pin, now, **options)
    targets = response['targets']
    require([item['target_id'] for item in targets] == list(authority.targets)
            and all((item['supplement_artifact_id'] is None) ==
                    (authority.targets[item['target_id']]['supplement'] is None) for item in targets),
            'scope_mismatch', 'immutable editor target association')
    return authority, targets


def _role_key(authority, role, kid, at):
    require(kid not in authority.revoked, 'signer_revoked', 'update signing key revoked')
    entry = next((entry for entry in authority.signed.payload['roles'][role] if entry['key_id'] == kid), None)
    require(entry is not None, 'signer_role', 'key absent from active update role')
    require(all(int(entry['not_before']) <= t < int(entry['not_after']) for t in at),
            'signer_outside_window', 'update key outside its validity')
    return unb64(entry['public_key'], 32, exact=32)


def _verify_role(signed, authority, role, times):
    kid, signature = signed.signatures[0]
    public = _role_key(authority, role, kid, times)
    require(rt.strict_ed25519_verify(public, signed.message, signature),
            'artifact_unapproved' if role == 'patch-artifact' else 'trust_unverified', 'role signature')


def _statement_context(payload, authority, native_limit):
    target = authority.targets.get(payload['target_id'])
    require(target is not None and payload['release'] == authority.release
            and _pick(payload, TARGET_SCOPE) == _pick(target, TARGET_SCOPE),
            'scope_mismatch', 'artifact statement release or target')
    if payload['runtime_profile'] in NATIVE_FORMATS:
        _blob(payload['artifact'], native_limit)


def verify_statement(document, authority, now, *, native_limit=NATIVE_DEFAULT, registering=False, live=True):
    signed = open_signed('patch-artifact', document)
    payload = signed.payload
    _statement_context(payload, authority, native_limit)
    issued = int(payload['issued_at'])
    require(issued <= now, 'trust_expired', 'future artifact issuance')
    if registering:
        _authority_current(authority, issued)
    if live:
        _authority_current(authority, now)
    _verify_role(signed, authority, 'patch-artifact', (issued, now) if live else (issued,))
    return signed


def compare_q(request, authority):
    validate('q', request)
    require(_pick(request, RELEASE_FIELDS) == authority.release, 'scope_mismatch', 'request release')
    target = next((item for item in authority.targets.values() if
                   _pick(item, Q_TARGET_FIELDS) == _pick(request, Q_TARGET_FIELDS)), None)
    require(target is not None, 'scope_mismatch', 'requested installed target')
    return target_id(authority.release, target)


def _selection_context(payload, authority, request):
    grant = payload['grant']
    require(payload['request'] == request, 'scope_mismatch', 'response did not sign the outstanding Q')
    require(grant['target_id'] == compare_q(request, authority)
            and _pick(request, SCOPE_FIELDS) == grant['descriptor']['scope']
            and request['channel'] == grant['descriptor']['channel'],
            'scope_mismatch', 'selection release, target, installation or channel')
    require(grant['generation'] == authority.generation and grant['delegation_sha256'] == authority.signed.digest,
            'authority_conflict', 'grant belongs to another authority snapshot')
    prior = request['prior']
    require(int(prior['generation']) <= int(grant['generation']),
            'authority_rollback', 'selection older than Q prior')
    if prior['generation'] == grant['generation']:
        require(prior['delegation_sha256'] == grant['delegation_sha256'],
                'authority_conflict', 'prior generation digest mismatch')
        accept_epoch(grant, prior)


def _grant_artifact(payload, statement):
    grant = payload['grant']
    descriptor = grant['descriptor']
    target = descriptor['target']
    artifact = statement.payload
    require(grant['statement_sha256'] == statement.digest and grant['target_id'] == artifact['target_id']
            and _pick(target, ('patch_number', 'encryption', 'artifact_key_id'))
            == _pick(artifact, ('patch_number', 'encryption', 'artifact_key_id'))
            and target['artifact_hash'] == artifact['artifact']['sha256']
            and _pick(descriptor, ('variant_id', 'license_type')) == _pick(artifact, ('variant_id', 'license_type')),
            'artifact_unapproved', 'grant differs from statement')
    cap = artifact['offline_expires_at']
    until = descriptor['offline_valid_until']
    require(cap is None or (until is not None and int(until) <= int(cap)),
            'grant_expired', 'grant exceeds signed content cap')
    delivery = payload['delivery']
    transport = artifact['transport']
    if artifact['runtime_profile'] in NATIVE_FORMATS:
        encryption = delivery['encryption']
        require(encryption is not None and int(delivery['wire']['size']) == int(transport['size']) + 16
                and unb64(encryption['aad'], 1536, url=True) == delivery_aad(grant, artifact, encryption['delivery_nonce']),
                'artifact_unapproved', 'native wire size or AAD mismatch')
    else:
        require(delivery['encryption'] is None and delivery['wire'] == transport,
                'artifact_unapproved', 'interpreter delivery differs from signed transport')


def accept_epoch(grant, prior):
    validate('prior', prior)
    if prior['generation'] == '0':
        return 'advance'
    require(int(grant['generation']) >= int(prior['generation']), 'authority_rollback', 'old grant generation')
    if grant['generation'] != prior['generation']:
        return 'advance'
    require(grant['delegation_sha256'] == prior['delegation_sha256'],
            'authority_conflict', 'same generation digest mismatch')
    epoch = int(grant['descriptor']['epoch'])
    require(epoch >= int(prior['epoch']), 'selection_conflict', 'old scoped epoch')
    if epoch == int(prior['epoch']):
        require(grant_digest(grant) == prior['grant_sha256'], 'selection_conflict', 'conflicting same-epoch grant')
        return 'refresh'
    return 'advance'


def accept_scoped_epoch(grant, existing):
    scope = (grant['target_id'], grant['descriptor']['scope']['client_id_hash'])
    fresh = {'generation': grant['generation'], 'delegation_sha256': grant['delegation_sha256'],
             'epoch': '0', 'grant_sha256': None}
    return accept_epoch(grant, existing.get(scope, fresh))


def grant_status(grant, statement, wall_time, floor=0):
    now = max(wall_time, floor)
    descriptor = grant['descriptor']
    until = descriptor['offline_valid_until']
    expiry = statement.payload['offline_expires_at'] if statement else None
    if (until is not None and now >= int(until)) or (expiry is not None and now >= int(expiry)):
        return 'grant_expired'
    if now < int(descriptor['not_before']):
        return 'future'
    return 'base' if descriptor['target']['kind'] == 'base' else 'patch'


def verify_selection(document, statement_document, authority, request, now, *,
                     native_limit=NATIVE_DEFAULT, online=True, floor=0):
    signed = open_signed('online-selection', document)
    payload = signed.payload
    issued = int(payload['issued_at'])
    now = max(now, floor)
    if online:
        require(abs(now - issued) <= 300, 'trust_expired', 'online selection clock skew')
        _authority_current(authority, now)
    _authority_current(authority, issued)
    _verify_role(signed, authority, 'online-selection', (issued, now) if online else (issued,))
    _selection_context(payload, authority, request)
    statement = None
    if payload['grant']['statement_sha256'] is not None:
        require(statement_document is not None, 'artifact_unapproved', 'missing patch-artifact statement')
        statement = verify_statement(statement_document, authority, issued, native_limit=native_limit)
        if online:
            require(int(statement.payload['issued_at']) <= now, 'trust_expired', 'future artifact issuance')
            _role_key(authority, 'patch-artifact', statement.payload['signer_key_id'], (now,))
        _grant_artifact(payload, statement)
    else:
        require(statement_document is None, 'artifact_unapproved', 'unexpected BASE statement')
    return signed, statement, grant_status(payload['grant'], statement, now)


def check_blob(data, expected):
    require(len(data) == int(expected['size']) and H(data) == expected['sha256'],
            'artifact_unapproved', 'blob bytes differ from signed digest or size')


def verify_content_expiry(original_timestamp, signed_expiry):
    """Check the publisher cap against the original interpreter metadata time."""
    if original_timestamp is None:
        require(signed_expiry is None, 'artifact_unapproved', 'content expiry mismatch')
        return
    require(isinstance(original_timestamp, str) and re.fullmatch(
        r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z', original_timestamp),
        'artifact_unapproved', 'invalid UTC content expiry')
    try:
        original = dt.datetime.fromisoformat(original_timestamp[:-1] + '+00:00')
    except ValueError:
        raise WireError('artifact_unapproved', 'invalid original content expiry') from None
    delta = original - EPOCH
    seconds = delta.days * 86400 + delta.seconds
    require(0 <= seconds <= MAX_TIME and signed_expiry == str(seconds), 'artifact_unapproved', 'content expiry mismatch')


def compare_cas(request, current, *, revision_name=None):
    """Pure CAS predicate. Use the locked current state and handle idempotency first."""
    require(request['expected_generation'] == current['generation']
            and request['expected_delegation_sha256'] == current['delegation_sha256'],
            'authority_conflict', 'administrative authority CAS')
    if 'expected_epoch' in request:
        require(request['expected_epoch'] == current['epoch'] and request['expected_grant_sha256'] == current['grant_sha256'],
                'selection_conflict', 'administrative grant CAS')
    if revision_name is not None:
        require(request[f'expected_{revision_name}'] == current[revision_name],
                'selection_conflict', 'administrative revision CAS')


def proof_from_der(signature):
    """Check canonical platform DER, then convert to the required low-S wire format."""
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

    try:
        r, s = decode_dss_signature(signature)
    except ValueError:
        raise WireError('challenge_invalid', 'invalid platform P-256 DER') from None
    require(encode_dss_signature(r, s) == signature and 1 <= r < P256_ORDER and 1 <= s < P256_ORDER,
            'challenge_invalid', 'invalid platform P-256 scalars')
    return r.to_bytes(32, 'big') + min(s, P256_ORDER - s).to_bytes(32, 'big')


def _compiled_yaml(data):
    import yaml

    class StrictYaml(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                require(isinstance(key, str) and key not in result, 'malformed', 'invalid or duplicate YAML key')
                result[key] = self.construct_object(value_node, deep=deep)
            return result

    try:
        decoded = data.decode('utf-8')
        depth = 0
        for event in yaml.parse(decoded, Loader=StrictYaml):
            require(not isinstance(event, yaml.AliasEvent), 'malformed', 'compiled YAML alias')
            if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                depth += 1
                require(depth <= 16, 'malformed', 'compiled YAML depth')
            elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                depth -= 1
        value = yaml.load(decoded, Loader=StrictYaml)
    except (UnicodeDecodeError, yaml.YAMLError, ValueError) as error:
        if isinstance(error, WireError):
            raise
        raise WireError('malformed', 'invalid compiled YAML') from None
    require(isinstance(value, dict) and 'shorebird_build_manifest' not in value,
            'malformed', 'invalid compiled YAML map')
    return value


@dataclass(frozen=True)
class PackageProof:
    trust: rt.VerifiedTrust
    manifest: dict
    manifest_bytes: bytes
    native_limit: int


def verify_package_yaml(data, pin, release, target, publication_time, *,
                        production=True, minimum=1, explicit_native_limit=0):
    """Authenticate exact P3 inputs and scope. The archive verifier owns OS and byte measurement."""
    validate('release', release)
    validate('target', target)
    require(len(data) <= YAML, 'malformed', 'compiled YAML length')
    match = re.search(br'(?m)^shorebird_build_manifest: (v[23])\.([A-Za-z0-9_-]+)\.'
                      br'([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\n?\Z', data)
    require(match is not None, 'malformed', 'missing final P3 token')
    profile = release['security_profile']
    diversified = profile == 'hardened-diversified'
    contract = 3 if diversified else 2
    require(match[1] == f'v{contract}'.encode(), 'scope_mismatch', 'P3 manifest contract')
    raw = unb64(match[2].decode(), 16 * 1024, url=True)
    signature = unb64(match[3].decode(), 64, exact=64, url=True)
    trust_bytes = unb64(match[4].decode(), TRUST, url=True)
    trust = _trust(decode(trust_bytes, TRUST), pin, minimum, production=production, at=publication_time)
    manifest = decode(raw, 16 * 1024, canonical=True)
    require(not validate_build_manifest(manifest), 'malformed', 'invalid P3 manifest schema')
    config = data[:match.start()]
    require(manifest['contract_version'] == contract and manifest['security_profile'] == profile
            and manifest['toolchain_id'] == release['toolchain_id']
            and manifest.get('diversification_profile_id') == release['diversification_profile_id']
            and manifest['delegations_sha256'] == trust.delegations_sha256
            and manifest['config_sha256'] == H(config) and H(raw) == target['manifest_sha256']
            and (not production or manifest['development_exceptions'] is False),
            'scope_mismatch', 'P3 manifest scope, policy or exact digest')
    try:
        key = trust.role_key('build-manifest', manifest['signer_key_id'],
                             at=time_text(publication_time) if publication_time is not None else None)
    except rt.TrustError as error:
        raise WireError(error.code, 'P3 build manifest signer') from None
    require(rt.strict_ed25519_verify(key, rt.signed_message(rt.MANIFEST_DOMAIN, raw), signature),
            'trust_unverified', 'P3 manifest signature')
    yaml = _compiled_yaml(config)
    expected = {'app_id': release['app_id'], 'aot_patch_app_build_id': release['release_version'],
                'security_profile': profile, 'security_contract_version': contract,
                'toolchain_id': release['toolchain_id'], 'selection_protocol': 3,
                'patch_verification': 'strict', 'patch_response_verification': 'required'}
    require(all(type(yaml.get(name)) is type(value) and yaml.get(name) == value for name, value in expected.items())
            and yaml.get('security_development_exceptions', False) is manifest['development_exceptions']
            and yaml.get('diversification_profile_id') == release['diversification_profile_id']
            and (diversified or 'diversification_profile_id' not in yaml)
            and 'aot_patch_key_hex' not in yaml,
            'scope_mismatch', 'P3 authenticated YAML policy')
    for name in ('app_id', 'base_url', 'patch_verification', 'patch_response_verification', 'auto_update'):
        if name in yaml:
            value = yaml[name]
            if name == 'auto_update':
                require(type(value) is bool, 'scope_mismatch', 'P3 auto_update must be a literal boolean')
                value = 'true' if value else 'false'
            require(isinstance(value, str) and re.search(
                rb'(?m)^[ \t]*' + name.encode() + rb'[ \t]*:[ \t]*' + re.escape(value.encode()) + rb'[ \t]*\r?$',
                config) is not None, 'scope_mismatch', 'P3 flat installed YAML scalar')
    if 'patch_public_key' in yaml:
        require(bool(unb64(yaml['patch_public_key'], 16 * 1024)), 'malformed', 'empty legacy key')
    require(isinstance(yaml.get('base_url'), str), 'scope_mismatch', 'missing P3 base URL')
    _url(yaml['base_url'])
    platform, arch = target['platform'], target['arch']
    modules = [(item['platform'], item['arch']) for item in manifest['modules']]
    require(len(modules) == len(set(modules)) and (platform, arch) in modules
            and all(module_platform == platform and module_arch in DEPLOYMENT_ARCHES[platform]
                    for module_platform, module_arch in modules),
            'scope_mismatch', 'P3 module membership')
    declaration = yaml.get('deployment_trust')
    identity = manifest['package_identity']
    has_android = bool(identity['android_signing_cert_sha256'])
    has_apple = bool(identity['apple_team_ids'])
    has_windows = 'windows_signing_cert_sha256' in identity
    flags = (has_android, has_apple, has_windows)
    require(isinstance(declaration, str) and f'deployment_trust: {declaration}'.encode() in config.splitlines()
            and ((declaration == DEPLOYMENT[platform] and flags ==
                  (platform == 'android', platform == 'macos', platform == 'windows'))
                 or (declaration == 'development-fixture' and manifest['development_exceptions'] and not any(flags))),
            'scope_mismatch', 'P3 deployment declaration or signer pins')

    runtime = target['runtime_profile']
    if runtime == IOS_AOT_LINK:
        require('aot_patch_base_snapshot_hash' not in yaml and 'aot_patch_host_abi' not in yaml,
                'scope_mismatch', 'linked AOT forbids interpreter scope fields')
    if runtime in NATIVE_FORMATS:
        require(not diversified and yaml.get('aot_patch_runtime_mode', 'native-aot') == runtime
                and yaml.get('aot_patch_base_snapshot_hash') is None
                and yaml.get('aot_patch_host_abi') is None
                and yaml.get('aot_patch_structural_updates', False) is False
                and yaml.get('aot_patch_full_replacement', False) is False,
                'scope_mismatch', 'P3 native runtime')
    else:
        full = yaml.get('aot_patch_full_replacement', False)
        structural = yaml.get('aot_patch_structural_updates', False)
        require(yaml.get('aot_patch_runtime_mode') == 'dart-bytecode-interpreter'
                and yaml.get('aot_patch_base_snapshot_hash') == target['base_artifact_hash']
                and yaml.get('aot_patch_host_abi') == target['host_abi_hash']
                and full is (runtime == 'interpreter-full')
                and structural is (runtime == 'interpreter-structural'),
                'scope_mismatch', 'P3 interpreter runtime')
    require(type(explicit_native_limit) is int and 0 <= explicit_native_limit < (1 << 63),
            'malformed', 'host native byte ceiling')
    native_limit = yaml.get('native_patch_max_bytes', explicit_native_limit or NATIVE_DEFAULT)
    require(type(native_limit) is int and 0 < native_limit < (1 << 63), 'malformed', 'P3 native byte ceiling')
    if 'native_patch_max_bytes' in yaml:
        require(re.search(rb'(?m)^native_patch_max_bytes:[ \t]*' + str(native_limit).encode() + rb'[ \t]*\r?$',
                          config) is not None, 'malformed', 'P3 native byte ceiling encoding')
        require(not explicit_native_limit or explicit_native_limit == native_limit,
                'scope_mismatch', 'P3 declaration and host native byte ceiling differ')
    return PackageProof(trust, manifest, raw, native_limit)


def build_signer_eligible(proof, authority):
    require(proof.manifest['signer_key_id'] not in authority.revoked,
            'signer_revoked', 'admitted build signing key revoked')


def check_interpreter_metadata(data, artifact):
    """Compare staged envelope scope and cap. AEAD authentication belongs to the runtime."""
    check_blob(data, artifact['artifact'])
    envelope = decode(data, PATCH_BLOB)
    require(isinstance(envelope, dict) and envelope.get('format') == INTERPRETER_FORMAT,
            'artifact_unapproved', 'wrong interpreter format')
    fields = envelope.get('metadata')
    encryption = envelope.get('encryption')
    release = artifact['release']
    arch = {'aarch64': 'arm64', 'x86_64': 'x64'}.get(artifact['arch'], artifact['arch'])
    expected = {'app_id': release['app_id'], 'app_build_id': release['release_version'],
                'base_snapshot_hash': artifact['base_artifact_hash'], 'target_os': artifact['platform'],
                'target_arch': arch, 'runtime_mode': 'dart-bytecode-interpreter',
                'flavor_id': artifact['variant_id'], 'license_type': artifact['license_type'],
                'bytecode_profile_id': release['diversification_profile_id']}
    require(isinstance(fields, dict) and all(fields.get(name) == value for name, value in expected.items())
            and isinstance(encryption, dict) and encryption.get('algorithm') == 'AES-256-GCM'
            and encryption.get('key_id') == artifact['artifact_key_id'],
            'artifact_unapproved', 'interpreter metadata scope')
    verify_content_expiry(fields.get('offline_expires_at'), artifact['offline_expires_at'])
