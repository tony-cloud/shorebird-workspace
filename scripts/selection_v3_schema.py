#!/usr/bin/env python3
"""Generate the selection-v3 JSON Schemas from the closed field definitions."""

import argparse
import json
from pathlib import Path

SCHEMA_DIR = Path(__file__).resolve().parents[1] / 'docs' / 'schemas'
SCHEMA_ID = 'https://github.com/tony-cloud/shorebird-workspace/docs/schemas/'
PLATFORMS = ('android', 'ios', 'linux', 'macos', 'windows')
ARCHES = ('aarch64', 'arm', 'x86', 'x86_64')
IOS_AOT_LINK = 'ios-aot-link'
RUNTIMES = ('native-aot', 'interpreter-body', 'interpreter-structural', 'interpreter-full', IOS_AOT_LINK)
PROFILES = ('hardened', 'hardened-diversified')
ROLES = ('root', 'build-manifest', 'artifact-catalog', 'patch-artifact', 'online-selection')
ACTIONS = ('enroll', 'native-key', 'interpreter-key')
NATIVE_ENCRYPTION = 'transport-aes-256-gcm'
INTERPRETER_ENCRYPTION = 'artifact-aes-256-gcm'
NATIVE_FORMAT = 'native-aot-image-v1'
IOS_AOT_LINK_FORMAT = 'ios-aot-link-vmcode-v1'
NATIVE_FORMATS = {'native-aot': NATIVE_FORMAT, IOS_AOT_LINK: IOS_AOT_LINK_FORMAT}
INTERPRETER_FORMAT = 'open-aot-vmcode-encrypted-v1'
MAX_INT = 9223372036854775807
MAX_TIME = 253402300799
MAX_PATCH_NUMBER = 2147483647
CONTROL = 256 * 1024
DEVICE = ARTIFACT = 8 * 1024
DELEGATION = SELECTION = TRUST = 32 * 1024
ADMISSION = 4 * 1024 * 1024
YAML = 80 * 1024
PATCH_BLOB = 128 * 1024 * 1024
NATIVE_DEFAULT = 512 * 1024 * 1024
PACKAGE = 2 * 1024 * 1024 * 1024
DOCUMENTS = {
    'update-delegation': DELEGATION,
    'patch-artifact': ARTIFACT,
    'online-selection': SELECTION,
}


def ref(name):
    return {'$ref': f'#/$defs/{name}'}


def obj(*, optional=None, **fields):
    return {'type': 'object', 'additionalProperties': False,
            'required': list(fields), 'properties': {**fields, **(optional or {})}}


def arr(item, maximum, minimum=0):
    return {'type': 'array', 'items': item, 'minItems': minimum, 'maxItems': maximum}


def const(value):
    return {'const': value}


def enum(*values):
    return {'enum': list(values)}


def match(pattern):
    return {'type': 'string', 'pattern': '^' + pattern + '$'}


def string(limit):
    return {**match(r'[^\u0000-\u001F\u007F]*'), 'minLength': 1, 'maxLength': limit,
            'description': f'1 to {limit} UTF-8 bytes.'}


def decimal(maximum, zero=False):
    maximum_text = str(maximum)
    rest = len(maximum_text) - 1
    patterns = ['0'] if zero else []
    if rest:
        patterns.append(f'[1-9][0-9]{{0,{rest - 1}}}')
    for index, digit in enumerate(maximum_text):
        lower, upper = int(index == 0), int(digit) - 1
        if upper >= lower:
            interval = str(lower) if upper == lower else f'[{lower}-{upper}]'
            remaining = rest - index
            patterns.append(maximum_text[:index] + interval + (f'[0-9]{{{remaining}}}' if remaining else ''))
    patterns.append(maximum_text)
    return {**match('(?:' + '|'.join(patterns) + ')'),
            'maxLength': len(maximum_text),
            'description': f'Canonical decimal from {0 if zero else 1} through {maximum}.'}


def b64(maximum):
    return {**match(r'[A-Za-z0-9+/]+={0,2}'), 'maxLength': 4 * ((maximum + 2) // 3)}


def nullable(value):
    return {'anyOf': [value, {'type': 'null'}]}


def envelope(payload_limit, count):
    return obj(payload=b64(payload_limit), signatures=arr(ref('signature'), count, 1))


VERSION = const(3)
HASH = match('[0-9a-f]{64}')
SHA_ID = match('sha256:[0-9a-f]{64}')
P256_ID = match('p256-sha256:[0-9a-f]{64}')
DELIVERY_KEY = match('[A-Za-z0-9_-]{16}')
HEX_NULL = nullable(HASH)
UUID = match('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}')
UUID4 = match('[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')
COUNTER = decimal(MAX_INT)
REVISION = decimal(MAX_INT, zero=True)
TIME = decimal(MAX_TIME, zero=True)
LABEL = match('[a-z][a-z0-9_-]{0,63}')
PATCH_NUM = decimal(MAX_PATCH_NUMBER)
RELEASE_SCOPE = {
    'app_id': UUID,
    'release_version': string(256),
}
PROFILE_FIELDS = {
    'toolchain_id': SHA_ID,
    'security_profile': enum(*PROFILES),
    'diversification_profile_id': nullable(SHA_ID),
}
TARGET_SCOPE = {
    'platform': enum(*PLATFORMS),
    'arch': enum(*ARCHES),
    'runtime_profile': enum(*RUNTIMES),
    'base_artifact_hash': HASH,
    'host_abi_hash': HEX_NULL,
}
TARGET_IDS = {
    'target_id': HASH,
    'release_artifact_id': COUNTER,
    'supplement_artifact_id': nullable(COUNTER),
}
ORIGIN = string(8192)
REQUEST_CAS = {
    'expected_generation': COUNTER,
    'expected_delegation_sha256': HASH,
}
MUTATION = {**REQUEST_CAS, 'request_id': UUID4}
SCOPE_CAS = {**MUTATION, 'expected_epoch': REVISION, 'expected_grant_sha256': HEX_NULL}
RECEIPT = {'version': VERSION, 'generation': COUNTER, 'delegation_sha256': HASH, 'request_id': UUID4}
ACTIVATION_OPTIONS = {'patch_groups': arr(string(64 * 1024), 10, 1)}
CHALLENGE_CONTEXT = {
    'action': enum(*ACTIONS),
    **RELEASE_SCOPE,
    'target_id': HASH,
    'client_id_hash': HASH,
    'installation_key_id': P256_ID,
    'generation': COUNTER,
    'epoch': REVISION,
    'grant_sha256': HEX_NULL,
    'requested_key_id': string(128),
}
FREE_BASE = obj(kind=const('base'), variant_id=const('free'), license_type=const('free'))

DEFS = {
    'signature': obj(key_id=SHA_ID, signature=match('[A-Za-z0-9+/]{86}==')),
    # A disjoint old/new 32-key transition may have up to 64 signatures.
    'legacy-envelope': envelope(TRUST, 64),
    'release-trust': obj(schema=const('open-shorebird.release-trust'), contract_version=const(2),
                         root_chain=arr(ref('legacy-envelope'), 16), delegations=ref('legacy-envelope')),
    **{f'{name}-envelope': envelope(limit, 32 if name == 'update-delegation' else 1)
       for name, limit in DOCUMENTS.items()},
    'release': obj(**RELEASE_SCOPE, **PROFILE_FIELDS),
    'blob': obj(sha256=HASH, size=COUNTER),
    'target': obj(**TARGET_SCOPE, manifest_sha256=HASH, primary=ref('blob'), supplement=nullable(ref('blob'))),
    'role-key': obj(key_id=SHA_ID, public_key=match('[A-Za-z0-9+/]{43}='),
                    not_before=TIME, not_after=TIME),
    'role-history-item': obj(key_id=SHA_ID, role=enum(*ROLES)),
    'prior': obj(generation=REVISION, delegation_sha256=HEX_NULL, epoch=REVISION, grant_sha256=HEX_NULL),
    'update-delegation': obj(
        schema=const('open-shorebird.update-delegation'), version=VERSION,
        release=ref('release'), generation=COUNTER, root_version=COUNTER, root_sha256=HASH,
        build_delegations_version=COUNTER, build_delegations_sha256=HASH,
        issued_at=TIME, expires_at=TIME, targets=arr(ref('target'), 32, 1),
        roles=obj(**{role: arr(ref('role-key'), 32, 1) for role in ROLES[-2:]}),
        role_history=arr(ref('role-history-item'), 256, 1),
        revoked_key_ids=arr(SHA_ID, 256),
    ),
    'patch-artifact': obj(
        schema=const('open-shorebird.patch-artifact'), version=VERSION, release=ref('release'),
        target_id=HASH, **TARGET_SCOPE, patch_number=PATCH_NUM, variant_id=LABEL, license_type=LABEL,
        format=enum(NATIVE_FORMAT, INTERPRETER_FORMAT, IOS_AOT_LINK_FORMAT),
        encryption=enum(NATIVE_ENCRYPTION, INTERPRETER_ENCRYPTION),
        artifact_key_id=nullable(string(128)), offline_expires_at=nullable(TIME),
        artifact=ref('blob'), transport=ref('blob'), issued_at=TIME, signer_key_id=SHA_ID,
    ),
    'q': obj(**RELEASE_SCOPE, **TARGET_SCOPE, **PROFILE_FIELDS, manifest_sha256=HASH,
             client_id_hash=HASH, channel=LABEL, nonce=UUID4, prior=ref('prior')),
    'descriptor-scope': obj(**RELEASE_SCOPE, **TARGET_SCOPE, client_id_hash=HASH),
    'descriptor-target': obj(kind=enum('base', 'patch'), patch_number=nullable(PATCH_NUM),
                             artifact_hash=HEX_NULL, encryption=enum('none', NATIVE_ENCRYPTION, INTERPRETER_ENCRYPTION),
                             artifact_key_id=nullable(string(128))),
    'descriptor': obj(epoch=COUNTER, scope=ref('descriptor-scope'), channel=LABEL, variant_id=LABEL,
                      license_type=LABEL, entitlement_revision=string(128), target=ref('descriptor-target'),
                      not_before=TIME, offline_valid_until=nullable(TIME), fallback=FREE_BASE),
    'grant': obj(generation=COUNTER, delegation_sha256=HASH, target_id=HASH,
                 installation_key_id=nullable(P256_ID), statement_sha256=HEX_NULL, descriptor=ref('descriptor')),
    'delivery-encryption': obj(algorithm=const('AES-256-GCM'), kdf=const('HMAC-SHA256'), key_id=DELIVERY_KEY,
                               nonce=match('[A-Za-z0-9_-]{16}'),
                               aad={**match('[A-Za-z0-9_-]+'), 'maxLength': 2048},
                               delivery_nonce=match('[A-Za-z0-9_-]{22}')),
    'delivery': obj(download_url=string(8192), wire=ref('blob'), encryption=nullable(ref('delivery-encryption'))),
    'online-selection': obj(
        schema=const('open-shorebird.online-selection'), version=VERSION, signer_key_id=SHA_ID,
        issued_at=TIME, request=ref('q'), grant=ref('grant'), grant_sha256=HASH, delivery=nullable(ref('delivery')),
    ),
    'check-request': obj(selection_protocol=VERSION, request=ref('q')),
    'check-response': obj(version=VERSION, trust=ref('release-trust'), delegation=ref('update-delegation-envelope'),
                          statement=nullable(ref('patch-artifact-envelope')), selection=ref('online-selection-envelope')),
    'authority-request': obj(version=VERSION, **RELEASE_SCOPE),
    'authority-response': obj(trust=ref('release-trust'), delegation=ref('update-delegation-envelope')),
    'package': obj(**TARGET_IDS, compiled_yaml=b64(YAML)),
    'target-uploads': obj(**TARGET_IDS),
    'authority-put': obj(expected_generation=REVISION, expected_delegation_sha256=HEX_NULL, trust=ref('release-trust'),
                         delegation=ref('update-delegation-envelope'), packages=arr(ref('package'), 32)),
    'authority-editor-response': obj(trust=ref('release-trust'), delegation=ref('update-delegation-envelope'),
                                     targets=arr(ref('target-uploads'), 32, 1)),
    'reserve-request': obj(version=VERSION, **MUTATION),
    'reserve-response': obj(**RECEIPT, patch_id=COUNTER, patch_number=PATCH_NUM),
    'artifact-create-request': obj(version=VERSION, statement=ref('patch-artifact-envelope'), **MUTATION),
    'artifact-create-response': obj(**RECEIPT, artifact_id=COUNTER, statement_sha256=HASH, upload_url=string(8192)),
    'artifact-finalize-request': obj(version=VERSION, **MUTATION),
    'artifact-finalize-response': obj(**RECEIPT, artifact_id=COUNTER, statement_sha256=HASH),
    'activation-request': obj(version=VERSION, **MUTATION, platform=enum(*PLATFORMS), status=enum('active', 'inactive'),
                              arches=arr(enum(*ARCHES), 4), optional=ACTIVATION_OPTIONS),
    'activation-response': obj(**RECEIPT, platform=enum(*PLATFORMS), status=enum('active', 'inactive'),
                               arches=arr(enum(*ARCHES), 4), optional=ACTIVATION_OPTIONS),
    'patch-eligibility-request': obj(version=VERSION, **MUTATION, action=enum('promote', 'rollback', 'rollforward')),
    'patch-eligibility-response': obj(**RECEIPT, patch_id=COUNTER, action=enum('promote', 'rollback', 'rollforward')),
    'mapping-request': obj(version=VERSION, **MUTATION, expected_mapping_revision=REVISION,
                           platform=enum(*PLATFORMS), arch=enum(*ARCHES), channel=LABEL, license_type=LABEL,
                           target=ref('descriptor-target')),
    'mapping-response': obj(**RECEIPT, mapping_revision=COUNTER),
    'assignment-request': obj(version=VERSION, **SCOPE_CAS, target_id=HASH, client_id_hash=HASH,
                              channel=LABEL, variant_id=LABEL, entitlement_revision=string(128),
                              not_before=TIME, offline_valid_until=nullable(TIME)),
    'assignment-response': obj(**RECEIPT, grant=ref('grant'), grant_sha256=HASH),
    'binding-request': obj(**MUTATION, target_id=HASH, subject_ref=string(128), entitlement_revision=string(128),
                           public_key=match('[A-Za-z0-9+/]{86}[A-Za-z0-9+/]='),
                           expected_binding_revision=REVISION),
    'binding-response': obj(**RECEIPT, binding_revision=COUNTER, installation_key_id=P256_ID),
    'challenge-request': obj(version=VERSION, **CHALLENGE_CONTEXT),
    'challenge': obj(**CHALLENGE_CONTEXT, audience=ORIGIN, binding_revision=COUNTER,
                     nonce=match('[A-Za-z0-9+/]{43}='), expires_at=TIME),
    'challenge-response': obj(version=VERSION, challenge=ref('challenge')),
    'redemption-request': obj(version=VERSION, challenge=ref('challenge'), proof=match('[A-Za-z0-9+/]{86}==')),
    'enrollment-response': obj(version=VERSION, binding_revision=COUNTER, installation_key_id=P256_ID),
    'key-response': obj(version=VERSION, installation_key_id=P256_ID, generation=COUNTER,
                        epoch=COUNTER, grant_sha256=HASH, statement_sha256=HASH,
                        requested_key_id=string(128), key=match('[A-Za-z0-9+/]{43}=')),
}

COMMON_NAME = 'selection-v3-wire.schema.json'


def schemas():
    def header(name, title):
        return {'$schema': 'https://json-schema.org/draft/2020-12/schema', '$id': SCHEMA_ID + name, 'title': title}

    yield COMMON_NAME, {
        **header(COMMON_NAME, 'Open Shorebird selection protocol 3 wire objects'),
        'description': 'Validate the named object in $defs. Signature, canonical encoding, byte length, '
                       'decimal range and contextual rules are enforced by scripts/selection_v3.py.',
        '$defs': DEFS,
    }
    for kind in DOCUMENTS:
        name = f'selection-v3-{kind}.schema.json'
        yield name, {**header(name, f'Open Shorebird {kind}, selection protocol 3'),
                     '$ref': COMMON_NAME + f'#/$defs/{kind}'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=SCHEMA_DIR)
    args = parser.parse_args()
    for filename, value in schemas():
        (args.output_dir / filename).write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n',
                                                encoding='utf-8')
