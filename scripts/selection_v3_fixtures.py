#!/usr/bin/env python3
"""Regenerate the public DEVELOPMENT-ONLY selection-v3 corpus byte for byte."""

from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
from pathlib import Path
import re
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import artifact_catalog as ac
import release_trust as rt
import selection_v3 as v
from selection_v3_issue import authority_payload
from validate_hardening_contracts import canonical_json as C

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / 'testdata' / 'selection-v3'
NOW = 1893456000  # 2030-01-01T00:00:00Z
WINDOW = ('2029-01-01T00:00:00Z', '2035-01-01T00:00:00Z')
CAP = str(NOW + 600)
ROOT_LABELS = ('root-a', 'root-b', 'root-c', 'root-d', 'root-e', 'root-substitute')
RELEASE = {
    'app_id': '11111111-1111-4111-8111-111111111111',
    'release_version': '1.0-汉e\u0301/<>&\u2028\u2029\\"',
    'security_profile': 'hardened',
    'toolchain_id': 'sha256:' + v.H(b'selection-v3 fixture toolchain'),
    'diversification_profile_id': None,
}
FIXTURE_MASTER = hashlib.sha256(b'public native delivery fixture master').digest()
FIXTURE_CONTENT_KEY = hashlib.sha256(b'public interpreter content fixture key').digest()
PRIVATE_P256 = 0x4101D29BC2054731594EC4CA053842
UUID = '22222222-2222-4222-8222-222222222222'
AUDIENCE = 'https://patches.example.test:8443'
URL = 'https://storage.example.test/fixture?capability=public'
NATIVE = b'\x7fELF\x02\x01\x01\x00P4 development-only AOT image variant pro\0'
NATIVE_BASE = b'\x7fELF\x02\x01\x01\x00P4 development-only AOT image original\0'
INTERPRETER_BASE = b'selection-v3 fixture baseline bytes'
PUBLIC = {}


def seed(label):
    if label == 'existing-development-root':
        return ac.load_private_seed(rt.DEVELOPMENT_ROOT_KEYS[0])
    return hashlib.sha256(('public selection-v3 fixture: ' + label).encode()).digest()


def public(label):
    if label not in PUBLIC:
        PUBLIC[label] = ac.ed25519_public_key(seed(label))
    return PUBLIC[label]


def kid(label):
    return rt.key_id(public(label))


def blob(data):
    return {'sha256': v.H(data), 'size': str(len(data))}


def signed(payload, domain, signers):
    raw = C(payload) if isinstance(payload, dict) else payload
    message = rt.signed_message(domain, raw)
    return {'payload': v.b64(raw), 'signatures': [
        {'key_id': kid(label), 'signature': v.b64(ac.ed25519_sign(seed(label), message))}
        for label in sorted(signers, key=kid)
    ]}


def root(version, names, threshold=1, expiry='2036-01-01T00:00:00Z'):
    return rt.root_payload([public(label) for label in names], version=version, threshold=threshold, expires_at=expiry)


def build_trust(chain, version, root_version, signers, *, delegates=('build-1', 'catalog-1'), revoked=(), window=WINDOW):
    roles = {role: ([rt.delegated_key(public(label), *window)] if label else [])
             for role, label in zip(rt.ROLES, delegates)}
    payload = rt.delegations_payload(version=version, root_version=root_version, issued_at=window[0],
                                     expires_at=window[1], roles=roles, revoked=sorted(kid(label) for label in revoked))
    return rt.bundle(chain, signed(payload, rt.DELEGATIONS_DOMAIN, signers))


def update_keys(artifact=('artifact-1',), online=('online-1',), *, not_after=NOW + 86400):
    roles = {}
    for role, labels in (('patch-artifact', artifact), ('online-selection', online)):
        roles[role] = [{'key_id': kid(label), 'public_key': v.b64(public(label)),
                        'not_before': str(NOW - 3600), 'not_after': str(not_after)}
                       for label in sorted(labels, key=kid)]
    return roles


def payload_for(release, targets, trust, generation, roles, history, revoked=(), *, expiry=NOW + 7200):
    spec = {'release': release, 'targets': sorted(targets, key=lambda target: (target['platform'], target['arch'])),
            'roles': roles, 'issued_at': str(NOW - 30), 'expires_at': str(expiry)}
    return authority_payload(spec, trust, history, {kid(label) for label in revoked}, generation)


def trust_history(*trusts, roles=(), old=None):
    observed, _ = v.observed_roles(trusts)
    for role_group in roles:
        for role, entries in role_group.items():
            for entry in entries:
                observed[entry['key_id']] = role
    return (old or {}) | observed


def yaml_and_manifest(release, target, trust, *, arch_list=None, override=None):
    runtime = target['runtime_profile']
    diversified = release['security_profile'] == 'hardened-diversified'
    version = 3 if diversified else 2
    platform = target['platform']
    policy = {
        'app_id': release['app_id'], 'aot_patch_app_build_id': release['release_version'],
        'base_url': AUDIENCE, 'toolchain_id': release['toolchain_id'], 'security_profile': release['security_profile'],
        'security_contract_version': version, 'patch_verification': 'strict',
        'patch_response_verification': 'required', 'selection_protocol': 3,
    }
    if diversified:
        policy['diversification_profile_id'] = release['diversification_profile_id']
    if runtime == v.IOS_AOT_LINK:
        policy['aot_patch_runtime_mode'] = runtime
    elif runtime != 'native-aot':
        policy.update(aot_patch_runtime_mode='dart-bytecode-interpreter',
                      aot_patch_base_snapshot_hash=target['base_artifact_hash'])
        if runtime == 'interpreter-full':
            policy.update(aot_patch_full_replacement=True, aot_patch_host_abi=target['host_abi_hash'],
                          aot_patch_replacement_base='shorebird_replacement_base.sbr')
        elif runtime == 'interpreter-structural':
            policy['aot_patch_structural_updates'] = True
    policy.update(override or {})
    # The final deployment declaration uses Flutter's flat YAML representation.
    def scalar(name, value):
        if (name != 'aot_patch_app_build_id' and isinstance(value, str)
                and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]*', value)):
            return value.encode()
        return C(value).replace(b'\xe2\x80\xa8', b'\\u2028').replace(b'\xe2\x80\xa9', b'\\u2029')

    config = b''.join(name.encode() + b': ' + scalar(name, value) + b'\n' for name, value in policy.items())
    config += f'deployment_trust: {v.DEPLOYMENT[platform]}\n'.encode()
    manifest = {
        'schema': 'open-shorebird.build-manifest', 'contract_version': version,
        'security_profile': release['security_profile'], 'toolchain_id': release['toolchain_id'],
        'development_exceptions': False, 'signer_key_id': kid('build-1'),
        'delegations_sha256': v.H(v.unb64(trust['delegations']['payload'], v.TRUST)),
        'config_sha256': v.H(config),
        'modules': [{'platform': platform, 'arch': arch, 'measurement': 'sha256:' + v.H(arch.encode())}
                    for arch in sorted(arch_list or [target['arch']])],
        'package_identity': {'android_signing_cert_sha256': [], 'apple_team_ids': []},
    }
    if diversified:
        manifest['diversification_profile_id'] = release['diversification_profile_id']
    raw = C(manifest)
    signature = ac.ed25519_sign(seed('build-1'), rt.signed_message(rt.MANIFEST_DOMAIN, raw))
    token = f'v{version}.' + '.'.join(map(v.b64url, (raw, signature, C(trust))))
    return config + f'shorebird_build_manifest: {token}\n'.encode(), raw


def target(platform, arch, runtime, base, primary, supplement=None):
    return {
        'platform': platform, 'arch': arch, 'runtime_profile': runtime, 'base_artifact_hash': v.H(base),
        'host_abi_hash': v.H(b'public fixture P3 host ABI') if runtime == 'interpreter-full' else None,
        'manifest_sha256': '0' * 64, 'primary': blob(primary), 'supplement': blob(supplement) if supplement else None,
    }


def varint(n):
    prefix = bytearray()
    while n >= 128:
        prefix.append((n & 127) | 128)
        n >>= 7
    return bytes(prefix) + bytes([n])


def delta(base, reconstructed):
    # A single bipatch v1 control in a zstd frame with one raw block.
    shared = min(len(base), len(reconstructed))
    difference = bytes((reconstructed[i] - base[i]) % 256 for i in range(shared))
    literal = reconstructed[shared:]
    raw = b'\xdf\xb1\x00\x00\x00\x10\x00\x00' + varint(shared) + difference + varint(len(literal)) + literal + b'\0'
    require_size = len(raw)
    assert 0 < require_size < 65280
    size = bytes([require_size]) if require_size <= 255 else (require_size - 256).to_bytes(2, 'little')
    descriptor = b'\x20' if require_size <= 255 else b'\x60'
    return b'\x28\xb5\x2f\xfd' + descriptor + size + (require_size << 3 | 1).to_bytes(3, 'little') + raw


def interpreter_envelope(target, expiry):
    clear = b'public DEVELOPMENT-ONLY bytecode payload bytes'
    metadata = {
        'app_id': RELEASE['app_id'], 'app_build_id': RELEASE['release_version'],
        'base_snapshot_hash': target['base_artifact_hash'], 'target_os': target['platform'], 'target_arch': 'arm64',
        'runtime_mode': 'dart-bytecode-interpreter', 'flavor_id': 'pro', 'license_type': 'pro',
        'offline_expires_at': expiry, 'sdk_hash': v.H(b'development SDK'), 'patch_snapshot_hash': v.H(clear),
    }
    nonce = b'\x13' * 12
    encrypted = AESGCM(FIXTURE_CONTENT_KEY).encrypt(nonce, clear, C(metadata))
    return C({'format': v.INTERPRETER_FORMAT, 'metadata': metadata, 'payload_kind': 'full-snapshot',
              'reconstructed_size': len(clear), 'payload_sha256': v.H(clear),
              'encrypted_payload_base64': v.b64(encrypted[:-16]), 'encryption': {
                  'algorithm': 'AES-256-GCM', 'key_id': 'fixture-content-key', 'nonce_base64': v.b64(nonce),
                  'tag_base64': v.b64(encrypted[-16:]), 'aad_sha256': v.H(C(metadata)),
              }})


def statement(target, artifact, transport, *, patch='2', cap=CAP):
    native = target['runtime_profile'] in v.NATIVE_FORMATS
    return {
        'schema': 'open-shorebird.patch-artifact', 'version': 3, 'release': RELEASE,
        'target_id': v.target_id(RELEASE, target), **v._pick(target, v.TARGET_SCOPE),
        'patch_number': patch, 'variant_id': 'pro', 'license_type': 'pro',
        'format': v.NATIVE_FORMATS.get(target['runtime_profile'], v.INTERPRETER_FORMAT),
        'encryption': v.NATIVE_ENCRYPTION if native else v.INTERPRETER_ENCRYPTION,
        'artifact_key_id': None if native else 'fixture-content-key',
        'offline_expires_at': cap, 'artifact': blob(artifact), 'transport': blob(transport),
        'issued_at': str(NOW - 15), 'signer_key_id': kid('artifact-1'),
    }


def q(target, prior=None, **updates):
    return {**RELEASE, **v._pick(target, v.Q_TARGET_FIELDS), 'client_id_hash': v.H(b'fixture installation A'),
            'channel': 'stable', 'nonce': UUID, 'prior': prior or deepcopy(v.FRESH), **updates}


def prior(authority, online=None):
    return {'generation': authority.generation, 'delegation_sha256': authority.signed.digest,
            'epoch': '0' if online is None else online['grant']['descriptor']['epoch'],
            'grant_sha256': None if online is None else online['grant_sha256']}


def key_point(private=PRIVATE_P256):
    return v.b64(ec.derive_private_key(private, ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))


def selection(authority, request, artifact=None, *, epoch='1', end=CAP, issued=NOW,
              start=NOW - 100, nonce=b'\x8f' * 16, signer='online-1', transport=None):
    native = artifact is not None and artifact['runtime_profile'] in v.NATIVE_FORMATS
    digest = None if artifact is None else v.H(C(artifact))
    target = next(target for target in authority.targets.values()
                  if (target['platform'], target['arch']) == (request['platform'], request['arch']))
    desc_target = {'kind': 'base', 'encryption': 'none', 'artifact_hash': None,
                   'artifact_key_id': None, 'patch_number': None}
    if artifact is not None:
        desc_target.update(kind='patch', artifact_hash=artifact['artifact']['sha256'],
                           **v._pick(artifact, ('encryption', 'artifact_key_id', 'patch_number')))
    grade = v._pick(artifact, ('variant_id', 'license_type')) if artifact else {'variant_id': 'free', 'license_type': 'free'}
    grant = {
        'generation': authority.generation, 'delegation_sha256': authority.signed.digest,
        'target_id': v.target_id(authority.release, target), 'statement_sha256': digest,
        'installation_key_id': None if artifact is None else 'p256-sha256:' + v.H(v.unb64(key_point(), 65)),
        'descriptor': {'epoch': epoch, 'scope': v._pick(request, v.SCOPE_FIELDS), 'channel': request['channel'],
                       **grade, 'entitlement_revision': 'policy-汉e\u0301/<>&\u2028\u2029\\"',
                       'target': desc_target, 'not_before': str(start),
                       'offline_valid_until': end if artifact else None,
                       'fallback': {'kind': 'base', 'variant_id': 'free', 'license_type': 'free'}},
    }
    delivery = None
    native_data = None
    if artifact is not None:
        delivery = {'download_url': URL, 'wire': artifact['transport'], 'encryption': None}
        if native:
            delivery, native_data = native_delivery(grant, artifact, nonce, transport)
    return {'schema': 'open-shorebird.online-selection', 'version': 3, 'signer_key_id': kid(signer),
            'issued_at': str(issued), 'request': request, 'grant': grant,
            'grant_sha256': v.grant_digest(grant), 'delivery': delivery}, native_data


def native_delivery(grant, artifact, nonce, transport=None):
    nonce_text = v.b64url(nonce)
    aad = v.delivery_aad(grant, artifact, nonce_text)
    secret, iv, identifier = v.derive_native(FIXTURE_MASTER, aad)
    if transport is None:
        transport = delta(NATIVE_BASE, NATIVE)
    encrypted = AESGCM(secret).encrypt(iv, transport, aad)
    return {'download_url': URL, 'wire': blob(encrypted), 'encryption': {
        'algorithm': 'AES-256-GCM', 'kdf': 'HMAC-SHA256',
        'nonce': v.b64url(iv), 'key_id': v.b64url(identifier), 'aad': v.b64url(aad), 'delivery_nonce': nonce_text,
    }}, encrypted


class Corpus:
    def __init__(self, directory):
        self.directory = directory
        self.files = {}
        self.cases = []
        self.documents = {}

    def file(self, name, data):
        if not isinstance(data, bytes):
            data = C(data)
        if name in self.files:
            assert self.files[name] == blob(data), name
            return name
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.files[name] = blob(data)
        return name

    def doc(self, name, kind, payload, signers, domain=None):
        envelope = signed(payload, domain or v.DOMAINS[kind], signers)
        raw = v.unb64(envelope['payload'], 1024 * 1024)
        path = self.file(f'certificates/{name}.json', envelope)
        self.documents[path] = {'kind': kind, 'payload_sha256': v.H(raw),
                                'signing_message': v.b64(rt.signed_message(domain or v.DOMAINS[kind], raw)),
                                'signing_public_keys': {kid(label): v.b64(public(label)) for label in signers}}
        return path, envelope

    def case(self, name, operation, expected, **inputs):
        assert all(entry['id'] != name for entry in self.cases)
        self.cases.append({'id': name, 'operation': operation, 'inputs': inputs, 'expected': expected})

    def finish(self, values):
        manifest = {'schema': 'open-shorebird.selection-v3-corpus', 'version': 1,
                    'evidence_class': 'DEVELOPMENT-ONLY reference wire fixtures',
                    'files': self.files, 'documents': self.documents, 'cases': self.cases, 'known_values': values,
                    'development_root_key_ids': sorted([kid('existing-development-root'), *(kid(label) for label in ROOT_LABELS)])}
        (self.directory / 'manifest.json').write_bytes(C(manifest) + b'\n')
        return manifest


def linked_aot_cases(c, packaged, trust, authority, offline_pin, pin, packaged_path, trust_path, release_path):
    # This alternate generation 1 leaves the original signed target history intact.
    primary = b'public iOS xcarchive fixture'
    supplement = b'public ios_supplement fixture'
    text = b'release instructions'
    base = b'release data' + text
    elf = b'\x7fELF\x02\x01\x01\x00public synthetic iOS patch snapshot'
    header = struct.pack('<8sIIQQIIII32s32sIIII', b'OSBVMC\x00\x01', 1, 16384, 16384, len(elf),
                         0, 16, 128, 0, hashlib.sha256(text).digest(), hashlib.sha256(elf).digest(),
                         len(text), len(elf), 0, len(elf))
    vmcode = header.ljust(16384, b'\0') + elf
    transport = delta(base, vmcode)
    linked = target('ios', 'aarch64', v.IOS_AOT_LINK, base, primary, supplement)
    yaml, manifest = yaml_and_manifest(RELEASE, linked, packaged, override={'native_patch_max_bytes': 32768})
    linked['manifest_sha256'] = v.H(manifest)
    c.file('package/ios-aot-link/primary.bin', primary)
    c.file('package/ios-aot-link/supplement.bin', supplement)
    c.file('package/ios-aot-link/manifest.json', manifest)
    c.case('packaged-ios-aot-link-p3', 'package', 'accept', pin=pin, release=release_path, now=NOW,
           yaml=c.file('package/ios-aot-link/shorebird.yaml', yaml),
           target=c.file('package/target-ios-aot-link.json', linked))
    for label, override in (
        ('protocol-2', {'selection_protocol': 2}),
        ('native-mode', {'aot_patch_runtime_mode': 'native-aot'}),
        ('snapshot-hash', {'aot_patch_base_snapshot_hash': v.H(base)}),
        ('structural', {'aot_patch_structural_updates': True}),
        ('replacement', {'aot_patch_full_replacement': True}),
    ):
        wrong, raw = yaml_and_manifest(RELEASE, linked, packaged, override=override)
        c.case(f'packaged-ios-aot-link-{label}', 'package', 'scope_mismatch', pin=pin, release=release_path, now=NOW,
               yaml=c.file(f'package/ios-aot-link/{label}.yaml', wrong),
               target=c.file(f'package/ios-aot-link/target-{label}.json', {**linked, 'manifest_sha256': v.H(raw)}))

    payload = {**authority, 'targets': [linked]}
    path, envelope = c.doc('generation-ios-aot-link', 'update-delegation', payload, ('root-c',))
    context = dict(pin=pin, now=NOW, trust=trust_path)
    c.case('ios-aot-link-authority', 'authority', 'accept', delegation=path, observed=[packaged_path], **context)
    for label, changes in (
        ('wrong-platform', {'targets': [{**linked, 'platform': 'macos'}]}),
        ('wrong-arch', {'targets': [{**linked, 'arch': 'x86_64'}]}),
        ('missing-supplement', {'targets': [{**linked, 'supplement': None}]}),
        ('non-null-abi', {'targets': [{**linked, 'host_abi_hash': 'a' * 64}]}),
        ('diversified', {'release': {**RELEASE, 'security_profile': 'hardened-diversified',
                                     'diversification_profile_id': 'sha256:' + 'a' * 64}}),
    ):
        name = f'ios-aot-link-authority-{label}'
        bad, _ = c.doc(name, 'update-delegation', {**payload, **changes}, ('root-c',))
        c.case(name, 'authority', 'scope_mismatch', delegation=bad, observed=[packaged_path], **context)

    context['delegation'] = path
    stmt = statement(linked, vmcode, transport)
    approval, approval_env = c.doc('artifact-ios-aot-link', 'patch-artifact', stmt, ('artifact-1',))
    c.case('ios-aot-link-signed-vmcode', 'statement', 'accept', statement=approval, native_limit=len(vmcode), **context)
    c.case('ios-aot-link-native-limit', 'statement', 'malformed', statement=approval,
           native_limit=len(vmcode) - 1, **context)
    for label, changes in (
        ('wrong-base', {'base_artifact_hash': v.H(text)}),
        ('native-format', {'format': v.NATIVE_FORMATS['native-aot']}),
        ('interpreter-format', {'format': v.INTERPRETER_FORMAT}),
        ('artifact-encryption', {'encryption': v.INTERPRETER_ENCRYPTION, 'artifact_key_id': 'fixture-content-key'}),
        ('artifact-key', {'artifact_key_id': 'fixture-content-key'}),
    ):
        name = f'ios-aot-link-artifact-{label}'
        bad, _ = c.doc(name, 'patch-artifact', {**stmt, **changes}, ('artifact-1',))
        c.case(name, 'statement', 'scope_mismatch', statement=bad, **context)

    verified = v.verify_authority(envelope, trust, offline_pin, NOW, production=False)
    request = q(linked, prior(verified))
    patch, wire = selection(verified, request, stmt, transport=transport)
    selected, selected_env = c.doc('selection-ios-aot-link', 'online-selection', patch, ('online-1',))
    c.case('approved-ios-aot-link-delivery', 'selection', 'patch', selection=selected, statement=approval,
           request=c.file('requests/approved-ios-aot-link-delivery.json', {'selection_protocol': 3, 'request': request}),
           **context)
    c.file('responses/ios-aot-link-patch.json', {
        'version': 3, 'trust': trust, 'delegation': envelope, 'statement': approval_env, 'selection': selected_env,
    })
    c.case('ios-aot-link-exact-wire-and-reconstruction', 'native-delivery', 'accept',
           selection=selected, statement=approval, base=c.file('content/ios-aot-link-base.bin', base),
           wire=c.file('content/ios-aot-link-delivery.bin', wire), artifact=c.file('content/ios-aot-link-artifact.bin', vmcode),
           transport=c.file('content/ios-aot-link-transport.zst', transport))
    return linked, v.cache_handle(patch['grant'], 'native-key', patch['delivery']['encryption']['key_id'])


def generate(directory):
    directory.mkdir(parents=True, exist_ok=True)
    c = Corpus(directory)
    r1 = root(1, ('root-a', 'root-b'), 2)
    r2 = root(2, ('root-c',))
    r3 = root(3, ('root-d', 'root-e', 'root-b'), 2)
    s1 = signed(r1, rt.ROOT_DOMAIN, ('root-a', 'root-b'))
    s2 = signed(r2, rt.ROOT_DOMAIN, ('root-a', 'root-b', 'root-c'))
    s3 = signed(r3, rt.ROOT_DOMAIN, ('root-c', 'root-d', 'root-e'))
    offline_pin = C(r1)
    pin = c.file('trust/pin.json', offline_pin)
    packaged = build_trust([s1], 1, 1, ('root-a', 'root-b'))
    current1 = build_trust([s1, s2], 2, 2, ('root-c',), delegates=('build-1', 'catalog-2'),
                           revoked=('catalog-1',))
    current3 = build_trust([s2, s3], 3, 3, ('root-d', 'root-e'), delegates=('build-1', 'catalog-2'))
    packaged_path = c.file('trust/package-v1.json', packaged)
    current1_path = c.file('trust/current-generation-1.json', current1)
    current3_path = c.file('trust/current-generation-3.json', current3)
    t0, t1, t3 = [v._trust(value, offline_pin, production=False) for value in (packaged, current1, current3)]
    native_file, sibling_file, interp_file = (b'public package wire fixture ' + label
                                               for label in (b'x86_64', b'aarch64', b'ios'))
    supplement = b'public interpreter release supplement'
    n = target('linux', 'x86_64', 'native-aot', NATIVE_BASE, native_file)
    sibling = target('linux', 'aarch64', 'native-aot', b'sibling measured baseline', sibling_file)
    interpreter = target('ios', 'aarch64', 'interpreter-full', INTERPRETER_BASE, interp_file, supplement)
    native_yaml, raw_native_manifest = yaml_and_manifest(
        RELEASE, n, packaged, arch_list=[n['arch'], sibling['arch']], override={'native_patch_max_bytes': 4096})
    interpreter_yaml, raw_interpreter_manifest = yaml_and_manifest(RELEASE, interpreter, packaged)
    n['manifest_sha256'] = sibling['manifest_sha256'] = v.H(raw_native_manifest)
    interpreter['manifest_sha256'] = v.H(raw_interpreter_manifest)
    yaml_paths = {'native': c.file('package/linux/shorebird.yaml', native_yaml),
                  'interpreter': c.file('package/ios/shorebird.yaml', interpreter_yaml)}
    c.file('package/linux/manifest.json', raw_native_manifest)
    c.file('package/ios/manifest.json', raw_interpreter_manifest)
    c.file('package/linux/primary-x86_64.bin', native_file)
    c.file('package/linux/primary-aarch64.bin', sibling_file)
    c.file('package/ios/primary.bin', interp_file)
    c.file('package/ios/supplement.bin', supplement)
    release_path = c.file('package/release.json', RELEASE)
    target_paths = {name: c.file(f'package/target-{name}.json', target_data)
                    for name, target_data in [('native', n), ('sibling', sibling), ('interpreter', interpreter)]}
    for label in ('native', 'interpreter'):
        c.case(f'packaged-{label}-p3', 'package', 'accept', yaml=yaml_paths[label], pin=pin,
               release=release_path, target=target_paths[label], now=NOW)
    c.case('packaged-tampered-prefix', 'package', 'scope_mismatch',
           yaml=c.file('package/tampered-prefix.yaml', native_yaml.replace(b'selection_protocol: 3', b'selection_protocol: 2')),
           pin=pin, release=release_path, target=target_paths['native'], now=NOW)
    wrong_yaml, wrong_manifest = yaml_and_manifest(RELEASE, n, packaged, override={'selection_protocol': 2})
    c.case('packaged-correct-signature-for-protocol-2', 'package', 'scope_mismatch',
           yaml=c.file('package/authenticated-downgrade.yaml', wrong_yaml), pin=pin, release=release_path,
           target=c.file('package/target-authenticated-downgrade.json', {**n, 'manifest_sha256': v.H(wrong_manifest)}),
           now=NOW)
    wrong_yaml, wrong_manifest = yaml_and_manifest(RELEASE, n, packaged, override={'auto_update': 'yes'})
    c.case('packaged-correct-signature-for-nonliteral-auto-update', 'package', 'scope_mismatch',
           yaml=c.file('package/authenticated-nonliteral-auto-update.yaml', wrong_yaml), pin=pin, release=release_path,
           target=c.file('package/target-authenticated-nonliteral-auto-update.json', {**n, 'manifest_sha256': v.H(wrong_manifest)}),
           now=NOW)
    diverse_release = {**RELEASE, 'release_version': '2.0.0+profiled', 'security_profile': 'hardened-diversified',
                       'diversification_profile_id': 'sha256:' + v.H(b'fixture diversification interpreter')}
    diverse_yaml, diverse_manifest = yaml_and_manifest(diverse_release, interpreter, packaged)
    diverse_target = {**interpreter, 'manifest_sha256': v.H(diverse_manifest)}
    c.case('packaged-diversified-interpreter-p3', 'package', 'accept',
           yaml=c.file('package/ios/shorebird-diversified.yaml', diverse_yaml), pin=pin,
           release=c.file('package/release-diversified.json', diverse_release),
           target=c.file('package/target-diversified.json', diverse_target), now=NOW)
    c.file('package/ios/manifest-diversified.json', diverse_manifest)
    c.case('packaged-wrong-arch', 'package', 'scope_mismatch', yaml=yaml_paths['native'], pin=pin,
           release=release_path, target=c.file('package/target-wrong-arch.json', {**n, 'arch': 'x86'}), now=NOW)
    unsupported = {**n, 'arch': 'x86'}
    unsupported_yaml, unsupported_manifest = yaml_and_manifest(RELEASE, unsupported, packaged)
    c.case('packaged-correct-signature-for-unsupported-platform-arch', 'package', 'scope_mismatch',
           yaml=c.file('package/authenticated-unsupported-arch.yaml', unsupported_yaml), pin=pin, release=release_path,
           target=c.file('package/target-unsupported-arch.json', {**unsupported, 'manifest_sha256': v.H(unsupported_manifest)}),
           now=NOW)
    hex_yaml, hex_manifest = yaml_and_manifest(RELEASE, n, packaged, override={'native_patch_max_bytes': '0x1000'})
    c.case('packaged-correct-signature-for-nondecimal-native-budget', 'package', 'malformed',
           yaml=c.file('package/authenticated-native-budget-hex.yaml', hex_yaml), pin=pin, release=release_path,
           target=c.file('package/target-native-budget-hex.json', {**n, 'manifest_sha256': v.H(hex_manifest)}), now=NOW)
    c.case('packaged-development-in-production', 'package', 'trust_development', yaml=yaml_paths['native'],
           pin=pin, release=release_path, target=target_paths['native'], now=NOW, production=True)

    roles1, roles3 = update_keys(), update_keys(online=('online-3',))
    history1 = trust_history(t0, t1, roles=(roles1,))
    history3 = trust_history(t0, t1, t3, roles=(roles3,), old=history1)
    d1 = payload_for(RELEASE, [n, sibling], t1, 1, roles1, history1, ('catalog-1',))
    d3 = payload_for(RELEASE, [n, sibling, interpreter], t3, 3, roles3, history3, ('catalog-1', 'online-1'))
    d1path, d1env = c.doc('generation-1', 'update-delegation', d1, ('root-c',))
    d3path, d3env = c.doc('generation-3', 'update-delegation', d3, ('root-d', 'root-e'))
    a1 = v.verify_authority(d1env, current1, offline_pin, NOW, production=False, observed=(t0,))
    a3 = v.verify_authority(d3env, current3, offline_pin, NOW, production=False, previous=a1, observed=(t0,))
    previous = {'delegation': d1path, 'trust': current1_path}

    def authority_case(name, expected, delegation=d3path, trust=current3_path, **extra):
        c.case(name, 'authority', expected, delegation=delegation, trust=trust, pin=pin,
               observed=extra.pop('observed', [packaged_path]), now=extra.pop('now', NOW), **extra)

    authority_case('initial-exact-packaged-and-current-trust', 'accept', d1path, current1_path)
    authority_case('skipped-generation-cumulative-revocation-and-target-append', 'accept', previous=previous)
    authority_case('cumulative-intermediate-build-revocation', 'accept', observed=[packaged_path, current1_path])
    authority_case('production-refuses-public-fixture-root', 'trust_development', production=True)
    authority_case('authority-expires-for-online-use', 'trust_expired', now=NOW + 7200, live=True)
    authority_case('expired-already-issued-snapshot-retires-old-floor', 'accept', now=NOW + 7200, previous=previous)
    authority_case('authority-rollback', 'authority_rollback', d1path, current1_path,
                   previous={'delegation': d3path, 'trust': current3_path})

    def signed_bad(name, expected, changes, *, base=d3, labels=('root-d', 'root-e'), trust=current3_path,
                   domain=None, **extra):
        document, _ = c.doc(name, 'update-delegation', {**base, **changes}, labels, domain)
        authority_case(name, expected, document, trust, **extra)

    signed_bad('cross-domain-threshold-signature', 'trust_unverified', {}, domain=rt.ROOT_DOMAIN)
    signed_bad('missing-threshold-root-member', 'trust_unverified', {}, labels=('root-d',))
    signed_bad('extra-unauthorized-threshold-signer', 'trust_unverified', {}, labels=('root-d', 'root-e', 'artifact-1'))
    signed_bad('wrong-build-delegations-digest', 'trust_unverified', {'build_delegations_sha256': '0' * 64})
    signed_bad('wrong-root-digest', 'trust_unverified', {'root_sha256': '0' * 64})
    signed_bad('authority-wrong-app', 'scope_mismatch', {'release': {**RELEASE, 'app_id': UUID}}, expected_release=release_path)
    signed_bad('authority-wrong-toolchain', 'scope_mismatch', {'release': {**RELEASE, 'toolchain_id': 'sha256:' + 'a' * 64}},
               expected_release=release_path)
    signed_bad('authority-wrong-profile', 'scope_mismatch', {'release': {**RELEASE, 'security_profile': 'hardened-diversified',
                                                                       'diversification_profile_id': 'sha256:' + 'a' * 64}})
    signed_bad('same-generation-different-delegation', 'authority_conflict', {'expires_at': str(NOW + 8100)},
               previous={'delegation': d3path, 'trust': current3_path})
    signed_bad('authority-future-issuance', 'trust_expired', {'issued_at': str(NOW + 1)})
    signed_bad('authority-zero-generation', 'malformed', {'generation': '0'})
    signed_bad('missing-prior-target', 'scope_mismatch', {'targets': [interpreter, n]}, previous=previous)
    signed_bad('changed-prior-target', 'scope_mismatch',
               {'targets': [interpreter, sibling, {**n, 'manifest_sha256': 'f' * 64}]}, previous=previous)
    signed_bad('duplicate-platform-arch', 'malformed', {'targets': [interpreter, sibling, n, n]})
    signed_bad('revocation-removed-between-snapshots', 'signer_revoked', {'revoked_key_ids': [kid('online-1')]},
               previous=previous)
    signed_bad('intermediate-trust-revocation-omitted', 'signer_revoked', {'revoked_key_ids': [kid('online-1')]},
               observed=[packaged_path, current1_path])
    redelegated_bundle = build_trust([s2, s3], 3, 3, ('root-d', 'root-e'))
    redelegated = v._trust(redelegated_bundle, offline_pin, production=False)
    signed_bad('learned-revocation-forbids-current-catalog-redelegation', 'signer_revoked',
               {'build_delegations_sha256': redelegated.delegations_sha256}, previous=previous,
               trust=c.file('trust/redelegated-catalog.json', redelegated_bundle))
    signed_bad('retired-role-reservation-omitted', 'signer_role',
               {'role_history': [entry for entry in d3['role_history'] if entry['key_id'] != kid('online-1')],
                'revoked_key_ids': [kid('catalog-1')]}, previous=previous)
    signed_bad('revoked-online-key-active', 'signer_revoked', {'roles': roles1})
    signed_bad('overlapping-update-roles', 'signer_role', {'roles': update_keys(online=('artifact-1',))})
    role_root = update_keys(online=('root-a',))
    signed_bad('historical-root-reused-as-online-key', 'signer_role',
               {'roles': role_root,
                'role_history': [{**entry, 'role': 'online-selection'} if entry['key_id'] == kid('root-a') else entry
                                 for entry in d3['role_history']]})
    weak = b'\x01' + bytes(31)
    role_weak = {'key_id': rt.key_id(weak), 'public_key': v.b64(weak),
                 'not_before': str(NOW - 100), 'not_after': str(NOW + 100)}
    signed_bad('weak-ed25519-role-key', 'signer_role',
               {'roles': {**roles3, 'online-selection': [role_weak]},
                'role_history': sorted([*d3['role_history'], {'key_id': role_weak['key_id'], 'role': 'online-selection'}],
                                       key=lambda entry: entry['key_id'])})

    for label, chain in (
        ('pinned-root-fork', [signed({**r1, 'expires_at': '2037-01-01T00:00:00Z'}, rt.ROOT_DOMAIN,
                                    ('root-a', 'root-b')), s2, s3]),
        ('repeated-root-version', [s1, s2, s2, s3]),
        ('optional-pin-without-self-threshold', [signed(r1, rt.ROOT_DOMAIN, ('root-c',)), s2, s3]),
        ('rotation-without-previous-threshold', [s1, s2, signed(r3, rt.ROOT_DOMAIN, ('root-d', 'root-e'))]),
        ('rotation-gap', [s1, s3]),
        ('forged-app-root', [signed(root(1, ('root-substitute',)), rt.ROOT_DOMAIN, ('root-substitute',)), s2, s3]),
    ):
        authority_case(label, 'trust_unverified', trust=c.file(f'trust/{label}.json', {**current3, 'root_chain': chain}))
    alternative_s2 = signed({**r2, 'expires_at': '2037-01-01T00:00:00Z'}, rt.ROOT_DOMAIN,
                            ('root-a', 'root-b', 'root-c'))
    authority_case('valid-rotation-chain-cannot-fork-learned-root-prefix', 'authority_conflict',
                   trust=c.file('trust/forked-root-prefix.json', {**current3, 'root_chain': [s1, alternative_s2, s3]}),
                   previous=previous)

    intermediate_dev_r2 = root(2, ('existing-development-root',))
    s2dev = signed(intermediate_dev_r2, rt.ROOT_DOMAIN, ('root-a', 'root-b', 'existing-development-root'))
    s3dev = signed(r3, rt.ROOT_DOMAIN, ('existing-development-root', 'root-d', 'root-e'))
    dev_path = c.file('trust/intermediate-development.json', {**current3, 'root_chain': [s2dev, s3dev]})
    dev_trust = v._trust({**current3, 'root_chain': [s2dev, s3dev]}, offline_pin, production=False)
    dev_payload = payload_for(RELEASE, [n], dev_trust, 1, roles3, trust_history(t0, dev_trust, roles=(roles3,)))
    dev_doc, _ = c.doc('intermediate-dev', 'update-delegation', dev_payload, ('root-d', 'root-e'))
    authority_case('intermediate-development-allowed-in-fixture', 'accept', dev_doc, dev_path)
    authority_case('intermediate-development-refused-in-production', 'trust_development', dev_doc, dev_path, production=True)

    expired_r2 = root(2, ('root-c',), expiry='2029-12-31T23:59:00Z')
    expired_s2 = signed(expired_r2, rt.ROOT_DOMAIN, ('root-a', 'root-b', 'root-c'))
    expired_bundle = {**current1, 'root_chain': [s1, expired_s2]}
    expired_trust = v._trust(expired_bundle, offline_pin, production=False)
    expired_doc, _ = c.doc('issued-after-root-expiry', 'update-delegation',
                           payload_for(RELEASE, [n], expired_trust, 1, roles1, history1, ('catalog-1',)), ('root-c',))
    authority_case('issued-after-root-expiry', 'trust_expired', expired_doc,
                   c.file('trust/expired-root.json', expired_bundle))
    expired_build = build_trust([s1, s2], 2, 2, ('root-c',), delegates=('build-1', 'catalog-2'),
                                revoked=('catalog-1',), window=('2029-01-01T00:00:00Z', '2029-12-31T23:57:00Z'))
    expired_build_trust = v._trust(expired_build, offline_pin, production=False)
    expired_doc, _ = c.doc('issued-after-build-delegations-expiry', 'update-delegation',
                           payload_for(RELEASE, [n], expired_build_trust, 1, roles1, history1, ('catalog-1',)), ('root-c',))
    authority_case('issued-after-build-delegations-expiry', 'trust_expired', expired_doc,
                   c.file('trust/expired-build-delegations.json', expired_build))

    expired_roles = deepcopy(roles1)
    expired_roles['online-selection'][0]['not_after'] = str(NOW)
    expired_doc, expired_env = c.doc('expired-online-role', 'update-delegation', {**d1, 'roles': expired_roles}, ('root-c',))
    expired_authority = v.verify_authority(expired_env, current1, offline_pin, NOW, production=False)
    changed_version_bundle = build_trust([s1, s2], 2, 2, ('root-c',), delegates=('build-1', None),
                                         revoked=('catalog-1',))
    changed_t = v._trust(changed_version_bundle, offline_pin, production=False)
    changed_d = payload_for(RELEASE, [n, sibling], changed_t, 2, roles1, history1, ('catalog-1',))
    changed_doc, _ = c.doc('changed-build-version', 'update-delegation', changed_d, ('root-c',))
    authority_case('same-build-delegations-version-fork', 'authority_conflict', changed_doc,
                   c.file('trust/changed-build-version.json', changed_version_bundle), previous=previous)
    # The same trust root and build payload can sign a new authority change without a certificate roll.
    d2 = payload_for(RELEASE, [n, sibling, interpreter], t1, 2, roles1, history1, ('catalog-1',))
    d2path, d2env = c.doc('generation-2-append', 'update-delegation', d2, ('root-c',))

    def put(document, packages, generation='1', digest=a1.signed.digest):
        return {'expected_generation': generation, 'expected_delegation_sha256': digest,
                'trust': current1, 'delegation': document, 'packages': packages}

    ios_id = v.target_id(RELEASE, interpreter)
    partner = {'target_id': ios_id, 'release_artifact_id': '3', 'supplement_artifact_id': '4'}
    package2 = {**partner, 'compiled_yaml': v.b64(interpreter_yaml)}
    c.case('registration-one-step-append', 'registration', 'append',
           request=c.file('admin/authority-put-append.json', put(d2env, [package2])), pin=pin,
           previous=previous, package_ids=[ios_id], draft=['ios'], now=NOW)
    c.case('registration-append-to-active-platform', 'registration', 'scope_mismatch',
           request='admin/authority-put-append.json', pin=pin, previous=previous, package_ids=[ios_id], draft=[], now=NOW)
    c.case('registration-identical-head-retry', 'registration', 'retry',
           request=c.file('admin/authority-put-retry.json', put(d1env, [], '0', None)), pin=pin, previous=previous,
           package_ids=[], draft=[], now=NOW)
    known_d2 = {'delegation': d2path, 'trust': current1_path}
    associations = {ios_id: v._pick(partner, ('release_artifact_id', 'supplement_artifact_id'))}
    c.case('registration-current-head-retry-matches-known-association', 'registration', 'retry',
           request='admin/authority-put-append.json', pin=pin,
           previous=known_d2, package_ids=[ios_id], associations=associations, draft=[], now=NOW)
    c.case('registration-current-head-retry-cannot-change-immutable-association',
           'registration', 'authority_conflict',
           request=c.file('admin/authority-put-retry-changed-upload.json',
                          put(d2env, [{**package2, 'supplement_artifact_id': '99'}])),
           pin=pin, previous=known_d2, package_ids=[ios_id], associations=associations, draft=[], now=NOW)
    c.case('registration-skipped-generation-rejected', 'registration', 'authority_conflict',
           request=c.file('admin/authority-put-skipped.json', {**put(d3env, [package2]), 'trust': current3}),
           pin=pin, previous=previous, package_ids=[ios_id], draft=['ios'], now=NOW)

    build_revoked_bundle = build_trust([s2, s3], 3, 3, ('root-d', 'root-e'), delegates=('build-2', 'catalog-2'),
                                       revoked=('build-1', 'catalog-1'))
    build_revoked_trust = v._trust(build_revoked_bundle, offline_pin, production=False)
    build_revoked_payload = payload_for(RELEASE, [n, sibling], build_revoked_trust, 3, roles3,
                                        trust_history(build_revoked_trust, roles=(roles3,), old=history1),
                                        ('catalog-1', 'online-1', 'build-1'))
    build_revoked_doc, _ = c.doc('build-revoked', 'update-delegation', build_revoked_payload, ('root-d', 'root-e'))
    build_revoked_path = c.file('trust/build-revoked.json', build_revoked_bundle)
    authority_case('authenticated-build-revocation-before-selection', 'accept', build_revoked_doc, build_revoked_path,
                   previous=previous)
    c.case('admitted-build-signer-now-revoked', 'build-eligibility', 'signer_revoked', pin=pin, now=NOW,
           trust=build_revoked_path, delegation=build_revoked_doc, yaml=yaml_paths['native'],
           release=release_path, target=target_paths['native'])

    ntransport = delta(NATIVE_BASE, NATIVE)
    expiry = '2030-01-01T00:10:00.987654321Z'
    iartifact = interpreter_envelope(interpreter, expiry)
    itransport = delta(b'', iartifact)
    native_stmt, interp_stmt = statement(n, NATIVE, ntransport), statement(interpreter, iartifact, itransport)
    native_doc, native_env = c.doc('artifact-native', 'patch-artifact', native_stmt, ('artifact-1',))
    interp_doc, interp_env = c.doc('artifact-interpreter', 'patch-artifact', interp_stmt, ('artifact-1',))
    native_bytes = c.file('content/native-artifact.bin', NATIVE)
    native_base = c.file('content/native-base.bin', NATIVE_BASE)
    native_transport = c.file('content/native-transport.zst', ntransport)
    interpreter_bytes = c.file('content/interpreter-artifact.json', iartifact)
    interpreter_transport = c.file('content/interpreter-transport.zst', itransport)

    def artifact_case(name, expected, document, **extra):
        c.case(name, 'statement', expected, statement=document, delegation=extra.pop('delegation', d1path),
               trust=extra.pop('trust', current1_path), pin=pin, now=NOW, **extra)

    artifact_case('original-approved-native', 'accept', native_doc, native_limit=4096)
    artifact_case('native-approval-survives-online-rotation', 'accept', native_doc, delegation=d3path, trust=current3_path)
    artifact_case('native-ceiling-smaller-than-signed-image', 'malformed', native_doc, native_limit=len(NATIVE) - 1)
    artifact_case('native-ceiling-equality', 'accept', native_doc, native_limit=len(NATIVE))
    artifact_case('original-approved-interpreter', 'accept', interp_doc, delegation=d3path, trust=current3_path)
    wrong_scope, _ = c.doc('artifact-wrong-base', 'patch-artifact',
                           {**native_stmt, 'base_artifact_hash': 'f' * 64}, ('artifact-1',))
    artifact_case('approved-signature-but-wrong-base', 'scope_mismatch', wrong_scope)
    wrong_scope, _ = c.doc('artifact-wrong-abi', 'patch-artifact',
                           {**interp_stmt, 'host_abi_hash': 'f' * 64}, ('artifact-1',))
    artifact_case('approved-signature-but-wrong-full-host-abi', 'scope_mismatch', wrong_scope,
                  delegation=d3path, trust=current3_path)
    wrong_role, _ = c.doc('artifact-online-only', 'patch-artifact', {**native_stmt, 'signer_key_id': kid('online-1')},
                          ('online-1',))
    artifact_case('online-key-cannot-approve-executable', 'signer_role', wrong_role)
    app = {**native_stmt, 'release': {**RELEASE, 'release_version': 'wrong'}}
    wrong_release, _ = c.doc('artifact-wrong-release', 'patch-artifact', app, ('artifact-1',))
    artifact_case('approved-signature-but-wrong-release', 'scope_mismatch', wrong_release)
    c.case('immutable-interpreter-original-expiry-floor', 'interpreter-envelope', 'accept',
           artifact=interpreter_bytes, statement=interp_doc)
    round_up, _ = c.doc('artifact-rounded-up-expiry', 'patch-artifact',
                       {**interp_stmt, 'offline_expires_at': str(int(CAP) + 1)}, ('artifact-1',))
    c.case('immutable-interpreter-rounded-up-expiry', 'interpreter-envelope', 'artifact_unapproved',
           artifact=interpreter_bytes, statement=round_up)
    wrong_key, _ = c.doc('artifact-wrong-interpreter-key', 'patch-artifact',
                        {**interp_stmt, 'artifact_key_id': 'wrong'}, ('artifact-1',))
    c.case('approved-signature-but-wrong-artifact-key', 'interpreter-envelope', 'artifact_unapproved',
           artifact=interpreter_bytes, statement=wrong_key)

    qn = q(n, prior(a1))
    qni = q(interpreter, prior(a3))
    patch, ciphertext = selection(a1, qn, native_stmt)
    pp = prior(a1, patch)
    qr = q(n, pp, nonce='22222222-2222-4222-a222-222222222222')
    refresh, refreshed_ciphertext = selection(a1, qr, native_stmt, nonce=b'\xbb' * 16)
    refresh['delivery']['download_url'] = URL + '&refresh=1'
    base1, _ = selection(a1, q(n))
    base3, _ = selection(a3, q(n, prior(a1, patch)), signer='online-3')
    ipatch, _ = selection(a3, qni, interp_stmt, signer='online-3')
    patch_doc, patch_env = c.doc('selection-native', 'online-selection', patch, ('online-1',))
    refresh_doc, _ = c.doc('selection-refresh', 'online-selection', refresh, ('online-1',))
    base_doc, _ = c.doc('selection-base', 'online-selection', base1, ('online-1',))
    ipatch_doc, _ = c.doc('selection-interpreter', 'online-selection', ipatch, ('online-3',))

    def selection_case(label, expected, document, payload, artifact=None, *, request=None, generation=1, **extra):
        c.case(label, 'selection', expected, selection=document, statement=artifact, pin=pin,
               request=c.file(f'requests/{label}.json', {'selection_protocol': 3, 'request': request or payload['request']}),
               trust=extra.pop('trust', current1_path if generation == 1 else current3_path),
               delegation=extra.pop('delegation', d1path if generation == 1 else d3path),
               now=extra.pop('now', NOW), **extra)

    selection_case('signed-free-base', 'base', base_doc, base1)
    c.file('responses/free-base.json', {
        'version': 3, 'trust': current1, 'delegation': d1env, 'statement': None,
        'selection': signed(base1, v.DOMAINS['online-selection'], ('online-1',)),
    })
    c.file('responses/native-patch.json', {
        'version': 3, 'trust': current1, 'delegation': d1env, 'statement': native_env, 'selection': patch_env,
    })
    selection_case('approved-native-delivery', 'patch', patch_doc, patch, native_doc)
    selection_case('exact-grant-and-statement-refresh-with-new-url-and-delivery-key', 'patch',
                   refresh_doc, refresh, native_doc)
    selection_case('approved-interpreter-envelope-wire-equals-transport', 'patch', ipatch_doc, ipatch, interp_doc,
                   generation=3)
    selection_case('unsigned-outer-patch-approval-missing', 'artifact_unapproved', patch_doc, patch)
    wrong_channel = {**qn, 'channel': 'beta'}
    selection_case('valid-signature-wrong-outstanding-channel', 'scope_mismatch', patch_doc, patch, native_doc,
                   request=wrong_channel)
    selection_case('valid-signature-wrong-outstanding-nonce', 'scope_mismatch', patch_doc, patch, native_doc,
                   request={**qn, 'nonce': qr['nonce']})
    selection_case('valid-signature-copied-installation', 'scope_mismatch', patch_doc, patch, native_doc,
                   request={**qn, 'client_id_hash': v.H(b'another installation')})
    selection_case('valid-signature-wrong-outstanding-prior', 'scope_mismatch', patch_doc, patch, native_doc,
                   request={**qn, 'prior': pp})
    for label, changes in {
        'manifest': {'manifest_sha256': 'f' * 64}, 'base': {'base_artifact_hash': 'f' * 64},
        'arch': {'arch': 'arm'}, 'runtime': {'runtime_profile': 'interpreter-body'},
        'release': {'release_version': '1.0.0+malicious'},
    }.items():
        context = {**qn, **changes}
        forged = deepcopy(patch)
        forged['request'] = context
        forged['grant']['descriptor']['scope'] = v._pick(context, v.SCOPE_FIELDS)
        forged['grant_sha256'] = v.grant_digest(forged['grant'])
        doc, _ = c.doc(f'authority-scope-wrong-{label}', 'online-selection', forged, ('online-1',))
        selection_case(f'authority-scope-wrong-{label}', 'scope_mismatch', doc, forged, native_doc)

    def selected_bad(label, expected, payload, artifact=native_doc, signer='online-1', **extra):
        doc, _ = c.doc(label, 'online-selection', payload, (signer,))
        selection_case(label, expected, doc, payload, artifact, **extra)
        return doc

    finite_base = deepcopy(base1)
    finite_base['grant']['descriptor']['offline_valid_until'] = str(NOW + 1)
    finite_base['grant_sha256'] = v.grant_digest(finite_base['grant'])
    finite_base_doc = selected_bad('verify-authentic-finite-base-descriptor', 'base', finite_base, None)
    selection_case('expired-finite-base-descriptor-falls-back-to-bundled-base', 'grant_expired',
                   finite_base_doc, finite_base, now=NOW + 1)

    other_variant = {**native_stmt, 'variant_id': 'free'}
    wrong_variant, _ = c.doc('artifact-wrong-variant', 'patch-artifact', other_variant, ('artifact-1',))
    wrong_descriptor, _ = selection(a1, qn, other_variant)
    wrong_descriptor['grant']['descriptor']['variant_id'] = 'pro'
    wrong_descriptor['grant_sha256'] = v.grant_digest(wrong_descriptor['grant'])
    wrong_descriptor['delivery'], _ = native_delivery(wrong_descriptor['grant'], other_variant, b'\x19' * 16)
    selected_bad('signed-grant-bound-to-wrong-variant', 'artifact_unapproved', wrong_descriptor, wrong_variant)
    wrong_approval, _ = c.doc('artifact-conflicts-with-existing-approval', 'patch-artifact',
                              {**native_stmt, 'offline_expires_at': str(NOW + 601)}, ('artifact-1',))
    c.case('same-patch-number-and-hash-conflicting-approval', 'statement-identity', 'artifact_unapproved',
           stored=native_doc, incoming=wrong_approval)
    same_delivery = deepcopy(patch)
    same_delivery['delivery']['download_url'] += '&unsigned=1'
    c.case('mutated-signed-once-delivery', 'selection', 'trust_unverified', statement=native_doc, pin=pin,
           request='requests/approved-native-delivery.json', trust=current1_path, delegation=d1path, now=NOW,
           selection=c.file('certificates/unsigned-delivery-mutation.json', {**patch_env, 'payload': v.b64(C(same_delivery))}))
    bad_aad = deepcopy(refresh)
    bad_aad['delivery']['encryption']['aad'] = patch['delivery']['encryption']['aad']
    selected_bad('signed-delivery-aad-for-wrong-grant-context', 'artifact_unapproved', bad_aad)
    bad_size = deepcopy(patch)
    bad_size['delivery']['wire']['size'] = patch['delivery']['wire']['size'][:-1] + '0'
    if bad_size['delivery']['wire']['size'] == patch['delivery']['wire']['size']:
        bad_size['delivery']['wire']['size'] = str(int(patch['delivery']['wire']['size']) + 1)
    selected_bad('signed-delivery-for-wrong-wire-length', 'artifact_unapproved', bad_size)
    swapped_wire = deepcopy(ipatch)
    swapped_wire['delivery']['wire'] = interp_stmt['artifact']
    selected_bad('interpreter-wire-cannot-be-reconstructed-artifact', 'artifact_unapproved', swapped_wire, interp_doc,
                 signer='online-3', generation=3)
    too_long, _ = selection(a1, qn, native_stmt, end=str(int(CAP) + 1))
    selected_bad('grant-cannot-extend-publisher-cap', 'grant_expired', too_long)
    perpetual, _ = selection(a1, qn, native_stmt, end=None)
    selected_bad('perpetual-request-with-finite-content-ceiling', 'grant_expired', perpetual)
    selection_case('finite-grant-expires-at-equality', 'grant_expired', patch_doc, patch, native_doc,
                   now=int(CAP), online=False)
    selection_case('clock-rollback-keeps-observed-expiry', 'grant_expired', patch_doc, patch, native_doc,
                   now=NOW, floor=int(CAP), online=False)
    future, _ = selection(a1, qn, native_stmt, start=NOW + 10)
    selected_bad('future-grant-is-authenticated-but-not-ready', 'future', future)
    no_expiry_stmt = {**native_stmt, 'patch_number': '3', 'offline_expires_at': None}
    no_expiry_doc, _ = c.doc('perpetual-native-approval', 'patch-artifact', no_expiry_stmt, ('artifact-1',))
    perpetual, _ = selection(a1, qn, no_expiry_stmt, end=None)
    perpetual_doc = selected_bad('signed-perpetual-grant', 'patch', perpetual, no_expiry_doc)
    selection_case('perpetual-grant-survives-online-certificate-deadline', 'patch', perpetual_doc, perpetual,
                   no_expiry_doc, now=NOW + 99000, online=False)
    clock, _ = selection(a1, qn, native_stmt, issued=NOW + 301)
    selected_bad('signed-online-issuance-over-clock-skew', 'trust_expired', clock)
    expired_selected, _ = selection(expired_authority, q(n, prior(expired_authority)), native_stmt)
    selected_bad('online-role-window-exclusive-end', 'signer_outside_window', expired_selected, delegation=expired_doc)

    lower = {**native_stmt, 'patch_number': '1'}
    lower_doc, _ = c.doc('artifact-authorized-lower-number', 'patch-artifact', lower, ('artifact-1',))
    lower_selected, _ = selection(a1, qr, lower, epoch='2')
    selected_bad('greater-epoch-can-authorize-lower-content-number', 'patch', lower_selected, lower_doc)
    lower_conflict, _ = selection(a1, qr, lower)
    selected_bad('equal-epoch-cannot-change-stable-grant', 'selection_conflict', lower_conflict, lower_doc)
    high, _ = selection(a1, qn, native_stmt, epoch='9223372036854775807')
    selected_bad('int64-maximum-authenticated-compromised-epoch', 'patch', high)
    after_high, _ = selection(a3, q(n, prior(a1, high)), signer='online-3')
    selected_bad('higher-root-generation-recovers-from-maximum-epoch', 'base', after_high, None, signer='online-3',
                 generation=3)
    below, _ = selection(a1, q(n, prior(a1, high)), native_stmt, epoch='9223372036854775806')
    selected_bad('lower-epoch-in-same-generation-conflicts', 'selection_conflict', below)
    stale_q = q(n, prior(a3, base3))
    stale, _ = selection(a1, stale_q, native_stmt)
    selected_bad('stale-generation-after-restart', 'authority_rollback', stale)
    sibling_q = q(sibling, prior(a1), nonce='33333333-3333-4333-8333-333333333333')
    sbase, _ = selection(a1, sibling_q)
    selected_bad('sibling-target-has-independent-epoch-series', 'base', sbase, None)
    sibling_prior = prior(a1, sbase)
    # Independent context is supplied by the caller for these pure per-scope comparisons.
    q_other = q(n, prior(a1), client_id_hash=v.H(b'fixture installation C'))
    other, _ = selection(a1, q_other)
    other_doc = selected_bad('other-installation-signed-free-base', 'base', other, None)
    epochs = c.file('requests/epoch-floors.json', [
        {'target_id': signed_grant['grant']['target_id'], 'client_id_hash': signed_grant['request']['client_id_hash'],
         'prior': installed_floor}
        for signed_grant, installed_floor in [(patch, prior(a1, high)), (sbase, sibling_prior)]
    ])
    c.case('arch-and-installation-switches-retain-a-floor', 'counter-scope', 'selection_conflict',
           floor_fixture=epochs, selection=patch_doc)
    c.case('other-installation-starts-its-own-series', 'counter-scope', 'advance',
           floor_fixture=epochs, selection=other_doc)

    wire = c.file('content/native-delivery.bin', ciphertext)
    wire_refresh = c.file('content/native-delivery-refresh.bin', refreshed_ciphertext)
    c.case('native-exact-wire-hmac-aes-compressed-and-reconstructed-bytes', 'native-delivery', 'accept',
           selection=patch_doc, statement=native_doc, wire=wire, transport=native_transport,
           base=native_base, artifact=native_bytes)
    c.case('native-refreshed-wire-exact-bytes', 'native-delivery', 'accept',
           selection=refresh_doc, statement=native_doc, wire=wire_refresh, transport=native_transport,
           base=native_base, artifact=native_bytes)
    c.case('native-wire-cannot-be-downgraded-to-compressed-transport', 'native-delivery', 'artifact_unapproved',
           selection=patch_doc, statement=native_doc, wire=native_transport, transport=native_transport,
           base=native_base, artifact=native_bytes)
    c.case('native-reconstructed-image-substitution', 'native-delivery', 'artifact_unapproved',
           selection=patch_doc, statement=native_doc, wire=wire, transport=native_transport,
           base=c.file('content/native-base-mutated.bin', b'?' + NATIVE_BASE[1:]), artifact=native_bytes)
    c.case('interpreter-bipatch-literal-envelope-and-exact-expiry', 'interpreter-transport', 'accept',
           transport=interpreter_transport, artifact=interpreter_bytes, statement=interp_doc)

    raw = C(native_stmt)
    for label, data in {
        'payload-whitespace': raw.replace(b',', b', ', 1),
        'payload-trailing-newline': raw + b'\n',
        'payload-duplicate-nested-key': raw.replace(b'"size":', b'"size":"1","size":', 1),
        'payload-unknown-field': C({**native_stmt, 'unknown': 'x'}),
        'payload-missing-null-abi': C({k: val for k, val in native_stmt.items() if k != 'host_abi_hash'}),
        'payload-bad-utf8': raw.replace('汉'.encode(), b'\xff', 1),
        'payload-noncanonical-u2028-escape': raw.replace('\u2028'.encode(), b'\\u2028', 1),
        'payload-noncanonical-html-escape': raw.replace(b'<', b'\\u003c', 1),
        'payload-noncanonical-slash-escape': raw.replace(b'/', b'\\/', 1),
        'payload-invalid-control': raw.replace('汉'.encode(), b'\\u0000', 1),
        'payload-unpaired-surrogate': raw.replace('汉'.encode(), b'\\ud800', 1),
        'payload-no-unicode-normalization': raw.replace('e\u0301'.encode(), 'é'.encode(), 1),
        'payload-version-string': C({**native_stmt, 'version': '3'}),
        'payload-version-boolean': C({**native_stmt, 'version': True}),
        'payload-downgrade': C({**native_stmt, 'version': 2}),
        'payload-exponent': raw.replace(b'"version":3', b'"version":3e0'),
        'payload-float': raw.replace(b'"version":3', b'"version":3.0'),
        'payload-negative-zero': raw.replace(b'"version":3', b'"version":-0'),
        'payload-counter-number-type': C({**native_stmt, 'patch_number': 2}),
        'payload-counter-overflow': C({**native_stmt, 'patch_number': '2147483648'}),
        'payload-counter-leading-zero': C({**native_stmt, 'patch_number': '02'}),
        'payload-release-version-utf8-byte-overflow': C({**native_stmt, 'release': {
            **RELEASE, 'release_version': '汉' * 86,
        }}),
        'payload-time-overflow': C({**native_stmt, 'offline_expires_at': '253402300800'}),
        'payload-oversize': raw[:-1] + b',"oversize":"' + (b'a' * 8193) + b'"}',
        'payload-depth-overflow': b'[' * 17 + raw + b']' * 17,
        'payload-bom': b'\xef\xbb\xbf' + raw,
    }.items():
        doc, _ = c.doc(label, 'patch-artifact', data, ('artifact-1',))
        artifact_case(label, 'scope_mismatch' if label == 'payload-no-unicode-normalization' else 'malformed', doc)
    null_abi, _ = c.doc('payload-full-null-abi', 'patch-artifact', {**interp_stmt, 'host_abi_hash': None}, ('artifact-1',))
    artifact_case('payload-full-null-abi', 'scope_mismatch', null_abi, delegation=d3path, trust=current3_path)
    high_size, _ = c.doc('payload-blob-size-overflow', 'patch-artifact',
                         {**native_stmt, 'artifact': {**native_stmt['artifact'], 'size': '9223372036854775808'}},
                         ('artifact-1',))
    artifact_case('payload-blob-size-overflow', 'malformed', high_size)
    entry = native_env['signatures'][0]
    raw_sig = v.unb64(entry['signature'], 64, exact=64)
    noncanonical_scalar = int.from_bytes(raw_sig[32:], 'little') + ac._L
    for label, signature in (
        ('signature-noncanonical-scalar', raw_sig[:32] + noncanonical_scalar.to_bytes(32, 'little')),
        ('signature-weak-point', b'\x01' + bytes(31) + raw_sig[32:]),
        ('signature-noncanonical-point', ac._P.to_bytes(32, 'little') + raw_sig[32:]),
    ):
        artifact_case(label, 'artifact_unapproved', c.file(f'certificates/{label}.json', {
            **native_env, 'signatures': [{**entry, 'signature': v.b64(signature)}],
        }))
    artifact_case('signature-bad-base64-padding', 'malformed', c.file('certificates/signature-padding.json', {
        **native_env, 'signatures': [{**entry, 'signature': entry['signature'][:-1]}],
    }))
    for label, entries in (
        ('duplicate-threshold-signer', d3env['signatures'] + d3env['signatures'][:1]),
        ('unsorted-threshold-signers', list(reversed(d3env['signatures']))),
        ('excessive-threshold-signatures', d3env['signatures'] * 17),
    ):
        authority_case(label, 'malformed', c.file(f'certificates/{label}.json', {**d3env, 'signatures': entries}))
    alt_threshold, _ = c.doc('generation-3-alternate-threshold', 'update-delegation', d3, ('root-b', 'root-e'))
    authority_case('alternate-valid-threshold-preserves-delegation-digest', 'accept', alt_threshold,
                   previous={'delegation': d3path, 'trust': current3_path})

    for label, value in {
        'request-wrong-protocol': {'selection_protocol': 2, 'request': qn},
        'request-unknown-field': {'selection_protocol': 3, 'request': {**qn, 'other': 'x'}},
        'request-prior-zero-generation-with-hash': {'selection_protocol': 3, 'request': {**qn, 'prior': {
            **v.FRESH, 'delegation_sha256': 'f' * 64,
        }}},
        'request-prior-zero-epoch-with-hash': {'selection_protocol': 3, 'request': {**qn, 'prior': {
            **prior(a1), 'grant_sha256': 'f' * 64,
        }}},
    }.items():
        c.case(label, 'body', 'malformed', kind='check-request', body=c.file(f'requests/{label}.json', value))
    for label, data in {
        'request-device-oversize': (b' ' * 8193) + C({'selection_protocol': 3, 'request': qn}),
        'request-duplicate-key-different-escape': C({'selection_protocol': 3, 'request': qn}).replace(
            b'"channel":', b'"ch\\u0061nnel":"edge","channel":'),
        'request-extra-trailing-value': C({'selection_protocol': 3, 'request': qn}) + b'{}',
    }.items():
        c.case(label, 'body', 'malformed', kind='check-request', body=c.file(f'requests/{label}.json', data))
    c.case('wrapper-whitespace-and-member-order-allowed', 'body', 'accept', kind='check-request',
           body=c.file('requests/wrapper-noncanonical.json',
                       b'{ "selection_protocol": 3, "request": ' + C(qn) + b' }\n'))
    original = (directory / 'responses/native-patch.json').read_bytes()
    c.case('outer-control-response-physical-limit', 'body', 'malformed', kind='check-response',
           body=c.file('responses/beyond-control-limit.json',
                       b' ' * (v.CONTROL + 1 - len(original)) + original))
    c.case('outer-response-nested-envelope-duplicate', 'body', 'malformed', kind='check-response',
           body=c.file('responses/duplicate-envelope-member.json',
                       original.replace(b'"signatures":', b'"signatures":[],"signatures":', 1)))

    key_id = patch['grant']['installation_key_id']
    point = key_point()
    outside_point = key_point(PRIVATE_P256 + 1)
    ident = patch['delivery']['encryption']['key_id']
    ch_request = {'version': 3, 'action': 'native-key', **v._pick(RELEASE, v.RELEASE_SCOPE),
                  'target_id': patch['grant']['target_id'], 'client_id_hash': qn['client_id_hash'],
                  'installation_key_id': key_id, 'generation': '1', 'epoch': '1',
                  'grant_sha256': patch['grant_sha256'], 'requested_key_id': ident}
    challenge = {**{key: val for key, val in ch_request.items() if key != 'version'},
                 'audience': AUDIENCE, 'binding_revision': '7', 'nonce': v.b64(b'\x90' * 32),
                 'expires_at': str(NOW + 60)}
    enroll_request = {**ch_request, 'action': 'enroll', 'epoch': '0', 'grant_sha256': None, 'requested_key_id': key_id}
    enroll_challenge = {**challenge, **{key: val for key, val in enroll_request.items() if key != 'version'}}
    enroll_challenge['nonce'] = v.b64(b'\x82' * 32)
    challenge_path = c.file('keys/native-challenge.json', challenge)
    point_path = c.file('keys/installation-point.json', point)
    other_point_path = c.file('keys/substituted-point.json', outside_point)
    ch_request_path = c.file('keys/native-challenge-request.json', ch_request)
    ch_response_path = c.file('keys/native-challenge-response.json', {'version': 3, 'challenge': challenge})
    install = ec.derive_private_key(PRIVATE_P256, ec.SECP256R1())

    def redeem(fields):
        signature = install.sign(v.proof_message(fields), ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        return {'version': 3, 'challenge': fields, 'proof': v.b64(v.proof_from_der(signature))}

    native_redemption = redeem(challenge)
    proof_path = c.file('keys/native-redemption.json', native_redemption)
    enrollment_path = c.file('keys/enroll-challenge.json', enroll_challenge)
    native_proof = v.unb64(native_redemption['proof'], 64)
    s = int.from_bytes(native_proof[32:], 'big')
    high_s = {**native_redemption,
              'proof': v.b64(native_proof[:32] + (v.P256_ORDER - s).to_bytes(32, 'big'))}
    c.case('native-challenge-matches-pending-operation', 'challenge-context', 'accept', request=ch_request_path,
           response=ch_response_path, audience=AUDIENCE, binding_revision='7', now=NOW)
    c.case('first-party-audience-substitution', 'challenge-context', 'challenge_invalid', request=ch_request_path,
           response=ch_response_path, audience='https://other.example.test', binding_revision='7', now=NOW)
    c.case('binding-revision-substitution', 'challenge-context', 'challenge_invalid', request=ch_request_path,
           response=ch_response_path, audience=AUDIENCE, binding_revision='8', now=NOW)
    c.case('enrollment-zero-epoch-sentinel', 'proof', 'accept', challenge=enrollment_path,
           redemption=c.file('keys/enroll-redemption.json', redeem(enroll_challenge)), public=point_path, now=NOW)
    c.case('enrollment-zero-epoch-cannot-name-grant', 'body', 'malformed', kind='challenge-request',
           body=c.file('keys/enroll-invalid-zero-sentinel.json', {**enroll_request, 'grant_sha256': patch['grant_sha256']}))
    c.case('native-proof-low-s', 'proof', 'accept', challenge=challenge_path, redemption=proof_path,
           public=point_path, now=NOW)
    c.case('native-proof-high-s', 'proof', 'challenge_invalid', challenge=challenge_path,
           redemption=c.file('keys/high-s-redemption.json', high_s), public=point_path, now=NOW)
    c.case('native-proof-expired-equality', 'proof', 'challenge_invalid', challenge=challenge_path,
           redemption=proof_path, public=point_path, now=NOW + 60)
    c.case('native-proof-already-consumed', 'proof', 'challenge_invalid', challenge=challenge_path,
           redemption=proof_path, public=point_path, now=NOW, consumed=True)
    approved = {'principal_ref': 'fixture-editor', 'subject_ref': 'fixture-subject', 'entitlement_revision': '7',
                'binding_revision': '7', 'installation_key_id': key_id, 'generation': '1',
                'grant_sha256': patch['grant_sha256'], 'allowed': True}
    c.case('model-valid-native-proof-and-still-authorized-entitlement', 'redemption-model', 'accept',
           challenge=challenge_path, redemption=proof_path, public=point_path, now=NOW,
           issued_entitlement=approved, current_entitlement=approved)
    c.case('model-valid-native-proof-after-entitlement-change', 'redemption-model', 'entitlement_denied',
           challenge=challenge_path, redemption=proof_path, public=point_path, now=NOW,
           issued_entitlement=approved, current_entitlement={**approved, 'entitlement_revision': '8', 'allowed': False})
    c.case('model-valid-native-proof-under-wrong-principal', 'redemption-model', 'entitlement_denied',
           challenge=challenge_path, redemption=proof_path, public=point_path, now=NOW,
           issued_entitlement=approved, current_entitlement={**approved, 'principal_ref': 'wrong-fixture-editor'})
    c.case('substituted-p256-point', 'proof', 'challenge_invalid', challenge=challenge_path,
           redemption=proof_path, public=other_point_path, now=NOW)
    c.case('malformed-p256-point', 'proof', 'challenge_invalid', challenge=challenge_path, redemption=proof_path,
           public=c.file('keys/off-curve-point.json', v.b64(b'\x04' + bytes(64))), now=NOW)
    for label, changes in {
        'action': {'action': 'interpreter-key'}, 'app': {'app_id': UUID}, 'target': {'target_id': 'f' * 64},
        'requested-key': {'requested_key_id': 'AAAAAAAAAAAAAAAA'}, 'grant': {'grant_sha256': 'f' * 64},
        'nonce': {'nonce': v.b64(b'\x8f' * 32)},
    }.items():
        c.case(f'valid-proof-for-wrong-{label}', 'proof', 'challenge_invalid', challenge=challenge_path,
               redemption=c.file(f'keys/proof-wrong-{label}.json', redeem({**challenge, **changes})),
               public=point_path, now=NOW)
    invalid_sig = bytes([native_proof[0] ^ 1]) + native_proof[1:]
    c.case('invalid-proof-cannot-consume-issued-challenge', 'proof', 'challenge_invalid', challenge=challenge_path,
           redemption=c.file('keys/invalid-redemption.json', {**native_redemption, 'proof': v.b64(invalid_sig)}),
           public=point_path, now=NOW)
    c.file('keys/enroll-challenge-request.json', enroll_request)

    cas = {'expected_generation': '1', 'expected_delegation_sha256': a1.signed.digest, 'request_id': UUID}
    receipt = {'version': 3, 'generation': '1', 'delegation_sha256': a1.signed.digest, 'request_id': UUID}
    grant_desc = patch['grant']['descriptor']
    request_assign = {**cas, 'version': 3, 'target_id': patch['grant']['target_id'], 'client_id_hash': qn['client_id_hash'],
                      **v._pick(grant_desc, ('channel', 'variant_id', 'entitlement_revision', 'not_before', 'offline_valid_until')),
                      'expected_epoch': '0', 'expected_grant_sha256': None}
    mapping = {**cas, 'version': 3, 'platform': 'linux', 'arch': 'x86_64', 'channel': 'stable',
               'license_type': 'pro', 'target': grant_desc['target'], 'expected_mapping_revision': '0'}
    binding = {**cas, 'target_id': patch['grant']['target_id'], 'entitlement_revision': grant_desc['entitlement_revision'],
               'subject_ref': 'test-subject', 'public_key': point, 'expected_binding_revision': '0'}
    admin = {
        'authority-request': {'version': 3, **v._pick(RELEASE, v.RELEASE_SCOPE)},
        'authority-response': {'trust': current1, 'delegation': d1env},
        'authority-editor-response': {'trust': current1, 'delegation': d1env, 'targets': [
            {'target_id': tid, 'release_artifact_id': str(index), 'supplement_artifact_id': None}
            for index, tid in enumerate(a1.targets, 1)
        ]},
        'reserve-request': {'version': 3, **cas},
        'reserve-response': {**receipt, 'patch_id': '19', 'patch_number': native_stmt['patch_number']},
        'artifact-create-request': {'version': 3, 'statement': native_env, **cas},
        'artifact-create-response': {**receipt, 'artifact_id': '17', 'statement_sha256': patch['grant']['statement_sha256'],
                                     'upload_url': URL},
        'artifact-finalize-request': {'version': 3, **cas},
        'artifact-finalize-response': {**receipt, 'artifact_id': '17', 'statement_sha256': patch['grant']['statement_sha256']},
        'activation-request': {'version': 3, **cas, 'platform': 'linux', 'status': 'active',
                               'arches': ['aarch64', 'x86_64']},
        'activation-response': {**receipt, 'platform': 'linux', 'status': 'active', 'arches': ['aarch64', 'x86_64']},
        'patch-eligibility-request': {'version': 3, **cas, 'action': 'rollback'},
        'patch-eligibility-response': {**receipt, 'patch_id': '19', 'action': 'rollback'},
        'mapping-request': mapping,
        'mapping-response': {**receipt, 'mapping_revision': '1'},
        'assignment-request': request_assign,
        'assignment-response': {**receipt, **v._pick(patch, ('grant', 'grant_sha256'))},
        'binding-request': binding,
        'binding-response': {**receipt, 'installation_key_id': key_id, 'binding_revision': '7'},
        'enrollment-response': {'version': 3, 'installation_key_id': key_id, 'binding_revision': '7'},
        'key-response': {'version': 3, 'installation_key_id': key_id, 'epoch': '1', 'generation': '1',
                         'grant_sha256': patch['grant_sha256'], 'statement_sha256': patch['grant']['statement_sha256'],
                         'requested_key_id': ident, 'key': v.b64(v.derive_native(
                             FIXTURE_MASTER, v.unb64(patch['delivery']['encryption']['aad'], 1536, url=True))[0])},
    }
    for label, value in admin.items():
        c.case(f'body-{label}', 'body', 'accept', kind=label, body=c.file(f'admin/{label}.json', value))
    c.case('bound-editor-get-orders-target-associations', 'editor-authority', 'accept',
           response='admin/authority-editor-response.json', pin=pin, now=NOW)
    bad_editor = {**admin['authority-editor-response'],
                  'targets': list(reversed(admin['authority-editor-response']['targets']))}
    c.case('bound-editor-get-rejects-reordered-associations', 'editor-authority', 'scope_mismatch',
           response=c.file('admin/authority-editor-reordered.json', bad_editor), pin=pin, now=NOW)
    c.case('enrollment-receipt-matches-pending-binding', 'redemption-response', 'accept',
           response='admin/enrollment-response.json', challenge=enrollment_path)
    c.case('key-response-matches-proven-grant-and-statement', 'redemption-response', 'accept',
           response='admin/key-response.json', challenge=challenge_path,
           statement_sha256=patch['grant']['statement_sha256'])
    c.case('key-response-substituted-requested-key', 'redemption-response', 'challenge_invalid',
           response=c.file('keys/key-response-wrong-id.json', {**admin['key-response'],
                                                               'requested_key_id': 'A' * 16}),
           challenge=challenge_path, statement_sha256=patch['grant']['statement_sha256'])
    for field, value in (('expected_generation', '0'), ('expected_epoch', '00'), ('expected_grant_sha256', 'f' * 64)):
        label = f'assignment-invalid-{field}'
        c.case(label, 'body', 'malformed', kind='assignment-request',
               body=c.file(f'admin/{label}.json', {**request_assign, field: value}))
    new_cas = {'generation': '3', 'delegation_sha256': a3.signed.digest, 'epoch': '0', 'grant_sha256': None,
               'binding_revision': '0', 'mapping_revision': '0'}
    for label, rev in (('assignment', None), ('mapping', 'mapping_revision'), ('binding', 'binding_revision')):
        c.case(f'cas-{label}-old-generation-at-equal-zero-counter', 'cas', 'authority_conflict',
               request=f'admin/{label}-request.json', current=new_cas, revision=rev)
    c.case('cas-assignment-current-generation-and-zero-epoch', 'cas', 'accept',
           request='admin/assignment-request.json', current=prior(a1), revision=None)
    changed_assign_path = c.file('admin/assignment-conflicting-uuid.json', {**request_assign, 'variant_id': 'free'})
    c.case('cas-uuid-retry-exact-historical-body', 'idempotency', 'historical-receipt',
           stored='admin/assignment-request.json', inbound='admin/assignment-request.json',
           receipt='admin/assignment-response.json')
    c.case('cas-uuid-retry-changed-request-conflicts', 'idempotency', 'selection_conflict',
           stored='admin/assignment-request.json', inbound=changed_assign_path, receipt='admin/assignment-response.json')

    aad = v.unb64(patch['delivery']['encryption']['aad'], 1536, url=True)
    known = {
        'now': str(NOW), 'target_ids': {name: v.target_id(RELEASE, target_data) for name, target_data in
                                       [('native', n), ('sibling', sibling), ('interpreter', interpreter)]},
        'native_grant_sha256': patch['grant_sha256'], 'native_refreshed_grant_sha256': refresh['grant_sha256'],
        'native_grant_canonical_base64': v.b64(C(patch['grant'])),
        'native_delivery_aad_base64': v.b64(aad), 'native_delivery_aad_sha256': v.H(aad),
        'native_delivery_cache_handle': v.cache_handle(patch['grant'], 'native-key', ident),
        'p256_public_point_base64': point, 'native_p256_message_base64': v.b64(v.proof_message(challenge)),
        'native_p256_message_sha256': v.H(v.proof_message(challenge)),
        'native_p256_proof_base64': native_redemption['proof'],
        'native_installation_key_id': key_id, 'native_test_delivery_master_base64': v.b64(FIXTURE_MASTER),
        'interpreter_test_content_key_base64': v.b64(FIXTURE_CONTENT_KEY),
        'interpreter_original_offline_expires_at': expiry, 'interpreter_floored_offline_expires_at': CAP,
        'generation_1_delegation_sha256': a1.signed.digest, 'generation_3_delegation_sha256': a3.signed.digest,
    }
    linked, handle = linked_aot_cases(c, packaged, current1, d1, offline_pin, pin, packaged_path,
                                      current1_path, release_path)
    known['target_ids'][v.IOS_AOT_LINK] = v.target_id(RELEASE, linked)
    known['ios_aot_link_delivery_cache_handle'] = handle
    return c.finish(known)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=CORPUS)
    args = parser.parse_args()
    generate(args.output_dir)
