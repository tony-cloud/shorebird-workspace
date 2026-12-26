#!/usr/bin/env python3
"""Selection-v3 reference wire gate and deterministic cross-language vectors."""

from __future__ import annotations

from copy import deepcopy
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import artifact_catalog as ac
import provision_release_keys as provision
import release_trust as rt
import selection_v3 as v
import selection_v3_fixtures as fixture
import selection_v3_issue as issuer
import selection_v3_schema as schema
from validate_hardening_contracts import canonical_json as C

CORPUS = fixture.CORPUS
NOW = fixture.NOW


def restore_delta(blob, base):
    """Independent oracle for the fixture's one raw zstd block and bipatch control."""
    source = io.BytesIO(blob)
    assert source.read(4) == b'\x28\xb5\x2f\xfd'
    descriptor = source.read(1)
    assert descriptor in (b'\x20', b'\x60')
    width = 1 if descriptor == b'\x20' else 2
    size = int.from_bytes(source.read(width), 'little') + (256 if width == 2 else 0)
    assert int.from_bytes(source.read(3), 'little') == (size << 3 | 1)
    raw = io.BytesIO(source.read(size))
    assert not source.read()
    assert raw.read(8) == b'\xdf\xb1\x00\x00\x00\x10\x00\x00'

    def uvarint():
        n = 0
        for shift in range(0, 35, 7):
            byte = raw.read(1)[0]
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise AssertionError('invalid varint')

    shared = uvarint()
    assert shared <= len(base)
    difference = raw.read(shared)
    tail_size = uvarint()
    tail = raw.read(tail_size)
    assert len(tail) == tail_size
    assert uvarint() == 0 and not raw.read()
    return bytes((a + b) % 256 for a, b in zip(base, difference)) + tail


class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((CORPUS / 'manifest.json').read_bytes())

    @staticmethod
    def bytes(name):
        return (CORPUS / name).read_bytes()

    @staticmethod
    def doc(name):
        return None if name is None else json.loads((CORPUS / name).read_bytes())

    def authority(self, inputs, **options):
        return v.verify_authority(self.doc(inputs['delegation']), self.doc(inputs['trust']),
                                  self.bytes(inputs['pin']), inputs['now'],
                                  production=inputs.get('production', False), **options)

    def previous(self, inputs):
        if 'previous' not in inputs:
            return None
        return self.authority(inputs | inputs['previous'] | {'production': False})

    def run_case(self, case):
        args = case['inputs']
        data = self.bytes
        doc = self.doc
        match case['operation']:
            case 'authority':
                observed = [v._trust(doc(path), data(args['pin']), production=False) for path in args['observed']]
                self.authority(args, observed=observed, previous=self.previous(args), live=args.get('live', False),
                               expected_release=doc(args.get('expected_release')))
            case 'package' | 'build-eligibility':
                pkg = v.verify_package_yaml(data(args['yaml']), data(args['pin']), doc(args['release']), doc(args['target']),
                                           args['now'], production=args.get('production', False))
                if case['operation'] == 'build-eligibility':
                    v.build_signer_eligible(pkg, self.authority(args, observed=(pkg.trust,)))
            case 'registration':
                request = v.body('authority-put', data(args['request']))
                previous = self.previous(args)
                observed = []
                for packaged in request['packages']:
                    target = next(t for name in ('native', 'sibling', 'interpreter')
                                  if v.target_id(fixture.RELEASE, (t := doc(f'package/target-{name}.json')))
                                  == packaged['target_id'])
                    pkg = v.verify_package_yaml(v.unb64(packaged['compiled_yaml'], v.YAML), data(args['pin']),
                                               fixture.RELEASE, target, args['now'], production=False)
                    observed.append(pkg.trust)
                authority = v.verify_authority(request['delegation'], request['trust'], data(args['pin']),
                                               args['now'], previous=previous, observed=observed, production=False)
                return v.registration(authority, request, previous, args['package_ids'], args['draft'],
                                      known_associations=args.get('associations'))
            case 'editor-authority':
                v.verify_editor_authority(data(args['response']), data(args['pin']), args['now'], production=False)
            case 'statement':
                v.verify_statement(doc(args['statement']), self.authority(args), args['now'],
                                   native_limit=args.get('native_limit', v.NATIVE_DEFAULT))
            case 'interpreter-envelope':
                signed = v.open_signed('patch-artifact', doc(args['statement']))
                v.check_interpreter_metadata(data(args['artifact']), signed.payload)
            case 'selection':
                request = v.body('check-request', data(args['request']))['request']
                _, _, status = v.verify_selection(doc(args['selection']), doc(args['statement']), self.authority(args),
                                                   request, args['now'], online=args.get('online', True),
                                                   floor=args.get('floor', 0))
                return status
            case 'body':
                v.body(args['kind'], data(args['body']))
            case 'statement-identity':
                old, new = [v.open_signed('patch-artifact', doc(args[name])) for name in ('stored', 'incoming')]
                v.require(old.raw == new.raw, 'artifact_unapproved', 'existing statement payload differs')
            case 'counter-scope':
                grant = v.open_signed('online-selection', doc(args['selection'])).payload['grant']
                floors = {(entry['target_id'], entry['client_id_hash']): entry['prior']
                          for entry in doc(args['floor_fixture'])}
                return v.accept_scoped_epoch(grant, floors)
            case 'native-delivery':
                payload = v.open_signed('online-selection', doc(args['selection'])).payload
                statement = v.open_signed('patch-artifact', doc(args['statement'])).payload
                delivery = payload['delivery']
                encryption = delivery['encryption']
                wire = data(args['wire'])
                v.check_blob(wire, delivery['wire'])
                aad = v.delivery_aad(payload['grant'], statement, encryption['delivery_nonce'])
                self.assertEqual(aad, v.unb64(encryption['aad'], 1536, url=True))
                key, nonce, kid = v.derive_native(fixture.FIXTURE_MASTER, aad)
                self.assertEqual(v.b64url(nonce), encryption['nonce'])
                self.assertEqual(v.b64url(kid), encryption['key_id'])
                try:
                    decoded = AESGCM(key).decrypt(nonce, wire, aad)
                except InvalidTag as error:
                    raise v.WireError('artifact_unapproved', 'fixture native decryption') from error
                v.check_blob(decoded, statement['transport'])
                self.assertEqual(decoded, data(args['transport']))
                reconstructed = restore_delta(decoded, data(args['base']))
                v.check_blob(reconstructed, statement['artifact'])
                self.assertEqual(reconstructed, data(args['artifact']))
            case 'interpreter-transport':
                signed = v.open_signed('patch-artifact', doc(args['statement']))
                transport, artifact = data(args['transport']), data(args['artifact'])
                v.check_blob(transport, signed.payload['transport'])
                self.assertEqual(restore_delta(transport, b''), artifact)
                v.check_interpreter_metadata(artifact, signed.payload)
                envelope = doc(args['artifact'])
                encryption = envelope['encryption']
                aad = C(envelope['metadata'])
                self.assertEqual(v.H(aad), encryption['aad_sha256'])
                payload = AESGCM(fixture.FIXTURE_CONTENT_KEY).decrypt(
                    v.unb64(encryption['nonce_base64'], 12),
                    v.unb64(envelope['encrypted_payload_base64'], 4096) + v.unb64(encryption['tag_base64'], 16), aad,
                )
                self.assertEqual(v.H(payload), envelope['payload_sha256'])
            case 'challenge-context':
                v.challenge_matches(doc(args['response']), doc(args['request']), args['audience'],
                                    args['binding_revision'], args['now'])
            case 'redemption-response':
                v.verify_redemption_response(data(args['response']), doc(args['challenge']),
                                             args.get('statement_sha256'))
            case 'proof' | 'redemption-model':
                v.verify_proof(doc(args['redemption']), doc(args['challenge']), doc(args['public']), args['now'],
                               consumed=args.get('consumed', False))
                if case['operation'] == 'redemption-model':
                    v.compare_redemption_entitlement(args['issued_entitlement'], args['current_entitlement'])
            case 'cas':
                v.compare_cas(doc(args['request']), args['current'], revision_name=args['revision'])
            case 'idempotency':
                old, new = map(doc, (args['stored'], args['inbound']))
                self.assertEqual(old['request_id'], new['request_id'])
                v.require(v.H(C(old)) == v.H(C(new)), 'selection_conflict', 'same request ID with changed body')
                self.assertEqual(doc(args['receipt'])['generation'], old['expected_generation'])
                return 'historical-receipt'
            case _:
                self.fail(f'unknown corpus operation {case["operation"]}')
        return 'accept'

    def test_every_vector_matches(self):
        for case in self.manifest['cases']:
            with self.subTest(case=case['id']):
                try:
                    actual = self.run_case(case)
                except v.WireError as error:
                    actual = error.code
                    self.assertEqual(actual, case['expected'], str(error))
                else:
                    self.assertEqual(actual, case['expected'])

    def test_file_digests_and_authentic_negative_signatures(self):
        self.assertEqual({str(path.relative_to(CORPUS)) for path in CORPUS.rglob('*') if path.is_file()},
                         {*self.manifest['files'], 'manifest.json'})
        for path, digest in self.manifest['files'].items():
            self.assertEqual(fixture.blob(self.bytes(path)), digest, path)
        for path, description in self.manifest['documents'].items():
            with self.subTest(document=path):
                envelope = self.doc(path)
                payload = v.unb64(envelope['payload'], v.CONTROL)
                message = v.unb64(description['signing_message'], 256)
                self.assertEqual(v.H(payload), description['payload_sha256'])
                self.assertTrue(message.endswith(v.H(payload).encode()))
                for signature in envelope['signatures']:
                    pub = description['signing_public_keys'][signature['key_id']]
                    self.assertTrue(rt.strict_ed25519_verify(v.unb64(pub, 32), message,
                                                           v.unb64(signature['signature'], 64)), path)
        for case in self.manifest['cases']:
            if case['id'].startswith('valid-proof-for-wrong-'):
                args = case['inputs']
                redemption = self.doc(args['redemption'])
                v.verify_proof(redemption, redemption['challenge'], self.doc(args['public']), args['now'])
        self.assertEqual(set(self.manifest['development_root_key_ids']), rt.development_root_key_ids())

    def test_package_requires_canonical_signed_manifest_key_order(self):
        yaml = self.bytes('package/linux/shorebird.yaml')
        pin = self.bytes('trust/pin.json')
        release = self.doc('package/release.json')
        target = self.doc('package/target-native.json')
        proof = v.verify_package_yaml(yaml, pin, release, target, NOW, production=False)
        self.assertEqual(proof.manifest_bytes, C(proof.manifest))
        key = proof.trust.role_key('build-manifest', proof.manifest['signer_key_id'], at=v.time_text(NOW))
        prefix, _, _, trust = yaml.rsplit(b'.', 3)

        for scope in ('manifest', 'module'):
            with self.subTest(scope=scope):
                manifest = json.loads(proof.manifest_bytes)
                obj = manifest if scope == 'manifest' else manifest['modules'][0]
                first = next(iter(obj))
                obj[first] = obj.pop(first)
                raw = json.dumps(manifest, separators=(',', ':'), ensure_ascii=False).encode()
                self.assertNotEqual(raw, proof.manifest_bytes)
                self.assertEqual(C(json.loads(raw)), proof.manifest_bytes)

                message = rt.signed_message(rt.MANIFEST_DOMAIN, raw)
                signature = ac.ed25519_sign(fixture.seed('build-1'), message)
                self.assertTrue(rt.strict_ed25519_verify(key, message, signature))
                signed_yaml = b'.'.join((prefix, v.b64url(raw).encode(), v.b64url(signature).encode(), trust))
                bound_target = {**target, 'manifest_sha256': v.H(raw)}
                with self.assertRaisesRegex(v.WireError, 'malformed: noncanonical payload bytes'):
                    v.verify_package_yaml(signed_yaml, pin, release, bound_target, NOW, production=False)

    def test_known_digests_and_exact_messages(self):
        known = self.manifest['known_values']
        for label, expected in known['target_ids'].items():
            self.assertEqual(v.target_id(self.doc('package/release.json'), self.doc(f'package/target-{label}.json')), expected)
        payload = v.open_signed('online-selection', self.doc('certificates/selection-native.json')).payload
        self.assertEqual(known['native_grant_sha256'], v.grant_digest(payload['grant']))
        self.assertEqual(known['native_refreshed_grant_sha256'], v.grant_digest(payload['grant']))
        self.assertEqual(known['native_grant_canonical_base64'], v.b64(C(payload['grant'])))
        native = v.open_signed('patch-artifact', self.doc('certificates/artifact-native.json')).payload
        encryption = payload['delivery']['encryption']
        aad = v.delivery_aad(payload['grant'], native, encryption['delivery_nonce'])
        self.assertEqual(v.b64(aad), known['native_delivery_aad_base64'])
        self.assertEqual(v.H(aad), known['native_delivery_aad_sha256'])
        self.assertEqual(v.cache_handle(payload['grant'], 'native-key', encryption['key_id']),
                         known['native_delivery_cache_handle'])
        challenge = self.doc('keys/native-challenge.json')
        self.assertEqual(v.b64(v.proof_message(challenge)), known['native_p256_message_base64'])
        self.assertEqual(v.H(v.proof_message(challenge)), known['native_p256_message_sha256'])

    def test_reproduce_exact_bytes(self):
        with tempfile.TemporaryDirectory(prefix='selection-v3-reproduction-') as tmp:
            directory = Path(tmp)
            fixture.generate(directory)
            for path in (*self.manifest['files'], 'manifest.json'):
                self.assertEqual((directory / path).read_bytes(), self.bytes(path), path)

    def test_optional_activation_patch_groups(self):
        for kind in ('activation-request', 'activation-response'):
            validator = Draft202012Validator(schema.DEFS[kind])
            original = self.doc(f'admin/{kind}.json')
            for extra in ({}, {'patch_groups': ['one']}, {'patch_groups': ['z', 'a'] * 5}):
                body = original | extra
                validator.validate(body)
                self.assertEqual(v.body(kind, C(body)), body)
            missing = original | {'patch_groups': ['one']}
            del missing['request_id']
            invalid = [missing, original | {'unknown': ['one']}]
            invalid.extend(original | {'patch_groups': groups}
                           for groups in ([], ['one'] * 11, None, 'one', [None], [''], ['a\tb']))
            for body in invalid:
                with self.subTest(kind=kind, body=body):
                    self.assertFalse(validator.is_valid(body))
                    with self.assertRaises(v.WireError):
                        v.body(kind, C(body))
        for kind in ('patch-eligibility-request', 'patch-eligibility-response'):
            body = self.doc(f'admin/{kind}.json') | {'patch_groups': ['one']}
            with self.assertRaises(v.WireError):
                v.body(kind, C(body))

    def test_generated_schemas_are_current(self):
        documents = list(schema.schemas())
        registry = Registry().with_resources((document['$id'], Resource.from_contents(document))
                                             for _, document in documents)
        for filename, document in schema.schemas():
            self.assertEqual((schema.SCHEMA_DIR / filename).read_text(encoding='utf-8'),
                             json.dumps(document, indent=2, ensure_ascii=False) + '\n')
            Draft202012Validator.check_schema(document)
        sample = dict(zip(schema.DOCUMENTS, (
            'certificates/generation-3.json', 'certificates/artifact-native.json', 'certificates/selection-base.json',
        )))
        linked = dict(zip(schema.DOCUMENTS, (
            'certificates/generation-ios-aot-link.json', 'certificates/artifact-ios-aot-link.json',
            'certificates/selection-ios-aot-link.json',
        )))
        for _, document in documents[1:]:
            kind = document['$ref'].split('/')[-1]
            for path in (sample[kind], linked[kind]):
                signed = v.open_signed(kind, self.doc(path))
                Draft202012Validator(document, registry=registry).validate(signed.payload)
        for case in self.manifest['cases']:
            if case['operation'] == 'body' and case['expected'] == 'accept':
                inputs = case['inputs']
                body_schema = {'$schema': documents[0][1]['$schema'], '$defs': schema.DEFS,
                               '$ref': f'#/$defs/{inputs["kind"]}'}
                Draft202012Validator(body_schema).validate(self.doc(inputs['body']))


class Tooling(unittest.TestCase):
    def assertCode(self, code, fn, *args, **kwargs):
        with self.assertRaises((rt.TrustError, v.WireError)) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, str(caught.exception))

    def test_reject_intermediate_dev_root_with_ephemeral_production_shaped_pin(self):
        first, final, build = [os.urandom(32) for _ in range(3)]
        development = rt.DEVELOPMENT_ROOT_KEYS[0]
        dev = ac.load_private_seed(development)
        keys = [rt.root_payload([ac.ed25519_public_key(seed)], version=version, threshold=1,
                                expires_at='2036-01-01T00:00:00Z')
                for version, seed in enumerate((first, dev, final), 1)]
        chain = [rt.envelope(keys[1], rt.ROOT_DOMAIN, [first, dev]),
                 rt.envelope(keys[2], rt.ROOT_DOMAIN, [dev, final])]
        delegations = rt.delegations_payload(version=1, root_version=3, issued_at=fixture.WINDOW[0],
                                             expires_at=fixture.WINDOW[1],
                                             roles={'build-manifest': [rt.delegated_key(
                                                 ac.ed25519_public_key(build), *fixture.WINDOW)]},
                                             revoked=[])
        bundle = rt.bundle(chain, rt.envelope(delegations, rt.DELEGATIONS_DOMAIN, [final]))
        pin = C(keys[0])
        self.assertEqual(rt.verify_bundle(bundle, pin).root['version'], 3)
        for strict_history in (False, True):
            self.assertCode('trust_development', rt.verify_bundle, bundle, pin,
                            production=True, strict_history=strict_history)

    def test_external_threshold_signer_and_signer_domain_policy(self):
        env = Vectors.doc('certificates/generation-3.json')
        signed = v.open_signed('update-delegation', env)
        labels = ('root-d', 'root-e')
        keys = {fixture.kid(label): fixture.public(label) for label in labels}
        script = str(Path(rt.__file__).resolve())
        with tempfile.TemporaryDirectory(prefix='selection-v3-signers-') as tmp:
            paths = {label: Path(tmp) / f'{label}.pem' for label in (*labels, 'online-1', 'artifact-1')}
            for label, path in paths.items():
                provision.write_exclusive(path, provision.private_pem(fixture.seed(label)).encode())
            external = {fixture.kid(label): [sys.executable, script, 'sign', '--key', str(paths[label]),
                                             '--signer-role', 'root']
                        for label in labels}
            self.assertEqual(issuer.sign_envelope('update-delegation', signed.payload, keys, external, 2), env)
            role_cases = [('patch-artifact', 'artifact-native', 'artifact-1'),
                          ('online-selection', 'selection-native', 'online-1')]
            for role, filename, label in role_cases:
                doc = Vectors.doc(f'certificates/{filename}.json')
                data = v.open_signed(role, doc)
                command = [sys.executable, script, 'sign', '--key', str(paths[label]), '--signer-role', role]
                kid = fixture.kid(label)
                self.assertEqual(issuer.sign_envelope(role, data.payload, {kid: fixture.public(label)},
                                                     {kid: command}), doc)
                self.assertCode('key_unavailable', issuer.invoke, command,
                                ['--role', role, '--key-id', kid, '--message', signed.message.decode()],
                                89, purpose='signer')
                wrong_role = 'patch-artifact' if role == 'online-selection' else 'online-selection'
                other_domain = rt.SIGNER_DOMAINS[wrong_role][0]
                self.assertCode('key_unavailable', issuer.invoke, command,
                                ['--role', wrong_role, '--key-id', kid,
                                 '--message', rt.signed_message(other_domain, data.raw).decode()],
                                89, purpose='signer')
            incorrect = dict(external)
            # Use the other trust member's well-encoded signature for this member.
            other = next(entry for entry in env['signatures'] if entry['key_id'] == fixture.kid('root-d'))
            incorrect[fixture.kid('root-e')] = [sys.executable, '-c', f'print({other["signature"]!r})']
            self.assertCode('trust_unverified', issuer.sign_envelope, 'update-delegation',
                            signed.payload, keys, incorrect, 2)

    def test_root_transition_authoring_checks_both_expiries(self):
        old = fixture.root(1, ('root-a',), expiry='2030-01-01T00:00:00Z')
        live = fixture.root(2, ('root-c',))
        self.assertCode('trust_expired', rt.sign_root, live, [fixture.seed('root-c')],
                        old, [fixture.seed('root-a')], at=v.time_text(NOW))
        first_live = fixture.root(1, ('root-a',))
        expired = {**live, 'expires_at': old['expires_at']}
        self.assertCode('trust_expired', rt.sign_root, expired, [fixture.seed('root-c')],
                        first_live, [fixture.seed('root-a')], at=v.time_text(NOW))

    def test_private_issuer_verifies_exact_new_packages_and_reserves_update_keys(self):
        pin = Vectors.bytes('trust/pin.json')
        bundle = Vectors.doc('trust/current-generation-1.json')
        d1 = v.open_signed('update-delegation', Vectors.doc('certificates/generation-1.json')).payload
        request = v._pick(d1, ('release', 'issued_at', 'expires_at', 'targets', 'roles', 'revoked_key_ids'))
        paths = {v.target_id(request['release'], target): {
            'primary': str(CORPUS / 'package' / 'linux' / f'primary-{target["arch"]}.bin'),
            'supplement': None,
        } for target in request['targets']}
        argv = [sys.executable, '-c', 'import pathlib,sys;sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())',
                str(CORPUS / 'package/linux/shorebird.yaml')]
        signers = {fixture.kid('root-c'): fixture.seed('root-c')}
        with tempfile.TemporaryDirectory(prefix='selection-v3-registry-') as tmp:
            directory = Path(tmp)
            call = (bundle, pin, NOW, directory, signers)
            first = issuer.issue(request, *call, paths, argv, '0', None, ['linux'], production=False)
            retry = issuer.issue(request, *call, {}, argv, '0', None, [], production=False)
            self.assertEqual(first, retry)
            verified = v.verify_authority(first, bundle, pin, NOW, production=False)
            self.assertEqual(verified.generation, '1')
            altered_paths = deepcopy(paths)
            altered_paths[next(iter(paths))]['primary'] = str(CORPUS / 'package/linux/shorebird.yaml')
            new_root = directory / 'other'
            self.assertCode('artifact_unapproved', issuer.issue, request, bundle, pin, NOW, new_root,
                            signers, altered_paths, argv, '0', None, ['linux'], production=False)
            # An independently verified other release cannot reuse any update key.
            different = deepcopy(request)
            different['release']['release_version'] = '2.0'
            new_yaml, new_manifest = fixture.yaml_and_manifest(
                different['release'], request['targets'][0], Vectors.doc('trust/package-v1.json'),
                arch_list=[target['arch'] for target in request['targets']])
            different_paths = {}
            for old, new in zip(request['targets'], different['targets']):
                new['manifest_sha256'] = v.H(new_manifest)
                different_paths[v.target_id(different['release'], new)] = paths[v.target_id(request['release'], old)]
            alternate_yaml = directory / 'alternate.yaml'
            alternate_yaml.write_bytes(new_yaml)
            self.assertCode('signer_role', issuer.issue, different, *call, different_paths,
                            [*argv[:-1], str(alternate_yaml)], '0', None, ['linux'], production=False)
            self.assertEqual(len(json.loads((directory / issuer.REGISTRY).read_bytes())['releases']), 1)

    def test_provision_exports_a_chain_from_the_pinned_version(self):
        with tempfile.TemporaryDirectory(prefix='selection-v3-provision-') as tmp, redirect_stdout(io.StringIO()):
            directory = Path(tmp)
            private = directory / 'keys'
            common = ['--private-dir', str(private), '--skip-github']
            self.assertEqual(provision.main(['init', '--development', *common]), 0)
            self.assertEqual(provision.main(['rotate', 'root', '--repin', *common]), 0)
            destination = directory / 'trust.json'
            self.assertEqual(provision.main(['selection-v3-trust', *common, '--output', str(destination)]), 0)
            bundle = json.loads(destination.read_bytes())
            self.assertEqual(len(bundle['root_chain']), 1)
            store = provision.Store.open(private, create=False, mode=None)
            verified = rt.verify_bundle(bundle, store.pin_bytes(), strict_history=True)
            self.assertEqual(verified.root['version'], 2)

    def test_sign_linked_aot_checks_release_and_container_before_approval(self):
        with tempfile.TemporaryDirectory(prefix='selection-v3-linked-aot-') as tmp:
            scratch = Path(tmp)
            private = scratch / 'artifact.DEVELOPMENT-ONLY.pem'
            provision.write_exclusive(private, provision.private_pem(fixture.seed('artifact-1')).encode())
            document = Vectors.doc('certificates/artifact-ios-aot-link.json')
            statement = v.open_signed('patch-artifact', document).payload
            payload = scratch / 'payload.json'
            payload.write_bytes(C(statement))
            output = scratch / 'statement.json'
            artifact = scratch / 'artifact.bin'
            base = scratch / 'base.bin'
            vmcode = Vectors.bytes('content/ios-aot-link-artifact.bin')
            original = Vectors.bytes('content/ios-aot-link-base.bin')
            artifact.write_bytes(vmcode)
            base.write_bytes(original)
            args = ['sign-artifact', '--development', '--at', str(NOW), '--pin', str(CORPUS / 'trust/pin.json'),
                    '--trust', str(CORPUS / 'trust/current-generation-1.json'),
                    '--delegation', str(CORPUS / 'certificates/generation-ios-aot-link.json'),
                    '--pem', str(private), '--payload', str(payload), '--artifact', str(artifact),
                    '--transport', str(CORPUS / 'content/ios-aot-link-transport.zst'),
                    '--package-yaml', str(CORPUS / 'package/ios-aot-link/shorebird.yaml'), '--output', str(output)]
            with redirect_stderr(io.StringIO()) as logs:
                self.assertEqual(issuer.main(args), 1)
            self.assertIn('requires --diff-base', logs.getvalue())
            self.assertFalse(output.exists())
            args += ['--diff-base', str(base)]
            self.assertEqual(issuer.main(args), 0)
            self.assertEqual(json.loads(output.read_bytes()), document)
            output.unlink()
            base.write_bytes(b'?' + original[1:])
            with redirect_stderr(io.StringIO()) as logs:
                self.assertEqual(issuer.main(args), 1)
            self.assertIn('artifact_unapproved', logs.getvalue())
            self.assertFalse(output.exists())
            base.write_bytes(original)

            # Match the outer digest so each check reaches the inner container.
            def check_container(changed, *, valid=False):
                artifact.write_bytes(changed)
                altered = {**statement, 'artifact': fixture.blob(changed)}
                if valid:
                    issuer._check_linked_aot(artifact, base, altered, len(changed))
                else:
                    self.assertCode('artifact_unapproved', issuer._check_linked_aot,
                                    artifact, base, altered, len(changed))

            for position in (0, 8, 16, 48, 80, 112, 128, 16383, len(vmcode) - 1):
                with self.subTest(mutated_offset=position):
                    changed = bytearray(vmcode)
                    changed[position] ^= 1
                    check_container(changed)
            for position in (112, 116):
                with self.subTest(zero_text_size=position):
                    changed = bytearray(vmcode)
                    changed[position:position + 4] = bytes(4)
                    check_container(changed)
            wrong_elf = bytearray(vmcode)
            wrong_elf[16384] ^= 1
            wrong_elf[80:112] = bytes.fromhex(v.H(wrong_elf[16384:]))
            check_container(wrong_elf)
            misaligned = bytearray(vmcode)
            misaligned[12:16] = (16383).to_bytes(4, 'little')
            misaligned[16:24] = (16383).to_bytes(8, 'little')
            del misaligned[16383]
            check_container(misaligned)
            # A nonzero link is legal. Padding starts immediately after it.
            linked = bytearray(vmcode)
            linked[32] = 1
            linked[136] = linked[120] = 4
            check_container(linked, valid=True)
            linked[144] = 1
            check_container(linked)

    def test_artifact_author_and_verify_cli_use_exact_publication_inputs(self):
        with tempfile.TemporaryDirectory(prefix='selection-v3-artifact-cli-') as tmp:
            scratch = Path(tmp)
            private = scratch / 'artifact.DEVELOPMENT-ONLY.pem'
            provision.write_exclusive(private, provision.private_pem(fixture.seed('artifact-1')).encode())
            document = Vectors.doc('certificates/artifact-native.json')
            payload = scratch / 'payload.json'
            payload.write_bytes(v.unb64(document['payload'], v.DOCUMENTS['patch-artifact']))
            output = scratch / 'statement.json'
            commands = ['--development', '--at', str(NOW), '--pin', str(CORPUS / 'trust/pin.json'),
                        '--trust', str(CORPUS / 'trust/current-generation-1.json'),
                        '--delegation', str(CORPUS / 'certificates/generation-1.json')]
            sign_args = ['sign-artifact', *commands, '--pem', str(private), '--payload', str(payload),
                         '--artifact', str(CORPUS / 'content/native-artifact.bin'),
                         '--transport', str(CORPUS / 'content/native-transport.zst'),
                         '--package-yaml', str(CORPUS / 'package/linux/shorebird.yaml'), '--output', str(output)]
            self.assertEqual(issuer.main(sign_args), 0)
            self.assertEqual(json.loads(output.read_bytes()), document)
            with redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(issuer.main(['verify', *commands, '--statement', str(output), '--live']), 0)
            self.assertEqual(json.loads(printed.getvalue())['statement_sha256'],
                             v.open_signed('patch-artifact', document).digest)


if __name__ == '__main__':
    unittest.main()
