#!/usr/bin/env python3
"""Shared first-party TLS vectors and the offline issuer's package admission."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import Criticality, ExtensionPolicy, PolicyBuilder, Store, VerificationError

import artifact_catalog as ac
import first_party_tls as tls
import first_party_tls_fixtures as fixtures
import release_trust as rt
import selection_v3 as v
import selection_v3_fixtures as wire_fixtures
import selection_v3_issue as issuer
from validate_hardening_contracts import canonical_json


def check_server_usage(_policy, _cert, usage):
    if usage is not None and ExtendedKeyUsageOID.SERVER_AUTH not in usage:
        raise ValueError('peer certificate does not permit server authentication')


class TLSVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(cls.data('manifest.json'))
        cls.now = dt.datetime.fromisoformat(cls.manifest['validation_time'])

    @staticmethod
    def data(path):
        return (fixtures.CORPUS / path).read_bytes()

    def test_frozen_inputs_match_generator(self):
        self.assertEqual(self.manifest['version'], 1)
        self.assertEqual(len({case['id'] for case in self.manifest['cases']}), len(self.manifest['cases']))
        generated = fixtures.fixture_files()
        self.assertEqual(generated.keys(), self.manifest['files_sha256'].keys() | {'manifest.json'})
        for path, expected in generated.items():
            with self.subTest(path=path):
                actual = self.data(path)
                self.assertEqual(actual, expected)
                if path != 'manifest.json':
                    self.assertEqual(hashlib.sha256(actual).hexdigest(), self.manifest['files_sha256'][path])

    def run_policy(self, operation, args):
        now = dt.datetime.fromisoformat(args['now']) if 'now' in args else self.now
        match operation:
            case 'ca':
                tls.validate_ca(self.data(args['value_file']).decode(), now)
            case 'yaml':
                config = self.data(args['yaml_file'])
                decoded = v._compiled_yaml(config)
                policy = tls.validate_compiled_policy(config, decoded, now)
                self.assertEqual(policy is not None, tls.UPDATE_SERVICE_CA in decoded)
            case 'origin':
                base = tls.parse_base(args['base_url'])
                self.assertEqual((base.origin, base.prefix), (args.get('origin'), args.get('prefix')))
            case 'delivery':
                base = tls.parse_base(args['base_url'])
                return all(base.permits_delivery(hop, args['kind'], args['wire_sha256']) for hop in args['hops'])
            case _:
                self.fail(f'unexpected operation {operation}')
        return True

    def test_pure_policy_vectors(self):
        for case in self.manifest['cases']:
            if case['operation'] == 'tls':
                continue
            with self.subTest(case=case['id']):
                try:
                    accepted = self.run_policy(case['operation'], case['inputs'])
                except (tls.TLSConfigurationError, v.WireError):
                    if case['expected'] == 'accept':
                        raise
                    accepted = False
                self.assertEqual(accepted, case['expected'] == 'accept')

    def test_tls_material_at_frozen_time(self):
        for case in self.manifest['cases']:
            if case['operation'] != 'tls':
                continue
            args = case['inputs']
            with self.subTest(case=case['id']):
                chain = x509.load_pem_x509_certificates(self.data(args['chain_pem_file']))
                key = serialization.load_pem_private_key(self.data(args['key_pem_file']), password=None)
                self.assertEqual(chain[0].public_key().public_numbers(), key.public_key().public_numbers())
                ca_der = self.data(args['ca_der_file'])
                ca = x509.load_der_x509_certificate(ca_der)
                try:
                    subject = x509.IPAddress(ipaddress.ip_address(args['host']))
                except ValueError:
                    subject = x509.DNSName(args['host'])
                # These disposable peers omit optional authority and subject key identifiers.
                ca_policy = ExtensionPolicy.permit_all().require_present(
                    x509.BasicConstraints, Criticality.AGNOSTIC, None)
                ee_policy = ExtensionPolicy.permit_all().require_present(
                    x509.SubjectAlternativeName, Criticality.AGNOSTIC, None).may_be_present(
                    x509.ExtendedKeyUsage, Criticality.AGNOSTIC, check_server_usage)
                verifier = (PolicyBuilder().store(Store([ca])).time(self.now)
                            .extension_policies(ca_policy=ca_policy, ee_policy=ee_policy)
                            .build_server_verifier(subject))

                def verify_chain():
                    tls.validate_ca(base64.b64encode(ca_der).decode(), self.now)
                    verifier.verify(chain[0], chain[1:])

                if case['expected'] == 'accept':
                    verify_chain()
                else:
                    with self.assertRaises((VerificationError, tls.TLSConfigurationError)):
                        verify_chain()


class IssuerPackageTLS(unittest.TestCase):
    def test_independent_package_verifier_checks_authenticated_ca_policy(self):
        corpus = wire_fixtures.CORPUS
        evidence = {'primary': str(corpus / 'package/linux/primary-x86_64.bin'), 'supplement': None}
        package = (corpus / 'package/linux/shorebird.yaml').read_bytes()
        prefix, _, token = package.partition(b'shorebird_build_manifest: ')
        version, manifest, _, trust = token.strip().decode().split('.')
        target = json.loads((corpus / 'package/target-native.json').read_bytes())
        pin = (corpus / 'trust/pin.json').read_bytes()
        ca = (fixtures.CORPUS / 'ca-values/valid-root.txt').read_bytes()
        expired = (fixtures.CORPUS / 'ca-values/expired-ca.txt').read_bytes()
        declaration = b'update_service_ca_der: ' + ca + b'\n'
        disabled = b'security_development_exceptions: false\n'
        verifier = [sys.executable, '-c',
                    'import pathlib,sys;sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())']

        def signed_prefix(config):
            payload = json.loads(v.unb64(manifest, 16 * 1024, url=True))
            payload['config_sha256'] = v.H(config)
            raw = canonical_json(payload)
            signature = ac.ed25519_sign(wire_fixtures.seed('build-1'), rt.signed_message(rt.MANIFEST_DOMAIN, raw))
            signed_token = '.'.join((version, v.b64url(raw), v.b64url(signature), trust))
            return config + f'shorebird_build_manifest: {signed_token}\n'.encode(), v.H(raw)

        with tempfile.TemporaryDirectory(prefix='first-party-tls-issuer-') as tmp:
            verifier_output = Path(tmp) / 'verified.yaml'

            def verify(data, digest):
                verifier_output.write_bytes(data)
                return issuer.verify_files(evidence, wire_fixtures.RELEASE, target | {'manifest_sha256': digest},
                                           [*verifier, str(verifier_output)], pin, wire_fixtures.NOW,
                                           production=False, minimum=1)

            verify(package, target['manifest_sha256'])
            opted_in, digest = signed_prefix(prefix + disabled + declaration)
            self.assertEqual(verify(opted_in, digest).manifest['config_sha256'], v.H(prefix + disabled + declaration))
            with self.assertRaisesRegex(v.WireError, 'P3 manifest scope, policy or exact digest'):
                verify(opted_in.replace(ca, expired), digest)
            for label, config in {
                'expired': prefix + disabled + declaration.replace(ca, expired),
                'implicit-development-policy': prefix + declaration,
                'nested': prefix + disabled + b'other:\n  ' + declaration,
                'nested-and-flat': prefix + disabled + declaration + b'other:\n  ' + declaration,
                'quoted': prefix + disabled + b'update_service_ca_der: "' + ca + b'"\n',
                'origin-traversal': prefix.replace(wire_fixtures.AUDIENCE.encode(),
                                                  wire_fixtures.AUDIENCE.encode() + b'/%2e%2e') + disabled + declaration,
            }.items():
                with self.subTest(case=label):
                    with self.assertRaisesRegex(v.WireError, 'malformed: first-party TLS policy:'):
                        verify(*signed_prefix(config))


class SpkiPinPolicyTest(unittest.TestCase):
    def test_spki_pin_policy_validation_and_rotation(self):
        cert1 = (fixtures.CORPUS / 'certificates/dns-leaf.der').read_bytes()
        cert2 = (fixtures.CORPUS / 'certificates/dns-ip-leaf.der').read_bytes()
        cert3 = (fixtures.CORPUS / 'certificates/ip-leaf.der').read_bytes()
        pin1 = tls.spki_pin_for_cert_der(cert1)
        pin2 = tls.spki_pin_for_cert_der(cert2)
        pin3 = tls.spki_pin_for_cert_der(cert3)
        self.assertNotEqual(pin1, pin2)
        self.assertEqual(len(tls.validate_spki_pins(f'{pin1},{pin2}')), 2)
        self.assertEqual(len(tls.validate_spki_pins(f'{pin1},{pin2},{pin3}')), 3)
        for bad in (
            '',
            pin1,
            f'{pin1},{pin1}',
            f'sha1/AAAA,{pin2}',
            f'sha256/notvalid,{pin2}',
            ','.join([pin1] * 9),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(tls.TLSConfigurationError):
                    tls.validate_spki_pins(bad)

        raw_yaml = (
            'security_profile: hardened\n'
            'selection_protocol: 3\n'
            'security_development_exceptions: false\n'
            'base_url: https://updates.example.test\n'
            f'update_service_spki_pins: {pin1},{pin2}\n'
        ).encode('ascii')
        decoded = v._compiled_yaml(raw_yaml)
        base, pins = tls.validate_compiled_spki_pins(raw_yaml, decoded)
        self.assertEqual(base.origin, 'https://updates.example.test')
        self.assertEqual(len(pins), 2)

        dev_yaml = raw_yaml.replace(b'false', b'true')
        with self.assertRaises(tls.TLSConfigurationError):
            tls.validate_compiled_spki_pins(dev_yaml, v._compiled_yaml(dev_yaml))


if __name__ == '__main__':
    unittest.main()
