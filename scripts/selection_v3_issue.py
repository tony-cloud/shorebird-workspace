#!/usr/bin/env python3
"""Issue and verify selection-v3 authority outside the publisher and service."""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
if os.name == 'nt':
    import msvcrt
else:
    import fcntl
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

import artifact_catalog as ac
import first_party_tls as tls
import provision_release_keys as provision
import release_trust as rt
import selection_v3 as v
from selection_v3_schema import CONTROL, DEFS, DOCUMENTS, PACKAGE, TRUST, YAML
from validate_hardening_contracts import canonical_json

REGISTRY = 'selection-v3-issuer.json'
REGISTRY_LIMIT = 64 * 1024 * 1024


def invoke(command, args, limit, *, purpose, timeout=30):
    """A trusted operator-configured command. Its output is still untrusted input."""
    v.require(isinstance(command, list) and command and all(isinstance(arg, str) and arg for arg in command),
              'malformed', f'invalid {purpose} argv')
    with tempfile.TemporaryFile() as output:
        try:
            result = subprocess.run(command + args, stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.DEVNULL, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise v.WireError('key_unavailable', f'{purpose} did not complete') from None
        v.require(result.returncode == 0, 'key_unavailable', f'{purpose} failed')
        output.seek(0)
        data = output.read(limit + 1)
    v.require(len(data) <= limit, 'malformed', f'{purpose} output too large')
    return data


def sign_envelope(kind, payload, keys, signers, threshold=1):
    v.validate(kind, payload)
    require = v.require
    raw = canonical_json(payload)
    require(len(raw) <= DOCUMENTS[kind], 'malformed', 'signed document exceeds limit')
    role = 'root' if kind == 'update-delegation' else kind
    if role != 'root':
        require(set(signers) == {payload['signer_key_id']}, 'signer_role', 'role key mismatch')
    require(threshold <= len(signers) <= 32 and signers.keys() <= keys.keys(),
            'signer_role', 'signers must be a threshold subset of the active role')
    message = rt.signed_message(v.DOMAINS[kind], raw)
    require(any(message.startswith(domain) for domain in rt.SIGNER_DOMAINS[role]),
            'signer_role', 'message outside signer domain allowlist')
    signatures = []
    for kid, signer in sorted(signers.items()):
        if isinstance(signer, bytes):
            require(rt.key_id(ac.ed25519_public_key(signer)) == kid, 'signer_role', 'private key ID mismatch')
            signature = ac.ed25519_sign(signer, message)
        else:
            output = invoke(signer, ['--role', role, '--key-id', kid, '--message', message.decode('ascii')],
                            90, purpose=f'{role} signer')
            try:
                trimmed = output.removesuffix(b'\r\n') if output.endswith(b'\r\n') else output.removesuffix(b'\n')
                signature = v.unb64(trimmed.decode('ascii'), 64, exact=64)
            except UnicodeDecodeError:
                raise v.WireError('malformed', 'non-ASCII signer output') from None
        require(rt.strict_ed25519_verify(keys[kid], message, signature),
                'trust_unverified', 'returned signer signature does not verify')
        signatures.append({'key_id': kid, 'signature': v.b64(signature)})
    return {'payload': v.b64(raw), 'signatures': signatures}


def _role_keys(entries):
    return {entry['key_id']: v.unb64(entry['public_key'], 32, exact=32) for entry in entries}


def _check_file(path, expected, limit=PACKAGE):
    # Feed the verifier and the hash checker paths to the same private snapshot.
    with path.open('rb') as stream:
        digest = hashlib.sha256()
        remaining = int(expected['size'])
        v.require(0 < remaining <= limit, 'malformed', 'file size')
        while remaining:
            block = stream.read(min(1024 * 1024, remaining))
            v.require(block, 'artifact_unapproved', 'package bytes missing')
            remaining -= len(block)
            digest.update(block)
        v.require(not stream.read(1) and digest.hexdigest() == expected['sha256'],
                  'artifact_unapproved', 'package bytes differ from target')


def _check_linked_aot(path, diff_base, payload, limit):
    """Measure the same bytes used to check the OSBVMC header and digest bindings."""
    def consume(stream, size, *digests, padding=False):
        while size:
            block = stream.read(min(size, 1024 * 1024))
            v.require(block, 'artifact_unapproved', 'truncated linked AOT input')
            if padding:
                v.require(not block.strip(b'\0'), 'artifact_unapproved', 'nonzero OSBVMC padding')
            for digest in digests:
                digest.update(block)
            size -= len(block)

    v.require(diff_base is not None, 'scope_mismatch', 'ios-aot-link requires --diff-base')
    size = int(payload['artifact']['size'])
    v.require(0 < size <= limit, 'malformed', 'linked AOT image size')
    with path.open('rb') as stream:
        header = stream.read(128)
        v.require(len(header) == 128, 'artifact_unapproved', 'missing OSBVMC header')
        (magic, version, header_size, offset, elf_size, count, entry_size, table_offset, flags,
         text_hash, elf_hash, text_size, patch_text_size, linked_bytes, code_bytes) = struct.unpack(
            '<8sIIQQIIII32s32sIIII', header)
        table_end = table_offset + entry_size * count
        v.require(magic == b'OSBVMC\x00\x01' and version == 1 and header_size == offset
                  and offset % 16384 == 0 and entry_size == 16 and table_offset == 128 and flags == 0
                  and table_end <= offset and elf_size >= 4 and offset + elf_size == size
                  and text_size > 0 and patch_text_size > 0 and linked_bytes <= code_bytes,
                  'artifact_unapproved', 'invalid OSBVMC v1 header')
        whole = hashlib.sha256(header)
        elf = hashlib.sha256()
        consume(stream, table_end - len(header), whole)
        consume(stream, offset - table_end, whole, padding=True)
        elf_magic = stream.read(4)
        v.require(elf_magic == b'\x7fELF', 'artifact_unapproved', 'invalid embedded ELF magic')
        whole.update(elf_magic)
        elf.update(elf_magic)
        consume(stream, elf_size - len(elf_magic), whole, elf)
        v.require(not stream.read(1) and whole.hexdigest() == payload['artifact']['sha256']
                  and elf.digest() == elf_hash, 'artifact_unapproved', 'OSBVMC file or ELF digest mismatch')
    with diff_base.open('rb') as stream:
        size = os.fstat(stream.fileno()).st_size
        v.require(0 < text_size <= size, 'artifact_unapproved', 'invalid release text length')
        base = hashlib.sha256()
        text = hashlib.sha256()
        consume(stream, size - text_size, base)
        consume(stream, text_size, base, text)
        v.require(not stream.read(1) and base.hexdigest() == payload['base_artifact_hash']
                  and text.digest() == text_hash, 'artifact_unapproved', 'diff base or release text digest mismatch')


def _snapshot(source, directory, name, expected):
    if expected is None:
        v.require(source is None, 'scope_mismatch', 'unexpected supplement')
        return None
    v.require(source is not None, 'scope_mismatch', 'required package file missing')
    destination = directory / name
    with Path(source).open('rb') as data, destination.open('xb') as output:
        remaining = int(expected['size'])
        while remaining:
            block = data.read(min(remaining, 1024 * 1024))
            v.require(block, 'artifact_unapproved', 'missing package data')
            output.write(block)
            remaining -= len(block)
        v.require(not data.read(1), 'artifact_unapproved', 'package larger than signed size')
    _check_file(destination, expected)
    destination.chmod(0o400)
    return destination


def verify_files(evidence, release, target, verifier, pin, now, *, production, minimum):
    """Pass exact spooled bytes to the independent final-package verifier."""
    v.require(isinstance(evidence, dict) and set(evidence) == {'primary', 'supplement'}
              and isinstance(evidence['primary'], str)
              and (evidence['supplement'] is None or isinstance(evidence['supplement'], str)),
              'malformed', 'package evidence must name primary and nullable supplement')
    with tempfile.TemporaryDirectory(prefix='shorebird-final-package-') as scratch:
        directory = Path(scratch)
        primary = _snapshot(evidence['primary'], directory, 'primary' + ''.join(Path(evidence['primary']).suffixes),
                            target['primary'])
        supplement = _snapshot(evidence['supplement'], directory, 'supplement.zip', target['supplement'])
        scope = directory / 'scope.json'
        scope.write_bytes(canonical_json({'release': release, 'target': target}))
        args = ['--primary', str(primary), '--scope', str(scope)]
        if supplement is not None:
            args += ['--supplement', str(supplement)]
        yaml_bytes = invoke(verifier, args, YAML, purpose='independent final-package verifier', timeout=300)
        _check_file(primary, target['primary'])
        if supplement is not None:
            _check_file(supplement, target['supplement'])
        proof = v.verify_package_yaml(yaml_bytes, pin, release, target, now, production=production, minimum=minimum)
        config, _, _ = yaml_bytes.rpartition(b'shorebird_build_manifest: ')
        try:
            tls.validate_compiled_policy(config, v._compiled_yaml(config), v.EPOCH + dt.timedelta(seconds=now))
        except tls.TLSConfigurationError as error:
            raise v.WireError('malformed', f'first-party TLS policy: {error}') from None
        return proof


def authority_payload(spec, trust, history, revoked, generation):
    return {
        **spec, 'schema': 'open-shorebird.update-delegation', 'version': 3,
        'generation': str(generation), 'root_version': str(trust.root['version']),
        'root_sha256': v.H(trust.root_payload), 'build_delegations_version': str(trust.delegations['version']),
        'build_delegations_sha256': trust.delegations_sha256,
        'role_history': [{'key_id': kid, 'role': role} for kid, role in sorted(history.items())],
        'revoked_key_ids': sorted(revoked),
    }


def _request_inputs(request):
    expected = {'release', 'issued_at', 'expires_at', 'targets', 'roles', 'revoked_key_ids'}
    v.require(isinstance(request, dict) and request.keys() == expected, 'malformed', 'issuer request members')
    v.validate('release', request['release'])
    v._shape(request['targets'], DEFS['update-delegation']['properties']['targets'], '$.targets')
    for target in request['targets']:
        v._target(target)
        v._blob(target['primary'], PACKAGE)
        if target['supplement'] is not None:
            v._blob(target['supplement'], PACKAGE)
    for name in ('issued_at', 'expires_at', 'roles', 'revoked_key_ids'):
        v._shape(request[name], DEFS['update-delegation']['properties'][name], f'$.{name}')


def _read_json(path, limit=CONTROL):
    return v.decode(v.read_limit(path, limit), limit)


def _registry(directory, pin, production):
    path = directory / REGISTRY
    if not path.exists():
        return {'version': 1, 'pin_sha256': v.H(pin), 'production': production,
                'history': {}, 'revoked': [], 'update_keys': {}, 'releases': {}}
    provision.check_key_file(path)
    state = _read_json(path, REGISTRY_LIMIT)
    v.require(state['version'] == 1 and state['pin_sha256'] == v.H(pin)
              and state['production'] is production, 'trust_unverified', 'wrong private issuer registry')
    return state


def _save_registry(directory, state):
    data = canonical_json(state)
    v.require(len(data) <= REGISTRY_LIMIT, 'authority_conflict', 'issuer registry capacity exhausted')
    provision.atomic_write(directory / REGISTRY, data, 0o600)
    if os.name != 'nt':
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@contextlib.contextmanager
def _exclusive_lock(lock_path: Path):
    flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(lock_path, flags, 0o600)
    with os.fdopen(fd, 'r+b') as lock:
        if os.name == 'nt':
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield lock
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield lock


def issue(request, bundle, pin, now, directory, signers, evidence, verifier, expected_generation, expected_digest,
          draft_platforms, *, production=True, minimum=1, observed_bundles=()):
    """Lock the private registry through verification/signing and save before exporting the receipt."""
    _request_inputs(request)
    v._shape(expected_generation, DEFS['prior']['properties']['generation'], '$.expected_generation')
    v._shape(expected_digest, DEFS['prior']['properties']['delegation_sha256'], '$.expected_delegation_sha256')
    v._zero_pair(expected_generation, expected_digest)
    moment = int(request['issued_at'])
    v.require(moment <= now < int(request['expires_at']), 'trust_expired', 'issuance or expiry')
    trust = v._trust(bundle, pin, minimum, production=production, at=now)
    v._trust_current(trust, moment)
    observed_bundles = tuple(observed_bundles)
    directory = provision.check_private_dir(directory, create=True)
    release = request['release']
    release_id = v.H(canonical_json(v._pick(release, v.RELEASE_SCOPE)))
    request_hash = v.H(canonical_json({
        'request': request, 'trust': bundle, 'expected_generation': expected_generation,
        'expected_delegation_sha256': expected_digest,
        'observed_trust_sha256': sorted(v.H(canonical_json(item)) for item in observed_bundles),
    }))
    with _exclusive_lock(directory / 'selection-v3-issuer.lock'):
        state = _registry(directory, pin, production)
        head = state['releases'].get(release_id)
        if head is not None and head['request_sha256'] == request_hash:
            authority = v.verify_authority(head['delegation'], bundle, pin, now, minimum=minimum,
                                           production=production, live=True)
            v.require(authority.revoked >= set(state['revoked']), 'signer_revoked',
                      'issuer has since learned a revocation')
            return head['delegation']
        previous = None if head is None else v.verify_authority(
            head['delegation'], head['trust'], pin, now, minimum=minimum, production=production)
        v.require(expected_generation == (previous.generation if previous else '0')
                  and expected_digest == (previous.signed.digest if previous else None),
                  'authority_conflict', 'issuer generation precondition')
        if previous is not None:
            v._prefix(previous.trust, trust)
            v.require(release == previous.release, 'scope_mismatch', 'release identity changed')
        incoming = {v.target_id(release, target): target for target in request['targets']}
        v.require(len({(target['platform'], target['arch']) for target in incoming.values()})
                  == len(request['targets']), 'malformed', 'duplicated platform/arch')
        previous_targets = previous.targets if previous else {}
        v.require(all(incoming.get(kid) == target for kid, target in previous_targets.items()),
                  'scope_mismatch', 'prior target changed')
        new = incoming.keys() - previous_targets.keys()
        v.require(isinstance(evidence, dict) and set(evidence) == new
                  and all(incoming[kid]['platform'] in draft_platforms for kid in new),
                  'scope_mismatch', 'exact new draft target evidence required')
        proofs = [verify_files(evidence[kid], release, incoming[kid], verifier, pin, now,
                               production=production, minimum=minimum) for kid in sorted(new)]
        observed = [proof.trust for proof in proofs]
        observed.extend(v._trust(item, pin, minimum, production=production) for item in observed_bundles)
        for older in observed:
            v._prefix(older, trust)
        roles, revocations = v.observed_roles((trust, *observed))
        history = dict(state['history'])
        if previous is not None:
            for kid, role in previous.history.items():
                v._remember(history, kid, role)
        for kid, role in roles.items():
            v._remember(history, kid, role)
        update_keys = dict(state['update_keys'])
        for role, entries in request['roles'].items():
            for entry in entries:
                kid = entry['key_id']
                v._remember(history, kid, role)
                v.require(update_keys.setdefault(kid, release_id) == release_id,
                          'signer_role', 'update key already reserved for another release')
        revoked = set(request['revoked_key_ids']) | set(state['revoked']) | revocations
        if previous is not None:
            revoked.update(previous.revoked)
        generation = int(expected_generation) + 1
        payload = authority_payload(request, trust, history, revoked, generation)
        v.validate('update-delegation', payload)
        v.require(all(proof.manifest['signer_key_id'] not in revoked for proof in proofs),
                  'signer_revoked', 'new package build signer is revoked')
        document = sign_envelope('update-delegation', payload, _role_keys(trust.root['keys']),
                                 signers, trust.root['threshold'])
        v.verify_authority(document, bundle, pin, now, previous=previous, observed=observed,
                           minimum=minimum, production=production, live=True)
        state['history'], state['revoked'], state['update_keys'] = history, sorted(revoked), update_keys
        state['releases'][release_id] = {'delegation': document, 'trust': bundle, 'request_sha256': request_hash}
        _save_registry(directory, state)
        return document


def _signers(args):
    signers = {}
    for item in args.signer:
        kid, separator, value = item.partition('=')
        v.require(separator and kid not in signers, 'signer_role', 'duplicate or missing signer ID')
        try:
            signers[kid] = json.loads(value)
        except ValueError:
            raise v.WireError('malformed', 'external signer expects a JSON argv array') from None
    for path in args.pem:
        provision.check_key_file(path)
        v.require(not args.production or provision.git_work_tree_containing(path.resolve()) is None,
                  'trust_development', 'production private key must be outside any checkout')
        seed = ac.load_private_seed(path)
        kid = rt.key_id(ac.ed25519_public_key(seed))
        v.require(kid not in signers, 'signer_role', 'duplicate signer ID')
        signers[kid] = seed
    return signers


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    context = argparse.ArgumentParser(add_help=False)
    context.add_argument('--pin', type=Path, required=True, help='independent canonical root payload')
    context.add_argument('--trust', type=Path, required=True, help='current v2 release-trust bundle')
    context.add_argument('--minimum-build-delegations', type=int, default=1)
    context.add_argument('--development', action='store_true', help='allow public development-only roots')
    context.add_argument('--at', type=int, default=None, help='verification UTC seconds (default current time)')
    signing = argparse.ArgumentParser(add_help=False)
    signing.add_argument('--signer', action='append', default=[], metavar='ID=ARGV_JSON')
    signing.add_argument('--pem', type=Path, action='append', default=[])
    signing.add_argument('--output', type=Path, required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    author = commands.add_parser('issue', parents=[context, signing])
    author.add_argument('--request', type=Path, required=True)
    author.add_argument('--registry-dir', type=Path, required=True)
    author.add_argument('--evidence', type=Path, required=True)
    author.add_argument('--package-verifier', default='[]', metavar='ARGV_JSON')
    author.add_argument('--expected-generation', required=True)
    author.add_argument('--expected-delegation-sha256', default=None)
    author.add_argument('--draft-platform', action='append', default=[])
    author.add_argument('--observed-trust', type=Path, action='append', default=[])
    verify = commands.add_parser('verify', parents=[context])
    verify.add_argument('--delegation', type=Path, required=True)
    verify.add_argument('--statement', type=Path)
    verify.add_argument('--selection', type=Path)
    verify.add_argument('--request', type=Path)
    verify.add_argument('--live', action='store_true')
    verify.add_argument('--native-limit', type=int, default=v.NATIVE_DEFAULT)
    sign = commands.add_parser('sign-artifact', parents=[context, signing])
    sign.add_argument('--delegation', type=Path, required=True)
    sign.add_argument('--payload', type=Path, required=True)
    sign.add_argument('--artifact', type=Path, required=True)
    sign.add_argument('--transport', type=Path, required=True)
    sign.add_argument('--diff-base', type=Path, help='ios_linker diff-base output required for ios-aot-link')
    sign.add_argument('--package-yaml', type=Path, required=True, help='exact previously admitted YAML for the target')
    sign.add_argument('--native-limit', type=int, default=0, help='explicit host native byte limit, when configured')
    args = parser.parse_args(argv)
    args.production = not args.development
    now = int(time.time()) if args.at is None else args.at
    try:
        v.time_text(now)
        v.require(args.minimum_build_delegations >= 1, 'malformed', 'invalid compiled trust floor')
        pin = v.read_limit(args.pin, TRUST)
        bundle = _read_json(args.trust, TRUST)
        if args.command == 'issue':
            envelope = issue(
                _read_json(args.request), bundle, pin, now, args.registry_dir, _signers(args),
                _read_json(args.evidence), json.loads(args.package_verifier), args.expected_generation,
                args.expected_delegation_sha256, args.draft_platform, production=args.production,
                minimum=args.minimum_build_delegations,
                observed_bundles=[_read_json(path, TRUST) for path in args.observed_trust],
            )
            provision.atomic_write(args.output, canonical_json(envelope))
            return 0
        authority = v.verify_authority(_read_json(args.delegation), bundle, pin, now, production=args.production,
                                       minimum=args.minimum_build_delegations,
                                       live=args.command == 'sign-artifact' or args.live)
        if args.command == 'sign-artifact':
            payload = _read_json(args.payload, DOCUMENTS['patch-artifact'])
            v.validate('patch-artifact', payload)
            target = authority.targets.get(payload['target_id'])
            v.require(target is not None, 'scope_mismatch', 'artifact target does not exist in authority')
            proof = v.verify_package_yaml(v.read_limit(args.package_yaml, YAML), pin, authority.release, target, None,
                                          production=args.production, minimum=args.minimum_build_delegations,
                                          explicit_native_limit=args.native_limit)
            authority = v.verify_authority(_read_json(args.delegation), bundle, pin, now,
                                           observed=(proof.trust,), production=args.production,
                                           minimum=args.minimum_build_delegations, live=True)
            v.build_signer_eligible(proof, authority)
            v._statement_context(payload, authority, proof.native_limit)
            _check_file(args.transport, payload['transport'], v.PATCH_BLOB)
            if payload['runtime_profile'] == v.IOS_AOT_LINK:
                _check_linked_aot(args.artifact, args.diff_base, payload, proof.native_limit)
            elif payload['runtime_profile'] == 'native-aot':
                _check_file(args.artifact, payload['artifact'], proof.native_limit)
            else:
                exact_artifact = v.read_limit(args.artifact, v.PATCH_BLOB)
                v.check_interpreter_metadata(exact_artifact, payload)
            issued = int(payload['issued_at'])
            v.require(issued <= now, 'trust_expired', 'future artifact issuance')
            v._authority_current(authority, issued)
            key = v._role_key(authority, 'patch-artifact', payload['signer_key_id'], (issued, now))
            envelope = sign_envelope('patch-artifact', payload, {payload['signer_key_id']: key}, _signers(args))
            v.verify_statement(envelope, authority, now, native_limit=proof.native_limit, registering=True)
            provision.atomic_write(args.output, canonical_json(envelope))
            return 0
        result = {'generation': authority.generation, 'delegation_sha256': authority.signed.digest}
        statement = _read_json(args.statement) if args.statement else None
        if args.selection:
            v.require(args.request is not None, 'malformed', 'verification needs independently recorded Q')
            request = v.body('check-request', v.read_limit(args.request, v.DEVICE))['request']
            selection, approved, status = v.verify_selection(
                _read_json(args.selection), statement, authority, request, now, native_limit=args.native_limit,
                online=args.live,
            )
            result.update(selection_sha256=selection.digest, grant_sha256=selection.payload['grant_sha256'],
                          decision=status, statement_sha256=approved.digest if approved else None)
        elif statement:
            verified = v.verify_statement(statement, authority, now, native_limit=args.native_limit, live=args.live)
            result['statement_sha256'] = verified.digest
        print(canonical_json(result).decode('utf-8'))
        return 0
    except (v.WireError, provision.ProvisionError, ac.CatalogError, ValueError, OSError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
