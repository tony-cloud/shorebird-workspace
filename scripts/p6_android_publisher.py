#!/usr/bin/env python3
"""Publish a disposable Android APK and paid native patches to the P4 loopback service."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import time
import zipfile

import hardened_lifecycle as lifecycle
import p4_lifecycle as p4
from p4_lifecycle import ARCH, VERSION, digest, require
import selection_v3 as wire

VARIANT = 'paid-first'
SECOND = 'paid-second'
ISSUER = Path(__file__).with_name('selection_v3_issue.py').resolve()


def _blob(path):
    return {'sha256': digest(path), 'size': str(path.stat().st_size)}


def _scope(run, artifacts):
    release = {'app_id': run.app_id, 'release_version': VERSION,
               'security_profile': 'hardened', 'toolchain_id': run.selected['toolchain_id'],
               'diversification_profile_id': None}
    target = {'platform': 'android', 'arch': ARCH, 'runtime_profile': 'native-aot',
              'base_artifact_hash': digest(artifacts.base), 'host_abi_hash': None,
              'manifest_sha256': artifacts.manifest_sha256,
              'primary': _blob(artifacts.apk), 'supplement': None}
    return {'release': wire.validate('release', release), 'target': wire.validate('target', target)}


def _check_report(stdout, compiled, scope, signer):
    release, target = scope['release'], scope['target']
    facts = lifecycle.release_facts(compiled)
    lifecycle.verify_artifact_report(
        stdout, stage='final-host', platform='android', release=facts,
        record_manifest=target['manifest_sha256'], target_arches=[ARCH],
    )
    report = wire.decode(stdout.strip().splitlines()[-1].encode(), wire.CONTROL)
    measured = {name: release[name] for name in wire.RELEASE_SCOPE}
    measured.update({name: target[name] for name in wire.TARGET_SCOPE})
    distribution = report['distribution']
    require(facts.get('toolchain_id') == release['toolchain_id'] and
            facts.get('security_profile') == release['security_profile'] == 'hardened' and
            distribution.get('evidence') == 'apk-signing' and distribution.get('package') == p4.PACKAGE and
            distribution.get('version_code') == '1' and distribution.get('signer_sha256') == [signer] and
            report.get('publication_targets') == [{
                'scope': measured, 'manifest_sha256': target['manifest_sha256'],
                'compiled_yaml_sha256': wire.H(compiled), 'baseline_sha256': target['base_artifact_hash'],
            }], 'Final host differs from the expected signer or native publication scope')


def _verify(primary, scope, expected, flutter):
    """Verify the issuer's private snapshot, including the actual native library bytes."""
    require(scope == expected['scope'] and _blob(primary) == scope['target']['primary'],
            'Issuer APK or scope changed')
    with zipfile.ZipFile(primary) as apk:
        for name, wanted in (('libapp.so', scope['target']['base_artifact_hash']),
                             ('libflutter.so', expected['engine_sha256'])):
            matches = [item for item in apk.infolist() if item.filename == 'lib/arm64-v8a/' + name]
            require(len(matches) == 1, f'Expected one Android ARM64 {name}')
            with apk.open(matches[0]) as source:
                require(hashlib.file_digest(source, 'sha256').hexdigest() == wanted,
                        f'Packaged {name} differs from the fixture')
    compiled = p4.read_android_yaml(primary)
    require(wire.H(compiled) == expected['yaml_sha256'], 'Packaged YAML differs from the fixture')
    command = [flutter, '--no-version-check', 'shorebird-verify-artifact', '--platform=android',
               '--stage=final-host', '--target-arch=' + ARCH,
               '--record-manifest=' + scope['target']['manifest_sha256'], f'--artifact={primary}']
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=240, check=True)
    _check_report(result.stdout.decode(), compiled, scope, expected['signer_sha256'])
    return compiled


def _service(run):
    require(run.platform == 'android' and run.runtime_profile == 'native-aot' and
            run.origin == f'https://127.0.0.1:{run.port}' and
            run.proxy.server_address == ('127.0.0.1', run.port) and run.proxy.upstream == run.go_port and
            run.server in run.processes and run.server.poll() is None and
            run.server_env['SERVER_HOST'] == '127.0.0.1' and
            run.server_env['SERVER_BASE_URL'] == run.origin and run.server_env['STORAGE_DRIVER'] == 'local' and
            run.api.port == run.port and run.api.token and run.api.context is run.client_tls and
            run.client_tls.check_hostname and run.client_tls.verify_mode == ssl.CERT_REQUIRED,
            'Publication requires the owned, authenticated Android loopback HTTPS service')


def _transfer(run, method, route, body, size, content_type):
    headers = {'Content-Type': content_type, 'Content-Length': str(size)}
    if method == 'POST':
        headers['Authorization'] = 'Bearer ' + run.api.token
    conn = http.client.HTTPSConnection('127.0.0.1', run.port, context=run.client_tls, timeout=300)
    try:
        conn.request(method, route, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read(wire.CONTROL + 1)
        require(response.status == (201 if method == 'POST' else 200) and len(data) <= wire.CONTROL,
                f'Fixture {method} returned HTTP {response.status}')
        if method == 'POST':
            return wire.decode(data, wire.CONTROL)
    finally:
        conn.close()


def _upload_route(origin, url, kind, size):
    # Accept only the Go store's exact local grant format. Never follow a redirect.
    prefix = origin + '/storage/upload/releases/staging-v3/' + kind + '/'
    pattern = (re.escape(prefix) + r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}'
               r'\?expires=([1-9][0-9]{0,10})&size=' + str(size) + r'&token=[A-Za-z0-9_-]{43}')
    match = re.fullmatch(pattern, url)
    require(match and int(match[1]) > time.time(), 'Unexpected or expired local staging grant')
    return url[len(origin):]


def _upload(run, url, kind, path, blob):
    size = int(blob['size'])
    route = _upload_route(run.origin, url, kind, size)
    require(_blob(path) == blob, 'Staged bytes changed before upload')
    with path.open('rb') as stream:
        _transfer(run, 'PUT', route, stream, size, 'application/octet-stream')
    run.assert_storage_credentials()


def _stage_apk(run, apk, blob):
    fields = {'platform': 'android', 'arch': 'apk', 'filename': 'release.apk',
              'hash': blob['sha256'], 'size': blob['size'], 'can_sideload': 'true'}
    boundary = secrets.token_hex(24)
    parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
             for name, value in fields.items()]
    body = (''.join(parts) + f'--{boundary}--\r\n').encode('ascii')
    record = _transfer(run, 'POST', run.release_route + '/artifacts', body, len(body),
                       f'multipart/form-data; boundary={boundary}')
    require(record['release_id'] == run.receipt['release_id'] and record['platform'] == 'android' and
            record['arch'] == 'apk' and record['hash'] == blob['sha256'] and
            record['size'] == int(blob['size']), 'Different APK staging record')
    _upload(run, record['url'], 'packages', apk, blob)
    run.checked_release('draft')
    return str(record['id'])


def _mutation(run, kind, route, *, method='POST', expected=None, **fields):
    body = wire.validate(kind + '-request', {**run.cas(version=True), **fields})
    receipt = wire.validate(kind + '-response', run.api.send(method, route, body))
    checks = {'request_id': body['request_id'], 'generation': body['expected_generation'],
              'delegation_sha256': body['expected_delegation_sha256'], **(expected or {})}
    require(all(receipt[name] == value for name, value in checks.items()), f'Different {kind} receipt')
    return receipt


def _issuer(run, action, output, *args):
    return [p4.PYTHON, ISSUER, action, '--pin', run.release_pin_path, '--trust', run.release_trust_path,
            '--minimum-build-delegations', str(run.selected['min_delegations_version']),
            '--output', output, *args]


def _approve(run, artifacts, scope, target_id):
    directory = run.work / 'release-approval'
    directory.mkdir(mode=0o700)
    request = {'release': scope['release'], 'targets': [scope['target']],
               'issued_at': str(int(time.time())), **run.role_policy}
    p4.write_json(directory / 'request.json', request)
    p4.write_json(directory / 'evidence.json', {target_id: {'primary': str(artifacts.apk), 'supplement': None}})
    p4.write_json(directory / 'expected.json', {
        'scope': scope, 'engine_sha256': digest(artifacts.engine), 'signer_sha256': run.signer_cert,
        'yaml_sha256': digest(artifacts.yaml),
    })
    verifier = [str(p4.PYTHON), str(Path(__file__).resolve()), '--flutter', str(artifacts.verifier),
                '--expected', str(directory / 'expected.json')]
    output = directory / 'delegation.json'
    command = _issuer(run, 'issue', output,
                      '--request', directory / 'request.json', '--registry-dir', run.work / 'issuer-registry',
                      '--evidence', directory / 'evidence.json', '--expected-generation', '0',
                      '--draft-platform', 'android', '--package-verifier', json.dumps(verifier))
    for key in run.store.keys('root'):
        external = p4.signer('root', run.store.dir / key['file'])
        command += ['--signer', key['key_id'] + '=' + json.dumps(external)]
    env = {**run.env, 'SHOREBIRD_SECURITY_PROFILE': 'hardened',
           'SHOREBIRD_TOOLCHAIN_ID': run.selected['toolchain_id'],
           'SHOREBIRD_RELEASE_ROOT': run.selected['release_root'],
           'SHOREBIRD_RELEASE_MIN_DELEGATIONS_VERSION': str(run.selected['min_delegations_version'])}
    run.command('independent-android-approval', command, cwd=run.project, env=env)
    return p4.json_file(output)


def release(run, artifacts):
    _service(run)
    require(run.selected['security_profile'] == 'hardened' and run.signer_cert == artifacts.signer_sha256,
            'Expected hardened fixture and its disposable signer')
    scope = _scope(run, artifacts)
    require(scope['target']['primary']['sha256'] == run.receipt['apk']['sha256'] and
            scope['target']['base_artifact_hash'] == run.payload_hashes['base_sha256'],
            'Built APK or baseline changed before publication')
    target_id = wire.target_id(**scope)
    body = {'selection_protocol': 3, 'version': VERSION, 'flutter_version': '3.50.4',
            'flutter_revision': run.selected['flutter_revision']}
    created = run.api.send('POST', run.app_route + '/releases', body, expected=(201,))['release']
    require(created['app_id'] == run.app_id and all(created.get(k) == v for k, v in body.items()),
            'Different release created')
    run.release_route = run.app_route + '/releases/' + str(created['id'])
    run.receipt.update(release_id=created['id'], release_version=VERSION)
    run.distribution = artifacts.apk
    blob = scope['target']['primary']
    artifact_id = _stage_apk(run, artifacts.apk, blob)
    delegation = _approve(run, artifacts, scope, target_id)
    association = {'target_id': target_id, 'release_artifact_id': artifact_id, 'supplement_artifact_id': None}
    trust = p4.json_file(run.release_trust_path)
    registration = wire.validate('authority-put', {
        'expected_generation': '0', 'expected_delegation_sha256': None,
        'delegation': delegation, 'trust': trust,
        'packages': [{**association, 'compiled_yaml': p4.b64(p4.read_android_yaml(artifacts.apk))}],
    })
    reply = run.api.send('PUT', run.release_route + '/update-authority', registration)
    wire.validate('authority-editor-response', reply)
    require(reply == {'delegation': delegation, 'trust': trust, 'targets': [association]},
            'Server registered a different delegation or package')
    run.authority_document = run.read_authority()
    require(run.authority_document == reply and run.authority.release == scope['release'] and
            run.target_id == target_id and run.target == scope['target'], 'Registered release scope changed')
    run.installed_yaml = run.verify_android_yaml(artifacts.apk)
    require(_blob(artifacts.apk) == blob, 'APK changed after admission')
    activation = {'platform': 'android', 'status': 'active', 'arches': [ARCH]}
    _mutation(run, 'activation', run.release_route, method='PATCH', expected=activation, **activation)
    run.checked_release('active')
    run.receipt.setdefault('apk', {}).update(path=str(artifacts.apk), sha256=blob['sha256'], bytes=int(blob['size']))


def _statement(run, variant, image, number, directory, diff):
    payload = wire.validate('patch-artifact', {
        'schema': 'open-shorebird.patch-artifact', 'version': 3, 'release': run.authority.release,
        'target_id': run.target_id, **{name: run.target[name] for name in wire.TARGET_SCOPE},
        'patch_number': number, 'variant_id': variant, 'license_type': 'paid',
        'format': wire.NATIVE_FORMATS['native-aot'], 'encryption': wire.NATIVE_ENCRYPTION,
        'artifact_key_id': None, 'offline_expires_at': None, 'artifact': _blob(image),
        'transport': _blob(diff), 'issued_at': str(int(time.time())), 'signer_key_id': run.patch_key[0]['key_id'],
    })
    p4.write_json(directory / 'payload.json', payload)
    p4.write_json(directory / 'delegation.json', run.authority_document['delegation'])
    p4.write_private(directory / 'package.yaml', run.installed_yaml)
    output = directory / 'statement.json'
    command = _issuer(run, 'sign-artifact', output, '--delegation', directory / 'delegation.json',
                      '--payload', directory / 'payload.json', '--package-yaml', directory / 'package.yaml',
                      '--artifact', image, '--transport', diff,
                      '--signer', payload['signer_key_id'] + '=' + json.dumps(run.patch_key[1]))
    run.command('approve-native-patch', command)
    envelope = p4.json_file(output)
    signed = wire.verify_statement(envelope, run.authority, int(time.time()), registering=True)
    require(signed.payload == payload, 'Different signed native patch')
    return envelope, signed


def _check_patches(run, expected):
    rows = run.api.send('GET', run.release_route + '/patches')['patches']
    require(len(rows) == len(expected), 'Unexpected number of Android patches')
    for patch in expected.values():
        matches = [row for row in rows if row['patch_id'] == patch['patch_id']]
        require(len(matches) == 1, 'Missing or duplicate Android patch')
        row = matches[0]
        require(type(row['patch_id']) is int and type(row['patch_number']) is int and
                row['patch_number'] == patch['patch_number'] and row['release_id'] == run.receipt['release_id'] and
                row['is_rolled_back'] is patch['is_rolled_back'] and len(row['artifacts']) == 1,
                'Go service recorded a different patch or eligibility')
        artifact = row['artifacts'][0]
        require(artifact['id'] == patch['artifact_id'] and artifact['patch_id'] == patch['patch_id'] and
                artifact['arch'] == ARCH and artifact['platform'] == 'android' and
                artifact['hash'] == patch['artifact_sha256'] and artifact['size'] == patch['transport_size'],
                'Go service recorded a different native artifact')


def eligibility(run, variant, action):
    _service(run)
    require(variant in run.patches and action in ('rollback', 'rollforward'), 'Unexpected patch action or variant')
    patch = run.patches[variant]
    require(patch['is_rolled_back'] is (action == 'rollforward'), 'Unexpected initial patch eligibility')
    patch_id = str(patch['patch_id'])
    receipt = _mutation(run, 'patch-eligibility', run.release_route + '/patches/' + patch_id + '/' + action,
                        action=action, expected={'patch_id': patch_id, 'action': action})
    updated = {**patch, 'is_rolled_back': action == 'rollback'}
    _check_patches(run, {**run.patches, variant: updated})
    run.patches[variant] = updated
    run.event('patch-eligibility', variant=variant, **receipt)
    return receipt


def publish(run, artifacts, variant=VARIANT):
    _service(run)
    require((variant == VARIANT and not run.patches) or (variant == SECOND and set(run.patches) == {VARIANT}),
            'Expected paid-first followed by paid-second')
    image, hash_key = ((artifacts.paid, 'paid_sha256') if variant == VARIANT else
                       (artifacts.paid_second, 'paid_second_sha256'))
    image_hash = run.payload_hashes[hash_key]
    require(run.distribution == artifacts.apk and
            _scope(run, artifacts) == {'release': run.authority.release, 'target': run.target} and
            digest(image) == image_hash != run.target['base_artifact_hash'] and
            all(item['artifact_sha256'] != image_hash for item in run.patches.values()),
            'Built APK or native images changed, or paid image is identical')
    run.verify_android_yaml(artifacts.apk, expected=run.installed_yaml)
    directory = run.work / ('publish-' + variant)
    directory.mkdir(mode=0o700)
    diff = directory / 'native.patch'
    run.command('rust-native-diff', [run.patch_tool, artifacts.base, image, diff])
    reserved = _mutation(run, 'reserve', run.release_route + '/patches')
    patch_id, number = reserved['patch_id'], reserved['patch_number']
    require(all(int(patch_id) > item['patch_id'] and int(number) > item['patch_number']
                for item in run.patches.values()), 'Expected increasing patch IDs and numbers')
    envelope, signed = _statement(run, variant, image, number, directory, diff)
    payload = signed.payload
    publication = dict(variant=variant, patch_id=int(patch_id), patch_number=int(number),
                       statement_sha256=signed.digest, artifact_sha256=payload['artifact']['sha256'],
                       transport_sha256=payload['transport']['sha256'])
    require(publication['artifact_sha256'] == image_hash and digest(artifacts.base) == run.target['base_artifact_hash']
            and all(item['statement_sha256'] != signed.digest and
                    item['transport_sha256'] != publication['transport_sha256'] for item in run.patches.values()),
            'Native patch inputs changed or a previous statement or transport was reused')
    route = run.app_route + '/patches/' + patch_id + '/artifacts'
    record = _mutation(run, 'artifact-create', route, statement=envelope,
                       expected={'statement_sha256': signed.digest})
    _upload(run, record['upload_url'], 'patches', diff, payload['transport'])
    _mutation(run, 'artifact-finalize', route + '/' + record['artifact_id'] + '/finalize',
              expected={'statement_sha256': signed.digest, 'artifact_id': record['artifact_id']})
    _mutation(run, 'patch-eligibility', run.release_route + '/patches/' + patch_id + '/promote',
              action='promote', expected={'patch_id': patch_id, 'action': 'promote'})
    _mutation(run, 'mapping', run.release_route + '/variants/' + variant, method='PUT',
              platform='android', arch=ARCH, channel='stable', license_type='paid', expected_mapping_revision='0',
              target={'kind': 'patch', 'patch_number': number, 'artifact_hash': payload['artifact']['sha256'],
                      'encryption': payload['encryption'], 'artifact_key_id': None},
              expected={'mapping_revision': '1'})
    patch = dict(publication, artifact_id=int(record['artifact_id']), transport_size=int(payload['transport']['size']),
                 is_rolled_back=False)
    _check_patches(run, {**run.patches, variant: patch})
    run.patches[variant] = patch
    run.event('published-patch', **publication)
    return publication


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Verify an Android APK snapshot for the independent P6 issuer')
    for name in ('primary', 'scope', 'expected', 'flutter'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    sys.stdout.buffer.write(_verify(args.primary, p4.json_file(args.scope), p4.json_file(args.expected), args.flutter))
