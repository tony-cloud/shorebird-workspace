"""Replay sanitized Android observations. The live fixture verifies the signed wire messages."""

import re

from p4_matrix import digest, positive, require
import selection_v3 as wire
import selection_v3_schema as schema


BASE, FIRST, SECOND = 'base', 'paid-first', 'paid-second'
CHECK = ['authority', 'check']
PAID = [*CHECK, 'delivery', 'challenge', 'redeem']
ENROLL = ['authority', 'authority', 'challenge', 'redeem']
# Each update runs the previous image until the next cold start.
# stage, running image, next image, updater result, exact service attempts
STAGES = (
    ('clean-base', BASE, BASE, 0, CHECK),
    ('enroll', BASE, BASE, True, ENROLL),
    ('assign-first', BASE, FIRST, 1, PAID),
    ('offline-first', FIRST, FIRST, None, []),
    ('assign-second', FIRST, SECOND, 1, PAID),
    ('offline-second', SECOND, SECOND, None, []),
    ('assign-lower', SECOND, FIRST, 1, PAID),
    ('offline-lower', FIRST, FIRST, None, []),
    ('rollback', FIRST, BASE, 1, CHECK),
    ('offline-base', BASE, BASE, None, []),
    ('rollforward', BASE, BASE, 0, CHECK),
    ('reassign-first', BASE, FIRST, 1, PAID),
    ('offline-regrant', FIRST, FIRST, None, []),
)
ROW_FIELDS = {
    'stage', 'content', 'rendered_content', 'running', 'next', 'result', 'selection', 'provider',
    'nonce', 'process_id', 'app_data_sha256', 'app_uid', 'offline', 'service_attempts',
    'service_operations', 'integrity', 'scope', 'prior', 'signed_check', 'assignment', 'eligibility',
}
PUBLICATION_FIELDS = {'variant', 'patch_id', 'patch_number', 'statement_sha256', 'artifact_sha256', 'transport_sha256'}
STORAGE_CLASSES = {
    'software', 'secure_hardware_reported', 'trusted_environment_reported',
    'strongbox_reported', 'unknown_secure_reported', 'unknown',
}


def counter(value):
    return isinstance(value, str) and re.fullmatch(schema.COUNTER['pattern'], value)


def target_id(fixture):
    release = dict(app_id=fixture['app_id'], release_version='1.0.0+1', security_profile='hardened',
                   toolchain_id=fixture['toolchain_id'], diversification_profile_id=None)
    target = dict(platform='android', arch='aarch64', runtime_profile='native-aot',
                  base_artifact_hash=fixture['base_sha256'], host_abi_hash=None,
                  manifest_sha256=fixture['manifest_sha256'], supplement=None,
                  primary=dict(sha256=fixture['apk_sha256'], size=fixture['apk_size']))
    return wire.target_id(wire.validate('release', release), wire.validate('target', target))


def publications(fixture):
    rows = fixture['publications']
    require(isinstance(rows, list) and len(rows) == 2, 'expected two paid publications')
    for row, variant, field in zip(rows, (FIRST, SECOND), ('paid_sha256', 'paid_second_sha256')):
        require(isinstance(row, dict) and set(row) == PUBLICATION_FIELDS and row['variant'] == variant
                and positive(row['patch_id']) and row['patch_id'] <= schema.MAX_INT
                and positive(row['patch_number']) and row['patch_number'] <= schema.MAX_PATCH_NUMBER
                and row['artifact_sha256'] == fixture[field]
                and all(digest(row[key]) for key in PUBLICATION_FIELDS if key.endswith('_sha256')),
                'invalid paid publication')
    first, second = rows
    require(first['patch_number'] < second['patch_number'] and first['patch_id'] < second['patch_id']
            and first['statement_sha256'] == fixture['statement_sha256']
            and len({fixture['base_sha256'], first['artifact_sha256'], second['artifact_sha256']}) == 3
            and all(first[key] != second[key] for key in ('statement_sha256', 'transport_sha256')),
            'reused or out-of-order paid publication')
    return {FIRST: first, SECOND: second}


def check_processes(fixture, repair, rows):
    entries = [*rows, repair['unsigned_statement_probe'], *repair['launches']]
    pids = fixture['process_ids']
    require(positive(fixture['app_uid']) and 10000 <= fixture['app_uid'] <= 19999
            and isinstance(pids, list) and all(positive(pid) for pid in pids)
            and positive(fixture['distinct_processes'])
            and fixture['distinct_processes'] == len(set(pids)) == len(pids) == len(entries) == 18
            and all(positive(row['process_id']) and row['process_id'] == pid
                    and isinstance(row['nonce'], str) and re.fullmatch('[0-9a-f]{32}', row['nonce'])
                    for row, pid in zip(entries, pids))
            and len({row['nonce'] for row in entries}) == 18,
            'invalid Android UID, process sequence or launch nonce')


def check_provider(provider, stage, after, previous, signing):
    require(isinstance(provider, dict) and set(provider) == {'store', 'signing', 'wrapping', 'wrapped_entries'}
            and provider['store'] == 'AndroidKeyStore'
            and all(isinstance(provider[k], list) and len(provider[k]) <= 8
                    and all(isinstance(item, str) and item in STORAGE_CLASSES for item in provider[k])
                    for k in ('signing', 'wrapping'))
            and type(provider['wrapped_entries']) is int and provider['wrapped_entries'] >= 0
            and bool(provider['wrapped_entries']) == bool(provider['wrapping']),
            'invalid AndroidKeyStore metadata')
    if stage == 'clean-base':
        require(not provider['signing'] and not provider['wrapping'], 'initial BASE already has keys')
    elif stage == 'enroll':
        require(provider['signing'] and not provider['wrapping'], 'unexpected enrollment keys')
    else:
        require(provider['signing'] == signing and (after == BASE or provider['wrapping']),
                'enrolled provider changed or paid wrapping key missing')
        if stage.startswith('offline-') or stage == 'rollforward':
            require(provider == previous, 'provider changed without an update')


def check_signed(row, stage, publication, authority, signer, previous, seen_grants):
    expected_prior = {**authority, 'epoch': previous['epoch'] if previous else '0',
                      'grant_sha256': previous['grant_sha256'] if previous else None}
    require(row['prior'] == expected_prior, 'request prior differs from previous accepted grant')
    check = row['signed_check']
    require(isinstance(check, dict) and counter(check.get('epoch')) and digest(check.get('grant_sha256')),
            'missing signed selection or invalid grant')
    grant = dict(generation=authority['generation'], epoch=check['epoch'], grant_sha256=check['grant_sha256'],
                 patch_number=str(publication['patch_number']) if publication else None)
    expected = dict(**grant, variant_id=publication['variant'] if publication else 'free',
                    license_type='paid' if publication else 'free', patch_signer_key_id=signer if publication else None)
    for field in ('statement_sha256', 'artifact_sha256', 'transport_sha256'):
        expected[field] = publication[field] if publication else None
    require(check == expected and row['assignment'] == (grant if publication else None),
            'signed check differs from publication, authority or assignment')
    if stage == 'rollforward':
        require(grant == previous, 'rollforward changed the BASE grant')
    else:
        require(int(grant['epoch']) > int(expected_prior['epoch']) and grant['grant_sha256'] not in seen_grants,
                'stale epoch or reused grant')
        seen_grants.add(grant['grant_sha256'])
    return grant


def check_transitions(fixture, repair):
    """Validate a JSON-normalized v2 receipt before publication or during offline replay."""
    rows = fixture['transitions']
    require(type(fixture['version']) is int and fixture['version'] == 2
            and isinstance(rows, list) and len(rows) == len(STAGES)
            and all(isinstance(row, dict) and set(row) == ROW_FIELDS for row in rows),
            'missing or unexpected Android transition evidence')
    published = publications(fixture)
    check_processes(fixture, repair, rows)
    numbers = {BASE: 0, FIRST: published[FIRST]['patch_number'], SECOND: published[SECOND]['patch_number']}
    scope = rows[1]['scope']
    require(isinstance(scope, dict) and set(scope) == {
        'target_id', 'generation', 'delegation_sha256', 'client_id_hash', 'binding_revision', 'binding_sha256'}
        and all(digest(scope[k]) for k in ('delegation_sha256', 'client_id_hash', 'binding_sha256'))
        and counter(scope['generation']) and counter(scope['binding_revision'])
        and fixture['manifest_sha256'] == repair['artifact_verification']['manifests'][0]['manifest_sha256']
        and scope['target_id'] == target_id(fixture), 'invalid release target, authority or installation binding')
    clean_scope = dict(scope, binding_revision=None, binding_sha256=None)
    authority = {k: scope[k] for k in ('generation', 'delegation_sha256')}
    grant = previous_provider = signing = None
    seen_grants, requests = set(), set()
    for row, (stage, before, after, result, attempts) in zip(rows, STAGES):
        require(row['stage'] == stage and row['scope'] == (clean_scope if stage == 'clean-base' else scope)
                and positive(row['app_uid']) and row['app_uid'] == fixture['app_uid']
                and row['app_data_sha256'] == repair['expected_data_sentinel_sha256']
                and row['integrity'] == 'passed' and row['content'] == row['rendered_content'] == before
                and type(row['running']) is int and row['running'] == numbers[before]
                and type(row['next']) is int and row['next'] == numbers[after]
                and type(row['result']) is type(result) and row['result'] == result,
                f'unexpected Android state at {stage}')
        require(row['offline'] is (not attempts) and row['service_attempts'] == attempts
                and row['service_operations'] == [[name, 200] for name in attempts]
                and all(type(status) is int for _, status in row['service_operations']),
                f'unexpected service traffic at {stage}')
        check_provider(row['provider'], stage, after, previous_provider, signing)
        previous_provider = row['provider']
        if stage == 'enroll':
            signing = previous_provider['signing']
        eligibility = row['eligibility']
        if stage in ('rollback', 'rollforward'):
            wire.validate('patch-eligibility-response', eligibility)
            require(eligibility['action'] == stage and eligibility['patch_id'] == str(published[FIRST]['patch_id'])
                    and all(eligibility[k] == v for k, v in authority.items())
                    and eligibility['request_id'] not in requests, 'wrong or repeated eligibility receipt')
            requests.add(eligibility['request_id'])
        else:
            require(eligibility is None, 'unexpected eligibility receipt')
        if 'check' in attempts:
            grant = check_signed(row, stage, published.get(after), authority, fixture['patch_signer_key_id'],
                                 grant, seen_grants)
        else:
            require(row['prior'] is row['signed_check'] is row['assignment'] is None,
                    'unexpected selection request or assignment')
        selection = row['selection']
        require(selection == dict(**grant, version=3, next_reason='selected_base' if after == BASE else 'ready')
                and type(selection['version']) is int, f'installed grant differs at {stage}')
    probe = repair['unsigned_statement_probe']
    require(grant == fixture['installed_grant'] == repair['installed_grant']
            and probe['statement_sha256'] == published[FIRST]['statement_sha256']
            and probe['grant_sha256'] == grant['grant_sha256']
            and previous_provider == repair['launches'][0]['provider'] == repair['launches'][-1]['provider'],
            'final paid regrant differs from unsigned probe or repair')
