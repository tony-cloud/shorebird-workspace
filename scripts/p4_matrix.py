#!/usr/bin/env python3
"""Summarize P4 lifecycle evidence pairs offline. Inputs are unsigned."""

import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import sys
import uuid


HOSTS = {
    'native-aot': ('android', 'arm64-v8a', 'native-aot', ('emulator',)),
    'interpreter': ('macos', 'darwin-arm64', 'interpreter-full',
                    ('dedicated foreground login', 'Parallels macOS guest via pinned SSH')),
}
DATABASES = ('sqlite', 'postgres')
SOURCES = ('workspace', 'shorebird', 'flutter', 'dart-sdk', 'updater', 'shorebird-server')
OBSERVATIONS = {
    'published-patch', 'app-observation', 'device-traffic-summary', 'signed-device-check',
    'authorized-enrollment', 'enrollment-proof-replay', 'refusal-observation', 'entitlement-race',
    'online-signer-revocation', 'revocation-before-invalid-selection', 'macos-interpreter-startup-refusal',
    'stock-patch-eligibility', 'verified-release-authority',
}


GUARDED_LOGIN = 'guarded foreground login'
GUARDED_STORAGE = 'isolated-user-v1'
GUARDED_BUNDLE = 'org.tonycloud.shorebird-macos-ffi.e787d0300001'
SIGNED_STEPS = {
    'verified-build-dependencies': ('verify-managed-apple-patch', 'verify-managed-apple-macos-full-engine',
                                    'verify-managed-apple-macos-full-gen-snapshot',
                                    'verify-managed-apple-interpreter-cache'),
    'stock-release-and-finalize': ('resolve-disposable-p4-flutter-dependencies',
                                   'stock-interpreter-release', 'stock-prepare-external-host-approval',
                                   'independent-update-authority-approval', 'stock-release-finalize'),
    'stock-patch-finalization-and-mapping': ('stock-patch-paid-first', 'stock-patch-paid-second'),
    'stock-rollback-and-rollforward': ('stock-patch-rollback', 'stock-patch-rollforward'),
}


def stages(runtime, *, disposable=False):
    apple = runtime == 'interpreter'
    installed = 'installed-macos-dalimaster' if apple else 'installed-android'
    if disposable:
        installed = 'installed-macos-disposable'
    package = 'app' if apple else 'apk'
    return {
        'verified-build-dependencies': 'stock-managed-flutter',
        'database-and-https-service': 'actual-go-service',
        'stock-release-and-finalize': 'stock-publisher',
        'clean-installed-signed-base': installed,
        'stock-patch-finalization-and-mapping': 'stock-publisher',
        'paid-assignment-before-enrollment': 'authenticated-api-and-installed-host',
        'account-binding-and-provider-proof': installed,
        'invalid-selection-signer-and-protocol': installed,
        'paid-patch-reconstruction-and-perpetual-offline': installed,
        ('entitlement-change-during-publisher-key-resolution' if apple else
         'entitlement-change-between-proof-and-redemption'): installed,
        'higher-variant-then-authorized-lower-patch': installed,
        'stock-rollback-and-rollforward': 'stock-publisher-and-' + installed,
        'bounded-offline-grant-and-expiry': installed,
        'revocation-without-selection': installed,
        'revocation-with-forged-selection': installed,
        'higher-generation-revocation-while-delivery-unavailable': installed,
        f'tampered-signed-{package}-admission-refusal-and-recovery': installed,
    }


class InvalidEvidence(ValueError):
    """Only static, non-sensitive validation messages may be shown to the caller."""


def require(ok, reason):
    if not ok:
        raise InvalidEvidence(reason)


def unique_object(items):
    result = dict(items)
    require(len(result) == len(items), 'duplicate JSON field')
    return result


def invalid_number(_):
    raise ValueError('invalid number')


def decode(data):
    try:
        value = json.loads(data.decode('utf-8'), object_pairs_hook=unique_object,
                           parse_constant=invalid_number)
    except (ValueError, RecursionError):
        raise ValueError('invalid JSON') from None
    require(isinstance(value, dict), 'expected a JSON object')
    return value


def positive(value):
    return type(value) is int and value > 0


def digest(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)


def check_observations(receipt, observations):
    apple = receipt['runtime'] == 'interpreter'
    disposable = 'apple_disposable' in receipt
    numbers = {'base': 0}
    statements = {}
    artifacts = {}
    marker = generation = enrolled_provider = traffic = None
    request_types = dict.fromkeys((
        'app_id', 'release_version', 'platform', 'arch', 'runtime_profile', 'base_artifact_hash',
        'toolchain_id', 'security_profile', 'manifest_sha256', 'client_id_hash', 'channel', 'nonce',
    ), 'str')
    request_types.update(prior='dict', diversification_profile_id='NoneType',
                         host_abi_hash='str' if apple else 'NoneType')

    def take(kind):
        row = next(events, None)
        require(row and row['type'] == kind, 'missing or out-of-order lifecycle observation')
        return row

    def check_refusal_traffic(row):
        blocked = {'challenge', 'redeem', 'delivery'}
        operations = row['operations']
        require(isinstance(operations, list) and ['check', 200] in operations
                and all(name not in blocked for name, _ in operations), 'refusal reached provisioning')
        if row['type'] == 'device-traffic-summary':
            attempts = row['attempts']
            require(isinstance(attempts, list) and attempts.count('check') == 1 and blocked.isdisjoint(attempts),
                    'unexpected refusal attempts')

    def launch(content, *, fault=None, offline=False, race=False, tampered=False, probe=False):
        nonlocal marker, traffic
        app = take('app-observation')
        if marker is None:
            marker = app['app_data_sha256']
            require(digest(marker), 'invalid app data digest')
            if 'apple_disposable' in receipt:
                require(marker == sha256(app['nonce'].encode()).hexdigest(), 'different initial launch marker')
        if 'apple_disposable' in receipt:
            expected = 'probe' if offline or probe else 'enroll' if fault == 'capture-enrollment' else 'update'
            provider = app['provider']
            require(app['guarded_action'] == expected and provider['store'] == 'AppleDataProtectionKeychain'
                    and provider['group'] == receipt['host']['app_group']
                    and provider['signing'] in ([], ['secure_enclave_reported'], ['device_local_keychain'])
                    and provider['wrapping'] in ([], ['device_local_keychain'])
                    and type(provider['wrapped_entries']) is int and provider['wrapped_entries'] >= 0
                    and bool(provider['wrapped_entries']) == bool(provider['wrapping']),
                    'unexpected guarded launch or provider')
            if expected == 'probe':
                require(app['result'] is None and app['rendered_content'] == content,
                        'missing rendered probe content')
        require(app['app_data_sha256'] == marker and app['content'] == content
                and type(app['running']) is int and app['running'] == numbers[content]
                and type(app['next']) is int and app['next'] >= 0, 'unexpected installed app state')
        if 'apple_disposable' in receipt:
            require(app['integrity']['outcome'] == 'passed'
                    and app['integrity']['source'] == 'shorebird_integrity_status',
                    'missing guarded macOS integrity confirmation')
        elif not tampered:
            require(app['integrity']['outcome'] in ('passed', 'unknown'), 'unexpected admission refusal')
        # The race observer reads the process directly, without recording a traffic summary.
        if not race:
            traffic = take('device-traffic-summary')
            require(traffic['fault'] == fault, 'different launch fault')
            if fault in ('wrong-signer', 'downgrade'):
                check_refusal_traffic(traffic)
            if offline or tampered:
                require(traffic['attempts'] == traffic['operations'] == [], 'unexpected device traffic')
        if offline and 'apple_disposable' in receipt:
            cold = take('offline-apple-launch')
            require(cold['owned_update_and_publisher_services'] == 'stopped'
                    and cold['process_id'] == app['process_id'] and app['integrity']['outcome'] == 'passed',
                    'missing isolated offline launch')
        return app

    def signed(content):
        check = take('signed-device-check')
        outcome = 'base' if content == 'base' else 'patch'
        number = None if content == 'base' else str(numbers[content])
        require(type(check['request_protocol']) is int and check['request_protocol'] == 3
                and check['request_datatypes'] == request_types and check['generation'] == generation
                and check['target'] == check['outcome'] == outcome and check['patch_number'] == number
                and digest(check['grant_sha256']), 'invalid protocol-3 selection')
        if disposable:
            require(check['statement_sha256'] == statements.get(content)
                    and check['installed_sha256'] == artifacts.get(content),
                    'signed selection differs from published interpreter artifact')
            require(check['operations'] == traffic['operations']
                    and traffic['attempts'] == [name for name, _ in check['operations']],
                    'signed check differs from device traffic')
        return check

    def installed(app, check):
        state = app['selection']
        require(re.fullmatch('[1-9][0-9]{0,18}', check['epoch'])
                and all(state[key] == check[key] for key in ('generation', 'epoch', 'grant_sha256', 'patch_number')),
                'installed grant differs from signed selection')

    def publisher(variant=None):
        if 'apple_disposable' not in receipt:
            return
        witness = take('publisher-key-requests')
        count = witness['http_requests']
        returned = witness['completed_key_response_statements']
        resolutions = witness['authorized_and_denied_resolutions']
        require(witness['phase'] == phase and type(count) is int
                and witness['provider_ca_sha256'] == receipt['inputs']['interpreter_provider_ca_sha256']
                and isinstance(returned, list) and isinstance(resolutions, list)
                and len(returned) == len(resolutions) == count,
                'invalid publisher key resolution evidence')
        if variant is None:
            require(count == 0, 'refusal reached the publisher key service')
        else:
            statement = statements[variant]
            require(count > 0 and all(value == statement for value in returned)
                    and all(row == dict(status=200, statement_sha256=statement) for row in resolutions),
                    'publisher resolved a different interpreter statement')

    def provisioned(app, check, after, *, activated=None):
        operations = check['operations']
        require(app['next'] == numbers[after] and ['redeem', 200] in operations,
                'paid patch was not provisioned')
        if disposable:
            require(type(app['result']) is int and app['result'] == 1 and app['selection']['next_reason'] == 'ready'
                    and app['provider']['wrapping'] and positive(app['provider']['wrapped_entries']),
                    'paid macOS update lacks a ready patch or stored wrapped key')
        installed(app, check)
        if ['delivery', 200] not in operations:
            require(disposable and activated is not None and 'delivery' not in traffic['attempts']
                    and all(check[key] == activated[key] for key in
                            ('generation', 'statement_sha256', 'installed_sha256', 'patch_number'))
                    and int(check['epoch']) > int(activated['epoch'])
                    and check['grant_sha256'] != activated['grant_sha256']
                    and all(traffic['attempts'].count(name) == 1 and [name, 200] in operations
                            for name in ('authority', 'check', 'challenge', 'redeem')),
                    'missing fresh transfer or authenticated regrant of previously activated bytes')
        publisher(after)

    def paid(before, after, *, activated=None):
        app = launch(before)
        check = signed(after)
        provisioned(app, check, after, activated=activated)
        installed(launch(after, probe=True), check)
        return check

    for phase, rows in observations.items():
        events = iter(rows)
        if phase == 'stock-release-and-finalize':
            generation = take('verified-release-authority')['generation']
            require(re.fullmatch('[1-9][0-9]{0,18}', generation), 'invalid initial generation')
        elif phase in ('clean-installed-signed-base', 'paid-assignment-before-enrollment'):
            app = launch('base')
            require(type(app['result']) is int and app['result'] == 0 and not app['provider']['signing'],
                    'invalid initial BASE launch')
            if 'apple_disposable' in receipt:
                require(not app['provider']['wrapping'], 'unexpected pre-enrollment wrapping key')
            if phase == 'clean-installed-signed-base':
                require(app['integrity']['outcome'] == 'passed', 'initial BASE admission did not pass')
            signed('base')
        elif phase == 'stock-patch-finalization-and-mapping':
            for variant in ('paid-first', 'paid-second'):
                if 'apple_disposable' in receipt:
                    artifact = take('verified-interpreter-artifact')
                    statement = artifact['statement_sha256']
                    require(artifact['variant'] == variant and digest(statement) and statement not in statements.values()
                            and digest(artifact['artifact_sha256']),
                            'invalid published interpreter statement')
                    statements[variant] = statement
                    artifacts[variant] = artifact['artifact_sha256']
                patch = take('published-patch')
                number = patch['patch_number']
                require(patch['variant'] == variant and positive(number) and number > max(numbers.values()),
                        'invalid published patch number')
                numbers[variant] = number
        elif phase == 'account-binding-and-provider-proof':
            binding = take('authorized-enrollment')
            app = launch('base', fault='capture-enrollment')
            enrolled_provider = app['provider']
            replay = take('enrollment-proof-replay')
            require(re.fullmatch('[1-9][0-9]{0,18}', binding['binding_revision'])
                    and re.fullmatch('p256-sha256:[0-9a-f]{64}', binding['installation_key_id'])
                    and app['result'] is True and app['provider']['signing'] and not app['provider']['wrapping']
                    and replay['status'] == 403 and replay['code'] == 'challenge_invalid',
                    'invalid enrollment or replay observation')
        elif phase == 'invalid-selection-signer-and-protocol':
            for fault in ('wrong-signer', 'downgrade'):
                app = launch('base', fault=fault)
                require(app['result'] == -1 and app['next'] == 0, 'invalid refusal result')
                check_refusal_traffic(signed('paid-first'))
                cold = launch('base', offline=True)
                publisher()
                if 'apple_disposable' in receipt:
                    require(app['provider'] == cold['provider'] == enrolled_provider,
                            'refusal changed the enrolled provider metadata')
            refusal = take('refusal-observation')
            require(refusal['provider_callbacks'] == 'unobserved' and refusal['key_metadata'] == 'unchanged'
                    and type(refusal['provisioning_http_attempts']) is int
                    and refusal['provisioning_http_attempts'] == 0, 'unexpected refusal evidence')
        elif phase == 'paid-patch-reconstruction-and-perpetual-offline':
            check = paid('base', 'paid-first')
            installed(launch('paid-first', offline=True), check)
        elif phase.startswith('entitlement-change-'):
            app = launch('paid-first', race=True)
            publisher('paid-second')
            race = take('entitlement-race')
            barrier = 'publisher-key-response' if apple else 'before-proof-redemption'
            require(app['next'] == 0 and race['barrier'] == barrier and race['redemption_status'] == 403,
                    'invalid entitlement race')
            launch('base')
            signed('base')
        elif phase == 'higher-variant-then-authorized-lower-patch':
            paid('base', 'paid-second')
            activated = paid('paid-second', 'paid-first')
        elif phase == 'stock-rollback-and-rollforward':
            require(take('stock-patch-eligibility')['action'] == 'rollback', 'missing rollback')
            launch('paid-first')
            signed('base')
            launch('base', probe=True)
            require(take('stock-patch-eligibility')['action'] == 'rollforward', 'missing rollforward')
            activated = paid('base', 'paid-first', activated=activated)
        elif phase == 'bounded-offline-grant-and-expiry':
            launch('paid-first')
            signed('paid-first')
            launch('paid-first', offline=True)
            expired = launch('base', offline=True)
            require(expired['selection']['next_reason'] == 'expired', 'missing offline expiry')
            launch('base')
            signed('base')
            paid('base', 'paid-first', activated=activated)
        elif 'revocation' in phase:
            former = generation
            generation = take('verified-release-authority')['generation']
            rotation = take('online-signer-revocation')
            require(generation == str(int(former) + 1) == rotation['generation']
                    and rotation['prior_key_id'] != rotation['active_key_id'], 'invalid signer rotation')
            missing = phase.startswith('higher-generation-')
            variant = 'paid-second' if disposable and missing else 'paid-first'
            app = launch('paid-first', fault='missing-delivery' if missing else phase)
            selected = signed(variant)
            operations = selected['operations']
            cold = launch('base', offline=True)
            require(app['next'] == 0, 'revoked patch still selected')
            if missing:
                require(['delivery', 404] in operations and app['selection']['generation'] == generation,
                        'missing unavailable delivery')
                if disposable:
                    require(all(name not in ('challenge', 'redeem') for name, _ in operations),
                            'unavailable delivery reached provisioning')
                    for observed in (app, cold):
                        installed(observed, selected)
                        require(observed['next'] == 0 and observed['selection']['next_reason'] == 'content_unavailable',
                                'missing cold fallback for unavailable content')
                    publisher()
            else:
                publisher()
                revoked = take('revocation-before-invalid-selection')
                state = cold['selection']
                require(app['result'] == -1 and revoked['fault'] == phase and revoked['cold_boot'] == 'base'
                        and revoked['former_generation'] == former and revoked['provider_callbacks'] == 'unobserved'
                        and revoked['generation'] == state['generation'] == generation and state['epoch'] == '0'
                        and state['grant_sha256'] is None and state['next_reason'] == 'no_authorization',
                        'invalid revocation observation')
            recovered = launch('base')
            check = signed(variant)
            if disposable and missing:
                require(check['grant_sha256'] == selected['grant_sha256'] and check['epoch'] == selected['epoch'],
                        'recovery changed the unavailable grant')
                provisioned(recovered, check, variant)
            else:
                require(['redeem', 200] in check['operations'] and recovered['next'] == numbers[variant],
                        'missing authority recovery')
            installed(launch(variant, offline=True), check)
        elif phase.startswith('tampered-signed-'):
            if apple:
                refused = take('macos-interpreter-startup-refusal')
                require(refused['dart_observation'] is False, 'unexpected interpreter startup')
            else:
                refused = launch('base', tampered=True)
            integrity = refused['integrity']
            restored = launch('paid-second' if disposable else 'paid-first', offline=True)
            if disposable:
                installed(restored, check)
            require(integrity['outcome'] == 'refused' and integrity['code'] == 'config_digest_mismatch'
                    and restored['integrity']['outcome'] == 'passed' and restored['provider']['signing'],
                    'invalid tamper or restore observation')
        require(next(events, None) is None, 'unexpected lifecycle observation')


def check_events(receipt, data):
    runtime, database = receipt['runtime'], receipt['database']
    disposable = 'apple_disposable' in receipt
    observations = {name: [] for name in stages(runtime, disposable=disposable)}
    verified = []
    run_id = None
    pending = None
    nonces = set()
    expected = iter(observations)
    final_stage = next(reversed(observations))
    finished = False
    current = None
    seen = set()
    lines = data.splitlines()
    require(lines and decode(lines[0]) == {
        'type': 'fixture-start', 'runtime': runtime, 'database': database,
    }, 'fixture does not match receipt')
    for line in lines[1:]:
        row = decode(line)
        kind = row['type']
        require(isinstance(kind, str) and kind and kind != 'fixture-start', 'invalid event stream')
        if kind == 'stage-start':
            require(current is None and row['phase'] == next(expected, False)
                    and isinstance(row['phase'], str), 'unexpected stage')
            current = row['phase']
        elif kind == 'stage-finish':
            require(pending is None, 'unmatched guarded macOS launch at stage finish')
            require(current and current == row['phase'] and row['status'] == 'passed',
                    'missing or unsuccessful stage')
            finished = current == final_stage
            current = None
        elif kind == 'service-start' and row['step'] == 'go-service':
            # Transferred guest files retain the source work directory in both records.
            cwd_raw = row['cwd']
            expected_obs = (
                str(PurePosixPath(cwd_raw) / 'events.ndjson')
                if isinstance(cwd_raw, str) and '/' in cwd_raw and '\\' not in cwd_raw
                else str(Path(cwd_raw) / 'events.ndjson')
            )
            require(expected_obs == receipt['observations'],
                    'different work directory')
        elif kind == 'go-health':
            require(row['database'] == database and row['status'] == 'ready'
                    and row['storage'] == 'Local filesystem', 'different service backend')
        elif kind == 'guarded-apple-launch':
            nonce, action = row['nonce'], row['action']
            require(disposable and run_id is None and pending is None and positive(row['process_id'])
                    and 'sandbox_profile_sha256' not in row and row['sandbox_policy'] == 'signed-app-sandbox-v1'
                    and positive(row['uid']) and row['uid'] == receipt['host']['uid']
                    and row['bundle_id'] == receipt['host']['bundle_id']
                    and row['container_verified'] is True and row['outside_read_denied'] is True
                    and row['outside_write_denied'] is True
                    and row['storage_mode'] == GUARDED_STORAGE
                    and row['engine_code_sha256'] == receipt['apple_disposable']['engine_code_sha256']
                    and re.fullmatch('[a-f0-9]{32}', nonce) and nonce not in nonces
                    and ((current and action in ('update', 'probe', 'enroll', 'refused-update'))
                         or (finished and current is None and action == 'cleanup')),
                    'invalid guarded macOS launch')
            pending = row
            nonces.add(nonce)
        elif kind in OBSERVATIONS or (disposable and kind in (
                'offline-apple-launch', 'publisher-key-requests', 'verified-interpreter-artifact')):
            require(current, 'observation outside stage')
            if disposable and kind in ('app-observation', 'macos-interpreter-startup-refusal'):
                require(pending and all(pending[key] == row[key] for key in ('nonce', 'process_id'))
                        and (pending['action'] == 'refused-update') == (kind == 'macos-interpreter-startup-refusal'),
                        'macOS observation does not match the guarded process')
                row['guarded_action'] = pending['action']
                pending = None
            if kind in ('app-observation', 'device-traffic-summary', 'signed-device-check'):
                require(row['phase'] == current, 'wrong observation phase')
            if kind == 'verified-release-authority':
                require(row['target_id'] == receipt['target']['id'], 'different release target')
            observations[current].append(row)
        elif kind == 'protected-apple-inventory-verified' and disposable:
            authority = receipt['apple_cache_authority']
            require(current and all(row[k] == v for k, v in authority.items()),
                    'different signed macOS publisher')
            if row['step'] in SIGNED_STEPS.get(current, ()):
                verified.append((current, row['step']))
        elif kind == 'owned-guarded-apple-state-removed':
            host = receipt['host']
            require(disposable and finished and run_id is None and current is None
                    and all(row[key] == host[key] for key in ('uid', 'bundle_id', 'app_group', 'storage_mode'))
                    and pending and pending['action'] == 'cleanup' and row['cleanup_nonce'] == pending['nonce']
                    and row['app_id'] == receipt['app_id'] and row['keychain_verified'] is True
                    and row['container_preserved'] is True and digest(row['run_id_sha256']),
                    'invalid disposable macOS cleanup')
            run_id = row['run_id_sha256']
        elif kind == 'storage-authorization-observation':
            require(row['authorization_header_seen'] is False and positive(row['requests'])
                    and (current == 'paid-patch-reconstruction-and-perpetual-offline' or finished),
                    'invalid storage observation')
        else:
            continue
        seen.add((current, kind))
    require(current is None and next(expected, None) is None, 'incomplete stages')
    required = {
        ('database-and-https-service', 'service-start'),
        ('database-and-https-service', 'go-health'),
        (None, 'storage-authorization-observation'),
    }
    require(required <= seen, 'missing lifecycle observations')
    if disposable:
        require(run_id and verified == [(phase, step) for phase, steps in SIGNED_STEPS.items() for step in steps],
                'missing signed macOS publisher or cleanup observations')
    check_observations(receipt, observations)
    return run_id


def disposable_inputs(receipt):
    host, app = receipt['host'], receipt['apple_disposable']
    require('dalimaster' not in receipt and host['environment'] == GUARDED_LOGIN
            and isinstance(receipt['app_id'], str) and str(uuid.UUID(receipt['app_id'])) == receipt['app_id']
            and host['storage_mode'] == GUARDED_STORAGE and host['bundle_id'] == GUARDED_BUNDLE
            and positive(host['uid']) and host['team'] == '43FN6K7B4C'
            and re.fullmatch(r'[A-Z0-9]{10}\.' + re.escape(GUARDED_BUNDLE), host['app_group']),
            'invalid disposable macOS identity')
    authority, inputs = receipt['apple_cache_authority'], receipt['inputs']
    scope, dependencies = inputs['producer_scope'], receipt['build_dependencies']
    require(authority['layout'] == 'shorebird-apple-signed-macos-v1'
            and authority['build_uid'] == host['uid'] and authority['scope_sha256'] == scope['sha256']
            and all(digest(authority[key]) for key in ('cli_sha256', 'cli_requirement_sha256',
                    'protected_inventory_sha256', 'deployment_sha256', 'scope_sha256',
                    'sdk_members_sha256', 'overlay_sha256'))
            and scope['scope'] == 'darwin-arm64-macos-arm64-interpreter-full'
            and scope['provenance'] == 'locally-controlled-build' and scope['target'] == 'macos-arm64'
            and scope['host'] == dependencies['host'] == 'darwin-arm64' and digest(scope['producer_record_sha256'])
            and dependencies['catalog_sha256'] == inputs['toolchain']['catalog_sha256']
            and dependencies['resolution'] == 'offline verify-only'
            and {'scripts/p4_guarded_apple.py', 'scripts/p4_signed_macos.py'} <= inputs['fixture_source_sha256'].keys(),
            'invalid signed macOS producer')
    distribution = app['distribution_measurements']
    pinned = ('engine_code_sha256', 'certificate_sha256', 'provisioning_profile_sha256', 'pubspec_lock_sha256')
    stable = ('server_sha256', 'root_sha256', 'release_trust_sha256', 'tls_fixture_manifest_sha256',
              'interpreter_provider_ca_sha256', 'update_ca_sha256')
    require(app['distribution'] == 'Developer ID Application' and distribution['hardened_runtime'] is True
            and digest(distribution['executable_sha256']) and digest(distribution['packaged_yaml_sha256'])
            and app['engine_code_sha256'] == distribution['engine_code_sha256']
            == dependencies['tools']['macos-full-engine']['code_sha256']
            and app['pubspec_lock_sha256'] == inputs['fixture_source_sha256']['testapps/p4_live/macos/pubspec.lock']
            and digest(app['native_inputs_sha256']) and all(digest(app[key]) for key in pinned)
            and all(digest(inputs[key]) for key in stable), 'invalid macOS distribution or trust inputs')
    # Per-run TLS leaves, keys, target IDs and the embedded app and run IDs are intentionally fresh.
    return (authority, scope, host['app_group'], tuple(app[key] for key in pinned),
            tuple(inputs[key] for key in stable))


def cell(receipt_path, events_path):
    raw, events = receipt_path.read_bytes(), events_path.read_bytes()
    r = decode(raw)
    require(r['schema'] == 'open-shorebird.p4-lifecycle-receipt' and type(r['version']) is int
            and r['version'] == 1 and r['evidence_class'] == 'stock-publisher-and-installed-host'
            and r['status'] == 'passed' and r['cleanup'] == 'complete' and r['live_gate'] == 'open'
            and not {'failed_stage', 'cleanup_errors', 'reason'}.intersection(r), 'incomplete receipt')
    runtime, database = r['runtime'], r['database']
    platform, abi, profile, environments = HOSTS[runtime]
    target, host, db = r['target'], r['host'], r['database_runtime']
    disposable = 'apple_disposable' in r
    if disposable:
        require(runtime == 'interpreter', 'disposable app requires the macOS interpreter')
        environments = (GUARDED_LOGIN,)
    require(database in DATABASES and db['driver'] == database and host['platform'] == platform
            and host['abi'] == abi and host['environment'] in environments
            and target['platform'] == platform and target['arch'] == 'aarch64'
            and target['runtime_profile'] == profile and re.fullmatch('[0-9a-f]{64}', target['id']),
            'wrong host, database or target')
    require(r['stages'] == [{'name': name, 'status': 'passed', 'evidence_class': evidence}
                            for name, evidence in stages(runtime, disposable=disposable).items()], 'incomplete receipt stages')
    run_id = check_events(r, events)
    heads = {name: r['workspace_source'][name]['head'] for name in SOURCES}
    inputs = r['inputs']
    fixtures = inputs['fixture_source_sha256']
    selection = inputs['independent_selection_sha256']
    toolchain, build = inputs['toolchain'], inputs['server_build']
    require(all(re.fullmatch('[0-9a-f]{40}', value) for value in heads.values())
            and isinstance(fixtures, dict) and 'scripts/p4_lifecycle.py' in fixtures
            and all(digest(value) for value in fixtures.values()), 'invalid source identity')
    require(digest(selection) and re.fullmatch('sha256:[0-9a-f]{64}', toolchain['toolchain_id'])
            and digest(toolchain['catalog_sha256']) and toolchain['security_profile'] == 'hardened'
            and toolchain['diversification_profile_id'] is None and positive(toolchain['min_delegations_version'])
            and all(re.fullmatch('[0-9a-f]{40}', toolchain[field]) for field in (
                'engine_revision', 'upstream_engine_revision', 'dart_sdk_revision', 'flutter_revision', 'cli_revision',
            )), 'invalid toolchain identity')
    require(build['vcs_revision'] == heads['shorebird-server'] and build['vcs_modified'] is False,
            'different or modified server build')
    output = dict(runtime=runtime, database=database, platform=platform, abi=abi,
                  environment=host['environment'], runtime_profile=profile, target_id=target['id'],
                  receipt_sha256=sha256(raw).hexdigest(), events_sha256=sha256(events).hexdigest())
    if database == 'postgres':
        version = re.match(r'postgres \(PostgreSQL\) ([0-9]+(?:\.[0-9]+)+)(?: |$)', db['version'])
        require(version, 'missing PostgreSQL version')
        output['postgres_version'] = version[1]
    elif 'module' in db or 'sqlite_module_version' in build:
        version = re.fullmatch(r'modernc\.org/sqlite (v[0-9]+(?:\.[0-9]+)+)', db['module'])
        require(version and version[1] == build['sqlite_module_version'], 'invalid SQLite module version')
        output['sqlite_module_version'] = version[1]
    extra = disposable_inputs(r) if disposable else None
    identity = (r['app_id'], run_id) if disposable else None
    return output, heads, (fixtures, selection, toolchain, extra), identity


def summarize(pairs, *, macos_only=False):
    require(len(pairs) == (2 if macos_only else 4),
            'expected two macOS pairs' if macos_only else 'expected four pairs')
    cells, revisions, targets = {}, {}, set()
    app_ids, runs = set(), set()
    for index, pair in enumerate(pairs, 1):
        try:
            item, heads, inputs, identity = cell(*pair)
        except InvalidEvidence as exc:
            raise ValueError(f'pair {index}: {exc}') from None
        except (OSError, KeyError, TypeError, ValueError, IndexError, OverflowError):
            raise ValueError(f'invalid or incomplete lifecycle evidence in pair {index}') from None
        key = item['runtime'], item['database']
        require(not macos_only or key[0] == 'interpreter', 'expected only macOS interpreter pairs')
        require(key not in cells, 'duplicate matrix cell')
        require(item['target_id'] not in targets, 'reused release target')
        targets.add(item['target_id'])
        if identity:
            app_id, run_id = identity
            require(app_id not in app_ids and run_id not in runs, 'reused disposable application or run')
            app_ids.add(app_id)
            runs.add(run_id)
        require(revisions.setdefault(key[0], (heads, inputs)) == (heads, inputs),
                'source or toolchain inputs differ within a runtime')
        cells[key] = item
    require(len({heads['shorebird-server'] for heads, _ in revisions.values()}) == 1,
            'server revisions differ')
    result = {'schema': 'open-shorebird.p4-matrix', 'version': 1, 'live_gate': 'open',
              'provider_callbacks': 'unobserved', 'cells': [cells[key] for key in sorted(cells)]}
    if macos_only:
        result.update(live_gate='closed', macos_gate='open')
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--macos-only', action='store_true',
                        help='verify two macOS pairs while leaving the full matrix gate closed')
    parser.add_argument('--pair', nargs=2, type=Path, metavar=('RECEIPT', 'EVENTS'), action='append',
                        required=True, help='repeat for both runtimes on SQLite and PostgreSQL')
    args = parser.parse_args(argv)
    try:
        result = summarize(args.pair, macos_only=args.macos_only)
    except ValueError as exc:
        print(f'p4-matrix: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    sys.exit(main())
