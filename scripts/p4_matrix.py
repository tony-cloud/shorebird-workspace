#!/usr/bin/env python3
"""Summarize four P4 lifecycle evidence pairs offline. Inputs are unsigned."""

import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import sys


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


def stages(runtime):
    apple = runtime == 'interpreter'
    installed = 'installed-macos-dalimaster' if apple else 'installed-android'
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
    numbers = {'base': 0}
    marker = generation = None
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

    def launch(content, *, fault=None, offline=False, race=False, tampered=False):
        nonlocal marker
        app = take('app-observation')
        if marker is None:
            marker = app['app_data_sha256']
            require(digest(marker), 'invalid app data digest')
        require(app['app_data_sha256'] == marker and app['content'] == content
                and type(app['running']) is int and app['running'] == numbers[content]
                and type(app['next']) is int and app['next'] >= 0, 'unexpected installed app state')
        if not tampered:
            require(app['integrity']['outcome'] in ('passed', 'unknown'), 'unexpected admission refusal')
        # The race observer reads the process directly, without recording a traffic summary.
        if not race:
            traffic = take('device-traffic-summary')
            require(traffic['fault'] == fault, 'different launch fault')
            if fault in ('wrong-signer', 'downgrade'):
                check_refusal_traffic(traffic)
            if offline or tampered:
                require(traffic['attempts'] == traffic['operations'] == [], 'unexpected device traffic')
        return app

    def signed(content):
        check = take('signed-device-check')
        outcome = 'base' if content == 'base' else 'patch'
        number = None if content == 'base' else str(numbers[content])
        require(type(check['request_protocol']) is int and check['request_protocol'] == 3
                and check['request_datatypes'] == request_types and check['generation'] == generation
                and check['target'] == check['outcome'] == outcome and check['patch_number'] == number
                and digest(check['grant_sha256']), 'invalid protocol-3 selection')
        return check

    def installed(app, check):
        state = app['selection']
        require(re.fullmatch('[1-9][0-9]{0,18}', check['epoch'])
                and all(state[key] == check[key] for key in ('generation', 'epoch', 'grant_sha256', 'patch_number')),
                'installed grant differs from signed selection')

    def paid(before, after):
        app = launch(before)
        check = signed(after)
        operations = check['operations']
        require(app['next'] == numbers[after] and ['redeem', 200] in operations
                and ['delivery', 200] in operations, 'paid patch was not provisioned')
        installed(app, check)
        installed(launch(after), check)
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
            if phase == 'clean-installed-signed-base':
                require(app['integrity']['outcome'] == 'passed', 'initial BASE admission did not pass')
            signed('base')
        elif phase == 'stock-patch-finalization-and-mapping':
            for variant in ('paid-first', 'paid-second'):
                patch = take('published-patch')
                number = patch['patch_number']
                require(patch['variant'] == variant and positive(number) and number > max(numbers.values()),
                        'invalid published patch number')
                numbers[variant] = number
        elif phase == 'account-binding-and-provider-proof':
            binding = take('authorized-enrollment')
            app = launch('base', fault='capture-enrollment')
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
                launch('base', offline=True)
            refusal = take('refusal-observation')
            require(refusal['provider_callbacks'] == 'unobserved' and refusal['key_metadata'] == 'unchanged'
                    and type(refusal['provisioning_http_attempts']) is int
                    and refusal['provisioning_http_attempts'] == 0, 'unexpected refusal evidence')
        elif phase == 'paid-patch-reconstruction-and-perpetual-offline':
            check = paid('base', 'paid-first')
            installed(launch('paid-first', offline=True), check)
        elif phase.startswith('entitlement-change-'):
            app = launch('paid-first', race=True)
            race = take('entitlement-race')
            barrier = 'publisher-key-response' if apple else 'before-proof-redemption'
            require(app['next'] == 0 and race['barrier'] == barrier and race['redemption_status'] == 403,
                    'invalid entitlement race')
            launch('base')
            signed('base')
        elif phase == 'higher-variant-then-authorized-lower-patch':
            paid('base', 'paid-second')
            paid('paid-second', 'paid-first')
        elif phase == 'stock-rollback-and-rollforward':
            require(take('stock-patch-eligibility')['action'] == 'rollback', 'missing rollback')
            launch('paid-first')
            signed('base')
            launch('base')
            require(take('stock-patch-eligibility')['action'] == 'rollforward', 'missing rollforward')
            paid('base', 'paid-first')
        elif phase == 'bounded-offline-grant-and-expiry':
            launch('paid-first')
            signed('paid-first')
            launch('paid-first', offline=True)
            expired = launch('base', offline=True)
            require(expired['selection']['next_reason'] == 'expired', 'missing offline expiry')
            launch('base')
            signed('base')
            paid('base', 'paid-first')
        elif 'revocation' in phase:
            former = generation
            generation = take('verified-release-authority')['generation']
            rotation = take('online-signer-revocation')
            require(generation == str(int(former) + 1) == rotation['generation']
                    and rotation['prior_key_id'] != rotation['active_key_id'], 'invalid signer rotation')
            missing = phase.startswith('higher-generation-')
            app = launch('paid-first', fault='missing-delivery' if missing else phase)
            operations = signed('paid-first')['operations']
            cold = launch('base', offline=True)
            require(app['next'] == 0, 'revoked patch still selected')
            if missing:
                require(['delivery', 404] in operations and app['selection']['generation'] == generation,
                        'missing unavailable delivery')
            else:
                revoked = take('revocation-before-invalid-selection')
                state = cold['selection']
                require(app['result'] == -1 and revoked['fault'] == phase and revoked['cold_boot'] == 'base'
                        and revoked['former_generation'] == former and revoked['provider_callbacks'] == 'unobserved'
                        and revoked['generation'] == state['generation'] == generation and state['epoch'] == '0'
                        and state['grant_sha256'] is None and state['next_reason'] == 'no_authorization',
                        'invalid revocation observation')
            recovered = launch('base')
            check = signed('paid-first')
            require(['redeem', 200] in check['operations'] and recovered['next'] == numbers['paid-first'],
                    'missing authority recovery')
            installed(launch('paid-first', offline=True), check)
        elif phase.startswith('tampered-signed-'):
            if apple:
                refused = take('macos-interpreter-startup-refusal')
                require(refused['dart_observation'] is False, 'unexpected interpreter startup')
            else:
                refused = launch('base', tampered=True)
            integrity = refused['integrity']
            restored = launch('paid-first', offline=True)
            require(integrity['outcome'] == 'refused' and integrity['code'] == 'config_digest_mismatch'
                    and restored['integrity']['outcome'] == 'passed' and restored['provider']['signing'],
                    'invalid tamper or restore observation')
        require(next(events, None) is None, 'unexpected lifecycle observation')


def check_events(receipt, data):
    runtime, database = receipt['runtime'], receipt['database']
    observations = {name: [] for name in stages(runtime)}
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
        elif kind in OBSERVATIONS:
            require(current, 'observation outside stage')
            if kind in ('app-observation', 'device-traffic-summary', 'signed-device-check'):
                require(row['phase'] == current, 'wrong observation phase')
            if kind == 'verified-release-authority':
                require(row['target_id'] == receipt['target']['id'], 'different release target')
            observations[current].append(row)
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
    check_observations(receipt, observations)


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
    require(database in DATABASES and db['driver'] == database and host['platform'] == platform
            and host['abi'] == abi and host['environment'] in environments
            and target['platform'] == platform and target['arch'] == 'aarch64'
            and target['runtime_profile'] == profile and re.fullmatch('[0-9a-f]{64}', target['id']),
            'wrong host, database or target')
    require(r['stages'] == [{'name': name, 'status': 'passed', 'evidence_class': evidence}
                            for name, evidence in stages(runtime).items()], 'incomplete receipt stages')
    check_events(r, events)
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
    return output, heads, (fixtures, selection, toolchain)


def summarize(pairs):
    require(len(pairs) == 4, 'expected four pairs')
    cells, revisions, targets = {}, {}, set()
    for index, pair in enumerate(pairs, 1):
        try:
            item, heads, inputs = cell(*pair)
        except InvalidEvidence as exc:
            raise ValueError(f'pair {index}: {exc}') from None
        except (OSError, KeyError, TypeError, ValueError, IndexError, OverflowError):
            raise ValueError(f'invalid or incomplete lifecycle evidence in pair {index}') from None
        key = item['runtime'], item['database']
        require(key not in cells, 'duplicate matrix cell')
        require(item['target_id'] not in targets, 'reused release target')
        targets.add(item['target_id'])
        require(revisions.setdefault(key[0], (heads, inputs)) == (heads, inputs),
                'source or toolchain inputs differ within a runtime')
        cells[key] = item
    require(len({heads['shorebird-server'] for heads, _ in revisions.values()}) == 1,
            'server revisions differ')
    return {'schema': 'open-shorebird.p4-matrix', 'version': 1, 'live_gate': 'open',
            'provider_callbacks': 'unobserved', 'cells': [cells[key] for key in sorted(cells)]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pair', nargs=2, type=Path, metavar=('RECEIPT', 'EVENTS'), action='append',
                        required=True, help='repeat for both runtimes on SQLite and PostgreSQL')
    args = parser.parse_args(argv)
    try:
        result = summarize(args.pair)
    except ValueError as exc:
        print(f'p4-matrix: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    sys.exit(main())
