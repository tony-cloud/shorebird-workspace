#!/usr/bin/env python3
"""Replay unsigned Android paid-transition and repair receipts for SQLite and PostgreSQL."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import uuid

from p4_matrix import SOURCES, InvalidEvidence, decode, digest, positive, require
from p6_android_transition_evidence import check_transitions
from verify_p6_acceptance_gate import evaluate_acceptance


TARGET = 'android-arm64:hardened'
SCOPE = 'Direct test APK, local Go API, disposable keys and ARM64 emulator only.'
SHARED = ('source', 'fixture_revision', 'fixture_archive_sha256', 'fixture_engine_sha256',
          'packaged_engine_sha256', 'toolchain_id', 'server_build', 'server_sha256', 'root_sha256',
          'patch_tool_sha256')
SEPARATE = ('app_id', 'patch_signer_key_id', 'apk_sha256', 'statement_sha256', 'repair_sha256')
FIELDS = {*SHARED, *SEPARATE, 'schema', 'version', 'scope', 'cleanup', 'database',
          'base_sha256', 'paid_sha256', 'app_uid', 'process_ids', 'distinct_processes',
          'offline_paid_launch', 'grant_observations', 'installed_grant', 'enrollment_operations',
          'paid_operations'}
TRANSITION_FIELDS = (FIELDS - {'offline_paid_launch', 'grant_observations', 'enrollment_operations',
                               'paid_operations'}) | {
    'apk_size', 'manifest_sha256', 'paid_second_sha256', 'publications', 'transitions'}


def check_inputs(driver, fixture, repair):
    version = fixture.get('version')
    fields = TRANSITION_FIELDS if version == 2 else FIELDS
    require(positive(version) and version in (1, 2) and set(fixture) == fields
            and fixture['schema'] == 'open-shorebird.p6-android-fixture' and fixture['scope'] == SCOPE
            and fixture['cleanup'] == repair['cleanup'] == 'complete', 'unexpected fixture schema, scope or cleanup')
    require(all(digest(fixture[k]) for k in fields if k.endswith('_sha256'))
            and fixture['base_sha256'] != fixture['paid_sha256']
            and fixture['apk_sha256'] == repair['artifact_sha256']
            and fixture['packaged_engine_sha256'] == repair['engine_sha256']
            and fixture['toolchain_id'] == repair['release']['toolchain_id']
            and all(re.fullmatch('sha256:[0-9a-f]{64}', fixture[k]) for k in ('toolchain_id', 'patch_signer_key_id'))
            and str(uuid.UUID(fixture['app_id'])) == fixture['app_id'], 'invalid application or runtime identity')
    source, build, database = fixture['source'], fixture['server_build'], fixture['database']
    require(set(source) == {*SOURCES, 'depot_tools'} and source['workspace'] == repair['source']
            and re.fullmatch('[0-9a-f]{40}', fixture['fixture_revision'])
            and all(set(item) == {'head', 'dirty'} and re.fullmatch('[0-9a-f]{40}', item['head'])
                    and type(item['dirty']) is bool for item in source.values()), 'invalid source revisions')
    require(set(build) <= {'vcs_revision', 'vcs_modified', 'go_version', 'sqlite_module_version'}
            and build['vcs_modified'] is False and build['vcs_revision'] == source['shorebird-server']['head']
            and re.fullmatch(r'go\d+\.\d+(?:\.\d+)?', build['go_version'])
            and database['driver'] == driver, 'wrong server build or database')
    if driver == 'sqlite':
        expected = {'driver': driver}
        if 'sqlite_module_version' in build:
            version = build['sqlite_module_version']
            require(re.fullmatch(r'v\d+(?:\.\d+)+', version), 'invalid SQLite module version')
            expected['module'] = 'modernc.org/sqlite ' + version
        require(database == expected, 'SQLite module differs from server build')
    else:
        require(set(database) == {'driver', 'version', 'mode'} and database['mode'] == 'private throwaway server'
                and re.match(r'postgres \(PostgreSQL\) \d+(?:\.\d+)+(?: |$)', database['version']),
                'invalid disposable PostgreSQL server')


def check_delivery(fixture, repair):
    grant, probe = repair['installed_grant'], repair['unsigned_statement_probe']
    require(fixture['installed_grant'] == grant and fixture['statement_sha256'] == probe['statement_sha256']
            and fixture['grant_observations'] == dict.fromkeys(('assignment', 'signed_check', 'offline_recovery'), grant),
            'paid assignment, signed selection or offline recovery differs from repair')
    # Begin and complete enrollment each refresh the installed authority.
    for field, expected in (('enrollment_operations', ['authority', 'authority', 'challenge', 'redeem']),
                            ('paid_operations', ['authority', 'check', 'delivery', 'challenge', 'redeem'])):
        operations = fixture[field]
        require(operations == [[name, 200] for name in expected]
                and all(type(status) is int for _, status in operations), f'unexpected {field}')
    pids = fixture['process_ids']
    require(positive(fixture['app_uid']) and 10000 <= fixture['app_uid'] <= 19999
            and isinstance(pids, list) and all(positive(pid) for pid in pids)
            and positive(fixture['distinct_processes'])
            and fixture['distinct_processes'] == len(set(pids)) == len(pids) == 10
            and pids[5:] == [event['process_id'] for event in [probe, *repair['launches']]],
            'invalid app UID or process sequence')
    offline = fixture['offline_paid_launch']
    patch = int(grant['patch_number'])
    require(all(positive(offline[k]) for k in ('process_id', 'running', 'next'))
            and offline == dict(running=patch, next=patch, rendered_content='paid-first', process_id=pids[4]),
            'offline launch did not recover the installed paid patch')


def replay(driver, directory):
    raw = (directory / 'p6-android-repair.json').read_bytes()
    repair = decode(raw)
    fixture = decode((directory / 'p6-android-fixture.json').read_bytes())
    saved = decode((directory / 'p6-android-gate.json').read_bytes())
    require(fixture['repair_sha256'] == sha256(raw).hexdigest(), 'repair file digest mismatch')
    report = evaluate_acceptance(require_in_place_repair=True, lifecycles=[(TARGET, repair, False, False)])
    target = report['targets'][TARGET]
    require(json.dumps(report, sort_keys=True) == json.dumps(saved, sort_keys=True)
            and report['valid'] and report['production_ready_targets'] == [] and report['p4_matrix_status'] == 'missing'
            and target['tier'] == 'emulator-or-vm-dev-keys' and target['lifecycle_passed']
            and target['export_surface_passed'] and target['in_place_repair_data_preserved'],
            'saved gate differs from replay or Android repair failed')
    check_inputs(driver, fixture, repair)
    if fixture['version'] == 2:
        check_transitions(fixture, repair)
    else:
        check_delivery(fixture, repair)
    return {**fixture, 'signer_certificate_sha256': repair['signer_certificate_sha256'],
            'grant_sha256': repair['installed_grant']['grant_sha256']}


def check_independent_transitions(first, second):
    def identities(run, field):
        return {row['signed_check'][field] for row in run['transitions']
                if row['signed_check'] and row['signed_check'][field]}

    for field in ('target_id', 'delegation_sha256', 'client_id_hash', 'binding_sha256'):
        require(first['transitions'][1]['scope'][field] != second['transitions'][1]['scope'][field],
                f'reused {field} across databases')
    for field in ('statement_sha256', 'transport_sha256', 'grant_sha256'):
        require(identities(first, field).isdisjoint(identities(second, field)), f'reused {field} across databases')


def verify_pair(sqlite, postgres, *, require_transitions=False):
    first, second = replay('sqlite', sqlite), replay('postgres', postgres)
    version = first['version']
    require(version == second['version'], 'mixed Android fixture versions')
    require(not require_transitions or version == 2, 'paid transitions require two v2 Android fixtures')
    for field in SHARED:
        require(first[field] == second[field], f'different {field} across databases')
    separate = (*SEPARATE, 'signer_certificate_sha256', 'grant_sha256')
    for field in separate:
        require(first[field] != second[field], f'reused {field} across databases')
    run_fields = ('database', *separate, 'base_sha256', 'paid_sha256')
    if version == 2:
        run_fields += ('paid_second_sha256', 'publications', 'distinct_processes', 'installed_grant')
        check_independent_transitions(first, second)
    return {'schema': 'open-shorebird.p6-android-pair', 'version': version, 'valid': True, 'scope': SCOPE,
            'tier': 'emulator-or-vm-dev-keys', 'production_ready_targets': [], 'p4_matrix_status': 'missing',
            'shared': {key: first[key] for key in SHARED},
            'runs': [{key: run[key] for key in run_fields} for run in (first, second)]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--sqlite', type=Path, required=True)
    parser.add_argument('--postgres', type=Path, required=True)
    parser.add_argument('--require-transitions', action='store_true',
                        help='require both fixtures to contain v2 paid-transition evidence')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        report = verify_pair(args.sqlite, args.postgres, require_transitions=args.require_transitions)
        rendered = json.dumps(report, indent=2, sort_keys=True) + '\n'
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding='utf-8')
    except InvalidEvidence as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    except (OSError, KeyError, AttributeError, IndexError, TypeError, ValueError, OverflowError, RecursionError):
        print('error: incomplete or malformed Android fixture pair or inaccessible file', file=sys.stderr)
        return 1
    print(rendered, end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
