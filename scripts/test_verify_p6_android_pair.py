"""Replay the archived pair and exercise transition, repair and pair-level checks."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import verify_p6_android_pair as pair
from p6_android_transition_evidence import check_transitions
import selection_v3 as wire


ARCHIVE = Path(__file__).resolve().parents[1] / 'docs/validation/android-paid-3504-20270101'


def encoded(value):
    return (json.dumps(value) + '\n').encode()


def transition_sample(driver):
    """Build synthetic transitions around a genuine repair receipt with a later final epoch."""
    def hashed(label):
        return sha256((driver + label).encode()).hexdigest()

    def read(name):
        return json.loads((ARCHIVE / driver / f'p6-android-{name}.json').read_bytes())

    fixture, repair = read('fixture'), read('repair')
    for key in ('offline_paid_launch', 'grant_observations', 'enrollment_operations', 'paid_operations'):
        del fixture[key]
    probe = repair['unsigned_statement_probe']
    launches = repair['launches']
    installed = repair['installed_grant']
    installed['epoch'] = '6'
    for launch in (launches[0], launches[-1]):
        launch['selection'].update(installed)
    rows = []
    fixture.update(version=2, installed_grant=installed, apk_size='123456',
                   manifest_sha256=repair['artifact_verification']['manifests'][0]['manifest_sha256'],
                   paid_second_sha256=hashed('second'), repair_sha256=sha256(encoded(repair)).hexdigest(),
                   process_ids=[*range(101, 114), probe['process_id'], *(row['process_id'] for row in launches)],
                   distinct_processes=18, transitions=rows)
    first = dict(variant='paid-first', patch_number=1, patch_id=12, artifact_sha256=fixture['paid_sha256'],
                 statement_sha256=fixture['statement_sha256'], transport_sha256=hashed('transfer1'))
    second = dict(variant='paid-second', patch_number=2, patch_id=14, artifact_sha256=fixture['paid_second_sha256'],
                  statement_sha256=hashed('statement2'), transport_sha256=hashed('transfer2'))
    fixture['publications'] = [first, second]
    release = dict(app_id=fixture['app_id'], release_version='1.0.0+1', security_profile='hardened',
                   toolchain_id=fixture['toolchain_id'], diversification_profile_id=None)
    target = dict(platform='android', arch='aarch64', runtime_profile='native-aot',
                  base_artifact_hash=fixture['base_sha256'], host_abi_hash=None,
                  manifest_sha256=fixture['manifest_sha256'], supplement=None,
                  primary=dict(sha256=fixture['apk_sha256'], size=fixture['apk_size']))
    authority = dict(generation='1', delegation_sha256=hashed('authority'))
    scope = dict(**authority, target_id=wire.target_id(release, target), client_id_hash=hashed('client'),
                 binding_revision='1', binding_sha256=hashed('binding'))
    check = ['authority', 'check']
    paid = [*check, 'delivery', 'challenge', 'redeem']
    provider = launches[0]['provider']
    enrolled = dict(provider, wrapping=[], wrapped_entries=0)
    initial = dict(enrolled, signing=[])

    def add(stage, running, selected, epoch, result, attempts, keys=provider):
        pid = fixture['process_ids'][len(rows)]
        number = selected['patch_number'] if selected else 0
        grant = dict(generation='1', epoch=str(epoch), patch_number=str(number) if selected else None,
                     grant_sha256=installed['grant_sha256'] if epoch == 6 else hashed(str(epoch)))
        signed = assignment = prior = eligibility = None
        if 'check' in attempts:
            previous = rows[-1]['selection'] if rows else dict(epoch='0', grant_sha256=None)
            prior = dict(**authority, epoch=previous['epoch'], grant_sha256=previous['grant_sha256'])
            signed = dict(**grant, variant_id='free', license_type='free', artifact_sha256=None,
                          statement_sha256=None, patch_signer_key_id=None, transport_sha256=None)
            if selected:
                assignment = grant
                signed.update(variant_id=selected['variant'], license_type='paid',
                              patch_signer_key_id=fixture['patch_signer_key_id'],
                              **{k: v for k, v in selected.items() if k.endswith('_sha256')})
            if stage in ('rollback', 'rollforward'):
                eligibility = dict(**authority, version=3, patch_id='12', action=stage,
                                   request_id=f'12345678-1234-4123-8123-{pid:012d}')
        content = running['variant'] if running else 'base'
        rows.append(dict(stage=stage, nonce=hashed(str(pid))[:32], process_id=pid, app_uid=fixture['app_uid'],
                         app_data_sha256=repair['expected_data_sentinel_sha256'], integrity='passed',
                         content=content, rendered_content=content, running=running['patch_number'] if running else 0,
                         next=number, result=result, offline=not attempts, service_attempts=attempts,
                         service_operations=[[name, 200] for name in attempts], provider=keys,
                         scope=scope if rows else dict(scope, binding_revision=None, binding_sha256=None),
                         selection=dict(**grant, version=3, next_reason='ready' if selected else 'selected_base'),
                         signed_check=signed, assignment=assignment, prior=prior, eligibility=eligibility))

    add('clean-base', None, None, 1, 0, check, initial)
    add('enroll', None, None, 1, True, ['authority', 'authority', 'challenge', 'redeem'], enrolled)
    add('assign-first', None, first, 2, 1, paid)
    add('offline-first', first, first, 2, None, [])
    add('assign-second', first, second, 3, 1, paid)
    add('offline-second', second, second, 3, None, [])
    add('assign-lower', second, first, 4, 1, paid)
    add('offline-lower', first, first, 4, None, [])
    add('rollback', first, None, 5, 1, check)
    add('offline-base', None, None, 5, None, [])
    add('rollforward', None, None, 5, 0, check)
    add('reassign-first', None, first, 6, 1, paid)
    add('offline-regrant', first, first, 6, None, [])
    # Match the independent JSON objects seen by replay, even for repeated scopes and providers.
    return json.loads(encoded(fixture)), repair


class TransitionTest(unittest.TestCase):
    def test_archive_replays_byte_for_byte_without_transition_credit(self):
        args = ['--sqlite', str(ARCHIVE / 'sqlite'), '--postgres', str(ARCHIVE / 'postgres')]
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(pair.main(args), 0)
        self.assertEqual(stdout.getvalue().encode(), (ARCHIVE / 'pair.json').read_bytes())
        with redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(pair.main([*args, '--require-transitions']), 1)
        self.assertIn('require two v2', stderr.getvalue())

    def test_transition_archive_replays_byte_for_byte_in_strict_mode(self):
        archive = ARCHIVE.parent / 'android-transitions-3504-20270101'
        args = ['--require-transitions', '--sqlite', str(archive / 'sqlite'), '--postgres', str(archive / 'postgres')]
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(pair.main(args), 0)
        self.assertEqual(stdout.getvalue().encode(), (archive / 'pair.json').read_bytes())

    def test_v2_pair_and_mixed_versions(self):
        with tempfile.TemporaryDirectory() as temp:
            sqlite, postgres = Path(temp) / 'sqlite', Path(temp) / 'postgres'
            for directory in (sqlite, postgres):
                directory.mkdir()
                fixture, repair = transition_sample(directory.name)
                gate = pair.evaluate_acceptance(require_in_place_repair=True,
                                                lifecycles=[(pair.TARGET, repair, False, False)])
                for name, value in (('fixture', fixture), ('repair', repair), ('gate', gate)):
                    (directory / f'p6-android-{name}.json').write_bytes(encoded(value))
            report = pair.verify_pair(sqlite, postgres, require_transitions=True)
            self.assertEqual(report['version'], 2)
            self.assertEqual(report['production_ready_targets'], [])
            self.assertEqual(report['tier'], 'emulator-or-vm-dev-keys')
            self.assertEqual(report['p4_matrix_status'], 'missing')
            self.assertEqual(report['runs'][1]['publications'], fixture['publications'])
            self.assertEqual(report['runs'][1]['installed_grant'], repair['installed_grant'])
            with self.assertRaisesRegex(ValueError, 'mixed'):
                pair.verify_pair(ARCHIVE / 'sqlite', postgres)
            with self.assertRaisesRegex(ValueError, 'mixed'):
                pair.verify_pair(sqlite, ARCHIVE / 'postgres')
            for change in ({'version': 1}, {'version': 2.0}, {'production_ready': True},
                           {'paid_second_sha256': fixture['base_sha256']}, {'apk_size': '789'}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    (postgres / 'p6-android-fixture.json').write_bytes(encoded({**fixture, **change}))
                    pair.verify_pair(sqlite, postgres)

    def test_exact_transition_chain(self):
        fixture, repair = transition_sample('sqlite')
        rows = fixture['transitions']
        check_transitions(fixture, repair)
        for i, row in enumerate(rows):
            with self.subTest(missing=i), self.assertRaises(ValueError):
                check_transitions(dict(fixture, transitions=rows[:i] + rows[i + 1:]), repair)
            for field, value in [('stage', rows[i - 1]['stage']), ('app_uid', fixture['app_uid'] + 1),
                                 ('nonce', repair['unsigned_statement_probe']['nonce']),
                                 ('process_id', rows[i - 1]['process_id']), ('app_data_sha256', '0' * 64),
                                 ('rendered_content', 'other'), ('content', 'other'), ('integrity', 'unknown'),
                                 ('running', float(row['running'])), ('next', float(row['next'])),
                                 ('offline', int(row['offline'])), ('secret', 'unexpected'),
                                 ('service_attempts', row['service_attempts'] + ['redeem']),
                                 ('service_operations', [*row['service_operations'], ['redeem', 200]])]:
                with self.subTest(index=i, field=field), self.assertRaises(ValueError):
                    changed = [*rows]
                    changed[i] = dict(row, **{field: value})
                    check_transitions(dict(fixture, transitions=changed), repair)

    def test_rejects_inconsistent_nested_evidence(self):
        fixture, repair = transition_sample('postgres')
        rows = fixture['transitions']
        bad = '0' * 64
        for i, field, value in (
            (0, 'prior.epoch', '1'), (0, 'scope.binding_revision', '1'), (0, 'result', False),
            (1, 'provider.signing', []), (1, 'result', 1), (1, 'selection.version', 3.0),
            (2, 'assignment', None), (2, 'signed_check.patch_signer_key_id', 'sha256:' + bad),
            (2, 'service_operations', [[name, 200.0] for name in rows[2]['service_attempts']]),
            (2, 'result', True), (2, 'provider.wrapped_entries', True), (3, 'selection.next_reason', 'expired'),
            (3, 'provider.wrapping', []), (4, 'scope.binding_sha256', bad), (4, 'scope.client_id_hash', bad),
            (4, 'signed_check.artifact_sha256', fixture['paid_sha256']), (4, 'signed_check.transport_sha256', bad),
            (4, 'signed_check.statement_sha256', fixture['statement_sha256']), (5, 'selection.patch_number', '1'),
            (6, 'scope.target_id', bad), (6, 'prior.grant_sha256', rows[2]['selection']['grant_sha256']),
            (6, 'prior.delegation_sha256', bad), (6, 'assignment.epoch', '2'), (7, 'result', 0),
            (8, 'eligibility.action', 'rollforward'), (8, 'eligibility.patch_id', '14'), (8, 'result', 0),
            (8, 'eligibility.generation', '2'), (8, 'signed_check.variant_id', 'paid-first'),
            (9, 'selection', rows[7]['selection']), (9, 'provider.signing', []),
            (10, 'eligibility.request_id', rows[8]['eligibility']['request_id']), (10, 'result', 1),
            (10, 'signed_check.epoch', '6'), (10, 'eligibility.version', 3.0), (10, 'assignment', rows[2]['assignment']),
            (11, 'result', 0), (11, 'signed_check.license_type', 'free'), (12, 'selection', rows[3]['selection']),
        ):
            with self.subTest(index=i, field=field), self.assertRaises(ValueError):
                changed = deepcopy(fixture)
                target = changed['transitions'][i]
                *path, name = field.split('.')
                for key in path:
                    target = target[key]
                target[name] = value
                check_transitions(changed, repair)

    def test_rejects_stale_grants_even_when_assignment_matches(self):
        fixture, repair = transition_sample('sqlite')
        for key in ('epoch', 'grant_sha256'):
            with self.subTest(field=key), self.assertRaises(ValueError):
                changed = deepcopy(fixture)
                rows = changed['transitions']
                for observation in (rows[6]['assignment'], rows[6]['signed_check'], rows[6]['selection'],
                                    rows[7]['selection'], rows[8]['prior']):
                    observation[key] = rows[2]['selection'][key]
                check_transitions(changed, repair)

    def test_rejects_reordered_traffic_and_launches(self):
        fixture, repair = transition_sample('sqlite')
        for i in (0, 1, 2, 4, 6, 8, 10, 11):
            with self.subTest(stage=i), self.assertRaises(ValueError):
                changed = deepcopy(fixture)
                row = changed['transitions'][i]
                row['service_attempts'].reverse()
                row['service_operations'].reverse()
                check_transitions(changed, repair)
        rows = fixture['transitions']
        rows[3], rows[7] = rows[7], rows[3]
        fixture['process_ids'][3], fixture['process_ids'][7] = fixture['process_ids'][7], fixture['process_ids'][3]
        with self.assertRaises(ValueError):
            check_transitions(fixture, repair)

    def test_rejects_shared_transition_identities(self):
        first, _ = transition_sample('sqlite')
        second, _ = transition_sample('postgres')
        for key in ('target_id', 'delegation_sha256', 'client_id_hash', 'binding_sha256'):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                reused = deepcopy(second)
                reused['transitions'][1]['scope'][key] = first['transitions'][1]['scope'][key]
                pair.check_independent_transitions(first, reused)
        for key in ('statement_sha256', 'transport_sha256', 'grant_sha256'):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                reused = deepcopy(second)
                reused['transitions'][4]['signed_check'][key] = first['transitions'][2]['signed_check'][key]
                pair.check_independent_transitions(first, reused)

    def test_rejects_wrong_publication_and_repair(self):
        fixture, repair = transition_sample('sqlite')
        first, second = fixture['publications']
        for pubs in ([first], [second, first], [first, dict(second, patch_id=first['patch_id'])],
                     [first, dict(second, patch_id=first['patch_id'] - 1)],
                     [first, dict(second, patch_number=True)], [first, dict(second, patch_number=1)],
                     [first, dict(second, transport_sha256=first['transport_sha256'])]):
            with self.subTest(publications=pubs), self.assertRaises(ValueError):
                check_transitions(dict(fixture, publications=pubs), repair)
        for field in ('grant_sha256', 'statement_sha256'):
            probe = dict(repair['unsigned_statement_probe'], **{field: '0' * 64})
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_transitions(fixture, dict(repair, unsigned_statement_probe=probe))
        with self.assertRaises(ValueError):
            check_transitions(fixture, dict(repair, installed_grant=fixture['transitions'][2]['assignment']))


def sample(driver, digit):
    source = {key: dict(head='a' * 40, dirty=False) for key in (*pair.SOURCES, 'depot_tools')}
    database = (dict(driver=driver, module='modernc.org/sqlite v1.30.0') if driver == 'sqlite' else
                dict(driver=driver, version='postgres (PostgreSQL) 17.4', mode='private throwaway server'))
    grant = dict(generation='3', epoch='4', patch_number='5', grant_sha256=digit * 64)
    repair = dict(source=source['workspace'], installed_grant=grant, cleanup='complete',
                  release=dict(toolchain_id='sha256:' + 'e' * 64), engine_sha256='1' * 64,
                  artifact_sha256='2' + digit * 63, signer_certificate_sha256='3' + digit * 63,
                  unsigned_statement_probe=dict(process_id=6, statement_sha256='4' + digit * 63),
                  launches=[dict(process_id=pid) for pid in range(7, 11)])
    fixture = dict(schema='open-shorebird.p6-android-fixture', version=1, scope=pair.SCOPE,
                   cleanup='complete', source=source, database=database, fixture_revision='b' * 40,
                   app_id='12345678-1234-1234-1234-' + digit * 12, patch_signer_key_id='sha256:' + digit * 64,
                   server_build=dict(vcs_revision='a' * 40, vcs_modified=False, go_version='go1.25.0',
                                     sqlite_module_version='v1.30.0'),
                   server_sha256='c' * 64, root_sha256='d' * 64, patch_tool_sha256='e' * 64,
                   toolchain_id=repair['release']['toolchain_id'], fixture_archive_sha256='5' * 64,
                   fixture_engine_sha256='6' * 64, packaged_engine_sha256=repair['engine_sha256'],
                   apk_sha256=repair['artifact_sha256'], base_sha256='7' + digit * 63, paid_sha256='8' + digit * 63,
                   statement_sha256=repair['unsigned_statement_probe']['statement_sha256'],
                   repair_sha256=sha256(encoded(repair)).hexdigest(), installed_grant=grant,
                   grant_observations=dict(assignment=grant, signed_check=grant, offline_recovery=grant),
                   app_uid=10009, process_ids=list(range(1, 11)), distinct_processes=10,
                   offline_paid_launch=dict(process_id=5, rendered_content='paid-first', running=5, next=5),
                   enrollment_operations=[[name, 200] for name in ('authority', 'authority', 'challenge', 'redeem')],
                   paid_operations=[[name, 200] for name in ('authority', 'check', 'delivery', 'challenge', 'redeem')])
    return fixture, repair


class PairTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.sqlite, self.postgres = self.root / 'sqlite', self.root / 'postgres'
        self.report = dict(valid=True, production_ready_targets=[], p4_matrix_status='missing',
                           targets={pair.TARGET: dict(tier='emulator-or-vm-dev-keys', lifecycle_passed=True,
                                                      export_surface_passed=True, in_place_repair_data_preserved=True)})
        mock = patch.object(pair, 'evaluate_acceptance', return_value=self.report)
        self.gate = mock.start()
        self.addCleanup(mock.stop)
        for directory, digit in ((self.sqlite, 'a'), (self.postgres, 'b')):
            directory.mkdir()
            fixture, repair = sample(directory.name, digit)
            for key, value in [('fixture', fixture), ('repair', repair), ('gate', self.report)]:
                (directory / f'p6-android-{key}.json').write_bytes(encoded(value))
        self.fixture = self.postgres / 'p6-android-fixture.json'
        self.args = ['--sqlite', str(self.sqlite), '--postgres', str(self.postgres)]

    def test_replay_both_with_independent_payloads(self):
        output = self.root / 'out' / 'report.json'
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(pair.main([*self.args, '--output', str(output)]), 0)
        self.assertEqual(output.read_text(), stdout.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertEqual(report['production_ready_targets'], [])
        self.assertEqual(report['p4_matrix_status'], 'missing')
        self.assertEqual([item['database']['driver'] for item in report['runs']], ['sqlite', 'postgres'])
        self.assertEqual(self.gate.call_count, 2)
        for invocation, directory in zip(self.gate.call_args_list, (self.sqlite, self.postgres)):
            repair = json.loads((directory / 'p6-android-repair.json').read_bytes())
            self.assertEqual(invocation.kwargs, dict(require_in_place_repair=True,
                                                    lifecycles=[(pair.TARGET, repair, False, False)]))

    def test_mismatched_or_incomplete_fixture(self):
        original = self.fixture.read_bytes()
        first = json.loads((self.sqlite / self.fixture.name).read_bytes())
        changes = {
            'database': first['database'], 'cleanup': 'failed', 'production_ready': True, 'app_uid': 0,
            'process_ids': list(range(11, 21)), 'distinct_processes': 9, 'grant_observations': {},
            'offline_paid_launch': dict(process_id=4, rendered_content='paid-first', running=5, next=5),
            'paid_operations': first['paid_operations'][:-1], 'enrollment_operations': [['challenge', 200]],
            'source': {}, 'toolchain_id': 'sha256:' + '8' * 64, 'packaged_engine_sha256': '8' * 64,
            'fixture_archive_sha256': '9' * 64, 'server_sha256': '9' * 64, 'statement_sha256': '9' * 64,
            'app_id': first['app_id'], 'patch_signer_key_id': first['patch_signer_key_id'],
        }
        for field, value in changes.items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.fixture.write_bytes(encoded({**json.loads(original), field: value}))
                pair.verify_pair(self.sqlite, self.postgres)

    def test_exact_enrollment_and_paid_service_sequences(self):
        fixture, repair = sample('sqlite', 'a')
        for field in ('enrollment_operations', 'paid_operations'):
            operations = fixture[field]
            for wrong in (operations[1:], [['authority', 200], *operations], operations[::-1],
                          [*operations[:-1], ['redeem', 403]], [*operations[:-1], ['redeem', 200.0]],
                          [*operations[:-3], operations[-2], operations[-3], operations[-1]]):
                with self.subTest(field=field, operations=wrong), self.assertRaisesRegex(ValueError, field):
                    pair.check_delivery({**fixture, field: wrong}, repair)

    def test_rejects_shared_apk_signer_or_grant_across_valid_runs(self):
        first = pair.replay('sqlite', self.sqlite)
        second = pair.replay('postgres', self.postgres)
        for field in ('signer_certificate_sha256', 'grant_sha256'):
            reused = {**second, field: first[field]}
            with self.subTest(field=field), patch.object(pair, 'replay', side_effect=[first, reused]), \
                    self.assertRaisesRegex(ValueError, field):
                pair.verify_pair(self.sqlite, self.postgres)

    def test_saved_gate_requires_exact_replay(self):
        (self.postgres / 'p6-android-gate.json').write_bytes(encoded(dict(self.report, valid=1)))
        with self.assertRaisesRegex(ValueError, 'saved gate'):
            pair.verify_pair(self.sqlite, self.postgres)

    def test_rejected_gate_even_when_saved_report_matches(self):
        self.report['valid'] = False
        (self.sqlite / 'p6-android-gate.json').write_bytes(encoded(self.report))
        with self.assertRaisesRegex(ValueError, 'saved gate'):
            pair.verify_pair(self.sqlite, self.postgres)

    def test_raw_digest_and_duplicate_fields(self):
        repair = self.postgres / 'p6-android-repair.json'
        repair.write_bytes(repair.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'digest'):
            pair.verify_pair(self.sqlite, self.postgres)
        self.fixture.write_bytes(b'{"version":1,"version":1}')
        with redirect_stderr(io.StringIO()):
            self.assertEqual(pair.main(self.args), 1)


if __name__ == '__main__':
    unittest.main()
