"""Pair-level checks with a stand-in for the independently tested acceptance gate."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import verify_p6_android_pair as pair


def encoded(value):
    return (json.dumps(value) + '\n').encode()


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
