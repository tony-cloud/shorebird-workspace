#!/usr/bin/env python3
"""Exercise the paid gate against the archived P5 and P6 inputs."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import benchmark_p5_diversification as benchmarks
from test_p6_linux_acceptance import _receipt as linux_receipt
import verify_p6_paid_gate as paid


ARCHIVE = Path(__file__).resolve().parents[1] / 'docs/validation'
HOST = ARCHIVE / 'hardening-p5-profile-b-3504-20270101'
BENCHMARKS = ARCHIVE / 'hardening-p5-profile-b-3504-20270102'
WINDOWS = ARCHIVE / 'windows-paired-3504-20270101'
PAIR = ARCHIVE / 'android-transitions-3504-bf9a06a/pair.json'
INPUTS = {
    'p5_receipt': HOST / 'host.json',
    'p5_benchmark': BENCHMARKS / 'idle.json',
    'p5_transport': ARCHIVE / 'hardening-p5-transport-3504-20270101.json',
    'p5_multiseed': ARCHIVE / 'hardening-p5-multiseed-3504-20270101.json',
    'p5_extraction': ARCHIVE / 'hardening-p5-extraction-3504-20261230.json',
    'android_pair': PAIR,
    'windows_x64': WINDOWS / 'x64/p6-lifecycle.json',
    'windows_arm64': WINDOWS / 'arm64/p6-lifecycle.json',
}


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


class PaidGateTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write(self, value, name='changed.json'):
        path = self.root / name
        path.write_text(json.dumps(value), encoding='utf-8')
        return path

    def invoke(self, *, success=True, database='sqlite', extra=(), **changes):
        args = ['--database', database, *extra]
        for name, path in {**INPUTS, **changes}.items():
            args.extend(('--' + name.replace('_', '-'), str(path)))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = paid.main(args)
        for path in (self.root, ARCHIVE):
            self.assertNotIn(str(path), out.getvalue() + err.getvalue())
        if success:
            self.assertEqual(result, 0, err.getvalue())
            self.assertEqual(err.getvalue(), '')
            if 'output' in changes:
                self.assertEqual(changes['output'].read_bytes(), out.getvalue().encode())
            return json.loads(out.getvalue())
        self.assertEqual(result, 1)
        self.assertEqual(out.getvalue(), '')
        self.assertTrue(err.getvalue().startswith('error: '))

    def test_archived_inputs_bind_each_database_and_benchmark_to_the_same_strict_inventory(self):
        for archive in ('bf9a06a', '20270101'):
            pair = ARCHIVE / f'android-transitions-3504-{archive}/pair.json'
            for driver in ('sqlite', 'postgres'):
                for filename, kind in (('idle.json', 'measurement'), ('replay-idle.json', 'reevaluation')):
                    with self.subTest(archive=archive, database=driver, benchmark=filename):
                        benchmark = BENCHMARKS / filename
                        report = self.invoke(database=driver, android_pair=pair, p5_benchmark=benchmark,
                                             output=self.root / archive / driver / filename)
                        self.assertEqual(report['schema'], 'open-shorebird.p6-paid-gate')
                        self.assertEqual(report['version'], 1)
                        self.assertEqual(report['android'], {'driver': driver, 'pair_version': 2})
                        self.assertEqual(report['benchmark'], {
                            'version': 4, 'budget_policy': benchmarks.PROFILE_B_POLICY,
                            'identity': benchmarks.PROFILE_B_IDENTITY, 'provenance': read(benchmark)['provenance'],
                        })
                        self.assertEqual(report['benchmark']['provenance']['kind'], kind)
                        extraction = read(INPUTS['p5_extraction'])
                        self.assertEqual(report['extraction'], {
                            'profile_id': extraction['profile_id'], 'export_surface_passed': None,
                        })
                        self.assertNotEqual(extraction['profile_id'], report['benchmark']['identity']['profile_id'])
                        self.assertEqual(report['inputs_sha256'], {
                            **{k: digest(v) for k, v in INPUTS.items() if k.startswith('p5_')},
                            'p5_benchmark': digest(benchmark), 'android_pair': digest(pair),
                            'android-arm64:hardened': digest(pair.parent / driver / 'p6-android-repair.json'),
                            'windows-x64:hardened': digest(INPUTS['windows_x64']),
                            'windows-arm64:hardened': digest(INPUTS['windows_arm64']),
                        })
                        rendered = json.dumps(report['acceptance'], sort_keys=True, indent=2) + '\n'
                        expected = ARCHIVE / f'paid-gate-3504-20270101/{driver}.json'
                        self.assertEqual(rendered.encode(), expected.read_bytes())

    def test_unreported_metadata_changes_only_the_input_digest(self):
        original = self.invoke()
        host = self.write(dict(read(INPUTS['p5_receipt']), record=str(self.root)))
        changed = self.invoke(p5_receipt=host)
        self.assertNotEqual(original['inputs_sha256']['p5_receipt'], digest(host))
        original['inputs_sha256']['p5_receipt'] = digest(host)
        self.assertEqual(changed, original)

    def test_output_cannot_overwrite_an_input_or_an_existing_report(self):
        pair = shutil.copytree(PAIR.parent, self.root / 'pair') / 'pair.json'
        report = self.root / 'report.json'
        self.invoke(android_pair=pair, output=report)
        for path in (pair, report):
            with self.subTest(name=path.name):
                original = path.read_bytes()
                self.invoke(success=False, database='postgres', android_pair=pair, output=path)
                self.assertEqual(path.read_bytes(), original)

    def test_rejects_legacy_benchmarks_mismatched_hosts_and_noisy_v4(self):
        self.invoke(success=False, p5_receipt=ARCHIVE / 'hardening-p5-host-3504-20270101.json')
        self.invoke(success=False, p5_receipt=self.write(dict(read(HOST / 'host.json'), inputs={})))
        self.invoke(success=False, p5_receipt=ARCHIVE / 'hardening-p5-host-3504-20270101.json',
                    p5_benchmark=ARCHIVE / 'hardening-p5-benchmark-idle-3504-20270101.json')
        host = read(HOST / 'host.json')
        host['inputs']['source_revisions']['flutter'] = 'a' * 40
        self.invoke(success=False, p5_receipt=self.write(host))
        fresh = read(BENCHMARKS / 'idle.json')
        noisy = benchmarks.evaluate_report(
            fresh['canonical'], fresh['diversified'], host=fresh['host'], cpu_count=8,
            load_avg_1m_before=1, load_avg_1m_after=5, budget_policy=benchmarks.PROFILE_B_POLICY,
        )
        self.assertEqual(benchmarks.validate_benchmark(noisy), 'passed_noisy_host')
        self.invoke(success=False, p5_benchmark=self.write(noisy))
        replay = read(BENCHMARKS / 'replay-idle.json')
        replay['provenance'] = {'kind': 'measurement'}
        self.invoke(success=False, p5_benchmark=self.write(replay))

    def test_rejects_partial_p5_checks_and_malformed_or_duplicate_inputs(self):
        profiles = dict(read(INPUTS['p5_multiseed']), mode='profiles-only', compiler=None)
        self.invoke(success=False, p5_multiseed=self.write(profiles))
        extraction = dict(read(INPUTS['p5_extraction']), canonical_component=None, component_divergence=None)
        self.invoke(success=False, p5_extraction=self.write(extraction))
        self.invoke(success=False, p5_transport=ARCHIVE / 'hardening-p5-transport-20261223.json')
        malformed = self.root / 'duplicate.json'
        malformed.write_bytes(b'{"version":1,' + INPUTS['p5_receipt'].read_bytes()[1:])
        self.invoke(success=False, p5_receipt=malformed, output=self.root / 'invalid.json')
        self.assertFalse((self.root / 'invalid.json').exists())
        self.invoke(success=False, extra=('--database', 'postgres'))
        self.invoke(success=False, windows_x64=self.root / 'absent.json')
        self.invoke(success=False, windows_arm64=INPUTS['windows_x64'])
        self.invoke(success=False, windows_x64=self.write(dict(read(INPUTS['windows_x64']), data_preserved=1)))

    def test_usage_errors_do_not_echo_private_arguments(self):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as exit_code:
            paid.main(['--database', str(self.root)])
        self.assertEqual(exit_code.exception.code, 2)
        self.assertNotIn(str(self.root), err.getvalue())

    def test_rejects_legacy_or_mismatched_pairs_and_replays_both_databases(self):
        self.invoke(success=False, android_pair=ARCHIVE / 'android-paid-3504-20270101/pair.json')
        root = shutil.copytree(PAIR.parent, self.root / 'pair')
        saved = root / 'pair.json'
        for field, value in (('valid', 1), ('version', 2.0)):
            with self.subTest(field=field):
                saved.write_text(json.dumps(dict(read(PAIR), **{field: value})), encoding='utf-8')
                self.invoke(success=False, android_pair=saved)
        pair = read(PAIR)
        pair['runs'][0]['publications'][0]['patch_number'] = True
        saved.write_text(json.dumps(pair), encoding='utf-8')
        self.invoke(success=False, android_pair=saved)
        saved.write_bytes((ARCHIVE / 'android-transitions-3504-20270101/pair.json').read_bytes())
        self.invoke(success=False, android_pair=saved)
        saved.write_bytes(PAIR.read_bytes())
        other = root / 'postgres/p6-android-repair.json'
        other.write_bytes(other.read_bytes() + b'\n')
        self.invoke(success=False, android_pair=saved, database='sqlite')

    def test_rechecks_selected_bytes_after_pair_replay(self):
        root = shutil.copytree(PAIR.parent, self.root / 'pair')
        repair = root / 'postgres/p6-android-repair.json'
        verify = paid.android.verify_pair

        def replace_after_replay(*args, **kwargs):
            pair = verify(*args, **kwargs)
            repair.write_bytes(repair.read_bytes() + b'\n')
            return pair

        with patch.object(paid.android, 'verify_pair', replace_after_replay):
            self.invoke(success=False, android_pair=root / 'pair.json', database='postgres')

    def test_linux_requires_both_matching_native_architectures(self):
        x64 = self.write(linux_receipt('x64'), 'x64.json')
        arm64 = self.write(linux_receipt('arm64'), 'arm64.json')
        self.invoke(success=False, linux_x64=x64)
        self.invoke(success=False, linux_arm64=arm64)
        self.invoke(success=False, linux_arm64=x64, linux_x64=arm64)
        report = self.invoke(linux_x64=x64, linux_arm64=arm64)
        for arch, path in (('x64', x64), ('arm64', arm64)):
            key = f'linux-{arch}:hardened'
            self.assertEqual(report['inputs_sha256'][key], digest(path))
            target = report['acceptance']['targets'][key]
            self.assertEqual(target['tier'], 'emulator-or-vm-dev-keys')
            for field in ('in_place_repair_data_preserved', 'lifecycle_passed', 'export_surface_passed'):
                self.assertIs(target[field], True)


if __name__ == '__main__':
    unittest.main()
