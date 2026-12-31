#!/usr/bin/env python3
"""Exercise Android admission replay against the archived 3504 emulator run."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
import zlib

import verify_p6_android_observations as replay


ROOT = Path(__file__).resolve().parents[1]
FILES = {name: ROOT / f'docs/validation/hardening-p6-android-{name}-3504-20270101.{ext}'
         for name, ext in [('lifecycle', 'json'), ('observations', 'json'),
                           ('installed', 'jsonl'), ('screen', 'png')]}


class AndroidObservationsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = (
            json.loads(FILES['lifecycle'].read_bytes()), json.loads(FILES['observations'].read_bytes()),
            [json.loads(line) for line in FILES['installed'].read_bytes().splitlines()],
            FILES['screen'].read_bytes(),
        )

    def test_archived_replay(self):
        args = [arg for key, path in FILES.items() for arg in ('--' + key, str(path))]
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp, redirect_stdout(StringIO()) as stdout:
            output = Path(tmp) / 'report.json'
            self.assertEqual(replay.main([*args, '--output', str(output)]), 0)
            self.assertEqual(output.read_text(), stdout.getvalue())
            report = json.loads(output.read_text())
        self.assertEqual(report['launch_count'], 12)
        self.assertEqual(report['frame_timings'], {
            'native_first_frame_ms': {'count': 12, 'min': 128, 'median': 159.5, 'max': 955},
            'dart_first_frame_us': {'count': 12, 'min': 43596, 'median': 55138, 'max': 232689},
            'raster_us': {'count': 12, 'min': 9222, 'median': 14684, 'max': 94544},
        })
        self.assertEqual(report['integrity_gate_admission_us'],
                         {'count': 10, 'min': 19111, 'median': 32193.5, 'max': 218388})
        self.assertEqual([report['per_variant'][key]['native_first_frame_ms']['count']
                          for key in replay.VARIANTS], [5, 1, 1, 5])
        self.assertNotIn('data_preserved', report)
        self.assertNotIn('tier', report)

    def reject_changes(self, *changes):
        evidence = deepcopy(self.evidence)
        for path, value in changes:
            obj = evidence
            for key in path[:-1]:
                obj = obj[key]
            obj[path[-1]] = value
        with self.assertRaises(ValueError):
            replay.replay(*evidence)

    def test_requires_final_host_and_passed_lifecycle_and_exports(self):
        for path, value in [
            (('accepted',), False), (('surface_verdict', 'accepted'), False),
            (('artifact_verification', 'verified'), False), (('artifact_verification', 'stage'), 'build'),
            (('release', 'security_development_exceptions'), 'true'), (('release', 'security_profile'), 'dev'),
            (('data_preserved',), True), (('in_place_repair',), False), (('environment',), 'device'),
            (('launches', 0, 'admission_samples_us', 0), 1), (('launches', 5, 'code'), 'module_mismatch'),
        ]:
            with self.subTest(path=path):
                self.reject_changes(((0, *path), value))
        for field in ('surface', 'surface_verdict', 'artifact_verification', 'abi', 'environment'):
            with self.subTest(missing=field):
                lifecycle, *rest = deepcopy(self.evidence)
                lifecycle.pop(field)
                if field == 'surface':
                    lifecycle.pop('surface_verdict')
                with self.assertRaises(ValueError):
                    replay.replay(lifecycle, *rest)

    def test_rejects_malformed_or_contradictory_observations(self):
        rows = self.evidence[1]['launches']
        for key, value in [('unknown', 1), ('artifact_sha256', '0' * 64), ('environment', 'host'),
                           ('api_level', 34.0), ('renderer', 'guest'), ('abi', 'x86_64'),
                           ('launches', rows[:-1]), ('launches', [rows[1], rows[0], *rows[2:]])]:
            with self.subTest(field=key):
                self.reject_changes(((1, key), value))
        for key, value in [
            ('run', True), ('variant', 'reinstalled'), ('code', 'module_mismatch'), ('outcome', 'refused'),
            ('micros', float(rows[0]['micros'])), ('lines', rows[1]['lines']), ('paid', True),
            ('pid', rows[1]['pid']), ('pid', True), ('pid', 0), ('sentinel', []),
            ('sentinel', rows[1]['sentinel']), ('visible_png_sha256', '0' * 64),
            ('native_first_frame_ms', [0]), ('dart_first_frame_us', [1.0]), ('raster_us', [True]),
            ('raster_us', [1, 2]), ('raster_us', 1), ('apk_sha256', rows[5]['apk_sha256']),
        ]:
            with self.subTest(field=key, value=value):
                self.reject_changes(((1, 'launches', 0, key), value))
        for value in (rows[0]['sentinel'], [['0' * 64, 'false']]):
            self.reject_changes(((1, 'launches', 7, 'sentinel'), value))

    def test_rejects_wrong_install_sequence_and_reused_mutations(self):
        installed = self.evidence[2]
        for index, key, value in [(1, 'apk', 'fixture.apk'), (2, 'extra', False),
                                  (3, 'sha256', installed[1]['sha256'])]:
            self.reject_changes(((2, index, key), value))
        for duplicate in (installed[0], installed[2]):
            self.reject_changes(((2, 1, 'sha256'), duplicate['sha256']),
                                ((1, 'launches', 5, 'apk_sha256'), duplicate['sha256']))
        lifecycle, observations, _, screen = self.evidence
        with self.assertRaises(ValueError):
            replay.replay(lifecycle, observations, installed[:-1], screen)
        with self.assertRaises(ValueError):
            replay.replay(lifecycle, observations, installed, screen[:50] + b'!' + screen[51:])

    def test_duplicate_json_fields_fail_without_a_report(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / 'observations.json'
            path.write_bytes(FILES['observations'].read_bytes().replace(b'"pid":', b'"pid":1,"pid":', 1))
            paths = {**FILES, 'observations': path}
            args = [arg for key, file in paths.items() for arg in ('--' + key, str(file))]
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                self.assertEqual(replay.main(args), 1)
            self.assertEqual(stdout.getvalue(), '')
            self.assertIn('invalid JSON', stderr.getvalue())

    def test_malformed_png_rejected_even_with_matching_hashes(self):
        lifecycle, observations, installed, screen = deepcopy(self.evidence)

        def replace_pixels(compressed):
            chunk = b'IDAT' + compressed
            return (screen[:33] + len(compressed).to_bytes(4, 'big') + chunk
                    + zlib.crc32(chunk).to_bytes(4, 'big') + screen[-12:])

        pixels = bytes(400 * (1 + 720 * 4))
        for invalid in (screen[:-1], screen[:50] + b'!' + screen[51:], screen + b'!',
                        replace_pixels(b'invalid'), replace_pixels(zlib.compress(pixels)[:-1]),
                        replace_pixels(zlib.compress(pixels + b'!')),
                        replace_pixels(zlib.compress(b'\x05' + pixels[1:]))):
            for row in observations['launches']:
                row['visible_png_sha256'] = sha256(invalid).hexdigest()
            with self.assertRaisesRegex(ValueError, 'PNG'):
                replay.replay(lifecycle, observations, installed, invalid)


if __name__ == '__main__':
    unittest.main()
