import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

if __package__:
    from . import export_results as report
else:
    import export_results as report


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ExportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = self.work = Path(tmp.name)
        (work / 'samples').mkdir()
        (work / 'transitions').mkdir()
        ipa = work / 'published.ipa'
        with zipfile.ZipFile(ipa, 'w') as archive:
            archive.writestr('Payload/private.app/Frameworks/Flutter.framework/Flutter', b'engine')
        state = self.state = dict(completed=['summary'], selection_protocol=3, launches={}, patches={},
                                  variant='private', install_id='private', client_id_hash='private',
                                  producer=dict(deployment_sha256=sha(b'deploy'), team='private'),
                                  assignments=dict(tamper='private'), corruption={}, engine_sha256=sha(b'engine'),
                                  ipa_sha256=sha(ipa.read_bytes()))
        for index, name in enumerate(report.PATCHES, 1):
            folder = work / ('publish-' + name)
            folder.mkdir()
            link = dict(link_percent=90, linked_entries=9, unlinked_entries=1,
                        linked_code_bytes=90, patch_code_bytes=100)
            (folder / 'link_report.json').write_text(json.dumps(link))
            (folder / 'transport-aarch64').write_bytes(b'bytes')
            payload = dict(size='5', sha256=sha(b'bytes'), path='private')
            state['patches'][name] = dict(link, patch_number=index, artifact=payload, transport=payload, patch_id='private')
        samples = {f'{label}_run{i}': ('sample', n, n) for n, label in enumerate(report.LABELS)
                   for i in range(1, 4)}
        for label, (action, boot, target) in {**samples, **report.TRANSITIONS}.items():
            tag, weight = report.BEHAVIOR[boot]
            record = state['launches'][label] = dict(run='private-' + label, running=boot, next=target,
                                                    kernel_tag=tag, chip_weight=weight, grant_sha256='private')
            reason = 'content_unavailable' if label.startswith('tamper_') else ('ready' if target else 'selected_base')
            data = dict(record, action=action, variant='private', install_id='private', client_id_hash='private',
                        selection=dict(version=3, next_reason=reason, grant_sha256='private'), update_status=-1)
            if label in samples:
                mid = [3, 1, 2][int(label[-1]) - 1] * (boot + 1)
                for group, units in report.TIMINGS.items():
                    data[group] = {k: dict(median=mid, p90=mid + 1, n=100, unit=u, note='private')
                                   for k, u in units.items()}
                data['frames'].update(unit='ms', frames=100, ticks=102, item_builds=125, elapsed_ms=10001,
                                      max_tick_gap_ms=150, resumed=True, frames_over_8_4ms=12, frames_over_16_7ms=3)
            path = work / ('samples' if label in samples else 'transitions') / (label + '.json')
            path.write_text(json.dumps(data))
            record['result_sha256'] = sha(path.read_bytes())
        self.save()

    def save(self):
        for name in ('cycle.json', 'metadata.json'):
            (self.work / name).write_text(json.dumps(self.state))

    def test_public_metrics(self):
        result = report.export(self.work)
        self.assertNotIn('private', json.dumps(result))
        self.assertEqual(result['lifecycle']['recovery_boot']['kernel_tag'], 4)
        variant = result['variants']['P1']
        self.assertEqual(variant['kernel_tag'], 2)
        self.assertEqual(variant['metrics']['micro/numeric_loop'],
                         dict(unit='us_per_rep', run_medians=[9, 3, 6], run_p90s=[10, 4, 7],
                              median=6, p90=7, ratio_to_V0=3))
        self.assertEqual(variant['frame_medians']['coverage'], 100 / 102)
        self.assertEqual(variant['frame_medians']['frames_over_8_4ms'], 12)
        self.assertNotIn('p90', json.dumps(variant['frame_windows']))

    def test_reject_changed_inputs(self):
        for name in ('samples/P2_run1.json', 'transitions/recovery_boot.json', 'published.ipa',
                     'publish-unchanged/transport-aarch64'):
            with self.subTest(name=name):
                path = self.work / name
                original = path.read_bytes()
                path.write_bytes(original + b' ')
                with self.assertRaises(ValueError):
                    report.export(self.work)
                path.write_bytes(original)

    def test_wrong_frame_unit_even_with_matching_digest(self):
        path = self.work / 'samples/P2_run3.json'
        data = json.loads(path.read_bytes())
        data['frames']['unit'] = 'us'
        path.write_text(json.dumps(data))
        self.state['launches'][path.stem]['result_sha256'] = sha(path.read_bytes())
        self.save()
        with self.assertRaises(ValueError):
            report.export(self.work)

    def test_invalid_sample_even_with_matching_digest(self):
        path = self.work / 'samples/V0_run1.json'
        data = json.loads(path.read_bytes())
        data['frames']['ticks'] = 150
        path.write_text(json.dumps(data))
        self.state['launches'][path.stem]['result_sha256'] = sha(path.read_bytes())
        self.save()
        with self.assertRaises(ValueError):
            report.export(self.work)

    def test_missing_sample(self):
        (self.work / 'samples/P0_run2.json').unlink()
        with self.assertRaises(ValueError):
            report.export(self.work)
