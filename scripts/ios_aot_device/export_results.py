"""Export a completed cycle's public measurements. Trust the private cycle journal."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
from statistics import median
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'testapps/patch_perf_bench/tool'))
from validate_frames import validate

LABELS = ('V0', 'P0', 'P1', 'P2')
PATCHES = ('unchanged', 'kernel-tag', 'chip-weight', 'tamper-test')
BEHAVIOR = ((1, 3), (1, 3), (2, 3), (1, 4), (4, 3))
TIMINGS = {
    'micro': dict.fromkeys(('numeric_loop', 'virtual_interface_calls', 'list_map_ops',
                            'string_building', 'object_allocation', 'aot_hotpath_getter'), 'us_per_rep'),
    'transitions': dict(aot_calls_kernel_tag='ns_per_call', kernel_calls_aot_leaf='ns_per_call',
                        kernel_loop_reference='ns_per_iteration'),
    'frames': dict.fromkeys(('build_ms', 'raster_ms', 'total_span_ms'), 'ms'),
}
# Action, running patch, next boot. Zero denotes the release.
TRANSITIONS = {
    'base_check': ('check', 0, 0), 'enrollment': ('enroll', 0, 0),
    'P0_download': ('check', 0, 1), 'P1_download': ('check', 1, 2), 'P2_download': ('check', 2, 3),
    'offline_boot': ('probe', 3, 3), 'prior_remove': ('check', 3, 0),
    'prior_download': ('check', 0, 2), 'prior_boot': ('probe', 2, 2),
    'base_remove': ('check', 2, 0), 'base_boot': ('probe', 0, 0),
    'tamper_reject': ('check', 0, 0), 'tamper_boot': ('probe', 0, 0),
    'recovery_download': ('check', 0, 4), 'recovery_boot': ('probe', 4, 4),
    'recovery_remove': ('check', 4, 0), 'recovery_base': ('probe', 0, 0),
}


def require(condition):
    if not condition:
        raise ValueError('Incomplete or inconsistent device evidence')


def sha(value):
    require(re.fullmatch('[0-9a-f]{64}', value))
    return value


def digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(1 << 20), b''):
        h.update(block)
    return h.hexdigest()


def number(value):
    require(type(value) in (int, float) and math.isfinite(value) and value >= 0)
    return value


def count(value):
    require(type(value) is int and value >= 0)
    return value


def patch(work, name, data):
    journal = work / ('publish-' + name)
    link = json.loads((journal / 'link_report.json').read_bytes())
    row = {key: count(data[key]) for key in ('linked_entries', 'unlinked_entries',
                                            'linked_code_bytes', 'patch_code_bytes')}
    row['link_percent'] = number(data['link_percent'])
    require(all(link[k] == v for k, v in row.items()) and row['link_percent'] <= 100
            and row['linked_entries'] > 0 and 0 < row['linked_code_bytes'] <= row['patch_code_bytes'])
    for kind in ('artifact', 'transport'):
        size = data[kind]['size']
        require(re.fullmatch('[1-9][0-9]*', size))
        row[kind] = dict(bytes=int(size), sha256=sha(data[kind]['sha256']))
    path = journal / 'transport-aarch64'
    with path.open('rb') as stream:
        require(row['transport'] == dict(bytes=path.stat().st_size, sha256=digest(stream)))
    return row


def aggregate(samples, baseline):
    for sample in samples:
        require(sample['frames'].get('unit') == 'ms')
        validate(sample)
    metrics = {}
    for group, units in TIMINGS.items():
        for key, unit in units.items():
            timings = [sample[group][key] for sample in samples]
            for t in timings:
                require(count(t['n']) >= 5 and 0 < number(t['median']) <= number(t['p90'])
                        and (group == 'frames' or t['unit'] == unit))
            meds = [t['median'] for t in timings]
            tails = [t['p90'] for t in timings]
            name = ('transition' if group == 'transitions' else group) + '/' + key
            mid = median(meds)
            metrics[name] = dict(unit=unit, median=mid, p90=median(tails), run_medians=meds,
                                 run_p90s=tails, ratio_to_V0=mid / baseline[name]['median'] if baseline else 1)
    windows = []
    for sample in samples:
        frame = sample['frames']
        window = {k: count(frame[k]) for k in ('frames', 'ticks', 'item_builds', 'elapsed_ms',
                                               'frames_over_8_4ms', 'frames_over_16_7ms')}
        require(window['frames_over_16_7ms'] <= window['frames_over_8_4ms'] <= window['frames'])
        window.update(max_tick_gap_ms=number(frame['max_tick_gap_ms']), coverage=frame['frames'] / frame['ticks'])
        windows.append(window)
    return dict(runs=len(samples), running=samples[0]['running'], kernel_tag=samples[0]['kernel_tag'],
                chip_weight=samples[0]['chip_weight'], metrics=metrics, frame_windows=windows,
                frame_medians={k: median(w[k] for w in windows) for k in windows[0]})


def export(work):
    state = json.loads((work / 'cycle.json').read_bytes())
    meta = json.loads((work / 'metadata.json').read_bytes())
    require('summary' in state['completed'] and meta['selection_protocol'] == 3
            and all(meta[k] == state[k] for k in ('ipa_sha256', 'engine_sha256', 'producer', 'patches',
                                                  'launches', 'assignments', 'corruption')))
    ipa = work / 'published.ipa'
    with ipa.open('rb') as stream:
        require(digest(stream) == state['ipa_sha256'])
        with zipfile.ZipFile(stream) as archive:
            engine, = [n for n in archive.namelist()
                       if re.fullmatch(r'Payload/[^/]+\.app/Frameworks/Flutter\.framework/Flutter', n)]
            with archive.open(engine) as binary:
                require(digest(binary) == state['engine_sha256'])
    release = dict(ipa_sha256=state['ipa_sha256'], engine_sha256=state['engine_sha256'],
                   deployment_sha256=sha(state['producer']['deployment_sha256']))
    patches = {}
    for index, key in enumerate(PATCHES, 1):
        data = state['patches'][key]
        require(count(data['patch_number']) == index)
        patches[key] = dict(patch_number=index, **patch(work, key, data))
    samples = {f'{label}_run{i}': ('sample', n, n) for n, label in enumerate(LABELS) for i in range(1, 4)}
    require({p.stem for p in (work / 'samples').glob('*.json')} == set(samples))
    launches = state['launches']
    require(set(launches) == set(samples) | set(TRANSITIONS))
    seen = set()
    lifecycle = {}
    runs = {label: [] for label in LABELS}
    for label, (action, boot, target) in {**samples, **TRANSITIONS}.items():
        record = launches[label]
        raw = (work / ('samples' if label in samples else 'transitions') / (label + '.json')).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == record['result_sha256'])
        result = json.loads(raw)
        require('error' not in result and result['action'] == action and result['run'] not in seen
                and all(result[k] == record[k] for k in ('run', 'running', 'next', 'kernel_tag', 'chip_weight'))
                and all(result[k] == state[k] for k in ('variant', 'install_id', 'client_id_hash')))
        seen.add(result['run'])
        row = {k: count(result[k]) for k in ('running', 'next', 'kernel_tag', 'chip_weight')}
        require((row['running'], row['next']) == (boot, target)
                and (row['kernel_tag'], row['chip_weight']) == BEHAVIOR[boot])
        status = result['selection']
        reason = 'content_unavailable' if label.startswith('tamper_') else ('ready' if target else 'selected_base')
        require(status['version'] == 3 and status['next_reason'] == reason
                and status['grant_sha256'] == record['grant_sha256'])
        if label in ('tamper_reject', 'tamper_boot', 'recovery_download', 'recovery_boot'):
            require(record['grant_sha256'] == state['assignments']['tamper'])
        if label == 'tamper_reject':
            require(result['update_status'] == -1)
            row['update_status'] = -1
        if label in samples:
            runs[label.split('_')[0]].append(result)
        else:
            lifecycle[label] = dict(row, action=action, next_reason=reason)
    variants = {}
    for label in LABELS:
        variants[label] = aggregate(runs[label], variants['V0']['metrics'] if variants else None)
    return dict(selection_protocol=3, release=release, patches=patches, lifecycle=lifecycle, variants=variants)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    data = json.dumps(export(args.work), indent=1, allow_nan=False)
    with args.output.open('x') as out:
        out.write(data + '\n')
