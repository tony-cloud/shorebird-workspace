"""Check the frame window before publishing a device result."""

import json
import math
import sys


def validate(report, run=None):
    if run is not None and report.get('run') != run:
        raise ValueError('result belongs to another launch')
    if 'error' in report:
        raise ValueError(report['error'])
    sample = report['frames']
    if sample['resumed'] is not True:
        raise ValueError('app left the foreground')
    if not 10000 <= sample['elapsed_ms'] <= 10500:
        raise ValueError('incomplete frame window')
    if not 0 < sample['max_tick_gap_ms'] <= 500:
        raise ValueError('scroll ticker stalled')
    ticks = sample['ticks']
    count = sample['frames']
    if not (isinstance(ticks, int) and isinstance(count, int)
            and ticks >= 100 and sample['item_builds'] >= ticks
            and ticks * 0.95 <= count <= ticks):
        raise ValueError('insufficient scrolling or frame timing coverage')
    for metric in ('build_ms', 'raster_ms', 'total_span_ms'):
        stats = sample[metric]
        if stats['n'] != count or not 0 < stats['median'] <= stats['p90'] < math.inf:
            raise ValueError(f'invalid {metric} timings')


if __name__ == '__main__':
    try:
        with open(sys.argv[1]) as source:
            validate(json.load(source), sys.argv[2])
    except (ValueError, KeyError, TypeError, AttributeError, OSError) as error:
        sys.exit(f'Invalid benchmark: {error}. Unlock the device, dismiss dialogs '
                 'and keep the benchmark visible for the entire run.')
