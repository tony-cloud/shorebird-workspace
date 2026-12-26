import unittest

from validate_frames import validate


class FrameValidationTest(unittest.TestCase):
    def setUp(self):
        self.frames = dict(resumed=True, elapsed_ms=10005, ticks=600,
                           max_tick_gap_ms=32, frames=600, item_builds=9600)
        for metric in ('build_ms', 'raster_ms', 'total_span_ms'):
            self.frames[metric] = dict(n=600, median=2, p90=5)
        self.report = dict(run='current', frames=self.frames)

    def test_complete_60_hz_window(self):
        validate(self.report, 'current')

    def test_rejects_unusable_window(self):
        for change in [dict(resumed=False), dict(elapsed_ms=5500),
                       dict(elapsed_ms=14500), dict(max_tick_gap_ms=800),
                       dict(ticks=0), dict(item_builds=0), dict(frames=0),
                       dict(frames=540), dict(frames=620)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(dict(frames={**self.frames, **change}))

    def test_rejects_missing_or_zero_timings(self):
        for change in [dict(n=0), dict(median=0), dict(p90=float('nan'))]:
            self.frames['build_ms'] = dict(n=600, median=2, p90=5)
            self.frames['build_ms'].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(self.report)

    def test_rejects_stale_launch_and_device_error(self):
        with self.assertRaises(ValueError):
            validate(self.report, 'previous')
        with self.assertRaisesRegex(ValueError, 'interrupted'):
            validate(dict(error='interrupted'))
