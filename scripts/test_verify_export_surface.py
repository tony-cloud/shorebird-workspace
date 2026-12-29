#!/usr/bin/env python3
"""Tests for scripts/verify_export_surface.py."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

import verify_export_surface as surface
from test_inventory_release_binaries import build_pe


def _good_android_inventory() -> dict:
    return {
        'errors': [],
        'records': [
            {
                'basename': 'libflutter.so',
                'role': 'runtime',
                'os': 'android',
                'arch': 'arm64',
                'sha256': 'a' * 64,
                'size': 15_500_000,
                'elf_debug_info': False,
                'export_count': 87,
                'export_counts': {
                    'boringssl': 0,
                    'dart_api': 0,
                    'rust_internal': 0,
                    'shorebird': 17,
                    'flutter_embedder': 65,
                    'jni': 1,
                    'other': 4,
                },
                'exports_by_category': {
                    'shorebird': [
                        'shorebird_init',
                        'shorebird_check_for_downloadable_update',
                        'shorebird_update_with_result',
                        'shorebird_init_selection_v3',
                        'shorebird_set_patch_decryption_key_provider_v2',
                        *[f'shorebird_public_{i}' for i in range(12)],
                    ],
                },
            },
        ],
    }


def _good_macos_inventory() -> dict:
    return {
        'errors': [],
        'records': [
            {
                'basename': 'FlutterMacOS',
                'role': 'runtime',
                'os': 'macos',
                'arch': 'arm64',
                'sha256': 'b' * 64,
                'size': 24_800_000,
                'debug_info': False,
                'export_count': 292,
                'export_counts': {
                    'boringssl': 0,
                    'dart_api': 0,
                    'rust_internal': 2,
                    'shorebird': 36,
                    'flutter_embedder': 135,
                    'objc': 2,
                    'other': 117,
                },
                'exports_by_category': {
                    'shorebird': [
                        '_shorebird_init',
                        '_shorebird_check_for_downloadable_update',
                        '_shorebird_update_with_result',
                        '_shorebird_init_selection_v3',
                        '_shorebird_set_patch_decryption_key_provider_v2',
                        *[f'_shorebird_public_{i}' for i in range(31)],
                    ],
                },
            },
        ],
    }


class ExportSurfaceTest(unittest.TestCase):
    def test_accepts_clean_android_and_macos_surfaces(self) -> None:
        v_android = surface.evaluate_inventory(_good_android_inventory())
        self.assertTrue(v_android['accepted'], v_android['failures'])
        self.assertEqual(v_android['runtime_binary_count'], 1)

        v_macos = surface.evaluate_inventory(_good_macos_inventory())
        self.assertTrue(v_macos['accepted'], v_macos['failures'])
        self.assertEqual(v_macos['runtime_binary_count'], 1)

        linux_inv = _good_macos_inventory()
        linux_rec = linux_inv['records'][0]
        linux_rec['basename'] = 'libflutter_linux_gtk.so'
        linux_rec['os'] = 'linux'
        linux_rec['export_count'] = 327
        linux_rec['export_counts'].update(rust_internal=3, other=151)
        linux_rec['exports_by_category']['shorebird'] = [
            name.removeprefix('_') for name in linux_rec['exports_by_category']['shorebird']
        ]
        v_linux = surface.evaluate_inventory(linux_inv)
        self.assertTrue(v_linux['accepted'], v_linux['failures'])
        linux_rec['export_counts']['rust_internal'] = 5
        self.assertFalse(surface.evaluate_inventory(linux_inv)['accepted'])

    def test_rejects_debug_info_boringssl_rust_leak_and_forbidden_exports(self) -> None:
        inv = _good_android_inventory()
        rec = inv['records'][0]
        rec['elf_debug_info'] = True
        rec['export_counts']['boringssl'] = 3
        rec['export_counts']['rust_internal'] = 11000
        rec['exports_by_category']['shorebird'].append('shorebird_testing_reset_config')
        verdict = surface.evaluate_inventory(inv)
        self.assertFalse(verdict['accepted'])
        joined = '\n'.join(verdict['failures'])
        self.assertIn('debug info', joined)
        self.assertIn('BoringSSL', joined)
        self.assertIn('rust_internal', joined)
        self.assertIn('forbidden export', joined)

    def test_rejects_missing_required_shorebird_abi_and_empty_runtime(self) -> None:
        inv = _good_macos_inventory()
        inv['records'][0]['exports_by_category']['shorebird'].remove('_shorebird_init_selection_v3')
        verdict = surface.evaluate_inventory(inv)
        self.assertFalse(verdict['accepted'])
        self.assertIn('shorebird_init_selection_v3', '\n'.join(verdict['failures']))

        empty = surface.evaluate_inventory({'errors': [], 'records': []})
        self.assertFalse(empty['accepted'])
        self.assertIn('no runtime engine binaries', '\n'.join(empty['failures']))

    def test_rejects_leaked_private_admission_exports_and_enforces_v3_provider_abi(self) -> None:
        inv = _good_android_inventory()
        inv['records'][0]['exports_by_category']['shorebird'].extend([
            'shorebird_resolve_interpreter_key_v3',
            'shorebird_has_installation_key_provider_v3',
            'shorebird_bind_test_target',
            'shorebird_last_admission_error',
        ])
        verdict = surface.evaluate_inventory(inv)
        self.assertFalse(verdict['accepted'])
        joined = '\n'.join(verdict['failures'])
        self.assertIn('shorebird_resolve_interpreter_key_v3', joined)
        self.assertIn('shorebird_has_installation_key_provider_v3', joined)
        self.assertIn('shorebird_bind_test_target', joined)
        self.assertIn('shorebird_last_admission_error', joined)

        clean = _good_macos_inventory()
        missing_v3 = surface.evaluate_inventory(clean, require_v3_provider_exports=True)
        self.assertFalse(missing_v3['accepted'])
        self.assertIn('shorebird_set_installation_key_provider_v3', '\n'.join(missing_v3['failures']))

        clean['records'][0]['exports_by_category']['shorebird'].extend([
            '_shorebird_begin_installation_enrollment_v3',
            '_shorebird_complete_installation_enrollment_v3',
            '_shorebird_free_string',
            '_shorebird_set_installation_key_provider_v3',
        ])
        clean['records'][0]['export_counts']['shorebird'] += 4
        clean['records'][0]['export_count'] += 4
        with_v3 = surface.evaluate_inventory(clean, require_v3_provider_exports=True)
        self.assertTrue(with_v3['accepted'], with_v3['failures'])

    def test_rejects_unmeasured_debug_info_and_conflicting_aliases(self) -> None:
        for changes in ({}, {'debug_info': None}, {'debug_info': 0}, {'debug_info': 'false'},
                        {'elf_debug_info': False}, {'debug_info': []}):
            with self.subTest(changes=changes):
                inv = _good_macos_inventory()
                rec = inv['records'][0]
                del rec['debug_info']
                rec.update(changes)
                verdict = surface.evaluate_inventory(inv)
                self.assertFalse(verdict['accepted'])
                self.assertIsNone(verdict['binaries'][0]['debug_info'])
        inv = _good_android_inventory()
        inv['records'][0]['debug_info'] = True
        self.assertFalse(surface.evaluate_inventory(inv)['accepted'])

    def test_requires_distinct_complete_abi_names_and_exports_them_in_verdict(self) -> None:
        inv = _good_android_inventory()
        names = inv['records'][0]['exports_by_category']['shorebird']
        for symbols in (None, [], 'shorebird_init', [None], names[:-1], names[:-1] + [names[0]],
                        names[:-1] + ['not_shorebird'], ['__shorebird_init'] + names[1:]):
            with self.subTest(symbols=symbols):
                rec = _good_android_inventory()
                rec['records'][0]['exports_by_category']['shorebird'] = symbols
                self.assertFalse(surface.evaluate_inventory(rec)['accepted'])
        verdict = surface.evaluate_inventory(inv)
        self.assertEqual(verdict['binaries'][0]['exports_by_category']['shorebird'], names)
        del inv['records'][0]['exports_by_category']
        self.assertFalse(surface.evaluate_inventory(inv)['accepted'])

    def test_requires_measured_consistent_counts_and_valid_records(self) -> None:
        for key in ('rust_internal', 'boringssl', 'dart_api', 'shorebird'):
            inv = _good_android_inventory()
            del inv['records'][0]['export_counts'][key]
            self.assertFalse(surface.evaluate_inventory(inv)['accepted'])
        for value in (None, False, -1, 0.0, '0', 1):
            inv = _good_android_inventory()
            inv['records'][0]['export_counts']['rust_internal'] = value
            self.assertFalse(surface.evaluate_inventory(inv)['accepted'])
        for value in (None, False, '87', 87.0, 86, 88):
            inv = _good_android_inventory()
            inv['records'][0]['export_count'] = value
            self.assertFalse(surface.evaluate_inventory(inv)['accepted'])
        for changes in ({'errors': None}, {'errors': ['broken']}, {'record_count': 9},
                        {'records': {}}, {'records': _good_android_inventory()['records'] + [None]}):
            inv = _good_android_inventory()
            inv.update(changes)
            self.assertFalse(surface.evaluate_inventory(inv)['accepted'])

    def test_cli_from_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / 'inv.json'
            out = Path(td) / 'verdict.json'
            inp.write_text(json.dumps(_good_android_inventory()), encoding='utf-8')
            rc = surface.main(['--from-inventory', '--output', str(out), str(inp)])
            self.assertEqual(rc, 0)
            written = json.loads(out.read_text(encoding='utf-8'))
            self.assertTrue(written['accepted'])

    def test_cli_rejects_duplicate_debug_measurement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / 'inv.json'
            text = json.dumps(_good_android_inventory())
            inp.write_text(text.replace('"elf_debug_info": false',
                                        '"elf_debug_info": true, "elf_debug_info": false'))
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                surface.main(['--from-inventory', str(inp)])
            self.assertNotEqual(error.exception.code, 0)

    def test_cli_measures_pe_and_fails_closed_on_unreadable_runtime(self) -> None:
        names = _good_android_inventory()['records'][0]['exports_by_category']['shorebird']
        external = ((2, b'RSDS' + bytes(20) + b'engine.pdb\0'),)
        with tempfile.TemporaryDirectory() as td, redirect_stdout(io.StringIO()):
            root = Path(td)
            dll = root / 'flutter_windows.dll'
            out = root / 'verdict.json'
            for payload, accepted in ((build_pe(names, debug_entries=external), True),
                                      (build_pe(names, debug_entries=external + ((1, bytes(32)),)), False),
                                      (b'MZ', False)):
                dll.write_bytes(payload)
                status = surface.main(['--output', str(out), str(root)])
                verdict = json.loads(out.read_text())
                self.assertEqual(status, 0 if accepted else 1)
                self.assertIs(verdict['accepted'], accepted)
                if payload != b'MZ':
                    self.assertIs(verdict['binaries'][0]['debug_info'], not accepted)


if __name__ == '__main__':
    unittest.main()
