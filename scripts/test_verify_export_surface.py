#!/usr/bin/env python3
"""Tests for scripts/verify_export_surface.py."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import verify_export_surface as surface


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
                    'other': 105,
                },
                'exports_by_category': {
                    'shorebird': [
                        '_shorebird_init',
                        '_shorebird_check_for_downloadable_update',
                        '_shorebird_update_with_result',
                        '_shorebird_init_selection_v3',
                        '_shorebird_set_patch_decryption_key_provider_v2',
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
        linux_rec['export_counts']['rust_internal'] = 3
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
        with_v3 = surface.evaluate_inventory(clean, require_v3_provider_exports=True)
        self.assertTrue(with_v3['accepted'], with_v3['failures'])

    def test_cli_from_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / 'inv.json'
            out = Path(td) / 'verdict.json'
            inp.write_text(json.dumps(_good_android_inventory()), encoding='utf-8')
            rc = surface.main(['--from-inventory', '--output', str(out), str(inp)])
            self.assertEqual(rc, 0)
            written = json.loads(out.read_text(encoding='utf-8'))
            self.assertTrue(written['accepted'])


if __name__ == '__main__':
    unittest.main()
