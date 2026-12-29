#!/usr/bin/env python3
"""Tests for scripts/hardened_lifecycle.py (P6 lifecycle-negatives runbook).

Portable: synthetic ELF/PE/Mach-O images and packages, and a fake launcher that
behaves like the integrity gate (config digest and engine measurement), so the
orchestration is exercised without a device or a hardened engine.
"""

from __future__ import annotations

import base64
import hashlib
import json
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hardened_lifecycle as hl  # noqa: E402

CONFIG = (b'app_id: p6\nbase_url: https://updates.example.invalid\nsecurity_profile: hardened\n'
          b'toolchain_id: sha256:' + b'1' * 64 + b'\n'
          b'shorebird_build_manifest: v2.eyJjb250cmFjdF92ZXJzaW9uIjoyLCJtb2R1bGVzIjpbXX0.c2ln.dHJ1c3Q\n')


def gate_log(variant: str, run: int) -> str:
    code = hl.EXPECTED[variant][1]
    if code:
        return f'integrity check failed: {code} (5 us)'
    return f'Integrity check passed ({100 + run} us)\nIntegrity check passed (9 us)'


def elf64(rodata: bytes = b'R' * 64, writable: bool = False) -> bytes:
    """Minimal ELF64 with a section table: null, .rodata, .shstrtab."""
    names = b'\0.rodata\0.shstrtab\0'
    header_size = 64
    rodata_offset = header_size
    names_offset = rodata_offset + len(rodata)
    shoff = names_offset + len(names)
    ident = b'\x7fELF' + bytes([2, 1, 1]) + bytes(9)
    header = ident + struct.pack('<HHIQQQIHHHHHH', 3, 0xB7, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 2)
    sections = bytes(64)
    sections += struct.pack('<IIQQQQIIQQ', 1, 1, 0x2 | (0x1 if writable else 0), 0, rodata_offset,
                            len(rodata), 0, 0, 1, 0)
    sections += struct.pack('<IIQQQQIIQQ', 9, 3, 0, 0, names_offset, len(names), 0, 0, 1, 0)
    return header + rodata + names + sections


def pe(rdata: bytes = b'D' * 64) -> bytes:
    pe_offset = 0x40
    optional = 0xF0
    table = pe_offset + 24 + optional
    raw_offset = 0x200
    data = bytearray(raw_offset + len(rdata))
    data[0:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, pe_offset)
    data[pe_offset:pe_offset + 4] = b'PE\0\0'
    struct.pack_into('<HH', data, pe_offset + 4, 0xAA64, 1)
    struct.pack_into('<H', data, pe_offset + 20, optional)
    data[table:table + 8] = b'.rdata\0\0'
    struct.pack_into('<II', data, table + 16, len(rdata), raw_offset)
    struct.pack_into('<I', data, table + 36, 0x40000040)
    data[raw_offset:] = rdata
    return bytes(data)


def macho64(cstring: bytes = b'C' * 64, *, cpu: int = 0x0100000C) -> bytes:
    """Thin 64-bit Mach-O: one LC_SEGMENT_64 __TEXT with a __cstring section."""
    cmdsize = 72 + 80
    offset = 32 + cmdsize
    header = struct.pack('<IiiIIIII', 0xFEEDFACF, cpu, 0, 6, 1, cmdsize, 0, 0)
    segment = struct.pack('<II16sQQQQiiII', 0x19, cmdsize, b'__TEXT', 0, 0, 0, 0, 5, 5, 1, 0)
    section = struct.pack('<16s16sQQIIIIIIII', b'__cstring', b'__TEXT', 0, len(cstring), offset, 0, 0, 0, 0, 0, 0, 0)
    return header + segment + section + cstring


def fat(*slices: bytes) -> bytes:
    header = struct.pack('>II', 0xCAFEBABE, len(slices))
    offset = 0x1000
    entries = b''
    body = b''
    for item in slices:
        cpu = struct.unpack_from('<I', item, 4)[0]
        entries += struct.pack('>iiIII', cpu, 0, offset + len(body), len(item), 12)
        body += item + bytes((-len(item)) % 0x1000)
    return header + entries + bytes(offset - 8 - len(entries)) + body


class ParseTest(unittest.TestCase):
    def test_passed_line_records_the_startup_cost(self):
        text = ('2026-11-09 21:34:47.369 Df hardened_app[6785:5ee1356] [dev.shorebird:updater::integrity] '
                '[shorebird] Integrity check passed (18011 us)\n')
        self.assertEqual(hl.parse_integrity(text), {'outcome': 'passed', 'code': None, 'micros': 18011})

    def test_refusals_from_the_updater_and_the_engine(self):
        updater = ('[shorebird] integrity check failed: module_mismatch (17592 us). Patches and protected keys '
                   'are disabled; the bundled release runs.')
        engine = ('[ERROR:flutter/shell/common/shorebird/updater.cc(181)] Shorebird integrity check failed '
                  '(config_digest_mismatch); running the bundled release without patches.')
        detailed = 'integrity check failed: manifest_invalid (signature) (12 us)'
        self.assertEqual(hl.parse_integrity(updater)['code'], 'module_mismatch')
        self.assertEqual(hl.parse_integrity(engine)['code'], 'config_digest_mismatch')
        self.assertEqual(hl.parse_integrity(detailed)['code'], 'manifest_invalid')
        self.assertEqual(hl.parse_integrity('Integrity check passed (5 us)\n' + engine)['outcome'], 'ambiguous')
        self.assertEqual(hl.parse_integrity(engine + '\nIntegrity check passed (5 us)')['outcome'], 'ambiguous')
        self.assertEqual(hl.parse_integrity(updater + '\n' + engine)['outcome'], 'ambiguous')
        self.assertEqual(hl.parse_integrity('nothing here')['outcome'], 'unknown')

    def test_installed_policy_refusal_is_retained_even_after_a_pass(self):
        refusal = ('[ERROR:flutter/shell/common/shorebird/updater.cc(86)] Shorebird installed policy refused '
                   '(config_digest_mismatch). Reinstall the app from its original source.')
        text = 'Integrity check passed (5 us)\n' + refusal
        self.assertEqual(hl.parse_integrity(text),
                         {'outcome': 'ambiguous', 'code': 'config_digest_mismatch', 'micros': None})
        self.assertIn(refusal, hl.integrity_lines(text))
        self.assertEqual(hl.parse_integrity(text + '\nintegrity check failed: module_mismatch')['outcome'],
                         'ambiguous')


class MutationTest(unittest.TestCase):
    def test_config_tamper_redirects_base_url_above_the_manifest(self):
        tampered = hl.tamper_config(CONFIG)
        self.assertIn(b'base_url: https://attacker.invalid\n', tampered)
        self.assertEqual(tampered.splitlines()[-1], CONFIG.splitlines()[-1])
        without = CONFIG.replace(b'base_url: https://updates.example.invalid\n', b'')
        self.assertIn(b'auto_update: true\n', hl.tamper_config(without))

    def test_config_tamper_refuses_a_legacy_config(self):
        with self.assertRaisesRegex(hl.LifecycleError, 'hardened release'):
            hl.tamper_config(b'app_id: p6\n')

    def test_engine_flip_lands_in_a_measured_section(self):
        for image, region in ((elf64(), (64, 64)), (pe(), (0x200, 64)), (macho64(), (32 + 152, 64))):
            mutated = hl.flip_measured_byte(image)
            changed = [i for i, (a, b) in enumerate(zip(image, mutated)) if a != b]
            self.assertEqual(len(changed), 1)
            self.assertTrue(region[0] <= changed[0] < region[0] + region[1])

    def test_every_fat_slice_is_modified(self):
        image = fat(macho64(), macho64(b'X' * 64))
        mutated = hl.flip_measured_byte(image)
        self.assertEqual(sum(a != b for a, b in zip(image, mutated)), 2)

    def test_no_read_only_section_is_an_error(self):
        with self.assertRaisesRegex(hl.LifecycleError, 'no measured read-only section'):
            hl.flip_measured_byte(elf64(writable=True))

    def test_apk_mutation_rewrites_one_entry_and_drops_the_old_signature(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'app.apk'
            with zipfile.ZipFile(source, 'w') as apk:
                apk.writestr('assets/flutter_assets/shorebird.yaml', CONFIG)
                engine = zipfile.ZipInfo('lib/arm64-v8a/libflutter.so')
                engine.compress_type = zipfile.ZIP_STORED
                apk.writestr(engine, elf64())
                apk.writestr('META-INF/CERT.RSA', b'sig')
                apk.writestr('META-INF/services/x', b'keep')
            for variant, name in (('tampered-config', 'assets/flutter_assets/shorebird.yaml'),
                                  ('replaced-engine', 'lib/arm64-v8a/libflutter.so')):
                target = Path(directory) / f'{variant}.apk'
                hl.mutate_apk(source, target, variant, 'arm64-v8a')
                with zipfile.ZipFile(source) as before, zipfile.ZipFile(target) as after:
                    self.assertNotIn('META-INF/CERT.RSA', after.namelist())
                    self.assertIn('META-INF/services/x', after.namelist())
                    self.assertEqual(after.getinfo('lib/arm64-v8a/libflutter.so').compress_type, zipfile.ZIP_STORED)
                    changed = [n for n in after.namelist() if after.read(n) != before.read(n)]
                    self.assertEqual(changed, [name])
            with self.assertRaisesRegex(hl.LifecycleError, 'has no lib/x86_64/libflutter.so'):
                hl.mutate_apk(source, Path(directory) / 'x.apk', 'replaced-engine', 'x86_64')
            local = Path(directory) / 'local.apk'
            hl.mutate_apk(source, local, 'tampered-config', 'arm64-v8a',
                          config_mutator=lambda data: data.replace(b'app_id: p6', b'app_id: modified'))
            with zipfile.ZipFile(local) as apk:
                self.assertEqual(apk.read('assets/flutter_assets/shorebird.yaml'),
                                 CONFIG.replace(b'app_id: p6', b'app_id: modified'))
            with self.assertRaisesRegex(hl.LifecycleError, 'changed nothing'):
                hl.mutate_apk(source, local, 'tampered-config', 'arm64-v8a', config_mutator=lambda data: data)


def linux_bundle(root: Path) -> Path:
    bundle = root / 'bundle'
    (bundle / 'data' / 'flutter_assets').mkdir(parents=True)
    (bundle / 'lib').mkdir()
    (bundle / 'data' / 'flutter_assets' / 'shorebird.yaml').write_bytes(CONFIG)
    (bundle / 'lib' / 'libflutter_linux_gtk.so').write_bytes(elf64())
    exe = bundle / 'app'
    exe.write_text('#!/bin/sh\n')
    exe.chmod(0o755)
    return bundle


class LifecycleTest(unittest.TestCase):
    def test_first_admission_per_launch_is_summarized_and_all_passes_are_retained(self):
        result = hl.run_lifecycle(hl.Evidence('linux', 'bundle'), 2, gate_log)
        self.assertTrue(result['accepted'])
        self.assertEqual(result['startup_cost']['metric'], 'integrity_gate_admission')
        self.assertEqual(result['startup_cost']['samples_us'], [101, 102, 101, 102])
        self.assertEqual(result['launches'][0]['micros'], 101)
        self.assertEqual(result['launches'][0]['admission_samples_us'], [101, 9])
        self.assertEqual(result['launches'][2]['admission_samples_us'], [])

    def test_conflicting_gate_and_app_signals_fail_the_launch(self):
        evidence = hl.Evidence('android', 'app.apk', app_outcome_pattern=r'APP_OUTCOME=[A-Z_]+')
        for variant in hl.EXPECTED:
            log = gate_log(variant, 1) + '\nAPP_OUTCOME=OK'
            if variant == 'tampered-config':
                log += '\nIntegrity check passed (50 us)'
            if variant == 'reinstalled':
                log += '\nAPP_OUTCOME=ERROR'
            evidence.add(variant, 1, log)
        result = evidence.to_json()
        self.assertFalse(result['accepted'])
        self.assertEqual(result['launches'][1]['outcome'], 'ambiguous')
        self.assertEqual(result['launches'][1]['admission_samples_us'], [50])
        self.assertIsNone(result['launches'][-1]['app_outcome'])
        self.assertEqual(len(result['failures']), 2)

    def test_mobile_marker_must_be_app_private_and_unchanged_across_all_installs(self):
        digest = '3' * 64
        for platform in ('android', 'ios'):
            source = f'{platform}-app-private'
            for origin, in_place, final_marker, success in (
                    (source, True, digest, True), (source, False, digest, False),
                    (None, True, digest, False), ('desktop-file', True, digest, False),
                    (source, True, '4' * 64, False), (source, True, None, False)):
                with self.subTest(platform=platform, origin=origin, in_place=in_place, marker=final_marker):
                    ev = hl.Evidence(platform, 'test', environment='emulator', abi='arm64-v8a',
                                     artifact_sha256='2' * 64, in_place_repair=in_place,
                                     expected_data_sentinel_sha256=digest, data_sentinel_source=origin)
                    for variant in hl.EXPECTED:
                        marker = final_marker if variant == 'reinstalled' else digest
                        ev.add(variant, 1, 'private-prefix ' + gate_log(variant, 1) + ' private-suffix',
                               data_sentinel_sha256=marker)
                    result = ev.to_json()
                    self.assertIs(result['accepted'], success)
                    self.assertIs(result['data_preserved'], success)
                    self.assertEqual(result['expected_data_sentinel_sha256'], digest)
                    self.assertEqual(result.get('data_sentinel_source'), origin)
                    self.assertEqual(result['environment'], 'emulator')
                    self.assertEqual(result['abi'], 'arm64-v8a')
                    self.assertEqual(result['artifact_sha256'], '2' * 64)
                    self.assertNotIn('private-prefix', json.dumps(result))
                    self.assertNotIn('private-suffix', json.dumps(result))

    def test_gate_behaviour_is_accepted_and_costed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = linux_bundle(root)
            original_config = hashlib.sha256(CONFIG).hexdigest()
            original_engine = hashlib.sha256(elf64()).hexdigest()
            copies = {}

            def launch(variant, run):
                # A stand-in for the engine's gate over the variant's files.
                if variant not in copies:
                    copies[variant] = hl.prepare_variant('linux', bundle, root / 'work', variant)
                layout = hl.desktop_layout('linux', copies[variant])
                if hashlib.sha256(layout.config.read_bytes()).hexdigest() != original_config:
                    return 'integrity check failed: config_digest_mismatch (3 us)'
                if hashlib.sha256(layout.engine.read_bytes()).hexdigest() != original_engine:
                    return '[ERROR:updater.cc(181)] Shorebird integrity check failed (module_mismatch); ...'
                return f'Integrity check passed ({100 + run} us)'

            evidence = hl.Evidence('linux', str(bundle))
            evidence.release = hl.release_facts(CONFIG)
            result = hl.run_lifecycle(evidence, 3, launch)
            self.assertTrue(result['accepted'], result['failures'])
            self.assertEqual(result['startup_cost']['samples_us'], [101, 102, 103, 101, 102, 103])
            self.assertEqual(result['startup_cost']['p50_us'], 102)
            self.assertEqual(result['release']['toolchain_id'], 'sha256:' + '1' * 64)
            self.assertEqual(result['release']['manifest_contract_version'], 2)
            json.dumps(result)

    def test_a_gate_that_accepts_tampering_is_rejected(self):
        evidence = hl.Evidence('linux', 'x')
        result = hl.run_lifecycle(evidence, 1, lambda variant, run: 'Integrity check passed (9 us)')
        self.assertFalse(result['accepted'])
        self.assertEqual(len(result['failures']), 2)
        self.assertIn('tampered-config run 1: passed', result['failures'][0])

    def test_wrong_refusal_code_is_rejected(self):
        evidence = hl.Evidence('linux', 'x')
        result = hl.run_lifecycle(evidence, 1, lambda variant, run: (
            'integrity check failed: module_unbound' if variant != 'baseline' and variant != 'reinstalled'
            else 'Integrity check passed (9 us)'))
        self.assertFalse(result['accepted'])
        self.assertTrue(any('expected refused config_digest_mismatch' in f for f in result['failures']))

    def test_layouts_require_the_config_and_engine(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = linux_bundle(Path(directory))
            self.assertEqual(hl.desktop_layout('linux', bundle).executable.name, 'app')
            (bundle / 'lib' / 'libflutter_linux_gtk.so').unlink()
            with self.assertRaisesRegex(hl.LifecycleError, 'missing'):
                hl.desktop_layout('linux', bundle)

    def test_cli_requires_a_hardened_release(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = linux_bundle(Path(directory))
            (bundle / 'data' / 'flutter_assets' / 'shorebird.yaml').write_bytes(b'app_id: legacy\n')
            code = hl.main(['--output', str(Path(directory) / 'e.json'), '--runs', '1', '--seconds', '0.1',
                            'desktop', '--platform', 'linux', '--app', str(bundle)])
            self.assertEqual(code, 1)

    def test_in_place_repair_data_sentinel_and_app_outcome_pairing(self):
        with tempfile.TemporaryDirectory() as directory:
            sentinel = Path(directory) / 'app_state.dat'
            sentinel.write_bytes(b'persistent-user-sentinel-v1')
            expected_sha = hl._sha256_file(sentinel)

            evidence = hl.Evidence(
                'macos', 'app.app',
                in_place_repair=True,
                app_outcome_pattern=r'APP_OUTCOME=[A-Z_]+',
                expected_data_sentinel_sha256=expected_sha,
            )

            def launch(variant, run):
                if variant == 'tampered-config':
                    return 'integrity check failed: config_digest_mismatch (50 us)\nAPP_OUTCOME=BUNDLED_BASE'
                if variant == 'replaced-engine':
                    return 'integrity check failed: module_mismatch (80 us)\nAPP_OUTCOME=BUNDLED_BASE'
                return f'Integrity check passed ({100 + run} us)\nAPP_OUTCOME=VERIFIED'

            result = hl.run_lifecycle(
                evidence, 2, launch,
                read_sentinel=lambda: hl._sha256_file(sentinel),
            )
            self.assertTrue(result['accepted'], result['failures'])
            self.assertTrue(result['in_place_repair'])
            self.assertTrue(result['data_preserved'])
            self.assertEqual(result['startup_cost']['p95_us'], 102)
            self.assertTrue(all(l['app_outcome'] for l in result['launches']))

            # Corrupted sentinel during tamper/repair must fail acceptance.
            bad_evidence = hl.Evidence(
                'macos', 'app.app',
                in_place_repair=True,
                expected_data_sentinel_sha256=expected_sha,
            )

            def launch_corrupt(variant, run):
                if variant == 'reinstalled':
                    sentinel.write_bytes(b'wiped!')
                return launch(variant, run)

            bad = hl.run_lifecycle(
                bad_evidence, 1, launch_corrupt,
                read_sentinel=lambda: hl._sha256_file(sentinel),
            )
            self.assertFalse(bad['accepted'])
            self.assertFalse(bad['data_preserved'])
            self.assertTrue(any('data sentinel changed' in f for f in bad['failures']))

    def test_release_facts_extracts_diversified_profile_and_spki_pin_count(self):
        v3_config = (
            b'app_id: p6-div\n'
            b'base_url: https://updates.example.invalid\n'
            b'security_profile: hardened-diversified\n'
            b'toolchain_id: sha256:' + b'2' * 64 + b'\n'
            b'diversification_profile_id: sha256:' + b'3' * 64 + b'\n'
            b'security_development_exceptions: false\n'
            b'update_service_spki_pins: sha256/' + b'A' * 43 + b'=,sha256/' + b'B' * 43 + b'=\n'
            b'shorebird_build_manifest: v3.eyJjb250cmFjdF92ZXJzaW9uIjozLCJtb2R1bGVzIjpbXX0.c2ln.dHJ1c3Q\n'
        )
        facts = hl.release_facts(v3_config)
        self.assertEqual(facts['security_profile'], 'hardened-diversified')
        self.assertEqual(facts['diversification_profile_id'], 'sha256:' + '3' * 64)
        self.assertEqual(facts['spki_pins_count'], 2)
        self.assertEqual(facts['manifest_contract_version'], 3)

    def test_ios_in_place_repair_never_uninstalls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = root / 'Runner.app'
            (app / 'Frameworks' / 'App.framework' / 'flutter_assets').mkdir(parents=True)
            (app / 'Frameworks' / 'Flutter.framework').mkdir(parents=True)
            (app / 'Frameworks' / 'App.framework' / 'flutter_assets' / 'shorebird.yaml').write_bytes(CONFIG)
            (app / 'Frameworks' / 'Flutter.framework' / 'Flutter').write_bytes(macho64())

            args = SimpleNamespace(
                app=str(app),
                bundle_id='com.example.p6',
                device='DEVICE-1',
                identity='Apple Development: Test',
                entitlements=None,
                seconds=1.0,
                in_place_repair=True,
            )
            calls: list[list[str]] = []

            def fake_run(argv, **kwargs):
                calls.append(list(argv))
                return mock.Mock(returncode=0, stdout='', stderr='')

            launcher = hl.ios_launcher(args, root / 'work')
            with mock.patch.object(hl.subprocess, 'run', side_effect=fake_run), \
                    mock.patch.object(hl, '_run_capture', return_value=('Integrity check passed (10 us)', 123)):
                launcher('baseline', 1)
                launcher('tampered-config', 1)
                launcher('replaced-engine', 1)
                launcher('reinstalled', 1)

            uninstalls = [c for c in calls if 'uninstall' in c]
            installs = [c for c in calls if 'install' in c]
            self.assertEqual(uninstalls, [])
            self.assertEqual(len(installs), 4)

    def test_android_in_place_repair_replaces_every_variant_and_never_uninstalls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'build-tools' / '35').mkdir(parents=True)
            apk = root / 'app.apk'
            with zipfile.ZipFile(apk, 'w') as archive:
                archive.writestr('assets/flutter_assets/shorebird.yaml', CONFIG)
                archive.writestr('lib/arm64-v8a/libflutter.so', elf64())
            args = SimpleNamespace(
                android_sdk=str(root), adb='adb', serial='test-emulator', package='org.example.test',
                apk=str(apk), abi='arm64-v8a', keystore='test', ks_pass=None, ks_key_alias=None,
                seconds=0, in_place_repair=True,
            )
            launch = hl.android_launcher(args, root)
            with mock.patch.object(hl.subprocess, 'run', return_value=mock.Mock(returncode=0, stdout='')) as run:
                launch('baseline', 1)
                launch('baseline', 2)
                for variant in ('tampered-config', 'replaced-engine', 'reinstalled'):
                    launch(variant, 1)
            adb_calls = [call.args[0][3:] for call in run.call_args_list if call.args[0][0] == 'adb']
            self.assertFalse(any('uninstall' in cmd or 'clear' in cmd for cmd in adb_calls))
            self.assertEqual([c for c in adb_calls if c[0] == 'install'],
                             [['install', '-r', str(root / name)]
                              for name in ('app.apk', 'tampered-config.apk', 'replaced-engine.apk', 'app.apk')])

    def test_mobile_cli_rejects_host_sentinel_before_device_access(self):
        for cmd in (['android', '--apk', 'app.apk', '--package', 'app', '--keystore', 'test'],
                    ['ios', '--app', 'test.app', '--bundle-id', 'app', '--device', 'test', '--identity', 'test']):
            with self.subTest(cmd=cmd), mock.patch.object(hl.subprocess, 'run') as run, \
                    self.assertRaises(SystemExit) as error:
                hl.main(['--output', 'unused', '--in-place-repair', '--data-sentinel-file', 'host-file', *cmd])
            self.assertEqual(error.exception.code, 2)
            run.assert_not_called()
            launch = mock.Mock()
            with self.assertRaisesRegex(hl.LifecycleError, 'app observation'):
                hl.run_lifecycle(hl.Evidence(cmd[0], 'test'), 1, launch, read_sentinel=lambda: 'a' * 64)
            launch.assert_not_called()


class MacArchitectureTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.output = root / 'evidence.json'
        bundle = root / 'Runner.app'
        self.argv = ['--output', str(self.output), '--runs', '1', '--work', str(root / 'work'),
                     'desktop', '--platform', 'macos', '--app', str(bundle)]
        contents = bundle / 'Contents'
        self.executable = contents / 'MacOS' / 'Runner'
        frameworks = contents / 'Frameworks'
        self.engine = frameworks / 'FlutterMacOS.framework' / 'Versions' / 'A' / 'FlutterMacOS'
        self.config = frameworks / 'App.framework' / 'Resources' / 'flutter_assets' / 'shorebird.yaml'
        for path in (self.executable, self.engine, self.config):
            path.parent.mkdir(parents=True)
        (contents / 'Info.plist').write_bytes(plistlib.dumps({'CFBundleExecutable': 'Runner'}))
        self.arm = macho64()
        self.x64 = macho64(cpu=0x01000007)
        universal = fat(self.arm, self.x64)
        self.executable.write_bytes(universal)
        self.engine.write_bytes(universal)
        self.write_manifest(['aarch64', 'x86_64'])
        capture = mock.patch.object(hl, '_run_capture', side_effect=[
            (gate_log(variant, 1), 123) for variant in hl.EXPECTED
        ])
        self.capture = capture.start()
        self.addCleanup(capture.stop)
        processes = mock.patch.object(hl.subprocess, 'run', return_value=mock.Mock(stdout=''))
        self.processes = processes.start()
        self.addCleanup(processes.stop)

    def write_manifest(self, arches):
        modules = [{'platform': 'macos', 'arch': arch, 'measurement': 'sha256:' + '7' * 64} for arch in arches]
        payload = json.dumps({'contract_version': 2, 'modules': modules}).encode()
        self.config.write_bytes(CONFIG.split(b'v2.')[0] + b'v2.' +
                                base64.urlsafe_b64encode(payload).rstrip(b'=') + b'.sig.trust\n')

    def test_explicit_arch_selects_every_launch_and_records_only_the_selected_abi(self):
        for arch, flag in (('arm64', '-arm64'), ('x64', '-x86_64')):
            with self.subTest(arch=arch):
                self.capture.reset_mock()
                self.capture.side_effect = [(gate_log(variant, 1), 123) for variant in hl.EXPECTED]
                self.assertEqual(hl.main([*self.argv, '--arch', arch]), 0)
                result = json.loads(self.output.read_text())
                self.assertEqual(result['abi'], f'darwin-{arch}')
                self.assertEqual([m['arch'] for m in result['release']['modules']], ['aarch64', 'x86_64'])
                self.assertEqual(self.capture.call_count, 4)
                for call, variant in zip(self.capture.call_args_list, hl.EXPECTED):
                    self.assertEqual(call.args[0], [
                        '/usr/bin/arch', flag,
                        str(self.output.parent / 'work' / variant / 'Runner.app' / 'Contents' / 'MacOS' / 'Runner'),
                    ])

    def test_single_arch_default_still_launches_directly(self):
        self.engine.write_bytes(self.arm)
        self.executable.write_bytes(self.arm)
        self.write_manifest(['aarch64'])
        self.assertEqual(hl.main(self.argv), 0)
        self.assertNotIn('abi', json.loads(self.output.read_text()))
        self.assertEqual(self.capture.call_count, 4)
        self.assertTrue(all(len(call.args[0]) == 1 for call in self.capture.call_args_list))

    def test_missing_selection_and_mismatched_module_or_slice_prevent_launch(self):
        self.assertEqual(hl.main(self.argv), 1)
        self.write_manifest(['aarch64'])
        self.assertEqual(hl.main([*self.argv, '--arch', 'x64']), 1)
        self.write_manifest(['aarch64', 'x86_64'])
        self.executable.write_bytes(self.arm)
        self.assertEqual(hl.main([*self.argv, '--arch', 'x64']), 1)
        self.engine.write_bytes(self.x64)
        self.assertEqual(hl.main([*self.argv, '--arch', 'arm64']), 1)
        self.capture.assert_not_called()
        self.processes.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_other_desktop_platforms_reject_macos_arch_flag(self):
        with self.assertRaises(SystemExit) as error:
            hl.main(['--output', str(self.output), 'desktop', '--platform', 'linux',
                     '--app', 'unused', '--arch', 'arm64'])
        self.assertEqual(error.exception.code, 2)
        self.capture.assert_not_called()


class ArtifactPreflightTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.output = root / 'evidence.json'
        self.bundle = linux_bundle(root)
        self.loader = 'data/flutter_assets/shorebird.yaml'
        module = {'platform': 'linux', 'arch': 'aarch64', 'measurement': 'sha256:' + '7' * 64}
        payload = json.dumps({'contract_version': 2, 'modules': [module], 'development_exceptions': False}).encode()
        self.digest = hashlib.sha256(payload).hexdigest()
        config = (b'security_profile: "hardened"\ntoolchain_id: \'sha256:' + b'1' * 64 +
                  b"\'\nshorebird_build_manifest: v2." + base64.urlsafe_b64encode(payload).rstrip(b'=') + b'.sig.trust\n')
        (self.bundle / self.loader).write_bytes(config)
        self.release = hl.release_facts(config)
        self.report = {
            'verified': True, 'content_verified': True, 'distribution_verified': True,
            'stage': 'final-host', 'distribution': {'status': 'verified', 'private': 'omit-me'},
            'manifests': [{'path': self.loader, 'manifest_sha256': self.digest}],
            'modules': [module],
        }
        self.common = ['--output', str(self.output), '--runs', '1', '--work', str(root / 'work')]
        self.verify = ['--verify-artifact-flutter', str(root / 'flutter'), '--verify-artifact-stage', 'final-host']
        self.desktop = ['desktop', '--platform', 'linux', '--app', str(self.bundle)]

    def test_final_host_forwards_both_record_forms_and_retains_verified_identity(self):
        for flag, value in (('--record-manifest', self.digest), ('--target-record', self.loader + '=' + self.digest)):
            proc = mock.Mock(returncode=0, stdout='omit-me\n' + json.dumps(self.report) + '\n', stderr='omit-me')
            with self.subTest(flag=flag), mock.patch.object(hl.subprocess, 'run', return_value=proc) as run, \
                    mock.patch.object(hl, 'desktop_launcher', return_value=gate_log):
                code = hl.main([*self.common, *self.verify, flag, value, '--target-arch', 'aarch64', *self.desktop])
                self.assertEqual(code, 0)
                run.assert_called_once()
                self.assertEqual(run.call_args.args[0], [
                    self.verify[1], '--no-version-check', 'shorebird-verify-artifact', '--platform=linux',
                    '--stage=final-host', f'--artifact={self.bundle}', '--target-arch=aarch64', f'{flag}={value}',
                ])
                result = json.loads(self.output.read_text())
                self.assertNotIn('omit-me', json.dumps(result))
                self.assertEqual(result['release']['manifest_sha256'], self.digest)
                self.assertEqual(result['release']['security_profile'], 'hardened')
                self.assertEqual(result['release']['toolchain_id'], 'sha256:' + '1' * 64)
                self.assertEqual(result['release']['security_development_exceptions'], 'false')
                self.assertEqual(result['artifact_verification']['distribution'], {'status': 'verified'})
                self.assertEqual(result['artifact_verification']['modules'], self.report['modules'])
                self.assertEqual(result['artifact_verification']['manifests'], self.report['manifests'])

    def test_build_verification_retains_pending_distribution(self):
        report = {**self.report, 'stage': 'build', 'distribution_verified': False,
                  'distribution': {'status': 'pending'}}
        result = hl.verify_artifact_report(json.dumps(report), stage='build', platform='linux', release=self.release)
        self.assertIs(result['distribution_verified'], False)
        with self.assertRaises(hl.LifecycleError):
            hl.verify_artifact_report(json.dumps(self.report), stage='build', platform='linux', release=self.release)

    def test_incomplete_options_do_not_start_verifier_or_launcher(self):
        for opts in ([], ['--record-manifest', 'BAD'], ['--record-manifest', self.digest] * 2,
                     ['--target-record', self.loader + '=' + self.digest] * 2,
                     ['--target-record', 'bad'], ['--record-manifest', self.digest, '--target-record', 'other']):
            with self.subTest(opts=opts), mock.patch.object(hl.subprocess, 'run') as run, \
                    mock.patch.object(hl, 'desktop_launcher') as launch, self.assertRaises(SystemExit) as error:
                hl.main([*self.common, *self.verify, *opts, *self.desktop])
            self.assertEqual(error.exception.code, 2)
            run.assert_not_called()
            launch.assert_not_called()

    def test_invalid_verifier_output_or_status_prevents_launch(self):
        module = self.report['modules'][0]
        invalid = [
            (1, json.dumps(self.report)), (0, ''), (0, 'not JSON'), (0, '[]'),
            (0, '{"verified":true}'), (0, json.dumps(self.report) + '\nnot JSON'),
            (0, '{"verified":false,' + json.dumps(self.report)[1:]),
        ]
        for change in (
                {'verified': False}, {'content_verified': 1}, {'stage': 'build'}, {'distribution_verified': False},
                {'distribution': {'status': 'pending'}}, {'manifests': []},
                {'manifests': self.report['manifests'] * 2},
                {'manifests': [{'path': self.loader, 'manifest_sha256': 'e' * 64}]},
                {'manifests': [{'path': 'elsewhere', 'manifest_sha256': self.digest}]},
                {'modules': []}, {'modules': [module, module]}, {'modules': [{**module, 'platform': 'ios'}]},
                {'modules': [{**module, 'arch': 'x86_64'}]},
                {'modules': [{**module, 'measurement': 'sha256:' + 'f' * 64}]}):
            invalid.append((0, json.dumps({**self.report, **change})))
        for status, stdout in invalid:
            proc = mock.Mock(returncode=status, stdout=stdout, stderr='')
            with self.subTest(status=status, stdout=stdout), mock.patch.object(hl.subprocess, 'run', return_value=proc), \
                    mock.patch.object(hl, 'desktop_launcher') as launcher:
                self.assertEqual(hl.main([*self.common, *self.verify, '--record-manifest', self.digest,
                                          *self.desktop]), 1)
                launcher.assert_not_called()
                self.assertFalse(self.output.exists())

    def test_report_cannot_override_packaged_digest_or_requested_architectures(self):
        for digest, arches in (('8' * 64, ['aarch64']), (self.digest, ['x86_64'])):
            report = {**self.report, 'manifests': [{'path': self.loader, 'manifest_sha256': digest}]}
            with self.subTest(digest=digest, arches=arches), self.assertRaises(hl.LifecycleError):
                hl.verify_artifact_report(json.dumps(report), stage='final-host', platform='linux',
                                          release=self.release, record_manifest=digest, target_arches=arches)

    def test_direct_evidence_preflight_checks_android_identity_and_surface_before_launch(self):
        module = {**self.report['modules'][0], 'platform': 'android'}
        release = {**self.release, 'modules': [module]}
        report = {**self.report, 'modules': [module], 'manifests': [
            {'path': 'assets/flutter_assets/shorebird.yaml', 'manifest_sha256': self.digest},
        ]}
        verified = hl.verify_artifact_report(json.dumps(report), platform='android', stage='final-host',
                                             release=release, record_manifest=self.digest, target_arches=['aarch64'])
        defaults = dict(release=release, artifact_verification=verified, abi='arm64-v8a')
        self.assertTrue(hl.run_lifecycle(hl.Evidence('android', 'test', **defaults), 1, gate_log)['accepted'])
        for changes in (
                {'abi': 'x86_64'}, {'artifact_verification': {'verified': True}},
                {'release': {**release, 'security_development_exceptions': 'true'}},
                {'surface_verdict': {'accepted': False, 'failures': ['export leak']}}):
            ev = hl.Evidence('android', 'test', **{**defaults, **changes})
            launch = mock.Mock()
            with self.subTest(changes=changes), self.assertRaises(hl.LifecycleError):
                hl.run_lifecycle(ev, 1, launch)
            launch.assert_not_called()
            for variant in hl.EXPECTED:
                ev.add(variant, 1, gate_log(variant, 1))
            self.assertFalse(ev.verdict()['accepted'])

    def test_artifact_or_surface_failure_stops_before_mobile_install(self):
        apk = self.bundle.parent / 'test.apk'
        with zipfile.ZipFile(apk, 'w') as archive:
            archive.writestr('assets/flutter_assets/shorebird.yaml', CONFIG)
            archive.writestr('lib/arm64-v8a/libflutter.so', elf64())
        android = ['android', '--apk', str(apk), '--package', 'org.example', '--keystore', 'test']

        def fake_run(argv, **kwargs):
            if '--output' in argv:
                Path(argv[argv.index('--output') + 1]).write_text(json.dumps({
                    'records': [{'role': 'runtime', 'basename': 'libflutter.so', 'export_counts': {'boringssl': 1}}],
                }))
            return mock.Mock(returncode=0, stdout='{"verified":true}', stderr='')

        for opts in (['--enforce-surface'], ['--require-v3-provider-exports'], self.verify[:2]):
            with self.subTest(opts=opts), mock.patch.object(hl.subprocess, 'run', side_effect=fake_run), \
                    mock.patch.object(hl, 'android_launcher') as launcher:
                self.assertEqual(hl.main([*self.common, *opts, *android]), 1)
                launcher.assert_not_called()
                self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
