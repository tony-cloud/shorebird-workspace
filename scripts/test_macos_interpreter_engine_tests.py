#!/usr/bin/env python3
"""Controls for architecture-specific macOS gtest inventory validation."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from verify_macos_interpreter_engine_tests import REQUIRED, SUITE_ARCHES, required_tests
from verify_native_cache_engine_tests import listed_tests


CANONICAL_PROFILE = 'UpdaterSecurityProfile.CanonicalHardenedEngineAndRustProfilesMatch'
PROFILE_REFUSAL = 'ShorebirdHardenedAdmissionDeathTest.EngineProfileMismatchRefusesBeforePolicy'


def group_tests(names):
    grouped = {}
    for name in sorted(names):
        suite, case = name.split('.', 1)
        grouped.setdefault(suite, []).append(case)
    return grouped


class MacosInventoryTest(unittest.TestCase):
    def inventory(self, names, filename='inventory.txt'):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / filename
        path.write_text(''.join(suite + '.\n' + ''.join('  ' + case + '\n' for case in cases)
                                for suite, cases in group_tests(names).items()))
        return path

    def verify_hardened_report(self, listed, *, executed=None, issue=None):
        inventory = self.inventory(listed, 'shorebird-hardened-list.txt')
        names = listed if executed is None else executed
        counters = {'failures': '0', 'errors': '0', 'disabled': '0', 'skipped': '0'}
        report = ET.Element('testsuites', tests=str(len(names)), **counters)
        for suite_name, cases in group_tests(names).items():
            suite = ET.SubElement(report, 'testsuite', name=suite_name, tests=str(len(cases)), **counters)
            for case_name in cases:
                case = ET.SubElement(suite, 'testcase', name=case_name, classname=suite_name,
                                     status='run', result='completed')
                if issue and issue[0] == f'{suite_name}.{case_name}':
                    ET.SubElement(case, issue[1])
        ET.ElementTree(report).write(inventory.parent / 'shorebird-hardened.xml', encoding='utf-8')
        script = Path(__file__).with_name('verify_macos_interpreter_engine_tests.py')
        return subprocess.run([sys.executable, str(script), str(inventory.parent), '--arch=arm64',
                               '--suite=shorebird-hardened'], capture_output=True, text=True)

    def test_both_architectures_require_prepared_base_and_target_controls(self):
        controls = {
            'DesktopInterpreterConfigTest.V2CheckedInitFailureRefusesUnpreparedBase',
            'DesktopInterpreterConfigTest.ValidV2NoGrantBeginsPreparedFreeBase',
            'MacArchitectures/MacInterpreterSelectionV2Test.WrongScopeOsOrArchNeverBeginsOrReleasesKey/X64',
            'MacArchitectures/MacInterpreterSelectionV2Test.FullProfileBeginsBeforeMatchingKeyRelease/Arm64',
        }
        for arch in ('arm64', 'x64'):
            for control in controls:
                with self.subTest(arch=arch, control=control), self.assertRaisesRegex(ValueError, 'Missing'):
                    listed_tests(self.inventory(REQUIRED['shorebird'] - {control}),
                                 platform='macos', required=required_tests('shorebird', arch))

    def test_both_architectures_require_source_commitment_controls(self):
        control = 'InterpreterSelectionV2Test.ConcurrentBaseWinDiscardsInstalledPatchBeforeMain'
        for arch in ('arm64', 'x64'):
            with self.subTest(arch=arch), self.assertRaisesRegex(ValueError, control):
                listed_tests(self.inventory(REQUIRED['shorebird'] - {control}),
                             platform='macos', required=required_tests('shorebird', arch))

    def test_both_architectures_require_complete_same_inventory(self):
        for suite in set(REQUIRED) - set(SUITE_ARCHES):
            self.assertEqual(required_tests(suite, 'arm64'), required_tests(suite, 'x64'))
            self.assertEqual(listed_tests(self.inventory(REQUIRED[suite]), platform='macos',
                                         required=required_tests(suite, 'x64')), REQUIRED[suite])

    def test_hardened_suite_is_arm64_and_keeps_every_legacy_control(self):
        # P6: the hardened-toolchain shorebird_unittests run (arm64 only).
        self.assertLess(REQUIRED['shorebird'], REQUIRED['shorebird-hardened'])
        control = 'UpdaterIntegrity.HardenedInitFailureRecordsTheTypedReason'
        with self.assertRaisesRegex(ValueError, control):
            listed_tests(self.inventory(REQUIRED['shorebird-hardened'] - {control}),
                         platform='macos', required=required_tests('shorebird-hardened', 'arm64'))
        with self.assertRaisesRegex(ValueError, 'does not run on x64'):
            required_tests('shorebird-hardened', 'x64')

    def test_hardened_suite_rejects_legacy_and_diversified_inventories(self):
        common = REQUIRED['shorebird-hardened'] - {CANONICAL_PROFILE, PROFILE_REFUSAL}
        variants = {
            'legacy': common,
            'hardened-diversified': common | {'InstalledShorebirdPolicyDeathTest.RawFailurePrecedesBadScopeAndRoute'},
        }
        for variant, names in variants.items():
            with self.subTest(variant=variant):
                result = self.verify_hardened_report(names)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(CANONICAL_PROFILE, result.stderr)

    def test_hardened_suite_rejects_missing_linked_updater_refusal(self):
        names = REQUIRED['shorebird-hardened']
        without_refusal = names - {PROFILE_REFUSAL}
        for listed in (without_refusal, names):
            with self.subTest(listed=PROFILE_REFUSAL in listed):
                result = self.verify_hardened_report(listed, executed=without_refusal)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(PROFILE_REFUSAL, result.stderr)

    def test_hardened_suite_rejects_skipped_or_failed_profile_controls(self):
        names = REQUIRED['shorebird-hardened']
        for control, issue in ((CANONICAL_PROFILE, 'skipped'), (PROFILE_REFUSAL, 'error'),
                               (PROFILE_REFUSAL, 'failure')):
            with self.subTest(control=control, issue=issue):
                result = self.verify_hardened_report(names, issue=(control, issue))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f'Report contains {issue}', result.stderr)

    def test_hardened_suite_accepts_complete_executed_controls(self):
        names = REQUIRED['shorebird-hardened'] | {CANONICAL_PROFILE, PROFILE_REFUSAL}
        result = self.verify_hardened_report(names)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'macOS arm64 shorebird-hardened: {len(names)} executed, no failures or skips', result.stdout)

    def test_suite_selection_is_limited_to_known_suites(self):
        script = Path(__file__).with_name('verify_macos_interpreter_engine_tests.py')
        result = subprocess.run([sys.executable, str(script), '.', '--arch=arm64', '--suite=bogus'],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('invalid choice', result.stderr)

    def test_unknown_architecture_is_rejected(self):
        with self.assertRaises(ValueError):
            required_tests('shorebird', 'unknown')


if __name__ == '__main__':
    unittest.main()
