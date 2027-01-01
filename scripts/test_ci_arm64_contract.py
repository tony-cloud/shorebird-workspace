#!/usr/bin/env python3
"""Prove native producer and transport gates reject representative CI regressions."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/open-shorebird-ci.yml'


def edit_job(source, name, before, after):
    start = source.index('  ' + name + ':\n')
    end_match = re.search(r'^  [a-z][\w-]*:\n', source[start + 3:], re.M)
    end = start + 3 + end_match.start() if end_match else len(source)
    block = source[start:end]
    if before not in block:
        raise AssertionError('negative control no longer matches ' + name)
    return source[:start] + block.replace(before, after) + source[end:]


class Arm64WorkflowContractTest(unittest.TestCase):
    def test_offline_android_fixtures(self):
        source = WORKFLOW.read_text()
        required = 'source-checks must require offline P6 Android tests'
        step = 'Test offline P6 Android fixtures, signed iOS installation and selection v3\n'
        mutations = [
            ('optional', step, step + '        continue-on-error: true\n', required),
            ('conditional', step, step + '        if: false\n', required),
            ('venv', 'source "$RUNNER_TEMP/selection-tests/bin/activate"', 'echo skipped', required),
            ('python', 'sys.version_info >= (3, 11)', 'sys.version_info >= (3, 10)', required),
            ('cryptography', "'cryptography>=43' PyYAML", 'PyYAML', required),
            ('yaml', "'cryptography>=43' PyYAML", "'cryptography>=43'", required),
        ]
        for suite in ('test_p6_android_apk', 'test_p6_android_fixture',
                      'test_p6_android_publisher', 'test_verify_p6_android_pair'):
            command = f'python3 scripts/{suite}.py -v'
            mutations.append((suite, command, command + ' || true', f'source-checks must run scripts/{suite}.py'))
        for case in ('test_challenge_hook_preserves_response_and_only_runs_for_valid_success',
                     'test_android_update_diagnostics_reject_untrusted_labels',
                     'test_android_update_failure_records_only_static_categories'):
            command = f'python3 scripts/test_p4_lifecycle.py -v LifecycleTests.{case}'
            mutations.append((case, command, command + ' || true', f'source-checks must run LifecycleTests.{case}'))
        self.check_controls((label, edit_job(source, 'source-checks', before, after), error)
                            for label, before, after, error in mutations)

    def test_transport_contract(self):
        source = WORKFLOW.read_text()
        setup = 'source-checks must install Dart once before bootstrap'
        dispatch = 'P5 transport must follow source tests'
        probe = 'P5 transport must run the native and Dart probe'
        upload = 'P5 transport must upload only the two JSON receipts'
        mutations = [
            ('pin', "&& '3.14.4' ||", "&& '3.14.5' ||", setup),
            ('fallback', '|| env.DART_SDK_CHANNEL }}', "|| '3.14.4' }}", setup),
            ('pin-condition', "inputs.full_sdk_build && '3.14.4'", "'3.14.4'", setup),
            ('duplicate-setup', '      - name: Set up Go\n',
             '      - uses: dart-lang/setup-dart@v1\n      - name: Set up Go\n', setup),
            ('dispatch', "github.event_name == 'workflow_dispatch' && inputs.full_sdk_build }}",
             "github.event_name == 'workflow_dispatch' }}", dispatch),
            ('optional', 'Verify P5 transport and replay through P6\n',
             'Verify P5 transport and replay through P6\n        continue-on-error: true\n', dispatch),
            ('packages', 'shorebird/.dart_tool/package_config.json', 'other/package_config.json', probe),
            ('native', ' --include-native', '', probe),
            ('replay', '--p5-transport "$results/p5-transport.json"', '--p5-transport "stale.json"', probe),
            ('revision', "f'HEAD:{repo}'", "'HEAD'", probe),
            ('status', "'passed_native_and_dart'", "'passed'", probe),
            ('production', "report['production_ready_targets'] != []", 'False', probe),
            ('write-checksum', './scripts/write_sha256.sh "$results/p5-transport.json"', 'echo skipped', probe),
            ('check-digests', 'sha256sum --check --strict', 'echo skipped', probe),
            ('failed-upload', 'success() && github.event_name', 'always() && github.event_name', upload),
            ('files', '/p5-transport/p5-transport.json', '/p5-transport/**', upload),
            ('sidecar', '/p5-transport/p6-acceptance.json.sha256', '/p5-transport/other.sha256', upload),
        ]
        self.check_controls((label, edit_job(source, 'source-checks', before, after), error)
                            for label, before, after, error in mutations)

    def test_linux_hosted_repair_contract(self):
        source = WORKFLOW.read_text()
        x64, arm64 = 'linux-engine', 'linux-engine-arm64'
        repair = 'must run Linux P6 repair only on GitHub-hosted runners'
        evidence = 'must require VM lifecycle'
        upload = 'must upload only sanitized P4 evidence'
        mutations = [
            ('runner-context', x64, 'P6_RUNNER_ENVIRONMENT: ${{ runner.environment }}',
             'P6_RUNNER_ENVIRONMENT: github-hosted', repair),
            ('driver-environment', arm64, 'export RUNNER_ENVIRONMENT="$P6_RUNNER_ENVIRONMENT"',
             'export RUNNER_ENVIRONMENT=github-hosted', repair),
            ('self-hosted', x64, 'self-hosted) repair=() ;;', 'self-hosted) repair=(--linux-p6-repair) ;;', repair),
            ('missing-environment', x64, '*) echo \'Unknown Linux runner environment\' >&2; exit 1 ;;',
             '*) repair=() ;;', repair),
            ('hosted-repair', x64, 'github-hosted) repair=(--linux-p6-repair)', 'github-hosted) repair=()', repair),
            ('hosted-replay', x64, '== self-hosted ]]; then exit 0', '== github-hosted ]]; then exit 0', repair),
            ('arm-host', arm64, 'test "$RUNNER_ENVIRONMENT" = github-hosted', 'true', repair),
            ('repair-args', x64, '"${repair[@]}"', '', repair),
            ('arm-repair', arm64, '--linux-p6-repair ', '', repair),
            ('unprivileged', arm64, 'dbus-run-session -- xvfb-run', 'sudo dbus-run-session -- xvfb-run', repair),
            ('replay', x64, '--require-in-place-repair ', '', repair),
            ('strict-exit', x64, '--output "$results/p6-acceptance.json"', '--output "$results/p6-acceptance.json" || true', repair),
            ('native-python', arm64, '"$NATIVE_PYTHON" scripts/verify_p6_acceptance_gate.py',
             'python3 scripts/verify_p6_acceptance_gate.py', repair),
            ('target', arm64, 'linux-arm64:hardened=', 'linux-x64:hardened=', repair),
            ('report-target', x64, "report['targets']['linux-x64:hardened']", "report['targets']['linux-arm64:hardened']", evidence),
            ('valid', arm64, "report['valid'] is not True", 'False', evidence),
            ('vm-tier', x64, "target['tier'] != 'emulator-or-vm-dev-keys'", 'False', evidence),
            ('lifecycle', arm64, "target['lifecycle_passed'] is not True", 'False', evidence),
            ('preservation', x64, "target['in_place_repair_data_preserved'] is not True", 'False', evidence),
            ('export', arm64, "target['export_surface_passed'] is not True", 'False', evidence),
            ('production', x64, "report['production_ready_targets'] != []", 'False', evidence),
            ('upload', arm64, 'artifacts/linux-p4-desktop-e2e/p6-lifecycle.json', 'artifacts/linux-p4-desktop-e2e/**', upload),
            ('self-hosted-upload', x64, "runner.environment == 'github-hosted' && 'artifacts/linux-p4-desktop-e2e/",
             "true && 'artifacts/linux-p4-desktop-e2e/", upload),
            ('cleanup', arm64, 'rm -rf -- "${P4_TRUST_DIR:-}"', 'echo "${P4_TRUST_DIR:-}"', 'must always remove disposable Linux trust'),
        ]
        for suite in ('test_p6_linux_launcher', 'test_p6_linux_repair', 'test_p6_linux_acceptance'):
            command = f'python3 scripts/{suite}.py -v'
            mutations.append((suite, 'source-checks', command, command + ' || true',
                              f'source-checks must run scripts/{suite}.py'))
        self.check_controls((label, edit_job(source, job, before, after), error)
                            for label, job, before, after, error in mutations)

    def test_native_contract_and_negative_controls(self):
        source = WORKFLOW.read_text()
        native_check = source.index('      - name: Verify native desktop CLI machine types')
        aot_test = source.index('      - name: Test native Windows AOT patch tools', native_check)
        mirror_build = source.index('      - name: Build mirror patch artifact', aot_test)
        test_before_check = (source[:native_check] + source[aot_test:mirror_build] +
                             source[native_check:aot_test] + source[mirror_build:])
        controls = [
            ('ios-gate', edit_job(source, 'ios-engine', './scripts/verify_ios_interpreter_route.sh', './scripts/verify_ios_interpreter_route.sh || true'), 'must require interpreter verification'),
            ('ios-obsolete-gn', edit_job(source, 'ios-engine', 'dart_mixed_mode=true', 'shorebird_use_interpreter=true dart_mixed_mode=true'), 'must omit obsolete Shorebird route flags'),
            ('ios-obsolete-manifest', edit_job(source, 'ios-engine', '"shorebird_interpreter": true', '"shorebird_interpreter": true, "shorebird_enable_aot_patching": false'), 'must omit obsolete Shorebird route flags'),
            ('ios-host-sdk', edit_job(source, 'ios-engine', "flutter_prebuilt_dart_sdk=false'", "flutter_prebuilt_dart_sdk=true'"), 'Configure host snapshotter must use a source-built release SDK'),
            ('ios-evidence', edit_job(source, 'ios-engine', '"generated-ninja"', '"args.gn"'), 'manifest must record interpreter_evidence=generated-ninja'),
            ('ios-runtime', edit_job(source, 'ios-engine', '"runtime_verified": false', '"runtime_verified": true'), 'manifest must record runtime_verified=false'),
            ('ios-symbol', edit_job(source, 'ios-engine', 'nm -gU "$engine_library"', 'nm "$engine_library"'), 'must require a defined external Mach-O export'),
            ('aot-compile', edit_job(source, 'cli-artifacts', '-o ../artifacts/cli/bin/open_aot_patch_tools${{ matrix.extension }}', '-o other.exe'), 'verify its native machine type'),
            ('aot-machine', edit_job(source, 'cli-artifacts', "--binary 'artifacts/cli/bin/open_aot_patch_tools${{ matrix.extension }}'", "--binary 'other.exe'"), 'verify its native machine type'),
            ('aot-order', test_before_check, 'compile, verify and test the AOT patch tools in order'),
            ('aot-path', edit_job(source, 'cli-artifacts', 'SHOREBIRD_TEST_AOT_TOOLS_EXECUTABLE: ${{ github.workspace }}/', 'SHOREBIRD_TEST_AOT_TOOLS_EXECUTABLE: '), 'verified executable by absolute workspace path'),
            ('aot-roundtrip', edit_job(source, 'cli-artifacts', 'python scripts/test_windows_aot_roundtrip.py', 'echo skipped'), 'round-trip a native AOT patch'),
            ('cli-runner', edit_job(source, 'cli-artifacts', 'os: ubuntu-24.04-arm', 'os: ubuntu-latest'), 'missing CLI target linux/arm64'),
            ('icon-tree-shaker', edit_job(source, 'cli-artifacts', 'test/general.shard/build_system/targets/icon_tree_shaker_test.dart', ''), 'must run test/general.shard/build_system/targets/icon_tree_shaker_test.dart'),
            ('recorded-uses', edit_job(source, 'custom-dart-sdk-linux-arm64', 'pkg/frontend_server/test/recorded_uses_test.dart', ''), 'must test frontend server recorded uses'),
            ('const-finder-target', edit_job(source, 'linux-engine-arm64', 'flutter/tools/font_subset:font_subset', 'flutter/tools/font_subset:font_subset flutter/tools/const_finder:const_finder'), 'obsolete const finder target'),
            ('const-finder-probe', edit_job(source, 'macos-engine', 'archive.extract(executable, work)', 'archive.extract("const_finder.dart.snapshot", work)'), 'obsolete const finder target'),
            ('font-license', edit_job(source, 'linux-engine', 'LICENSE.font_subset.md', 'LICENSE.md'), 'must check the packaged font subsetter and its license'),
            ('font-exe', edit_job(source, 'windows-engine', 'executable = "font-subset.exe"', 'executable = "font-subset"'), 'must check the packaged font subsetter and its license'),
            ('font-invocation', edit_job(source, 'windows-engine-arm64', 'str(binary.resolve()), str(output_font)', '"echo", str(output_font)'), 'must run the packaged font subsetter on Roboto'),
            ('font-size', edit_job(source, 'linux-engine-arm64', '0 < output_font.stat().st_size < source_font.stat().st_size', 'output_font.exists()'), 'must run the packaged font subsetter on Roboto'),
            ('linux-gn', edit_job(source, 'linux-engine-arm64', '--linux-cpu=arm64', '--linux-cpu=x64'), 'explicit ARM64 engine and Rust targets'),
            ('windows-rust', edit_job(source, 'windows-engine-arm64', 'rustup target add aarch64-pc-windows-msvc', 'rustup target add x86_64-pc-windows-msvc'), 'explicit ARM64 engine and Rust targets'),
            # Mutate the migrated P4 desktop lifecycle step to verify both the
            # execution gate and the hardened trust/engine gate fail closed.
            ('runtime-plan', edit_job(source, 'linux-engine-arm64', 'desktop_p4_e2e.py run --execute --platform linux --arch arm64', 'desktop_p4_e2e.py plan --platform linux --arch arm64'), 'P4 lifecycle must run desktop_p4_e2e.py'),
            ('windows-p4-plan', edit_job(source, 'windows-engine-arm64', 'desktop_p4_e2e.py run --execute --platform windows --arch arm64', 'desktop_p4_e2e.py plan --platform windows --arch arm64'), 'P4 lifecycle must run desktop_p4_e2e.py'),
            ('windows-launcher-compile', edit_job(source, 'windows-engine', '/W4 /WX /std:c++17', '/W4 /std:c++17'), 'must compile and verify a native standard-user launcher'),
            ('windows-launcher-machine', edit_job(source, 'windows-engine-arm64', '--binary $launcher', '--build-tool $launcher'), 'must compile and verify a native standard-user launcher'),
            ('windows-launcher-proof', edit_job(source, 'windows-engine', 'child.stderr.splitlines()', 'child.stdout.splitlines()'), 'must compile and verify a native standard-user launcher'),
            ('windows-launcher-error', edit_job(source, 'windows-engine', 'timeout=40, check=False', 'timeout=40, check=True'), 'must compile and verify a native standard-user launcher'),
            ('windows-launcher-privacy', edit_job(source, 'windows-engine-arm64', "print(line.decode('ascii'), file=sys.stderr)", 'print(child.stderr)'), 'must compile and verify a native standard-user launcher'),
            ('windows-launcher-exit', edit_job(source, 'windows-engine-arm64', 'if child.returncode:', 'if False:'), 'must compile and verify a native standard-user launcher'),
            ('windows-cache-skip', edit_job(source, 'windows-engine', "steps.windows_native_build.outcome != 'skipped'", 'true'), 'must retain native cache evidence only when the engine build started'),
            ('windows-launcher-skip', edit_job(source, 'windows-engine-arm64', 'Build and verify Windows standard-user launcher\n', 'Build and verify Windows standard-user launcher\n        continue-on-error: true\n'), 'must compile and verify a native standard-user launcher'),
            ('arm64-runtime-source', edit_job(source, 'source-checks', 'python3 scripts/test_windows_arm64_runtime.py -v', 'echo skipped'), 'source-checks must run scripts/test_windows_arm64_runtime.py'),
            ('arm64-runtime-static', edit_job(source, 'windows-engine-arm64', '/MD /Fe:runtime_probe.exe', '/MT /Fe:runtime_probe.exe'), 'must build and verify a native /MD C++ runtime probe'),
            ('arm64-runtime-environment', edit_job(source, 'windows-engine-arm64', "os.path.join(env['SYSTEMROOT'], 'System32')", "os.environ['PATH']"), 'must compare standard-user launches'),
            ('arm64-runtime-baseline', edit_job(source, 'windows-engine-arm64', "launch('unbundled')", 'pass'), 'must compare standard-user launches'),
            ('arm64-runtime-stage', edit_job(source, 'windows-engine-arm64', "'scripts/windows_arm64_runtime.py', probe", "'scripts/verify_native_desktop_arch.py', probe"), 'must compare standard-user launches'),
            ('arm64-runtime-failure', edit_job(source, 'windows-engine-arm64', "phase == 'unbundled' and code == 0xC0000135", 'code == 0xC0000135'), 'must compare standard-user launches'),
            ('arm64-runtime-proof', edit_job(source, 'windows-engine-arm64', 'if child.stderr.splitlines()[:1] != [proof]:', 'if False:'), 'must compare standard-user launches'),
            ('arm64-runtime-output', edit_job(source, 'windows-engine-arm64', "child.stdout.splitlines() != [b'ARM64_RUNTIME_OK']", 'False'), 'must compare standard-user launches'),
            ('arm64-fixture-dirs-source', edit_job(source, 'source-checks', 'python3 scripts/test_windows_fixture_dirs.py -v', 'echo skipped'), 'source-checks must run scripts/test_windows_fixture_dirs.py'),
            ('arm64-fixture-probe-source', edit_job(source, 'source-checks', 'python3 scripts/test_windows_fixture_access_probe.py -v', 'echo skipped'), 'source-checks must run scripts/test_windows_fixture_access_probe.py'),
            ('arm64-fixture-python', edit_job(source, 'windows-engine-arm64', '& $env:NATIVE_PYTHON scripts/windows_fixture_access_probe.py', 'python3 scripts/windows_fixture_access_probe.py'), 'must verify fixture directory access'),
            ('arm64-fixture-probe', edit_job(source, 'windows-engine-arm64', '--launcher $launcher --probe $probe', '--launcher $launcher --probe $launcher'), 'must verify fixture directory access'),
            ('arm64-fixture-failure', edit_job(source, 'windows-engine-arm64', "if ($LASTEXITCODE) { throw 'Windows ARM64 fixture directory access verification failed' }", 'Write-Host skipped'), 'must verify fixture directory access'),
            ('windows-p6-repair', edit_job(source, 'windows-engine', '--windows-p6-repair ', ''), 'must run Windows P6 repair'),
            ('windows-p6-launcher', edit_job(source, 'windows-engine-arm64', '--standard-user-launcher ', '--launcher '), 'must run Windows P6 repair'),
            ('windows-p6-replay', edit_job(source, 'windows-engine', '--require-in-place-repair ', ''), 'must run Windows P6 repair'),
            ('windows-p6-native-python', edit_job(source, 'windows-engine-arm64', '& $env:NATIVE_PYTHON scripts/verify_p6_acceptance_gate.py', 'python3 scripts/verify_p6_acceptance_gate.py'), 'must run Windows P6 repair'),
            ('windows-p6-target', edit_job(source, 'windows-engine-arm64', 'windows-arm64:hardened=', 'windows-x64:hardened='), 'must run Windows P6 repair'),
            ('windows-p6-preservation', edit_job(source, 'windows-engine', "target['in_place_repair_data_preserved'] is not True", 'False'), 'must require VM lifecycle'),
            ('windows-p6-export', edit_job(source, 'windows-engine-arm64', "target['export_surface_passed'] is not True", 'False'), 'must require VM lifecycle'),
            ('windows-p6-production', edit_job(source, 'windows-engine', "report['production_ready_targets'] != []", 'False'), 'must require VM lifecycle'),
            ('windows-p6-upload', edit_job(source, 'windows-engine-arm64', 'artifacts/windows-p4-desktop-e2e/p6-lifecycle.json', 'artifacts/windows-p4-desktop-e2e/**'), 'must upload only sanitized P4 evidence'),
            ('windows-p6-cleanup', edit_job(source, 'windows-engine', 'Remove-Item -Recurse -Force $env:P6_LAUNCHER_DIR', 'Write-Host skipped'), 'must always remove disposable trust and the standard-user launcher'),
            ('windows-p6-source-tests', edit_job(source, 'source-checks', 'python3 scripts/test_p6_windows_repair.py -v', 'echo skipped'), 'source-checks must run scripts/test_p6_windows_repair.py'),
            ('android-p6-source-tests', edit_job(source, 'source-checks', 'python3 scripts/test_verify_p6_android_observations.py -v', 'echo skipped'), 'source-checks must run scripts/test_verify_p6_android_observations.py'),
            ('paid-p6-source-tests', edit_job(source, 'source-checks', 'python3 scripts/test_verify_p6_paid_gate.py -v', 'echo skipped'), 'source-checks must run scripts/test_verify_p6_paid_gate.py'),
            ('paid-p6-optional', edit_job(source, 'source-checks', 'python3 scripts/test_verify_p6_paid_gate.py -v', 'python3 scripts/test_verify_p6_paid_gate.py -v || true'), 'source-checks must run scripts/test_verify_p6_paid_gate.py'),
            ('sdk-gn', edit_job(source, 'custom-dart-sdk-linux-arm64', "'target_cpu=\"arm64\"'", "'target_cpu=\"x64\"'"), 'explicit ARM64 GN and patching flags'),
            ('linux-zone', edit_job(source, 'custom-dart-sdk-linux-arm64', './run_vm_tests AllocateZone', 'echo skipped'), 'must execute AllocateZone'),
            ('windows-zone-alignment', edit_job(source, 'custom-dart-sdk-windows-arm64', './run_vm_tests.exe AllocateAlignedVirtualMemory', 'echo skipped'), 'must execute AllocateAlignedVirtualMemory'),
            ('mac-zone-arch', edit_job(source, 'custom-dart-sdk-macos', 'Run Zone allocation and alignment tests\n        working-directory: dart-sdk/xcodebuild/ReleaseARM64', 'Run Zone allocation and alignment tests\n        working-directory: dart-sdk/xcodebuild/ReleaseX64'), 'must run Zone tests in dart-sdk/xcodebuild/ReleaseARM64'),
            ('mirror-inventory', edit_job(source, 'artifact-mirror', "--require 'windows-engine-arm64/*windows-engine-arm64.tar.gz'", "--require 'removed/windows-engine-arm64.tar.gz'"), 'release manifest must require windows-engine-arm64'),
            ('native-process', edit_job(source, 'windows-engine-arm64', '--require-native-host', ''), 'P4 lifecycle must run desktop_p4_e2e.py'),
            ('manifest-json', edit_job(source, 'linux-engine-arm64', '"name": "linux-engine-arm64",', '"name": "linux-engine-arm64",,'), 'invalid producer manifest JSON template'),
            ('runtime-receipt', edit_job(source, 'windows-engine-arm64', '--lifecycle-report', '--receipt-validation-removed'), 'P4 lifecycle must run desktop_p4_e2e.py'),
            ('mac-runtime-filter', edit_job(source, 'macos-engine-tests', ':DartIsolateTest.CommittedInterpreterGroupRetainsApplicationShutdownCallback', ''), 'exact committed/uncommitted interpreter shutdown controls'),
            ('mac-inventory-arch', edit_job(source, 'macos-engine-tests', '--arch=${{ matrix.arch }}', '--arch=arm64'), 'macOS per-target inventory validator must receive the actual matrix architecture'),
            ('linux-version-tag', edit_job(source, 'linux-engine', 'python3 scripts/prepare_flutter_version_tag.py flutter', 'echo tag-restore-removed'), 'verified canonical Flutter version tag before lifecycle preparation'),
            ('windows-arm64-version-tag', edit_job(source, 'windows-engine-arm64', 'python3 scripts/prepare_flutter_version_tag.py flutter', 'echo tag-restore-removed'), 'verified canonical Flutter version tag before lifecycle preparation'),
            ('windows-vs-year', edit_job(source, 'custom-dart-sdk-windows-arm64', 'GYP_MSVS_VERSION: "2026"', 'GYP_MSVS_VERSION: "2022"'), 'align the Windows ARM64 runner with VS2026 toolchain environment'),
            ('windows-vs-range', edit_job(source, 'windows-engine-arm64', "-version '[18.0,19.0)'", "-version '[17.0,18.0)'"), 'discover VS18 ARM64 and export its matching installation'),
            ('linux-arm64-android-deps', edit_job(source, 'linux-engine-arm64', 'INCLUDE_ANDROID_DEPS: "0"', 'INCLUDE_ANDROID_DEPS: "1"'), 'exclude unavailable Android host packages'),
            ('windows-arm64-rust-driver', edit_job(source, 'windows-engine-arm64', 'VC/Tools/Llvm/ARM64/bin/clang.exe', 'VC/Tools/Llvm/ARM64/bin/clang-cl.exe'), 'pin native GNU-style clang drivers'),
        ]
        self.check_controls([('valid', source, None), *controls])

    def check_controls(self, controls):
        for label, text, error in controls:
            with self.subTest(control=label):
                with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', prefix='.arm64-contract-', dir=WORKFLOW.parent) as fixture:
                    fixture.write(text)
                    fixture.flush()
                    result = subprocess.run(['bash', (ROOT / 'scripts/verify_ci_workflow.sh').as_posix(), Path(fixture.name).as_posix()],
                        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                if error is None:
                    self.assertEqual(result.returncode, 0, result.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0, label)
                    self.assertIn(error, result.stdout)


if __name__ == '__main__':
    unittest.main()
