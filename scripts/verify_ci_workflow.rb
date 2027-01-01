#!/usr/bin/env ruby
# frozen_string_literal: true

require 'tempfile'
require 'yaml'
require 'json'
require 'open3'
require 'pathname'

args = ARGV.dup
require_tracked = false
require_clean = false
args.delete_if do |arg|
  case arg
  when '--require-tracked'
    require_tracked = true
    true
  when '--require-clean'
    require_clean = true
    true
  when '--require-upload-ready'
    require_tracked = true
    require_clean = true
    true
  else
    false
  end
end

workflow_path = args.fetch(0)
repo_root = File.expand_path('../..', File.dirname(workflow_path))
workflow_text = File.read(workflow_path)
workflow = YAML.load_file(workflow_path)
jobs = workflow.fetch('jobs')

def fail!(message)
  warn "workflow contract failed: #{message}"
  exit 70
end

def assert!(condition, message)
  fail!(message) unless condition
end

assert!(
  workflow.fetch('env').fetch('SHOREBIRD_UPSTREAM_REVISION', '').to_s.match?(/\A[0-9a-f]{40}\z/) &&
    workflow_text.include?('git -C shorebird merge-base --is-ancestor "$SHOREBIRD_UPSTREAM_REVISION" HEAD'),
  'source checks must verify the exact merged upstream Shorebird revision'
)

assert!(
  workflow_text.include?('concurrency:') &&
    workflow_text.include?('cancel-in-progress: true'),
  'workflow must cancel stale runs before starting a replacement run'
)

# Resolve the same matrix substitutions GitHub applies, so contracts cover every
# ABI/host member rather than looking only at literal arm64 shell fragments.
def matrix_entries(job)
  matrix = job.dig('strategy', 'matrix') || {}
  axes = matrix.reject { |key, _value| %w[include exclude].include?(key) }
  return matrix.fetch('include', [{}]) if axes.empty?

  entries = axes.reduce([{}]) do |result, (key, values)|
    result.flat_map { |entry| values.map { |value| entry.merge(key => value) } }
  end
  matrix.fetch('include', []).each do |extra|
    matches = entries.select do |entry|
      axes.keys.all? { |key| !extra.key?(key) || entry[key] == extra[key] }
    end
    if matches.empty?
      entries << extra
    else
      matches.each { |entry| entry.merge!(extra) }
    end
  end
  entries.reject do |entry|
    matrix.fetch('exclude', []).any? { |excluded| excluded.all? { |key, value| entry[key] == value } }
  end
end

def matrix_texts(text, job)
  matrix_entries(job).map do |entry|
    text.gsub(/\$\{\{\s*matrix\.(\w+)\s*\}\}/) { entry.fetch(Regexp.last_match(1)).to_s }
  end
end

def job_runs(job)
  job.fetch('steps', []).each_with_object([]) do |step, runs|
    runs.concat([step['run']] + matrix_texts(step['run'], job)) if step.key?('run')
  end
end

def upload_names(job)
  job.fetch('steps', []).each_with_object([]) do |step, names|
    next unless step['uses'].to_s.start_with?('actions/upload-artifact@')

    names.concat([step.fetch('with', {}).fetch('name')] + matrix_texts(step.fetch('with', {}).fetch('name'), job))
  end
end

def step_uses(job, action)
  job.fetch('steps', []).any? { |step| step['uses'].to_s == action }
end

def matrix_include(job)
  job.fetch('strategy').fetch('matrix').fetch('include')
end

def repo_path(repo_root, path)
  File.join(repo_root, path)
end

def read_repo_file(repo_root, path)
  File.read(repo_path(repo_root, path))
end

def capture_command(*argv)
  stdout, _stderr, status = Open3.capture3(*argv)
  [status.success?, stdout.strip]
end

def git_toplevel_for(path)
  dir = File.directory?(path) ? path : File.dirname(path)
  success, stdout = capture_command('git', '-C', dir, 'rev-parse', '--show-toplevel')
  return nil unless success

  File.expand_path(stdout)
end

def relative_path(from, to)
  Pathname.new(File.expand_path(to)).relative_path_from(Pathname.new(File.expand_path(from))).to_s
end

def display_repo(repo_root, git_root)
  return '.' if File.expand_path(git_root) == File.expand_path(repo_root)

  relative_path(repo_root, git_root)
end

def required_git_repos(paths)
  paths.each_with_object({}) do |path, repos|
    git_root = git_toplevel_for(path)
    repos[git_root] = true unless git_root.nil?
  end.keys
end

source_steps = jobs.fetch('source-checks').fetch('steps')
android_fixtures = source_steps.find { |step| step['name'] == 'Test offline P6 Android fixtures, signed iOS installation and selection v3' }
fixture_setup = [
  'set -euo pipefail',
  'python3 -m venv "$RUNNER_TEMP/selection-tests"',
  'source "$RUNNER_TEMP/selection-tests/bin/activate"',
  %q{python3 -c 'import sys; sys.version_info >= (3, 11) or sys.exit("P6 Android tests require Python 3.11 or later")'},
  %q{python3 -m pip install 'cryptography>=43' PyYAML 'jsonschema>=4.18'},
]
assert!(
  android_fixtures && android_fixtures['if'].nil? && !android_fixtures['continue-on-error'] &&
    android_fixtures['run'].to_s.lines.map(&:strip).first(fixture_setup.length) == fixture_setup,
  'source-checks must require offline P6 Android tests with Python 3.11 or later, cryptography and PyYAML'
)
fixture_lines = android_fixtures.fetch('run').lines.map(&:strip).drop(fixture_setup.length)
android_suites = %w[test_p6_android_apk test_p6_android_fixture test_p6_android_publisher test_verify_p6_android_pair]
android_suites.each_with_index do |test, index|
  assert!(File.file?(repo_path(repo_root, "scripts/#{test}.py")) && fixture_lines[index] == "python3 scripts/#{test}.py -v",
          "source-checks must run scripts/#{test}.py")
end
%w[
  test_challenge_hook_preserves_response_and_only_runs_for_valid_success
  test_android_update_diagnostics_reject_untrusted_labels
  test_android_update_failure_records_only_static_categories
].each_with_index do |test, index|
  assert!(File.file?(repo_path(repo_root, 'scripts/test_p4_lifecycle.py')) &&
          fixture_lines[android_suites.length + index] == "python3 scripts/test_p4_lifecycle.py -v LifecycleTests.#{test}",
          "source-checks must run LifecycleTests.#{test}")
end

transport_condition = "github.event_name == 'workflow_dispatch' && inputs.full_sdk_build"
dart_setups = source_steps.select { |step| step['uses'].to_s.downcase.start_with?('dart-lang/setup-dart@') }
source_bootstrap_index = source_steps.index { |step| step['run'] == './scripts/bootstrap_linux.sh' }
assert!(
  dart_setups.length == 1 && dart_setups.first['uses'] == 'dart-lang/setup-dart@v1' &&
    !dart_setups.first.key?('if') && !dart_setups.first['continue-on-error'] &&
    source_bootstrap_index && source_steps.index(dart_setups.first) < source_bootstrap_index &&
    dart_setups.first.dig('with', 'sdk') == "${{ #{transport_condition} && '3.14.4' || env.DART_SDK_CHANNEL }}",
  'source-checks must install Dart once before bootstrap and select 3.14.4 only for manual full SDK builds'
)
transport_check, transport_upload = [
  'Verify P5 transport and replay through P6', 'Upload P5 transport receipts',
].map { |name| source_steps.find { |step| step['name'] == name } }
source_tests_index = source_steps.index { |step| step['name'] == 'Verify CI scripts' }
assert!(
  source_tests_index && source_steps[source_tests_index + 1, 2] == [transport_check, transport_upload] &&
    transport_check['if'] == "${{ #{transport_condition} }}" && !transport_check['continue-on-error'] &&
    transport_check['timeout-minutes'] == 10,
  'P5 transport must follow source tests with Dart 3.14.4 on every manual full SDK dispatch only'
)
transport_lines = transport_check.fetch('run').gsub(/[ \t]*\\\r?\n[ \t]*/, ' ').lines.map(&:strip)
transport_commands = [
  'set -euo pipefail',
  'dart_bin="$(command -v dart)"',
  %q{"$dart_bin" --version 2>&1 | grep -E '^Dart SDK version: 3\.14\.4 '},
  '(cd shorebird && "$dart_bin" pub get --enforce-lockfile)',
  'packages="$PWD/shorebird/.dart_tool/package_config.json"',
  'test -s "$packages"',
  'results="$RUNNER_TEMP/p5-transport"',
  'mkdir "$results"',
  'python3 scripts/verify_p5_transport_security.py --dart "$dart_bin" --packages "$packages" --include-native --output "$results/p5-transport.json"',
  'python3 scripts/verify_p6_acceptance_gate.py --p5-transport "$results/p5-transport.json" --output "$results/p6-acceptance.json"',
  %q{python3 - "$results/p5-transport.json" "$results/p6-acceptance.json" <<'PY'},
]
assert!(
  transport_lines.take(transport_commands.length) == transport_commands &&
    transport_lines.include?("for repo in ('updater', 'shorebird-server'):") &&
    transport_lines.include?("pin = subprocess.check_output(['git', 'rev-parse', f'HEAD:{repo}'], text=True).strip()") &&
    transport_lines.include?("if receipt['native_checks'][repo]['source'] != {'head': pin, 'dirty': False}:") &&
    transport_lines.include?("if (report['valid'] is not True or report['p5_transport_status'] != 'passed_native_and_dart'") &&
    transport_lines.include?("or report['production_ready_targets'] != []):") &&
    transport_lines.count { |line| line.start_with?('raise SystemExit(') } == 2 &&
    transport_lines.last(4) == [
      'PY',
      './scripts/write_sha256.sh "$results/p5-transport.json"',
      './scripts/write_sha256.sh "$results/p6-acceptance.json"',
      '(cd "$results" && sha256sum --check --strict p5-transport.json.sha256 p6-acceptance.json.sha256)',
    ],
  'P5 transport must run the native and Dart probe at the checkout pins and require valid P6 replay without production credit'
)
assert!(
  transport_upload['if'] == "${{ success() && #{transport_condition} }}" && !transport_upload['continue-on-error'] &&
    transport_upload['uses'] == 'actions/upload-artifact@v4' && transport_upload.dig('with', 'name') == 'p5-transport' &&
    transport_upload.dig('with', 'if-no-files-found') == 'error' &&
    transport_upload.dig('with', 'path').to_s.lines.map(&:strip) == [
      '${{ runner.temp }}/p5-transport/p5-transport.json', '${{ runner.temp }}/p5-transport/p5-transport.json.sha256',
      '${{ runner.temp }}/p5-transport/p6-acceptance.json', '${{ runner.temp }}/p5-transport/p6-acceptance.json.sha256',
    ],
  'P5 transport must upload only the two JSON receipts and their checksums after successful replay'
)

scripts = []
jobs.each_value do |job|
  job.fetch('steps', []).each do |step|
    scripts << step['run'] if step.key?('run') && step.fetch('shell', 'bash') == 'bash'
  end
end

# Manifest heredocs are release artifacts too: malformed templates must fail
# source validation before an hours-long engine build reaches packaging.
jobs.each do |name, job|
  next unless %w[cli-artifacts custom-dart-sdk-linux-arm64 custom-dart-sdk-windows-arm64 linux-engine-arm64 windows-engine-arm64].include?(name)

  job_runs(job).each do |run|
    run.scan(/cat > [^\n]*manifest\.json <<EOF\n(.*?)\nEOF/m).flatten.each do |body|
      begin
        JSON.parse(body)
      rescue JSON::ParserError => error
        fail!("#{name} has an invalid producer manifest JSON template: #{error.message}")
      end
    end
  end
end

scripts.each_with_index do |script, index|
  Tempfile.create(["open-shorebird-ci-run-#{index}", '.sh']) do |file|
    file.write(script.gsub(/\$\{\{[^}]+\}\}/, 'x'))
    file.close
    system('bash', '-n', file.path, exception: true)
  end
end

# Parse native Windows run blocks without executing their mutations.
if system('pwsh', '--version', out: File::NULL, err: File::NULL)
  Tempfile.create(['open-shorebird-ci-parse', '.ps1']) do |parser|
    parser.write(<<~POWERSHELL)
      param([string]$Path)
      $tokens = $null
      $errors = $null
      [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors) > $null
      if ($errors.Count) { $errors | ForEach-Object { Write-Error $_ }; exit 1 }
    POWERSHELL
    parser.close
    jobs.each_value do |job|
      job.fetch('steps', []).each do |step|
        next unless step['shell'] == 'pwsh' && step.key?('run')

        Tempfile.create(['open-shorebird-ci-run', '.ps1']) do |script|
          script.write(step.fetch('run'))
          script.close
          system('pwsh', '-NoLogo', '-NoProfile', '-NonInteractive', '-File', parser.path, script.path, exception: true)
        end
      end
    end
  end
end

required_files = %w[
  .gitmodules
  README.md
  docs/CI.md
  docs/PLATFORM_TESTING.md
  docs/REPOSITORIES.md
  dart-sdk/DEPS
  dart-sdk/tools/test_aot_structural_patch.py
  dart-sdk/tools/test_aot_no_tfa_startup.py
  dart-sdk/tools/test_aot_patchable_direct_calls.py
  dart-sdk/tools/test_aot_structural_public_api.py
  dart-sdk/tools/test_aot_structural_closed_world.py
  dart-sdk/tools/test_aot_structural_compile_smoke.py
  dart-sdk/tools/test_aot_structural_smi_cast.py
  scripts/verify_vm_offsets.py
  shorebird/README.md
  shorebird/OPEN_SOURCE_REPLACEMENTS.md
  shorebird/docs/account/api-keys/README.md
  shorebird/docs/code-push/troubleshooting/README.md
  shorebird/docs/getting-started/flutter-version/README.md
  scripts/assemble_artifact_mirror.sh
  scripts/android_runtime_patch_smoke.sh
  scripts/bootstrap_linux.sh
  scripts/bootstrap_macos.sh
  scripts/check_ci_capacity.sh
  scripts/free_ci_disk_linux.sh
  scripts/linux_runtime_patch_smoke.sh
  scripts/verify_open_infrastructure_defaults.sh
  scripts/safe_extract_tar.py
  scripts/sync_flutter_prebuilt_dart_sdk.sh
  scripts/sync_open_sources.sh
  scripts/validate_artifact_mirror.py
  scripts/verify_native_desktop_arch.py
  scripts/test_native_desktop_arch.py
  scripts/test_windows_aot_roundtrip.py
  tools/ios_linker/test/sidecar_line_endings_test.dart
  scripts/prepare_flutter_version_tag.py
  scripts/test_prepare_flutter_version_tag.py
  scripts/test_ci_arm64_contract.py
  scripts/p6_android_engine.py
  scripts/test_p6_android_engine.py
  scripts/validate_release_manifest.py
  scripts/verify_assemble_artifact_mirror.sh
  scripts/verify_artifact_mirror_validator.sh
  scripts/verify_artifact_mirror_workflow_assembly.sh
  scripts/verify_ci_workflow.rb
  scripts/verify_ci_workflow.sh
  scripts/verify_ci_capacity.sh
  scripts/verify_dart_tool_sdk.sh
  scripts/verify_dart_tool_sdk_validator.sh
  scripts/verify_dart_sdk_tooling.py
  scripts/verify_native_cache_engine_tests.py
  scripts/verify_macos_interpreter_engine_tests.py
  scripts/test_macos_interpreter_engine_tests.py
  scripts/run_native_archive_tests.sh
  shorebird/packages/shorebird_cli/lib/src/archive_analysis/portable_zip_namespace_validator.dart
  shorebird/packages/shorebird_cli/test/src/archive_analysis/portable_zip_namespace_validator_test.dart
  shorebird/packages/shorebird_cli/lib/src/archive_analysis/release_supplement_validator.dart
  shorebird/packages/shorebird_cli/test/src/archive_analysis/release_supplement_validator_test.dart
  dart-sdk/pkg/frontend_server/test/shorebird_native_assets_descriptor_test.dart
  dart-sdk/pkg/frontend_server/test/recorded_uses_test.dart
  dart-sdk/pkg/vm/lib/native_assets/shorebird_descriptor.dart
  dart-sdk/runtime/vm/zone.h
  dart-sdk/runtime/vm/zone.cc
  dart-sdk/runtime/vm/zone_test.cc
  dart-sdk/runtime/vm/virtual_memory_test.cc
  flutter/packages/flutter_tools/lib/src/shorebird/shorebird_native_assets.dart
  flutter/packages/flutter_tools/test/general.shard/shorebird/shorebird_native_assets_test.dart
  flutter/packages/flutter_tools/test/general.shard/build_system/targets/icon_tree_shaker_test.dart
  testapps/license_flavor_patch_test/tool/android_native_app.py
  testapps/license_flavor_patch_test/tool/android_native_cache_e2e.py
  testapps/license_flavor_patch_test/tool/owned_host_processes.py
  testapps/license_flavor_patch_test/tool/android_native/compile_check.py
  testapps/license_flavor_patch_test/tool/test_android_native_app.py
  testapps/license_flavor_patch_test/tool/test_android_native_cache_e2e.py
  testapps/license_flavor_patch_test/tool/android_variant_app.py
  testapps/license_flavor_patch_test/tool/android_variant_e2e.py
  testapps/license_flavor_patch_test/tool/test_android_variant_app.py
  testapps/license_flavor_patch_test/tool/test_android_variant_e2e.py
  testapps/license_flavor_patch_test/tool/android_variant/PatchKeyProvider.java.template
  testapps/license_flavor_patch_test/tool/android_variant/ControlActivity.java.template
  testapps/license_flavor_patch_test/tool/android_variant/MainActivity.java.template
  testapps/license_flavor_patch_test/tool/android_variant/fixture_jni.cpp
  testapps/license_flavor_patch_test/tool/android_variant/CMakeLists.txt
  testapps/license_flavor_patch_test/tool/android_variant/VariantContractCheck.java
  testapps/license_flavor_patch_test/tool/ios_variant_e2e.py
  testapps/license_flavor_patch_test/tool/ios_variant_adversarial.py
  testapps/license_flavor_patch_test/tool/test_ios_variant_e2e.py
  testapps/license_flavor_patch_test/tool/test_ios_variant_adversarial.py
  testapps/license_flavor_patch_test/tool/test_ios_variant_launch_context.py
  testapps/license_flavor_patch_test/tool/ios_variant/AppDelegate.swift.template
  testapps/license_flavor_patch_test/tool/ios_variant/CacheControls.swift.template
  testapps/license_flavor_patch_test/tool/ios_variant/variant_status.dart.template
  testapps/license_flavor_patch_test/tool/ios_variant/LaunchContext.dart.template
  testapps/license_flavor_patch_test/tool/ios_variant/LaunchContext.swift.template
  testapps/license_flavor_patch_test/tool/macos_variant_e2e.py
  testapps/license_flavor_patch_test/tool/macos_variant_lifecycle.py
  testapps/license_flavor_patch_test/tool/test_macos_variant_e2e.py
  testapps/license_flavor_patch_test/tool/test_macos_variant_lifecycle.py
  testapps/license_flavor_patch_test/tool/macos_variant/variant_status.dart.template
  testapps/license_flavor_patch_test/tool/macos_interpreter/PatchTestKeysV2.swift.template
  testapps/license_flavor_patch_test/tool/native_variant_e2e.py
  testapps/license_flavor_patch_test/tool/native_variant_adversarial.py
  testapps/license_flavor_patch_test/tool/native_variant_desktop.py
  testapps/license_flavor_patch_test/tool/native_variant_test.py
  testapps/license_flavor_patch_test/tool/native_variant_status.dart.template
  testapps/license_flavor_patch_test/tool/native_variant_context.h
  testapps/license_flavor_patch_test/tool/linux_variant_e2e.py
  testapps/license_flavor_patch_test/tool/linux_variant_provider.cpp
  testapps/license_flavor_patch_test/tool/windows_variant_e2e.py
  testapps/license_flavor_patch_test/tool/windows_variant_provider.cpp
  testapps/license_flavor_patch_test/tool/test_owned_host_processes.py
  testapps/license_flavor_patch_test/tool/linux_native_cache_e2e.py
  testapps/license_flavor_patch_test/tool/test_linux_native_cache_e2e.py
  testapps/license_flavor_patch_test/tool/linux_native/runner_patch_key_provider.h
  testapps/license_flavor_patch_test/tool/linux_native/runner_patch_key_provider.cpp
  testapps/license_flavor_patch_test/tool/linux_native/native_cache_contract_test.cpp
  testapps/license_flavor_patch_test/tool/windows_native_cache_e2e.py
  testapps/license_flavor_patch_test/tool/test_windows_native_cache_e2e.py
  testapps/license_flavor_patch_test/tool/windows_native/runner_patch_key_provider.h
  testapps/license_flavor_patch_test/tool/windows_native/runner_patch_key_provider.cpp
  testapps/license_flavor_patch_test/tool/windows_native/native_cache_contract_test.cpp
  testapps/license_flavor_patch_test/tool/windows_native/standard_user_launcher.cpp
  scripts/verify_dart_sdk_args.sh
  scripts/verify_engine_args.sh
  scripts/verify_hosted_full_sdk_build.sh
  scripts/ios_interpreter_route.py
  scripts/test_ios_interpreter_route.py
  scripts/verify_ios_interpreter_route.sh
  scripts/verify_ios_interpreter_route_validator.sh
  scripts/verify_downloaded_release_artifacts.sh
  scripts/verify_powershell_open_defaults.sh
  scripts/verify_release_manifest.sh
  scripts/verify_sync_open_sources.sh
  scripts/verify_upload_readiness.sh
  scripts/verify_write_sha256.sh
  scripts/write_artifact_manifest.py
  scripts/write_cli_toolchain_pins.py
  scripts/test_cli_toolchain_pins.py
  scripts/inventory_release_binaries.py
  scripts/test_inventory_release_binaries.py
  scripts/validate_hardening_contracts.py
  scripts/test_hardening_contracts.py
  docs/HARDENING_CONTRACTS.md
  docs/schemas/security-policy.v1.schema.json
  docs/schemas/build-identity.v1.schema.json
  docs/schemas/artifact-catalog.v1.schema.json
  docs/schemas/examples/security-policy.legacy-default.json
  docs/schemas/examples/security-policy.hardened.json
  docs/schemas/examples/build-identity.baseline-ae8a61a.json
  docs/schemas/examples/artifact-catalog.baseline-ae8a61a.json
  docs/schemas/security-policy.v2.schema.json
  docs/schemas/build-manifest.v2.schema.json
  docs/schemas/release-root.v2.schema.json
  docs/schemas/release-delegations.v2.schema.json
  docs/schemas/release-trust.v2.schema.json
  docs/schemas/release-record.v2.schema.json
  docs/schemas/examples/security-policy.v2.legacy-default.json
  docs/schemas/examples/security-policy.v2.hardened.json
  docs/schemas/examples/build-manifest.v2.linux-x64.json
  docs/schemas/examples/release-record.v2.json
  scripts/release_trust.py
  scripts/test_release_trust.py
  scripts/provision_release_keys.py
  scripts/provision_release_keys.sh
  scripts/test_provision_release_keys.py
  scripts/testdata/release-trust/root.v1.DEVELOPMENT-ONLY.json
  scripts/testdata/release-trust/delegations.v1.DEVELOPMENT-ONLY.json
  scripts/testdata/release-trust/release-trust.DEVELOPMENT-ONLY.json
  updater/library/src/release_trust.rs
  updater/library/testdata/release-trust.DEVELOPMENT-ONLY.json
  flutter/packages/flutter_tools/lib/src/shorebird/shorebird_release_trust.dart
  flutter/packages/flutter_tools/test/general.shard/shorebird/shorebird_release_trust_test.dart
  scripts/diversification_profile.py
  scripts/test_diversification_profile.py
  scripts/testdata/diversification/seed.DEVELOPMENT-ONLY.json
  scripts/testdata/diversification/profile.DEVELOPMENT-ONLY.json
  docs/schemas/diversification-profile.v3.schema.json
  docs/schemas/diversification-seed.v3.schema.json
  docs/schemas/security-policy.v3.schema.json
  docs/schemas/build-identity.v3.schema.json
  docs/schemas/artifact-catalog.v3.schema.json
  docs/schemas/artifact-catalog.v4.schema.json
  docs/schemas/build-manifest.v3.schema.json
  docs/schemas/release-record.v3.schema.json
  docs/schemas/examples/security-policy.v3.hardened-diversified.json
  docs/schemas/examples/build-manifest.v3.ios-arm64.json
  docs/schemas/examples/release-record.v3.json
  dart-sdk/runtime/tools/bytecode_profile.py
  scripts/hardened_toolchain.py
  scripts/test_hardened_toolchain.py
  scripts/hardened_lifecycle.py
  scripts/test_hardened_lifecycle.py
  flutter/packages/flutter_tools/lib/src/shorebird/shorebird_release_artifact.dart
  flutter/packages/flutter_tools/lib/src/shorebird/shorebird_verify_artifact_command.dart
  flutter/packages/flutter_tools/test/general.shard/shorebird/shorebird_release_artifact_test.dart
  flutter/packages/flutter_tools/gradle/src/main/kotlin/ShorebirdEngineJars.kt
  flutter/packages/flutter_tools/gradle/src/test/kotlin/ShorebirdEngineJarsTest.kt
  dart-sdk/pkg/dart2bytecode/lib/bytecode_profile.dart
  dart-sdk/pkg/dart2bytecode/test/bytecode_profile_test.dart
  flutter/packages/flutter_tools/test/general.shard/shorebird/shorebird_replacement_test.dart
  shorebird/packages/shorebird_cli/test/fixtures/diversification/profile.DEVELOPMENT-ONLY.json
  shorebird/bin/internal/flutter.version
  shorebird/bin/internal/engine.version
  shorebird/packages/artifact_proxy/lib/src/artifact_proxy.dart
  scripts/package_android_maven.py
  scripts/package_macos_framework.py
  scripts/verify_android_maven.py
  scripts/run_server_client_smoke.sh
  scripts/smoke_server_client.dart
  scripts/write_release_manifest.py
  scripts/write_gclient.sh
  scripts/write_sha256.py
  scripts/write_sha256.sh
  shorebird/bin/shorebird.ps1
  shorebird/third_party/flutter/bin/internal/shared.sh
  shorebird/packages/shorebird_cli/lib/src/cache.dart
  shorebird/packages/shorebird_cli/lib/src/commands/doctor_command.dart
  shorebird/packages/shorebird_cli/lib/src/network_checker.dart
  shorebird/packages/shorebird_cli/lib/src/shorebird_cli_command_runner.dart
  shorebird/packages/shorebird_cli/lib/src/shorebird_documentation.dart
  shorebird/packages/shorebird_cli/lib/src/version_info.dart
  shorebird/packages/shorebird_cli/lib/src/shorebird_env.dart
  shorebird/packages/shorebird_cli/lib/src/shorebird_flutter.dart
  shorebird/packages/shorebird_cli/lib/src/shorebird_process.dart
  shorebird/packages/shorebird_cli/lib/src/shorebird_web_console.dart
  shorebird/packages/shorebird_code_push_client/lib/src/code_push_client.dart
  shorebird/packages/shorebird_code_push_protocol/tool/gen.dart
  shorebird/packages/shorebird_code_push_protocol/README.md
  shorebird-server/internal/api/handlers/openapi.yaml
  shorebird-server/internal/api/handlers/router.go
  shorebird-server/deploy/linux/install.sh
  shorebird-server/deploy/linux/install_body.sh
  shorebird-server/deploy/linux/install_lib.py
  shorebird-server/deploy/linux/build_installer.py
  shorebird-server/deploy/linux/test_install.py
  shorebird-server/deploy/linux/server.env.example
  shorebird-server/deploy/linux/server-update.json
  shorebird-server/deploy/systemd/shorebird-server.service
  shorebird-server/signing/server-update.trusted-keys
  shorebird/packages/artifact_proxy/lib/src/artifact_manifest_client.dart
  shorebird/packages/artifact_proxy/lib/src/artifact_proxy.dart
  shorebird/packages/artifact_proxy/lib/config.dart
  flutter/bin/internal/update_dart_sdk.ps1
  flutter/bin/internal/update_dart_sdk.sh
  flutter/packages/flutter_tools/lib/src/cache.dart
  flutter/packages/flutter_tools/lib/src/http_host_validator.dart
  flutter/packages/flutter_tools/pubspec.yaml
  flutter/packages/flutter_tools/gradle/src/main/kotlin/FlutterPluginConstants.kt
  flutter/packages/flutter_tools/gradle/aar_init_script.gradle
  flutter/DEPS
  flutter/engine/src/flutter/build/dart/BUILD.gn
  flutter/dev/bots/post_process_docs.dart
  flutter/dev/bots/unpublish_package.dart
  flutter/dev/integration_tests/pure_android_host_apps/android_host_app_v2_embedding/settings.gradle
  flutter/dev/integration_tests/pure_android_host_apps/host_app_kotlin_gradle_dsl/settings.gradle.kts
  flutter/dev/tools/create_api_docs.dart
  flutter/engine/src/flutter/build/zip_bundle.gni
  flutter/engine/src/flutter/pubspec.yaml
  flutter/engine/src/flutter/runtime/dart_isolate.cc
  flutter/engine/src/flutter/shell/common/shorebird/shorebird_patch_encryption.h
  flutter/engine/src/flutter/runtime/shorebird/BUILD.gn
  flutter/engine/src/flutter/shell/platform/embedder/BUILD.gn
  flutter/engine/src/flutter/lib/web_ui/dev/steps/copy_artifacts_step.dart
  flutter/packages/shorebird_tests/test/shorebird_tests.dart
  updater/library/src/config.rs
]
required_executables = required_files.select do |path|
  path.start_with?('scripts/') && %w[.sh .rb .py].include?(File.extname(path))
end
# CI invokes these files through Python, so they only need to be readable.
required_files += %w[
  scripts/verify_p5_transport_security.py
  scripts/test_verify_p5_transport_security.py
  scripts/verify_p6_acceptance_gate.py
  scripts/test_verify_p6_acceptance_gate.py
  scripts/verify_p6_paid_gate.py
  scripts/test_verify_p6_paid_gate.py
  scripts/p6_linux_launcher.py
  scripts/test_p6_linux_launcher.py
  scripts/p6_linux_repair.py
  scripts/test_p6_linux_repair.py
  scripts/p6_linux_acceptance.py
  scripts/test_p6_linux_acceptance.py
]
missing_files = required_files.reject { |path| File.file?(repo_path(repo_root, path)) }
assert!(missing_files.empty?, "missing CI support files: #{missing_files.join(', ')}")

if File::ALT_SEPARATOR == '\\'
  # Windows filesystems don't expose the POSIX executable bit checked out by CI.
  success, index = capture_command('git', '-C', repo_root, 'ls-files', '--stage', '-z', '--', *required_executables)
  assert!(success, 'could not read CI support script modes from the Git index')
  executable_paths = index.split("\0").map { |entry| entry[/\A100755 [0-9a-f]+ 0\t(.+)\z/, 1] }
  missing_executable_bits = required_executables - executable_paths
else
  missing_executable_bits = required_executables.reject { |path| File.executable?(repo_path(repo_root, path)) }
end
assert!(
  missing_executable_bits.empty?,
  "missing executable bit on CI support scripts: #{missing_executable_bits.join(', ')}"
)

required_git_paths = [workflow_path] + required_files.map { |path| repo_path(repo_root, path) }
if require_tracked
  untracked_required_files = []
  required_git_paths.each do |path|
    git_root = git_toplevel_for(path)
    display_path = path.start_with?(repo_root) ? relative_path(repo_root, path) : path
    if git_root.nil?
      untracked_required_files << "#{display_path}: not inside a git checkout"
      next
    end

    path_in_repo = relative_path(git_root, path)
    tracked, = capture_command(
      'git',
      '-C',
      git_root,
      'ls-files',
      '--error-unmatch',
      '--',
      path_in_repo
    )
    next if tracked

    untracked_required_files << "#{display_path}: not tracked in #{display_repo(repo_root, git_root)}"
  end
  assert!(
    untracked_required_files.empty?,
    "required upload files are not tracked: #{untracked_required_files.join(', ')}"
  )
end

if require_clean
  dirty_repos = []
  required_git_repos(required_git_paths).each do |git_root|
    status_ok, status = capture_command('git', '-C', git_root, 'status', '--porcelain')
    unless status_ok
      dirty_repos << "#{display_repo(repo_root, git_root)}: unable to read git status"
      next
    end
    next if status.empty?

    dirty_repos << "#{display_repo(repo_root, git_root)}: has uncommitted changes"
  end
  assert!(
    dirty_repos.empty?,
    "required upload repositories are dirty: #{dirty_repos.join(', ')}"
  )
end

readme = read_repo_file(repo_root, 'README.md')
ci_doc = read_repo_file(repo_root, 'docs/CI.md')
platform_doc = read_repo_file(repo_root, 'docs/PLATFORM_TESTING.md')
repositories_doc = read_repo_file(repo_root, 'docs/REPOSITORIES.md')
open_replacements_doc = read_repo_file(repo_root, 'shorebird/OPEN_SOURCE_REPLACEMENTS.md')
shorebird_readme = read_repo_file(repo_root, 'shorebird/README.md')
gitmodules = read_repo_file(repo_root, '.gitmodules')
shorebird_flutter = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_cli/lib/src/shorebird_flutter.dart'
)
shorebird_env = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_cli/lib/src/shorebird_env.dart'
)
code_push_client = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_code_push_client/lib/src/code_push_client.dart'
)
code_push_protocol_gen = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_code_push_protocol/tool/gen.dart'
)
code_push_protocol_readme = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_code_push_protocol/README.md'
)
server_openapi = read_repo_file(
  repo_root,
  'shorebird-server/internal/api/handlers/openapi.yaml'
)
server_router = read_repo_file(
  repo_root,
  'shorebird-server/internal/api/handlers/router.go'
)
shorebird_cache = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_cli/lib/src/cache.dart'
)
shorebird_cli_command_runner = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_cli/lib/src/shorebird_cli_command_runner.dart'
)
shorebird_documentation = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_cli/lib/src/shorebird_documentation.dart'
)
doctor_command = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_cli/lib/src/commands/doctor_command.dart'
)
shorebird_process = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_cli/lib/src/shorebird_process.dart'
)
shorebird_powershell_launcher = read_repo_file(repo_root, 'shorebird/bin/shorebird.ps1')
shorebird_shell_launcher = read_repo_file(
  repo_root,
  'shorebird/third_party/flutter/bin/internal/shared.sh'
)
network_checker = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_cli/lib/src/network_checker.dart'
)
shorebird_web_console = read_repo_file(
  repo_root,
  'shorebird/packages/shorebird_cli/lib/src/shorebird_web_console.dart'
)
updater_config = read_repo_file(
  repo_root,
  'updater/library/src/config.rs'
)
artifact_manifest_client = read_repo_file(
  repo_root,
  'shorebird/packages/artifact_proxy/lib/src/artifact_manifest_client.dart'
)
artifact_proxy = read_repo_file(
  repo_root,
  'shorebird/packages/artifact_proxy/lib/src/artifact_proxy.dart'
)
artifact_proxy_test = read_repo_file(
  repo_root,
  'shorebird/packages/artifact_proxy/test/artifact_proxy_test.dart'
)
artifact_proxy_config = read_repo_file(
  repo_root,
  'shorebird/packages/artifact_proxy/lib/config.dart'
)
write_gclient = read_repo_file(repo_root, 'scripts/write_gclient.sh')
free_ci_disk_linux = read_repo_file(repo_root, 'scripts/free_ci_disk_linux.sh')
check_ci_capacity = read_repo_file(repo_root, 'scripts/check_ci_capacity.sh')
verify_ci_capacity = read_repo_file(repo_root, 'scripts/verify_ci_capacity.sh')
flutter_tool_cache = read_repo_file(
  repo_root,
  'flutter/packages/flutter_tools/lib/src/cache.dart'
)
flutter_tools_pubspec = read_repo_file(
  repo_root,
  'flutter/packages/flutter_tools/pubspec.yaml'
)
flutter_http_host_validator = read_repo_file(
  repo_root,
  'flutter/packages/flutter_tools/lib/src/http_host_validator.dart'
)
flutter_gradle_constants = read_repo_file(
  repo_root,
  'flutter/packages/flutter_tools/gradle/src/main/kotlin/FlutterPluginConstants.kt'
)
flutter_aar_init_script = read_repo_file(
  repo_root,
  'flutter/packages/flutter_tools/gradle/aar_init_script.gradle'
)
flutter_deps = read_repo_file(repo_root, 'flutter/DEPS')
dart_deps = read_repo_file(repo_root, 'dart-sdk/DEPS')
flutter_engine_pubspec = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/pubspec.yaml'
)
flutter_post_process_docs = read_repo_file(repo_root, 'flutter/dev/bots/post_process_docs.dart')
flutter_unpublish_package = read_repo_file(repo_root, 'flutter/dev/bots/unpublish_package.dart')
flutter_android_host_app_settings = read_repo_file(
  repo_root,
  'flutter/dev/integration_tests/pure_android_host_apps/android_host_app_v2_embedding/settings.gradle'
)
flutter_android_host_app_kts_settings = read_repo_file(
  repo_root,
  'flutter/dev/integration_tests/pure_android_host_apps/host_app_kotlin_gradle_dsl/settings.gradle.kts'
)
flutter_create_api_docs = read_repo_file(repo_root, 'flutter/dev/tools/create_api_docs.dart')
flutter_zip_bundle = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/build/zip_bundle.gni'
)
flutter_dart_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/build/dart/BUILD.gn'
)
flutter_engine_archives_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/build/archives/BUILD.gn'
)
flutter_runtime_shorebird_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/runtime/shorebird/BUILD.gn'
)
flutter_embedder_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/shell/platform/embedder/BUILD.gn'
)
flutter_linux_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/shell/platform/linux/BUILD.gn'
)
flutter_android_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/shell/platform/android/BUILD.gn'
)
flutter_web_sdk_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/web_sdk/BUILD.gn'
)
flutter_ios_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/shell/platform/darwin/ios/BUILD.gn'
)
flutter_macos_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/shell/platform/darwin/macos/BUILD.gn'
)
flutter_dart_isolate = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/runtime/dart_isolate.cc'
)
flutter_snapshot_build = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/lib/snapshot/BUILD.gn'
)
flutter_web_ui_copy_artifacts = read_repo_file(
  repo_root,
  'flutter/engine/src/flutter/lib/web_ui/dev/steps/copy_artifacts_step.dart'
)
flutter_shorebird_tests = read_repo_file(
  repo_root,
  'flutter/packages/shorebird_tests/test/shorebird_tests.dart'
)
flutter_update_dart_sdk_ps1 = read_repo_file(
  repo_root,
  'flutter/bin/internal/update_dart_sdk.ps1'
)
flutter_update_dart_sdk_sh = read_repo_file(
  repo_root,
  'flutter/bin/internal/update_dart_sdk.sh'
)
generated_artifact_manifest = IO.popen(
  [
    'python3',
    repo_path(repo_root, 'scripts/write_artifact_manifest.py'),
    '--flutter-engine-revision',
    'flutter-base-revision',
  ],
  &:read
)
assert!($?.success?, 'artifact manifest helper must run successfully')
assert!(
  generated_artifact_manifest.include?("flutter_engine_revision: 'flutter-base-revision'") &&
    generated_artifact_manifest.include?("storage_bucket: 'shorebird'") &&
    generated_artifact_manifest.include?('flutter_infra_release/flutter/$engine/android-arm64-release/artifacts.zip') &&
    generated_artifact_manifest.include?('flutter_infra_release/flutter/$engine/linux-x64-release/artifacts.zip') &&
    generated_artifact_manifest.include?('flutter_infra_release/flutter/$engine/ios-release/artifacts.zip') &&
    !generated_artifact_manifest.include?('flutter_infra_release/flutter/$engine/flutter-web-sdk.zip') &&
    generated_artifact_manifest.include?('flutter_infra_release/flutter/$engine/darwin-arm64-release/FlutterMacOS.framework.zip'),
  'artifact manifest helper must emit supported native mirror overrides and exclude unsupported web artifacts'
)
generated_manifest_yaml = YAML.safe_load(generated_artifact_manifest)
generated_artifact_overrides = generated_manifest_yaml.fetch('artifact_overrides')
sdk_overrides, native_overrides = generated_artifact_overrides.partition { |path| path.include?('/dart-sdk-') }
engine_overrides, maven_overrides = native_overrides.partition { |path| path.start_with?('flutter_infra_release/') }
rendered_workflow_text = workflow_text + jobs.values.flat_map { |job| job_runs(job) }.join("\n")
missing_mirror_paths = engine_overrides.map do |artifact_path|
  "mirror/shorebird/#{artifact_path.gsub('$engine', '${engine_revision}')}"
end.reject { |mirror_path| rendered_workflow_text.include?(mirror_path) }
assert!(
  missing_mirror_paths.empty?,
  "workflow engine artifacts must package every generated mirror override: #{missing_mirror_paths.join(', ')}"
)
assert!(
  rendered_workflow_text.scan('test -f "$mirror_root').length >= engine_overrides.length,
  'workflow engine artifact packaging must verify mirror-ready files exist before uploading'
)
sdk_overrides.each do |path|
  name = File.basename(path)
  assert!(
    workflow_text.include?("/#{name}* \"$sdk_mirror/\"") &&
      workflow_text.include?("test -f \"$sdk_mirror/#{name}\""),
    "artifact mirror must include and verify custom bootstrap SDK #{name}"
  )
end
closed_runtime_endpoint_patterns = %w[
  download.shorebird.dev
  api.shorebird.dev
  auth.shorebird.dev
  console.shorebird.dev
  cdn.shorebird.cloud
]
runtime_endpoint_matches = Dir[
  repo_path(repo_root, 'shorebird/packages/shorebird_cli/lib/**/*.dart'),
  repo_path(repo_root, 'shorebird/packages/shorebird_code_push_client/lib/**/*.dart'),
  repo_path(repo_root, 'shorebird/packages/artifact_proxy/lib/**/*.dart'),
  repo_path(repo_root, 'updater/library/src/**/*.rs'),
  repo_path(repo_root, 'flutter/packages/flutter_tools/lib/src/cache.dart'),
  repo_path(repo_root, 'flutter/packages/flutter_tools/lib/src/http_host_validator.dart'),
  repo_path(repo_root, 'flutter/packages/flutter_tools/gradle/src/main/kotlin/FlutterPluginConstants.kt'),
  repo_path(repo_root, 'flutter/packages/flutter_tools/gradle/aar_init_script.gradle'),
  repo_path(repo_root, 'flutter/DEPS'),
  repo_path(repo_root, 'flutter/dev/bots/post_process_docs.dart'),
  repo_path(repo_root, 'flutter/dev/bots/unpublish_package.dart'),
  repo_path(repo_root, 'flutter/dev/integration_tests/pure_android_host_apps/android_host_app_v2_embedding/settings.gradle'),
  repo_path(repo_root, 'flutter/dev/integration_tests/pure_android_host_apps/host_app_kotlin_gradle_dsl/settings.gradle.kts'),
  repo_path(repo_root, 'flutter/dev/tools/create_api_docs.dart'),
  repo_path(repo_root, 'flutter/bin/internal/update_dart_sdk.ps1'),
  repo_path(repo_root, 'flutter/bin/internal/update_dart_sdk.sh'),
  repo_path(repo_root, 'flutter/engine/src/flutter/build/zip_bundle.gni'),
  repo_path(repo_root, 'flutter/engine/src/flutter/lib/web_ui/dev/steps/copy_artifacts_step.dart'),
  repo_path(repo_root, 'flutter/packages/shorebird_tests/test/shorebird_tests.dart')
].flat_map do |path|
  text = File.read(path)
  closed_runtime_endpoint_patterns.each_with_object([]) do |pattern, matches|
    matches << "#{path.delete_prefix("#{repo_root}/")}: #{pattern}" if text.include?(pattern)
  end
end
assert!(
  runtime_endpoint_matches.empty?,
  "runtime code must not hard-code official hosted endpoints: #{runtime_endpoint_matches.join(', ')}"
)
official_support_link_patterns = %w[
  docs.shorebird.dev
  app.codecov.io/gh/shorebirdtech/shorebird
  codecov.io/gh/shorebirdtech/shorebird
  discord.gg/shorebird
  handbook.shorebird.dev
  producthunt.com/posts/shorebird-code-push
  shorebird.dev/privacy
  contact@shorebird.dev
  github.com/shorebirdtech/shorebird
  github.com/shorebirdtech/updater
  github.com/shorebirdtech/flutter
  git@github.com:shorebirdtech/shorebird.git
]
official_support_link_matches = Dir[
  repo_path(repo_root, 'shorebird/README.md'),
  repo_path(repo_root, 'shorebird/bin/shorebird.ps1'),
  repo_path(repo_root, 'shorebird/third_party/flutter/bin/internal/shared.sh'),
  repo_path(repo_root, 'shorebird/packages/shorebird_cli/lib/src/**/*.dart'),
  repo_path(repo_root, 'shorebird/packages/shorebird_code_push_client/lib/**/*.dart'),
  repo_path(repo_root, 'shorebird/packages/artifact_proxy/lib/**/*.dart'),
  repo_path(repo_root, 'updater/library/src/**/*.rs'),
  repo_path(repo_root, 'flutter/packages/flutter_tools/pubspec.yaml'),
  repo_path(repo_root, 'flutter/engine/src/flutter/lib/web_ui/dev/steps/copy_artifacts_step.dart')
].flat_map do |path|
  text = File.read(path)
  official_support_link_patterns.each_with_object([]) do |pattern, matches|
    matches << "#{path.delete_prefix("#{repo_root}/")}: #{pattern}" if text.include?(pattern)
  end
end
assert!(
  official_support_link_matches.empty?,
  "shorebird CLI source must direct users to open docs/issues, not official Shorebird support links: #{official_support_link_matches.join(', ')}"
)
official_package_metadata_matches = Dir[
  repo_path(repo_root, 'shorebird/packages/*/pubspec.yaml')
].flat_map do |path|
  text = File.read(path)
  [
    'github.com/shorebirdtech/shorebird',
    'homepage: https://shorebird.dev',
    'repository: https://shorebird.dev',
  ].each_with_object([]) do |pattern, matches|
    matches << "#{path.delete_prefix("#{repo_root}/")}: #{pattern}" if text.include?(pattern)
  end
end
assert!(
  official_package_metadata_matches.empty?,
  "package metadata must point at the open workspace, not official Shorebird metadata: #{official_package_metadata_matches.join(', ')}"
)
expected_submodules = {
  'dart-sdk' => ['https://github.com/tony-cloud/dart-sdk.git', 'tonycloud/dev'],
  'depot_tools' => ['https://chromium.googlesource.com/chromium/tools/depot_tools.git', 'main'],
  'flutter' => ['https://github.com/tony-cloud/flutter.git', 'tonycloud/dev'],
  'shorebird' => ['https://github.com/tony-cloud/shorebird.git', 'main'],
  'shorebird-server' => ['https://github.com/tony-cloud/shorebird-server.git', 'main'],
  'updater' => ['https://github.com/tony-cloud/shorebird-updater.git', 'main'],
}
expected_submodules.each do |path, (url, branch)|
  assert!(
    gitmodules.include?("[submodule \"#{path}\"]") &&
      gitmodules.include?("path = #{path}") &&
      gitmodules.include?("url = #{url}") &&
      gitmodules.include?("branch = #{branch}"),
    ".gitmodules must pin open HTTPS submodule #{path} to #{url} on #{branch}"
  )
  assert!(
    repositories_doc.include?("| `#{path}` | `#{url}` | `#{branch}` |"),
    "docs/REPOSITORIES.md must document submodule #{path}"
  )
end
forbidden_gitmodule_fragments = [
  'git@',
  'file://',
  '/Users/',
  '../',
  'github.com/shorebirdtech/',
  'github.com/shorebirdtech',
]
forbidden_gitmodule_fragments.each do |fragment|
  assert!(
    !gitmodules.include?(fragment),
    ".gitmodules must not contain non-open or non-portable submodule URL fragment #{fragment}"
  )
end
assert!(
  write_gclient.include?('"url": "https://github.com/tony-cloud/dart-sdk.git"') &&
    write_gclient.include?('"url": "https://github.com/tony-cloud/flutter.git"') &&
    !write_gclient.include?('github.com/shorebirdtech'),
  'gclient generation must use the open Dart/Flutter forks and avoid official Shorebird remotes'
)
assert!(
  flutter_engine_pubspec.include?('frontend_server_client:') &&
    flutter_engine_pubspec.include?('./third_party/dart/pkg/frontend_server_client') &&
    !write_gclient.include?('"engine/src/flutter/third_party/dart/pkg/frontend_server_client": None'),
  'Flutter engine pub get needs Dart pkg/frontend_server_client, so write_gclient must not suppress it'
)
{
  'README.md' => [
    '.github/workflows/open-shorebird-ci.yml',
    'full_sdk_build=true',
    'run_runtime_smokes=true',
    'SHOREBIRD_FLUTTER_GIT_URL',
    'SHOREBIRD_FLUTTER_STORAGE_BASE_URL',
    'scripts/assemble_artifact_mirror.sh',
    'scripts/verify_upload_readiness.sh',
    'open-shorebird-artifact-mirror',
    'open-shorebird-release-manifest',
    'http://localhost:8080',
    'http://localhost:8080/artifacts',
    'http://localhost:8080/download.flutter.io',
    'DART_DYNAMIC_MODULES',
    'artifacts_manifest.yaml',
  ],
  'docs/CI.md' => [
    'custom-dart-sdk-linux-x64',
    'custom-dart-sdk-macos-arm64',
    'ios-interpreter-engine',
    'scripts/write_sha256.sh',
    'scripts/verify_upload_readiness.sh',
    'SHOREBIRD_FLUTTER_GIT_URL',
    'SHOREBIRD_FLUTTER_STORAGE_BASE_URL',
    'scripts/assemble_artifact_mirror.sh',
    'open-shorebird-artifact-mirror',
    'open-shorebird-release-manifest',
    'http://localhost:8080',
    'http://localhost:8080/artifacts',
    'http://localhost:8080/download.flutter.io',
    'http://localhost:8080/openapi.yaml',
    'mirror-metadata',
    'artifacts_manifest.yaml',
    'verify_artifact_mirror_workflow_assembly.sh',
  ],
  'docs/PLATFORM_TESTING.md' => [
    'license:pro',
    'DART_DYNAMIC_MODULES=false',
    'real iPad',
    '/openapi.yaml',
  ],
  'docs/REPOSITORIES.md' => [
    'https://github.com/tony-cloud/dart-sdk.git',
    'https://github.com/tony-cloud/flutter.git',
    'https://github.com/tony-cloud/shorebird.git',
    'https://github.com/tony-cloud/shorebird-server.git',
    'https://github.com/tony-cloud/shorebird-updater.git',
    'Only top-level project repositories are submodules',
  ],
  'shorebird/OPEN_SOURCE_REPLACEMENTS.md' => [
    'Local forks/submodules are the source of truth',
    './scripts/sync_open_sources.sh',
    'http://localhost:8080',
    'http://localhost:8080/openapi.yaml',
    'http://localhost:8080/artifacts',
    'http://localhost:8080/download.flutter.io',
    'assemble_artifact_mirror.sh',
    'open-shorebird-artifact-mirror',
    'open-shorebird-release-manifest',
    'DART_DYNAMIC_MODULES=false',
    'verify_ci_workflow.sh',
  ],
  'shorebird/README.md' => [
    'OPEN_SOURCE_REPLACEMENTS.md',
    '.github/workflows/open-shorebird-ci.yml',
    'self-hosted services',
    'custom Dart SDK',
  ],
  'shorebird/docs/account/api-keys/README.md' => [
    'SHOREBIRD_TOKEN',
    'http://localhost:8080/auth',
  ],
  'shorebird/docs/code-push/troubleshooting/README.md' => [
    'SHOREBIRD_ARTIFACT_BASE_URL',
    'SHOREBIRD_FLUTTER_STORAGE_BASE_URL',
    'Asset changes are not part of a Dart code patch',
  ],
  'shorebird/docs/getting-started/flutter-version/README.md' => [
    'https://github.com/tony-cloud/flutter.git',
    'http://localhost:8080/artifacts',
  ],
}.each do |path, required_texts|
  text = {
    'README.md' => readme,
    'docs/CI.md' => ci_doc,
    'docs/PLATFORM_TESTING.md' => platform_doc,
    'docs/REPOSITORIES.md' => repositories_doc,
    'shorebird/README.md' => shorebird_readme,
    'shorebird/OPEN_SOURCE_REPLACEMENTS.md' => open_replacements_doc,
  }.fetch(path) { read_repo_file(repo_root, path) }
  missing_texts = required_texts.reject { |required_text| text.include?(required_text) }
  assert!(missing_texts.empty?, "#{path} missing required text: #{missing_texts.join(', ')}")
end

assert!(
  shorebird_env.include?('SHOREBIRD_FLUTTER_GIT_URL') &&
    shorebird_env.include?('defaultFlutterGitUrl') &&
    shorebird_env.include?('https://github.com/tony-cloud/flutter.git') &&
    shorebird_flutter.include?('url: shorebirdEnv.flutterGitUrl'),
  'shorebird Flutter installer must default to the open fork and allow SHOREBIRD_FLUTTER_GIT_URL override'
)
assert!(
  shorebird_documentation.include?('openShorebirdRepositoryUrl') &&
    shorebird_documentation.include?('https://github.com/tony-cloud/shorebird') &&
    shorebird_documentation.include?(%q{openShorebirdIssueUrl = '$openShorebirdRepositoryUrl/issues/new'}) &&
    shorebird_documentation.include?(%q{docsUrl = '$openShorebirdRepositoryUrl/blob/main/docs'}) &&
    !shorebird_documentation.include?('docs.shorebird.dev') &&
    !shorebird_documentation.include?('github.com/shorebirdtech/shorebird'),
  'shorebird documentation links must point to the open repository docs and issue tracker'
)
{
  'shorebird_cli_command_runner.dart' => shorebird_cli_command_runner,
  'doctor_command.dart' => doctor_command,
}.each do |path, text|
  assert!(
    text.include?('versionBanner(flutterVersion: flutterVersion)'),
    "#{path} must print the open Shorebird fork in user-visible version banners"
  )
end
version_info = read_repo_file(repo_root, 'shorebird/packages/shorebird_cli/lib/src/version_info.dart')
assert!(
  version_info.include?('https://github.com/tony-cloud/shorebird.git') &&
    !version_info.include?('git@github.com:shorebirdtech/shorebird.git'),
  'the shared version banner must print the open Shorebird fork'
)
assert!(
  !shorebird_flutter.include?('github.com/shorebirdtech/flutter.git'),
  'shorebird Flutter installer must not clone the closed official Shorebird Flutter fork'
)
assert!(
  shorebird_env.include?("defaultHostedUrl = 'http://localhost:8080'") &&
    shorebird_env.include?("defaultAuthServiceUrl = '\$defaultHostedUrl/auth'") &&
    shorebird_env.include?("defaultJwtIssuer = 'shorebird-auth'"),
  'shorebird environment must default to the open self-hosted server'
)
assert!(
  !shorebird_env.include?('https://auth.shorebird.dev'),
  'shorebird environment must not default to the official hosted auth service'
)
assert!(
  code_push_client.include?("defaultHostedUri = Uri.parse('http://localhost:8080')") &&
    !code_push_client.include?("Uri.https('api.shorebird.dev')"),
  'code push client must default to the open self-hosted server, not api.shorebird.dev'
)
assert!(
  code_push_protocol_gen.include?('http://localhost:8080/openapi.yaml') &&
    code_push_protocol_gen.include?('../shorebird-server/internal/api/handlers/openapi.yaml') &&
    code_push_protocol_gen.include?('Do not regenerate this package from Shorebird') &&
    !code_push_protocol_gen.include?('api.shorebird.dev') &&
    code_push_protocol_readme.include?('http://localhost:8080/openapi.yaml') &&
    code_push_protocol_readme.include?('../shorebird-server/internal/api/handlers/openapi.yaml') &&
    code_push_protocol_readme.include?("Shorebird's hosted API") &&
    !code_push_protocol_readme.include?('api.shorebird.dev'),
  'code push protocol regeneration docs must require an open/self-hosted spec, not the hosted Shorebird API'
)
assert!(
  server_openapi.include?('openapi: 3.1.0') &&
    server_openapi.include?('/openapi.yaml:') &&
    server_openapi.include?('/api/v1/openapi.yaml:') &&
    server_openapi.include?('/api/v1/patches/check:'),
  'self-hosted server must include a checked OpenAPI contract for open clients'
)
assert!(
  server_router.include?('go:embed openapi.yaml') &&
    server_router.include?('serveOpenAPISpec') &&
    server_router.include?('r.Get("/openapi.yaml", serveOpenAPISpec)') &&
    server_router.include?('r.Get("/api/v1/openapi.yaml", serveOpenAPISpec)'),
  'self-hosted server must serve the checked OpenAPI contract'
)
assert!(
  shorebird_cache.include?('SHOREBIRD_ENABLE_LEGACY_AOT_TOOLS') &&
    shorebird_cache.include?('legacyAotToolsEnabled') &&
    shorebird_cache.include?('registerArtifact(AotToolsArtifact'),
  'cache must gate legacy aot-tools behind an explicit environment variable'
)
assert!(
  shorebird_cache.include?("defaultArtifactBaseUrl = 'http://localhost:8080/artifacts'") &&
    !shorebird_cache.include?('https://storage.googleapis.com') &&
    !shorebird_cache.include?('download.shorebird.dev'),
  'cache must default artifact downloads to the open local mirror, not Shorebird hosted storage'
)
# P2 origin model (HARDENING_CONTRACTS.md section 8): the CLI hands Flutter a
# scoped origin mode, never an implicit all-in-one mirror; the legacy mirror is
# reachable only through its explicit aliases.
flutter_overrides = shorebird_process[
  /if \(executable == 'flutter'\)\s*\{\s*return \{([^{}]*)\};/, 1
].to_s.gsub(%r{^\s*//[^\n]*}, '').split.join(' ')
assert!(
  flutter_overrides.start_with?('...shorebirdEnv.flutterArtifactEnvironment,') &&
    !shorebird_process.include?('defaultFlutterStorageBaseUrl') &&
    !shorebird_process.include?("'FLUTTER_STORAGE_BASE_URL':") &&
    !shorebird_process.match?(/['"](?:SHOREBIRD_ORIGIN_MODE|FLUTTER_STORAGE_BASE_URL)['"]\s*:/) &&
    !shorebird_process.include?('https://download.shorebird.dev'),
  'Flutter process environment must come from the shared origin resolver, not an implicit all-in-one mirror'
)
assert!(
  flutter_overrides.include?(
    "downloadTokenEnvVar: ?flutterDownloadAccess.token ?? " \
    "(platform.environment.containsKey(downloadTokenEnvVar) ? '' : null),"
  ) && flutter_overrides.include?(
    "if (flutterDownloadAccess.token == null && " \
    "platform.environment.containsKey(shorebirdTokenEnvVar)) shorebirdTokenEnvVar: '',"
  ),
  'Flutter must clear stale download tokens and isolate the API key when no download token is active'
)
assert!(
  shorebird_env.include?("'SHOREBIRD_ORIGIN_MODE'") &&
    shorebird_env.include?('ArtifactOriginMode.legacyMirror') &&
    shorebird_env.include?('class ArtifactOriginConflict') &&
    shorebird_env.include?("'SHOREBIRD_DOWNLOAD_URL'") &&
    shorebird_env.include?("'SHOREBIRD_FLUTTER_STORAGE_BASE_URL'") &&
    shorebird_env.include?("devHostedUrlVariable = 'SHOREBIRD_DEV_HOSTED_URL'") &&
    !shorebird_env.include?('shorebird.dev\''),
  'CLI origins must be scoped (split by default), keep the legacy aliases explicit, and compile in no --dev Shorebird host'
)
{
  'shorebird/bin/shorebird.ps1' => shorebird_powershell_launcher,
  'shorebird/third_party/flutter/bin/internal/shared.sh' => shorebird_shell_launcher,
}.each do |path, text|
  assert!(
    text.include?('SHOREBIRD_FLUTTER_GIT_URL') &&
      text.include?('https://github.com/tony-cloud/flutter.git') &&
      text.include?('shorebird_dart_sdk.pins') &&
      !text.include?('http://localhost:8080/download.flutter.io') &&
      !text.match?(/FLUTTER_STORAGE_BASE_URL\s*=/) &&
      !text.include?('github.com/shorebirdtech/flutter.git') &&
      !text.include?('https://download.shorebird.dev'),
    "#{path} must bootstrap Flutter from the open remote and leave artifact origins to Flutter's shared resolver"
  )
end
assert!(
  shorebird_shell_launcher.include?('https://github.com/tony-cloud/shorebird') &&
    !shorebird_shell_launcher.include?('github.com/shorebirdtech/shorebird'),
  'shell launcher missing-clone guidance must point at the open Shorebird repository'
)
assert!(
  network_checker.include?('shorebirdEnv.hostedUri') &&
    network_checker.include?('shorebirdEnv.authServiceUri') &&
    !network_checker.include?('api.shorebird.dev') &&
    !network_checker.include?('console.shorebird.dev') &&
    !network_checker.include?('cdn.shorebird.cloud'),
  'network checker must inspect self-hosted endpoints instead of fixed Shorebird hosted URLs'
)
assert!(
  shorebird_web_console.include?('shorebirdEnv.hostedUri') &&
    !shorebird_web_console.include?('console.shorebird.dev'),
  'web console links must use the configured self-hosted URL'
)
assert!(
  updater_config.include?('const DEFAULT_BASE_URL: &str = "http://localhost:8080";') &&
    !updater_config.include?('https://api.shorebird.dev'),
  'updater runtime must default to the open self-hosted server'
)
assert!(
  artifact_manifest_client.include?('defaultManifestBaseUri') &&
    artifact_manifest_client.include?('http://localhost:8080/artifacts') &&
    !artifact_manifest_client.include?('download.shorebird.dev'),
  'artifact manifest client must default to the open artifact mirror'
)
assert!(
  artifact_proxy.include?('defaultShorebirdArtifactBaseUri') &&
    artifact_proxy.include?('http://localhost:8080/artifacts') &&
    !artifact_proxy.include?('download.shorebird.dev') &&
    !artifact_proxy.include?('docs.shorebird.dev') &&
    !artifact_proxy.include?('shorebird.dev/contact'),
  'artifact proxy must default Shorebird-specific redirects to the open artifact mirror'
)
assert!(
  artifact_proxy_config.include?('linux-x64-release\/artifacts\.zip') &&
    artifact_proxy_config.include?('ios-release\/artifacts\.zip') &&
    artifact_proxy_config.include?('flutter-web-sdk\.zip') &&
    artifact_proxy_config.include?('flutter_patched_sdk_product\.zip') &&
    artifact_proxy_config.include?('darwin-arm64-release\/FlutterMacOS\.framework\.zip'),
  'artifact proxy must recognize the generated artifact paths produced by open CI'
)
proxy_regexes = artifact_proxy_config.scan(/r'([^']+)'/).flatten.map do |pattern|
  begin
    Regexp.new("\\A(?:#{pattern})\\z")
  rescue RegexpError
    nil # Legacy unmatched patterns do not satisfy any generated route.
  end
end.compact
generated_artifact_overrides.each do |artifact_path|
  sample_path = artifact_path.gsub('$engine', '1234567890abcdef1234567890abcdef12345678')
  assert!(
    proxy_regexes.any? { |pattern| pattern.match?(sample_path) },
    "artifact proxy config must recognize generated override #{artifact_path}"
  )
  assert!(
    artifact_proxy_test.include?(artifact_path),
    "artifact proxy tests must cover generated override #{artifact_path}"
  )
end
assert!(
  artifact_proxy_test.include?('ios-release/artifacts.zip') &&
    artifact_proxy_test.include?('flutter-web-sdk.zip') &&
    artifact_proxy_test.include?('flutter_patched_sdk_product.zip'),
  'artifact proxy tests must cover iOS, web, and patched SDK mirror redirects'
)
assert!(
  flutter_tool_cache.include?("kOpenFlutterStorageUrl = 'http://localhost:8080/download.flutter.io'") &&
    !flutter_tool_cache.include?('download.shorebird.dev') &&
    !flutter_tool_cache.include?('kShorebirdStorageUrl'),
  'Flutter tool cache must default engine artifact downloads to the open local Flutter mirror'
)
assert!(
  flutter_http_host_validator.include?("kCloudHost = 'http://localhost:8080/download.flutter.io/'") &&
    !flutter_http_host_validator.include?('download.shorebird.dev'),
  'Flutter doctor network validator must check the open local Flutter mirror by default'
)
# P2: the custom Dart SDK is fetched from an immutable address pinned with its
# digest in bin/internal/shorebird_dart_sdk.pins and verified before unzip; a
# mutable "releases/latest" URL is neither a default nor an accepted override.
{
  'flutter/bin/internal/update_dart_sdk.ps1' => [flutter_update_dart_sdk_ps1, 'shorebird_dart_sdk.ps1'],
  'flutter/bin/internal/update_dart_sdk.sh' => [flutter_update_dart_sdk_sh, 'shorebird_dart_sdk.sh'],
}.each do |path, (text, resolver_name)|
  resolver = read_repo_file(repo_root, "flutter/bin/internal/#{resolver_name}")
  assert!(
    text.include?(resolver_name) &&
      !text.include?('releases/latest') &&
      !text.include?('download.shorebird.dev') &&
      resolver.include?('FLUTTER_STORAGE_BASE_URL') &&
      resolver.include?('SHOREBIRD_DART_SDK_RELEASE_BASE_URL') &&
      resolver.include?('SHOREBIRD_ARTIFACT_BASE_URL') &&
      resolver.include?('shorebird_dart_sdk.pins') &&
      resolver.include?('names a mutable'),
    "#{path} must resolve the Dart SDK through #{resolver_name} from an immutable, digest-pinned address"
  )
  assert!(
    !resolver.include?('download.shorebird.dev') && !resolver.match?(%r{https://[^\s'"]*/releases/latest/download}),
    "#{resolver_name} must not default to a mutable latest-release URL or a Shorebird host"
  )
end
dart_sdk_lock_ok, dart_sdk_lock_output = capture_command(
  'python3', repo_path(repo_root, 'scripts/dart_sdk_lock.py'), 'check', repo_path(repo_root, 'flutter')
)
assert!(
  dart_sdk_lock_ok,
  "flutter/bin/internal/shorebird_dart_sdk.pins must name exactly the checkout's engine.version and DEPS dart_sdk_revision: #{dart_sdk_lock_output.strip}"
)
catalog_trust_ok, catalog_trust_output = capture_command(
  'python3', repo_path(repo_root, 'scripts/artifact_catalog.py'), 'check-trust'
)
assert!(
  catalog_trust_ok,
  "flutter/bin/internal/shorebird_artifact_trust.json must be a valid catalog trust store: #{catalog_trust_output.strip}"
)
assert!(
  flutter_gradle_constants.include?('DEFAULT_MAVEN_HOST = "http://localhost:8080/download.flutter.io"') &&
    !flutter_gradle_constants.include?('download.shorebird.dev') &&
    flutter_aar_init_script.include?('?: "http://localhost:8080/download.flutter.io"') &&
    !flutter_aar_init_script.include?('download.shorebird.dev'),
  'Flutter Gradle plugin defaults must use the open local Flutter mirror'
)
assert!(
  flutter_deps.include?('"dart_sdk_git": "https://github.com/tony-cloud/dart-sdk.git"') &&
    flutter_deps.include?('"updater_git": "https://github.com/tony-cloud/shorebird-updater.git"') &&
    !flutter_deps.include?('git@github.com:shorebirdtech/dart-sdk.git') &&
    !flutter_deps.include?('github.com/shorebirdtech/updater.git') &&
    !flutter_deps.include?('shorebird-dart-sdk-prebuilt') &&
    !flutter_deps.include?('shorebirdtech/_build_engine'),
  'Flutter DEPS must point Dart/updater dependencies at open remotes and avoid Shorebird private prebuilt buckets'
)
dart_revision_ok, dart_revision = capture_command(
  'git',
  '-C',
  repo_path(repo_root, 'dart-sdk'),
  'rev-parse',
  'HEAD'
)
assert!(dart_revision_ok, 'must be able to read the Dart SDK submodule revision')
dart_tool_sdk_tag = dart_deps[/"sdk_tag": "([^"]+)"/, 1]
assert!(dart_tool_sdk_tag, 'Dart DEPS must declare sdk_tag for the bootstrap tool SDK')
assert!(
  flutter_deps.include?("\"dart_sdk_revision\": \"#{dart_revision}\"") &&
    flutter_deps.include?("'version': '#{dart_tool_sdk_tag}'"),
  'Flutter DEPS must keep its Dart source/tool SDK pins aligned with the workspace Dart SDK'
)
# Duplicated build-input pins (HARDENING_CONTRACTS.md "Pinned input
# reconciliation"). Local and CI engine builds symlink third_party/{dart,updater}
# to the root checkouts, and packaged CLIs derive their Flutter/engine pair from
# the gitlink; a clean gclient checkout or a source-run CLI reads these copies
# instead, so each copy must name exactly the root checkout identity.
checkout_revision = lambda do |path|
  ok, revision = capture_command('git', '-C', repo_path(repo_root, path), 'rev-parse', 'HEAD')
  assert!(ok && revision.strip.match?(/\A[0-9a-f]{40}\z/), "must be able to read the #{path} checkout revision")
  revision.strip
end
updater_revision = checkout_revision.call('updater')
flutter_revision = checkout_revision.call('flutter')
deps_pin = lambda do |name|
  values = flutter_deps.scan(/["']#{Regexp.escape(name)}["']\s*:\s*["']([^"']*)["']/).flatten
  assert!(values.length == 1, "Flutter DEPS must declare #{name} exactly once")
  values.first
end
{
  'updater_rev' => updater_revision,
  'dart_sdk_revision' => dart_revision.strip,
}.each do |name, expected|
  assert!(
    deps_pin.call(name) == expected,
    "Flutter DEPS #{name} must equal the workspace checkout revision #{expected} (clean gclient checkouts resolve this pin)"
  )
end
{
  'updater_git' => 'updater',
  'dart_sdk_git' => 'dart-sdk',
}.each do |name, submodule|
  ok, url = capture_command('git', '-C', repo_root, 'config', '-f', '.gitmodules', "submodule.#{submodule}.url")
  assert!(
    ok && deps_pin.call(name) == url.strip,
    "Flutter DEPS #{name} must equal the root .gitmodules #{submodule} URL"
  )
end
flutter_engine_version = read_repo_file(repo_root, 'flutter/bin/internal/engine.version')
{
  'shorebird/bin/internal/flutter.version' => flutter_revision,
  'shorebird/bin/internal/engine.version' => flutter_engine_version.strip,
}.each do |path, expected|
  assert!(
    expected.match?(/\A[0-9a-f]{40}\z/) && read_repo_file(repo_root, path) == "#{expected}\n",
    "#{path} must name exactly #{expected} from the workspace Flutter checkout (source-run CLI launchers read it)"
  )
end
# The official upstream pair: the Flutter release tag restored for version
# detection and the official engine revision that serves unchanged artifacts
# must be the pair official Flutter published together.
version_tag_script = read_repo_file(repo_root, 'scripts/prepare_flutter_version_tag.py')
upstream_flutter_revision = version_tag_script[/^REVISION = '([0-9a-f]{40})'$/, 1]
base_engine_default = workflow.dig('env', 'BASE_FLUTTER_ENGINE_REVISION').to_s[/'([0-9a-f]{40})'/, 1]
upstream_engine_ok, upstream_engine_revision = capture_command(
  'git', '-C', repo_path(repo_root, 'flutter'), 'show', "#{upstream_flutter_revision}:bin/internal/engine.version"
)
assert!(
  upstream_flutter_revision && base_engine_default && upstream_engine_ok &&
    upstream_engine_revision.strip == base_engine_default,
  'BASE_FLUTTER_ENGINE_REVISION must default to the engine.version of the official Flutter release revision in prepare_flutter_version_tag.py'
)
assert!(
  flutter_android_host_app_settings.include?('System.getenv("FLUTTER_STORAGE_BASE_URL") ?: "http://localhost:8080"') &&
    flutter_android_host_app_settings.include?('$flutterStorageUrl/download.flutter.io') &&
    !flutter_android_host_app_settings.include?('download.shorebird.dev') &&
    flutter_android_host_app_kts_settings.include?('System.getenv("FLUTTER_STORAGE_BASE_URL") ?: "http://localhost:8080"') &&
    flutter_android_host_app_kts_settings.include?('$flutterStorageUrl/download.flutter.io') &&
    !flutter_android_host_app_kts_settings.include?('download.shorebird.dev'),
  'Flutter Android host-app integration fixtures must default to the open local Flutter mirror'
)
assert!(
  flutter_create_api_docs.include?("LocalPlatform().environment['FLUTTER_STORAGE_BASE_URL']") &&
    flutter_create_api_docs.include?('http://localhost:8080/download.flutter.io') &&
    !flutter_create_api_docs.include?('download.shorebird.dev') &&
    flutter_post_process_docs.include?("Platform.environment['FLUTTER_STORAGE_BASE_URL']") &&
    flutter_post_process_docs.include?('http://localhost:8080/download.flutter.io') &&
    !flutter_post_process_docs.include?('download.shorebird.dev') &&
    flutter_unpublish_package.include?('http://localhost:8080/download.flutter.io/flutter_infra_release') &&
    !flutter_unpublish_package.include?('download.shorebird.dev') &&
    flutter_shorebird_tests.include?("'FLUTTER_STORAGE_BASE_URL': 'http://localhost:8080/download.flutter.io'") &&
    !flutter_shorebird_tests.include?('download.shorebird.dev'),
  'Flutter docs/test artifact paths must default to the open local Flutter mirror'
)
assert!(
  flutter_zip_bundle.include?('http://localhost:8080/download.flutter.io/flutter_infra_release/flutter/$engine_version/sky_engine.zip') &&
    !flutter_zip_bundle.include?('download.shorebird.dev'),
  'engine zip bundle metadata must use the open local Flutter mirror'
)
assert!(
  flutter_dart_build.include?('import("$dart_src/build/dart/copy_tree.gni")') &&
    flutter_dart_build.include?('copy_tree("copy_dart_sdk")') &&
    flutter_dart_build.include?('source = prebuilt_dart_sdk') &&
    flutter_dart_build.include?('dest = "$root_out_dir/dart-sdk"') &&
    !flutter_dart_build.include?('copy_trees('),
  'engine Dart SDK BUILD.gn must use the Dart SDK copy_tree template available in this checkout'
)
assert!(
  !flutter_dart_isolate.include?('#include "flutter/shell/common/shorebird/shorebird.h"') &&
    !flutter_dart_isolate.include?('#include "flutter/shell/common/shorebird/updater.h"'),
  'dart_isolate.cc must remain independent of Shorebird wrapper targets so GN header checks pass'
)
assert!(
  flutter_runtime_shorebird_build.include?('$dart_src/runtime/bin:shared_object_loaders') &&
    !flutter_runtime_shorebird_build.include?('$dart_src/runtime/bin:elf_loader') &&
    flutter_embedder_build.include?(%q("$dart_src/runtime/bin:common_embedder_dart_io",
      "$dart_src/runtime/bin:shared_object_loaders")) &&
    !flutter_embedder_build.include?('if (is_ios || is_mac)'),
  'Shorebird patch cache and embedder targets must depend on shared_object_loaders so GN header checks allow both ELF and Mach-O loader includes'
)
assert!(
  flutter_ios_build.include?('"//flutter/shell/common/shorebird:updater"'),
  'iOS Flutter framework source must directly depend on the Shorebird updater target because FlutterDartProject.mm includes updater.h'
)
assert!(
  flutter_web_ui_copy_artifacts.include?("io.Platform.environment['FLUTTER_STORAGE_BASE_URL']") &&
    flutter_web_ui_copy_artifacts.include?('http://localhost:8080/download.flutter.io') &&
    flutter_web_ui_copy_artifacts.include?('storageBaseUri.resolve') &&
    !flutter_web_ui_copy_artifacts.include?('download.shorebird.dev'),
  'web UI artifact downloads must use FLUTTER_STORAGE_BASE_URL with the open local Flutter mirror fallback'
)
assert!(
  flutter_tools_pubspec.include?('https://github.com/tony-cloud/shorebird.git') &&
    !flutter_tools_pubspec.include?('https://github.com/shorebirdtech/shorebird.git'),
  'Flutter tools pubspec must fetch Shorebird build-trace code from the open fork'
)
assert!(
  flutter_engine_archives_build.include?('zip_bundle("artifacts")') &&
    flutter_engine_archives_build.include?('output = "$prefix/artifacts.zip"') &&
    flutter_engine_archives_build.include?('zip_bundle("flutter_patched_sdk")') &&
    flutter_engine_archives_build.include?('output = "flutter_patched_sdk${file_suffix}.zip"'),
  'engine archive BUILD.gn must still define artifacts.zip and flutter_patched_sdk_product.zip targets used by CI'
)
assert!(
  flutter_linux_build.include?('zip_bundle("flutter_gtk")') &&
    flutter_linux_build.include?('output = "${prefix}${full_target_platform_name}-flutter-gtk.zip"'),
  'Linux engine BUILD.gn must still define the flutter_gtk archive used by CI'
)
assert!(
  flutter_android_build.include?('zip_bundle("android_symbols")') &&
    flutter_android_build.include?('output = "$android_zip_archive_dir/symbols.zip"') &&
    flutter_android_build.include?('zip_bundle("flutter_jar_zip")') &&
    flutter_android_build.include?('output = "$android_zip_archive_dir/artifacts.zip"') &&
    flutter_android_build.include?('zip_bundle("gen_snapshot")') &&
    flutter_android_build.include?('zip_bundle("analyze_snapshot")'),
  'Android engine BUILD.gn must still define symbols/artifacts/gen_snapshot/analyze_snapshot archives used by CI'
)
assert!(
  flutter_web_sdk_build.include?('zip_bundle_from_file("flutter_web_sdk_archive")') &&
    flutter_web_sdk_build.include?('output = "flutter-web-sdk.zip"'),
  'upstream web SDK BUILD.gn definition must remain intact even though unsupported web CI is disabled'
)
assert!(
  flutter_ios_build.include?('action("flutter_framework")') &&
    flutter_ios_build.include?('outputs = [ "$root_out_dir/Flutter.xcframework" ]'),
  'iOS engine BUILD.gn must still define Flutter.xcframework used by CI'
)
assert!(
  flutter_macos_build.include?('zip_bundle("zip_macos_flutter_framework")') &&
    flutter_macos_build.include?('output = "${prefix}FlutterMacOS.framework.zip"'),
  'macOS engine BUILD.gn must still define FlutterMacOS.framework.zip used by CI'
)
assert!(
  flutter_snapshot_build.include?('action("create_macos_gen_snapshots")') &&
    flutter_snapshot_build.include?('action("create_macos_analyze_snapshots")'),
  'snapshot BUILD.gn must still define macOS/iOS host snapshotter targets used by CI'
)
assert!(
  !shorebird_cache.include?('aot-tools.dill artifact.\n/// Used for linking and generating optimized AOT snapshots.'),
  'cache comments must not describe legacy closed aot-tools as a default optimized AOT path'
)
platform_test_common = read_repo_file(repo_root, 'scripts/platform_test_common.sh')
bootstrap_linux = read_repo_file(repo_root, 'scripts/bootstrap_linux.sh')
bootstrap_macos = read_repo_file(repo_root, 'scripts/bootstrap_macos.sh')
sync_open_sources = read_repo_file(repo_root, 'scripts/sync_open_sources.sh')
sync_flutter_prebuilt_dart_sdk = read_repo_file(
  repo_root,
  'scripts/sync_flutter_prebuilt_dart_sdk.sh'
)
verify_sync_open_sources = read_repo_file(
  repo_root,
  'scripts/verify_sync_open_sources.sh'
)
verify_open_infrastructure_defaults = read_repo_file(
  repo_root,
  'scripts/verify_open_infrastructure_defaults.sh'
)
verify_powershell_open_defaults = read_repo_file(
  repo_root,
  'scripts/verify_powershell_open_defaults.sh'
)
android_runtime_smoke = read_repo_file(repo_root, 'scripts/android_runtime_patch_smoke.sh')
verify_ios_interpreter_route = read_repo_file(
  repo_root,
  'scripts/verify_ios_interpreter_route.sh'
)
verify_ios_interpreter_route_validator = read_repo_file(
  repo_root,
  'scripts/verify_ios_interpreter_route_validator.sh'
)
verify_engine_args = read_repo_file(repo_root, 'scripts/verify_engine_args.sh')
verify_dart_sdk_args = read_repo_file(repo_root, 'scripts/verify_dart_sdk_args.sh')
verify_dart_tool_sdk = read_repo_file(repo_root, 'scripts/verify_dart_tool_sdk.sh')
assert!(
  bootstrap_linux.include?('exec "$ROOT/scripts/platform_test_common.sh" linux') &&
    bootstrap_macos.include?('exec "$ROOT/scripts/platform_test_common.sh" macos'),
  'platform bootstrap entry points must delegate to the shared open replacement test script'
)
assert!(
  platform_test_common.include?("cd '$ROOT/shorebird' && '$DART_BIN' pub get") &&
    platform_test_common.include?('test/src/shorebird_env_test.dart') &&
    platform_test_common.include?('test/src/commands/doctor_command_test.dart') &&
    platform_test_common.include?('test/src/auth test/src/commands/auth') &&
    platform_test_common.include?('packages/shorebird_code_push_client/test/src/code_push_client_test.dart') &&
    platform_test_common.include?('packages/artifact_proxy/test/artifact_proxy_test.dart') &&
    platform_test_common.include?('packages/artifact_proxy/test/server_bin_test.dart') &&
    platform_test_common.include?('CARGO_BIN="${CARGO_BIN:-cargo}"') &&
    platform_test_common.include?('--manifest-path "$ROOT/updater/library/Cargo.toml"'),
  'platform bootstrap must test CLI, code push client, artifact proxy, and updater open server defaults'
)
assert!(
  step_uses(jobs.fetch('source-checks'), 'dtolnay/rust-toolchain@stable'),
  'source-checks must install Rust so updater runtime tests run in default CI'
)
source_bootstrap_step = jobs.fetch('source-checks').fetch('steps', []).find do |step|
  step['run'].to_s.include?('./scripts/bootstrap_linux.sh')
end
assert!(
  source_bootstrap_step && source_bootstrap_step.dig('env', 'SKIP_GCLIENT_SYNC') == '1',
  'source-checks must run bootstrap_linux.sh with SKIP_GCLIENT_SYNC=1 for source-level CI'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('python3 -m py_compile scripts/write_artifact_manifest.py'),
  'source-checks must compile the artifact manifest helper'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('python3 -m py_compile scripts/validate_artifact_mirror.py'),
  'source-checks must compile the artifact mirror validator'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('python3 -m py_compile scripts/validate_release_manifest.py'),
  'source-checks must compile the release manifest validator'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('python3 -m py_compile scripts/write_release_manifest.py'),
  'source-checks must compile the release manifest helper'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_ci_capacity.sh'),
  'source-checks must smoke-test heavy runner capacity checks'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_sync_open_sources.sh'),
  'source-checks must smoke-test source sync behavior in an isolated workspace'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_open_infrastructure_defaults.sh'),
  'source-checks must verify open infrastructure defaults independently of the workflow contract'
)
assert!(
  verify_open_infrastructure_defaults.include?('BUILD_SENSITIVE_FILES') &&
    verify_open_infrastructure_defaults.include?('check_forbidden_in_tree "$ROOT/shorebird/packages/artifact_proxy/lib" dart') &&
    verify_open_infrastructure_defaults.include?('https://github.com/tony-cloud/dart-sdk.git') &&
    verify_open_infrastructure_defaults.include?('https://github.com/tony-cloud/shorebird-updater.git') &&
    verify_open_infrastructure_defaults.include?('http://localhost:8080/download.flutter.io') &&
    verify_open_infrastructure_defaults.include?('reject_contains "$path" "releases/latest/download"') &&
    verify_open_infrastructure_defaults.include?('scripts/dart_sdk_lock.py" check') &&
    verify_open_infrastructure_defaults.include?('scripts/artifact_catalog.py" check-trust') &&
    verify_open_infrastructure_defaults.include?('flutter/bin/internal/shorebird_dart_sdk.sh') &&
    verify_open_infrastructure_defaults.include?('api-dev.shorebird.dev') &&
    verify_open_infrastructure_defaults.include?('http://localhost:8080/artifacts') &&
    verify_open_infrastructure_defaults.include?('defaultHostedUrl = ') &&
    verify_open_infrastructure_defaults.include?('download.shorebird.dev') &&
    verify_open_infrastructure_defaults.include?('shorebird-dart-sdk-prebuilt'),
  'open infrastructure defaults verifier must scan build-sensitive files and enforce open remotes/artifact hosts'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_powershell_open_defaults.sh'),
  'source-checks must verify Windows PowerShell launcher/updater open defaults'
)
assert!(
  verify_powershell_open_defaults.include?('shorebird/bin/shorebird.ps1') &&
    verify_powershell_open_defaults.include?('flutter/bin/internal/update_dart_sdk.ps1') &&
    verify_powershell_open_defaults.include?('System.Management.Automation.Language.Parser') &&
    verify_powershell_open_defaults.include?('https://github.com/tony-cloud/flutter.git') &&
    verify_powershell_open_defaults.include?('flutter/bin/internal/shorebird_dart_sdk.ps1') &&
    verify_powershell_open_defaults.include?("reject_contains \"$path\" 'releases/latest/download'") &&
    verify_powershell_open_defaults.include?("reject_contains \"$shorebird_launcher\" '$env:FLUTTER_STORAGE_BASE_URL ='") &&
    verify_powershell_open_defaults.include?('download.shorebird.dev') &&
    verify_powershell_open_defaults.include?('github.com/shorebirdtech/flutter.git'),
  'PowerShell verifier must parse Windows scripts and enforce open Flutter/artifact defaults'
)
assert!(
  verify_sync_open_sources.include?('expected forbidden Dart SDK remote to fail') &&
    verify_sync_open_sources.include?('expected forbidden updater source remote to fail') &&
    verify_sync_open_sources.include?('expected forbidden explicit UPDATER_URL to fail'),
  'source sync smoke test must reject upstream Dart SDK and official Shorebird updater remotes'
)
assert!(
  verify_dart_tool_sdk.include?('pkg/front_end/pubspec.yaml') &&
    verify_dart_tool_sdk.include?('Dart tool SDK version does not satisfy front_end SDK constraint') &&
    verify_dart_tool_sdk.include?('Flutter engine Dart checkout points at'),
  'Dart tool SDK verifier must reject stale bootstrap SDKs and broken Flutter engine Dart links'
)
assert!(
  sync_flutter_prebuilt_dart_sdk.include?('dart-sdk/tools/sdks/dart-sdk') &&
    sync_flutter_prebuilt_dart_sdk.include?('flutter/engine/src/flutter/prebuilts/$HOST_CONFIG/dart-sdk') &&
    sync_flutter_prebuilt_dart_sdk.include?('bin/dartaotruntime') &&
    sync_flutter_prebuilt_dart_sdk.include?('bin/snapshots/kernel_worker_aot.dart.snapshot') &&
    sync_flutter_prebuilt_dart_sdk.include?('ln -s') &&
    !sync_flutter_prebuilt_dart_sdk.include?('shorebird-dart-sdk-prebuilt'),
  'Flutter web prebuilt Dart SDK sync must link the open Dart tool SDK into Flutter prebuilts'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_release_manifest.sh'),
  'source-checks must smoke-test release manifest validation'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_artifact_mirror_validator.sh'),
  'source-checks must smoke-test standalone artifact mirror validation'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_assemble_artifact_mirror.sh'),
  'source-checks must smoke-test assembling downloaded CI artifacts into a publishable mirror'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_artifact_mirror_workflow_assembly.sh'),
  'source-checks must smoke-test the artifact-mirror aggregation job with fake downloaded artifacts'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_hosted_full_sdk_build.sh --help >/dev/null 2>&1'),
  'source-checks must smoke-test hosted full-SDK helper argument parsing without contacting GitHub'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('./scripts/verify_ios_interpreter_route_validator.sh'),
  'source-checks must smoke-test iOS interpreter route artifact validation'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('bash -n scripts/*.sh shorebird/third_party/flutter/bin/internal/shared.sh flutter/bin/internal/update_dart_sdk.sh'),
  'source-checks must syntax-check the patched Flutter launchers/updaters as well as repo scripts'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?('python3 -m py_compile scripts/safe_extract_tar.py'),
  'source-checks must syntax-check the shared safe tar extractor'
)
assert!(
  job_runs(jobs.fetch('source-checks')).join("\n").include?("compile(Path('flutter/DEPS').read_text") &&
    job_runs(jobs.fetch('source-checks')).join("\n").include?("'flutter/DEPS', 'exec'"),
  'source-checks must syntax-check Flutter DEPS before heavy gclient sync'
)
assemble_artifact_mirror = read_repo_file(repo_root, 'scripts/assemble_artifact_mirror.sh')
validate_artifact_mirror = read_repo_file(repo_root, 'scripts/validate_artifact_mirror.py')
validate_release_manifest = read_repo_file(repo_root, 'scripts/validate_release_manifest.py')
safe_extract_tar = read_repo_file(repo_root, 'scripts/safe_extract_tar.py')
verify_assemble_artifact_mirror = read_repo_file(
  repo_root,
  'scripts/verify_assemble_artifact_mirror.sh'
)
verify_artifact_mirror_validator = read_repo_file(
  repo_root,
  'scripts/verify_artifact_mirror_validator.sh'
)
verify_artifact_mirror_workflow_assembly = read_repo_file(
  repo_root,
  'scripts/verify_artifact_mirror_workflow_assembly.sh'
)
verify_downloaded_release_artifacts = read_repo_file(
  repo_root,
  'scripts/verify_downloaded_release_artifacts.sh'
)
verify_hosted_full_sdk_build = read_repo_file(
  repo_root,
  'scripts/verify_hosted_full_sdk_build.sh'
)
verify_upload_readiness = read_repo_file(repo_root, 'scripts/verify_upload_readiness.sh')
write_release_manifest = read_repo_file(repo_root, 'scripts/write_release_manifest.py')
verify_release_manifest = read_repo_file(repo_root, 'scripts/verify_release_manifest.sh')
assert!(
  assemble_artifact_mirror.include?('scan_for_shorebird_trees "$INPUT_DIR"') &&
    assemble_artifact_mirror.include?('scan_for_downloaded_metadata_trees "$INPUT_DIR"') &&
    assemble_artifact_mirror.include?('copy_tree_to_shorebird_prefix') &&
    assemble_artifact_mirror.include?('<engine>/artifacts_manifest.yaml') &&
    assemble_artifact_mirror.include?("find \"$INPUT_DIR\" -type f \\( -name '*.tar.gz' -o -name '*.tgz' \\)") &&
    assemble_artifact_mirror.include?('scripts/safe_extract_tar.py') &&
    assemble_artifact_mirror.include?('conflicting mirror file') &&
    assemble_artifact_mirror.include?('validate_artifact_mirror.py') &&
    assemble_artifact_mirror.include?('write_sha256.sh'),
  'artifact mirror assembler must safely extract archives, merge direct and archived shorebird/ subtrees, reject conflicts, write checksum sidecars, and run the shared mirror validator'
)
assert!(
  safe_extract_tar.include?('unsafe archive member path') &&
    safe_extract_tar.include?('unsupported archive member type') &&
    safe_extract_tar.include?('duplicate archive member path') &&
    safe_extract_tar.include?('archive member escapes extraction root') &&
    safe_extract_tar.include?('tarfile.open') &&
    safe_extract_tar.include?('extract_safe_tar_archive'),
  'shared safe tar extractor must reject unsafe paths, unsupported members, duplicate file entries, and extraction escapes'
)
assert!(
  validate_artifact_mirror.include?('REQUIRED_PATCH_ZIPS') &&
    validate_artifact_mirror.include?('"patch-linux-x64.zip": "patch"') &&
    validate_artifact_mirror.include?('"patch-darwin-x64.zip": "patch"') &&
    validate_artifact_mirror.include?('"patch-darwin-arm64.zip": "patch"') &&
    validate_artifact_mirror.include?('"patch-windows-x64.zip": "patch.exe"') &&
    validate_artifact_mirror.include?('validate_sidecars') &&
    validate_artifact_mirror.include?('validate_manifest_overrides') &&
    validate_artifact_mirror.include?('validate_patch_zips') &&
    validate_artifact_mirror.include?('is_safe_relative_path') &&
    validate_artifact_mirror.include?('is_plain_file') &&
    validate_artifact_mirror.include?('unsafe artifact override path') &&
    validate_artifact_mirror.include?('artifact override is empty') &&
    validate_artifact_mirror.include?('symlink entries are not allowed') &&
    validate_artifact_mirror.include?('replace("$engine", engine_revision)') &&
    validate_artifact_mirror.include?('zipfile.ZipFile(zip_path)') &&
    validate_artifact_mirror.include?('names != [expected_entry]'),
  'artifact mirror validator must validate sidecars, manifest overrides, and patch-tool ZIP contracts'
)
assert!(
  verify_assemble_artifact_mirror.include?('linux-engine-x64.tar.gz') &&
    verify_assemble_artifact_mirror.include?('patch-linux-x64.zip') &&
    verify_assemble_artifact_mirror.include?('patch-darwin-x64.zip') &&
    verify_assemble_artifact_mirror.include?('patch-darwin-arm64.zip') &&
    verify_assemble_artifact_mirror.include?('patch-windows-x64.zip') &&
    verify_assemble_artifact_mirror.include?('mirror-metadata/$ENGINE_REVISION') &&
    verify_assemble_artifact_mirror.include?('artifacts_manifest.yaml') &&
    verify_assemble_artifact_mirror.include?('unexpectedly allowed a conflicting mirror file') &&
    verify_assemble_artifact_mirror.include?('unexpectedly allowed an unsafe tar member') &&
    verify_assemble_artifact_mirror.include?('unexpectedly allowed a tar symlink member') &&
    verify_assemble_artifact_mirror.include?('unexpectedly allowed a duplicate tar member') &&
    verify_assemble_artifact_mirror.include?('unexpectedly allowed an invalid patch zip') &&
    verify_assemble_artifact_mirror.include?('unexpectedly allowed a missing manifest override'),
  'artifact mirror assembler smoke test must cover archived engine subtrees, patch artifacts, metadata, conflicts, unsafe tar members, duplicate tar members, invalid patch zips, and missing overrides'
)
assert!(
  verify_artifact_mirror_validator.include?('validate_artifact_mirror.py') &&
    verify_artifact_mirror_validator.include?('unexpectedly accepted a stale sidecar') &&
    verify_artifact_mirror_validator.include?('unexpectedly accepted an unsafe manifest override') &&
    verify_artifact_mirror_validator.include?('unexpectedly accepted a symlink artifact') &&
    verify_artifact_mirror_validator.include?('unexpectedly accepted an empty manifest override artifact') &&
    verify_artifact_mirror_validator.include?('verify_assemble_artifact_mirror.sh'),
  'artifact mirror validator smoke test must cover valid mirrors, unsafe override paths, empty override artifacts, symlink artifacts, and stale sidecar rejection'
)
assert!(
  verify_artifact_mirror_workflow_assembly.include?('mirror-input') &&
    verify_artifact_mirror_workflow_assembly.include?('open-shorebird-artifact-mirror.tar.gz') &&
    verify_artifact_mirror_workflow_assembly.include?('open-shorebird-release-manifest.json') &&
    verify_artifact_mirror_workflow_assembly.include?('write_release_manifest.py') &&
    verify_artifact_mirror_workflow_assembly.include?('validate_release_manifest.py') &&
    verify_artifact_mirror_workflow_assembly.include?('verify_downloaded_release_artifacts.sh') &&
    verify_artifact_mirror_workflow_assembly.include?('validate_artifact_mirror.py') &&
    verify_artifact_mirror_workflow_assembly.include?('safe_extract_tar.py') &&
    verify_artifact_mirror_workflow_assembly.include?('mirror-metadata/$ENGINE_REVISION') &&
    verify_artifact_mirror_workflow_assembly.include?('mirror-metadata/*artifacts_manifest.yaml') &&
    verify_artifact_mirror_workflow_assembly.include?('flutter_patched_sdk_product.zip') &&
    verify_artifact_mirror_workflow_assembly.include?('unexpectedly accepted downloaded artifacts for the wrong github_sha') &&
    verify_artifact_mirror_workflow_assembly.include?('unexpectedly accepted a stale downloaded release manifest sidecar') &&
    verify_artifact_mirror_workflow_assembly.include?('unexpectedly accepted a stale downloaded mirror archive sidecar') &&
    verify_artifact_mirror_workflow_assembly.include?('unexpectedly accepted an unsafe downloaded mirror archive'),
  'artifact-mirror workflow dry-run must exercise mirror-only input assembly, release manifest requirements, downloaded sidecar rejection, and unsafe downloaded mirror archive rejection'
)
assert!(
  verify_downloaded_release_artifacts.include?('open-shorebird-release-manifest.json') &&
    verify_downloaded_release_artifacts.include?('open-shorebird-artifact-mirror.tar.gz') &&
    verify_downloaded_release_artifacts.include?('validate_release_manifest.py') &&
    verify_downloaded_release_artifacts.include?('validate_artifact_mirror.py') &&
    verify_downloaded_release_artifacts.include?('--github-sha') &&
    verify_downloaded_release_artifacts.include?('EXPECTED_GITHUB_SHA') &&
    verify_downloaded_release_artifacts.include?('validate_manifest_args') &&
    verify_downloaded_release_artifacts.include?('verify_sha256_sidecar') &&
    verify_downloaded_release_artifacts.include?('scripts/safe_extract_tar.py') &&
    verify_downloaded_release_artifacts.include?('manifest_sidecar') &&
    verify_downloaded_release_artifacts.include?('mirror_sidecar') &&
    verify_downloaded_release_artifacts.include?('digest mismatch') &&
    verify_downloaded_release_artifacts.include?('filename mismatch') &&
    verify_downloaded_release_artifacts.include?('expected exactly one') &&
    verify_downloaded_release_artifacts.include?('mirror archive did not contain open-shorebird-artifact-mirror/'),
  'downloaded release verifier must validate manifest and mirror checksum sidecars plus safely extracted mirror archive from downloaded GitHub artifacts'
)
assert!(
  verify_hosted_full_sdk_build.include?('gh workflow run "$WORKFLOW"') &&
    verify_hosted_full_sdk_build.include?('-f full_sdk_build=true') &&
    verify_hosted_full_sdk_build.include?('-f run_runtime_smokes=false') &&
    verify_hosted_full_sdk_build.include?('gh run download "$run_id"') &&
    verify_hosted_full_sdk_build.include?('GITHUB_TOKEN or GH_TOKEN is required') &&
    verify_hosted_full_sdk_build.include?('api_request POST "/actions/workflows/$WORKFLOW/dispatches"') &&
    verify_hosted_full_sdk_build.include?('archive_download_url') &&
    verify_hosted_full_sdk_build.include?('unzip -q "$zip_path" -d "$artifact_dir"') &&
    verify_hosted_full_sdk_build.include?('--json status,conclusion,url,headSha') &&
    verify_hosted_full_sdk_build.include?('--github-sha "$run_head_sha"') &&
    verify_hosted_full_sdk_build.include?('unable to read headSha') &&
    verify_hosted_full_sdk_build.include?('verify_downloaded_release_artifacts.sh') &&
    verify_hosted_full_sdk_build.include?('--linux-heavy-runner') &&
    verify_hosted_full_sdk_build.include?('--macos-heavy-runner') &&
    verify_hosted_full_sdk_build.include?('--skip-gclient-sync'),
  'hosted full SDK verifier must dispatch the manual full build, download artifacts, and run the release artifact verifier'
)
verify_ci_workflow_shell = read_repo_file(repo_root, 'scripts/verify_ci_workflow.sh')
assert!(
  verify_ci_workflow_shell.include?('--require-tracked') &&
    verify_ci_workflow_shell.include?('--require-clean') &&
    verify_ci_workflow_shell.include?('--require-upload-ready') &&
    verify_ci_workflow_shell.include?('RUBY_ARGS'),
  'workflow verifier shell wrapper must expose tracked, clean, and upload-ready modes'
)
assert!(
  verify_upload_readiness.include?('verify_ci_workflow.sh') &&
    verify_upload_readiness.include?('--require-upload-ready') &&
    verify_upload_readiness.include?('upload readiness check passed'),
  'upload readiness verifier must run the workflow contract in upload-ready mode'
)
assert!(
    write_release_manifest.include?('artifact_count') &&
    write_release_manifest.include?('github_sha') &&
    write_release_manifest.include?('"artifact_group": artifact_relative.parts[0]') &&
    write_release_manifest.include?('"filename": artifact_path.name') &&
    write_release_manifest.include?('fnmatch.fnmatchcase') &&
    write_release_manifest.include?('missing required artifact matching') &&
    write_release_manifest.include?('is_safe_relative_path') &&
    write_release_manifest.include?('is_plain_file') &&
    write_release_manifest.include?('unsafe artifact path') &&
    write_release_manifest.include?('empty artifacts are not allowed') &&
    write_release_manifest.include?('symlink artifacts are not allowed') &&
    write_release_manifest.include?('parse_sidecar') &&
    write_release_manifest.include?('digest mismatch') &&
    write_release_manifest.include?('filename mismatch') &&
    write_release_manifest.include?('orphan .sha256 sidecars'),
  'release manifest helper must validate checksum sidecars and write artifact provenance'
)
assert!(
    validate_release_manifest.include?('format_version') &&
    validate_release_manifest.include?('artifact_count') &&
    validate_release_manifest.include?('github_sha is') &&
    validate_release_manifest.include?('artifact_group must be a string') &&
    validate_release_manifest.include?('does not match path group') &&
    validate_release_manifest.include?('filename must be a string') &&
    validate_release_manifest.include?('does not match path filename') &&
    validate_release_manifest.include?('is_safe_relative_path') &&
    validate_release_manifest.include?('is_plain_file') &&
    validate_release_manifest.include?('PurePosixPath') &&
    validate_release_manifest.include?('unsafe artifact path') &&
    validate_release_manifest.include?('duplicate artifact path') &&
    validate_release_manifest.include?('missing artifact file') &&
    validate_release_manifest.include?('empty artifacts are not allowed') &&
    validate_release_manifest.include?('size mismatch') &&
    validate_release_manifest.include?('digest mismatch') &&
    validate_release_manifest.include?('sidecar digest mismatch') &&
    validate_release_manifest.include?('artifacts missing from release manifest') &&
    validate_release_manifest.include?('sidecars missing from release manifest'),
  'release manifest validator must verify manifest structure, digests, sizes, sidecars, and complete artifact coverage'
)
assert!(
  verify_release_manifest.include?('open-shorebird-cli-linux-x64.tar.gz') &&
    verify_release_manifest.include?('shorebird-server-linux-amd64.tar.gz') &&
    verify_release_manifest.include?('validate_release_manifest.py') &&
    verify_release_manifest.include?('unexpectedly accepted a tampered digest') &&
    verify_release_manifest.include?('unexpectedly accepted the wrong github_sha') &&
    verify_release_manifest.include?('unexpectedly accepted an unlisted artifact') &&
    verify_release_manifest.include?('unexpectedly accepted an unsafe artifact path') &&
    verify_release_manifest.include?('unexpectedly accepted bad provenance fields') &&
    verify_release_manifest.include?('unexpectedly accepted a symlink artifact') &&
    verify_release_manifest.include?('unexpectedly accepted an empty artifact') &&
    verify_release_manifest.include?('unexpectedly accepted a missing sidecar') &&
    verify_release_manifest.include?('unexpectedly accepted a bad sidecar') &&
    verify_release_manifest.include?('unexpectedly accepted an orphan sidecar') &&
    verify_release_manifest.include?('unexpectedly accepted a missing required artifact'),
  'release manifest smoke test must cover valid artifacts, required globs, provenance fields, path safety, symlink rejection, and checksum failure modes'
)
assert!(
  sync_open_sources.include?('real_path()') &&
    sync_open_sources.include?('ensure_source_link "$DART_TARGET" "$DART_SRC" "Dart SDK"') &&
    sync_open_sources.include?('reject_forbidden_remotes') &&
    sync_open_sources.include?('github.com/dart-lang/sdk') &&
    sync_open_sources.include?('dart.googlesource.com/sdk') &&
    sync_open_sources.include?('github.com/shorebirdtech/updater') &&
    sync_open_sources.include?('target symlink points at') &&
    sync_open_sources.include?('UPDATER_URL="${UPDATER_URL:-}"') &&
    sync_open_sources.include?('ensure_source_link "$TARGET" "$UPDATER_SRC" "updater submodule"') &&
    sync_open_sources.include?('link_checkout "$target" "$source" "$label"'),
  'open source sync must force engine Dart/updater dependencies to workspace submodules and reject known unpatched/official remotes'
)
assert!(
  !sync_open_sources.include?('github.com/shorebirdtech/updater.git'),
  'open source sync must not default to the official Shorebird updater repository'
)
assert!(
  !open_replacements_doc.include?('github.com/shorebirdtech/updater.git') &&
    !open_replacements_doc.include?('sync_open_sources.ps1') &&
    !open_replacements_doc.include?('public `shorebirdtech/updater`'),
  'open replacement audit must document local submodules, not official upstream clone instructions'
)

required_jobs = %w[
  source-checks
  cli-artifacts
  server-artifacts
  custom-dart-sdk
  custom-dart-sdk-diversified
  custom-dart-sdk-macos
  custom-dart-sdk-macos-x64
  custom-dart-sdk-windows
  linux-engine
  android-engine
  p6-android-arm64
  web-sdk
  ios-engine
  macos-engine
  macos-engine-tests
  macos-engine-tests-verify
  macos-engine-universal
  windows-engine
  android-host-tools
  artifact-mirror
  linux-runtime-smoke
  android-runtime-smoke
]
missing_jobs = required_jobs.reject { |job_name| jobs.key?(job_name) }
assert!(missing_jobs.empty?, "missing jobs: #{missing_jobs.join(', ')}")

(required_jobs - ['source-checks']).each do |job_name|
  assert!(
    Array(jobs.fetch(job_name).fetch('needs', [])).include?('source-checks'),
    "#{job_name} must depend on source-checks before producing artifacts or running runtime smokes"
  )
end

on_config = workflow['on'] || workflow[true] || {}
inputs = on_config.dig('workflow_dispatch', 'inputs') || {}
assert!(
  workflow.dig('defaults', 'run', 'shell') == 'bash',
  'workflow must default run steps to bash for cross-platform script portability'
)
required_inputs = %w[
  full_sdk_build
  p6_public_root
  run_gclient_sync
  base_flutter_engine_revision
  linux_heavy_runner
  macos_heavy_runner
  sdk_min_free_disk_gb
  engine_min_free_disk_gb
  run_runtime_smokes
  run_unsupported_web_build
  linux_runtime_runner
  android_runtime_runner
  android_serial
]
missing_inputs = required_inputs.reject { |input| inputs.key?(input) }
assert!(missing_inputs.empty?, "missing workflow_dispatch inputs: #{missing_inputs.join(', ')}")
p6_job = jobs.fetch('p6-android-arm64')
p6_checkout = p6_job.fetch('steps').find { |step| step['uses'] == 'actions/checkout@v4' }
assert!(
  p6_job['if'] == "${{ github.event_name == 'workflow_dispatch' && inputs.full_sdk_build && !inputs.publish_server_release && needs.source-checks.outputs.run_p6_android_arm64 == 'true' }}" &&
    p6_job['runs-on'] == 'ubuntu-latest' && !p6_job.key?('strategy') &&
    !jobs.fetch('artifact-mirror').fetch('needs').include?('p6-android-arm64') &&
    p6_checkout && p6_checkout.dig('with', 'persist-credentials') == false &&
    p6_checkout.dig('with', 'submodules') == 'recursive' && p6_checkout.dig('with', 'fetch-depth') == 1 &&
    upload_names(p6_job).uniq == ['p6-android-arm64-fixture'] &&
    job_runs(jobs.fetch('source-checks')).join("\n").include?('python3 scripts/test_p6_android_engine.py -v'),
  'P6 Android must stay a manual, isolated, pinned fixture build'
)
assert!(
  workflow.dig('env', 'BASE_FLUTTER_ENGINE_REVISION').to_s.include?('base_flutter_engine_revision'),
  'workflow must expose base_flutter_engine_revision as BASE_FLUTTER_ENGINE_REVISION'
)
assert!(
  workflow.dig('env', 'SDK_MIN_FREE_DISK_GB').to_s.include?('sdk_min_free_disk_gb') &&
    workflow.dig('env', 'ENGINE_MIN_FREE_DISK_GB').to_s.include?('engine_min_free_disk_gb'),
  'workflow must expose dispatch-configurable heavy job disk thresholds'
)
assert!(
  workflow.dig('env', 'DEPOT_TOOLS_UPDATE').to_s == '0' &&
    platform_test_common.include?('DEPOT_TOOLS_UPDATE="${DEPOT_TOOLS_UPDATE:-0}"'),
  'workflow and bootstrap must keep depot_tools pinned unless explicitly overridden'
)

%w[source-checks cli-artifacts server-artifacts].each do |job_name|
  condition = jobs.fetch(job_name).fetch('if', '')
  assert!(
    !condition.to_s.include?('full_sdk_build'),
    "#{job_name} must run by default, not only during full_sdk_build"
  )
end

%w[custom-dart-sdk custom-dart-sdk-diversified custom-dart-sdk-macos custom-dart-sdk-macos-x64 custom-dart-sdk-windows linux-engine android-engine ios-engine macos-engine macos-engine-tests windows-engine android-host-tools].each do |job_name|
  condition = jobs.fetch(job_name).fetch('if', '').to_s
  assert!(
    condition.include?("github.event_name != 'workflow_dispatch'") &&
      condition.include?('inputs.full_sdk_build'),
    "#{job_name} must run on default push/PR CI and allow manual full_sdk_build opt-out"
  )
  run_text = job_runs(jobs.fetch(job_name)).join("\n")
  assert!(
    run_text.include?('python3 --version') &&
      run_text.include?('gclient help >/dev/null') &&
      run_text.include?('ninja --version'),
    "#{job_name} must verify depot_tools-provided build tools before heavy builds"
  )
  gclient_sync_steps = jobs.fetch(job_name).fetch('steps', []).select do |step|
    step.fetch('name', '').start_with?('gclient sync')
  end
  assert!(
    !gclient_sync_steps.empty?,
    "#{job_name} must run gclient sync before heavy builds"
  )
  gclient_sync_steps.each do |step|
    condition = step.fetch('if', '').to_s
    assert!(
      condition.include?("github.event_name != 'workflow_dispatch'") &&
        condition.include?('inputs.run_gclient_sync'),
      "#{job_name} #{step.fetch('name')} must run on push/PR CI and allow manual run_gclient_sync opt-out"
    )
  end
end
{
  'custom-dart-sdk' => 'SDK_MIN_FREE_DISK_GB',
  'custom-dart-sdk-diversified' => 'SDK_MIN_FREE_DISK_GB',
  'custom-dart-sdk-macos' => 'SDK_MIN_FREE_DISK_GB',
  'custom-dart-sdk-macos-x64' => 'SDK_MIN_FREE_DISK_GB',
  'custom-dart-sdk-windows' => 'SDK_MIN_FREE_DISK_GB',
  'linux-engine' => 'ENGINE_MIN_FREE_DISK_GB',
  'android-engine' => 'ENGINE_MIN_FREE_DISK_GB',
  'ios-engine' => 'ENGINE_MIN_FREE_DISK_GB',
  'macos-engine' => 'ENGINE_MIN_FREE_DISK_GB',
  'macos-engine-tests' => 'ENGINE_MIN_FREE_DISK_GB',
  'windows-engine' => 'ENGINE_MIN_FREE_DISK_GB',
  'android-host-tools' => 'ENGINE_MIN_FREE_DISK_GB',
}.each do |job_name, disk_env_var|
  run_text = job_runs(jobs.fetch(job_name)).join("\n")
  assert!(
    run_text.include?('scripts/check_ci_capacity.sh') &&
      run_text.include?("CI_MIN_FREE_DISK_GB=\"$#{disk_env_var}\""),
    "#{job_name} must fail early on runners with insufficient free disk"
  )
end
artifact_mirror_condition = jobs.fetch('artifact-mirror').fetch('if', '').to_s
assert!(
  artifact_mirror_condition.include?("github.event_name != 'workflow_dispatch'") &&
    artifact_mirror_condition.include?('full_sdk_build'),
  'artifact-mirror must run on default push/PR CI and allow manual full_sdk_build opt-out'
)
%w[cli-artifacts linux-engine android-engine ios-engine macos-engine macos-engine-tests macos-engine-tests-verify macos-engine-universal windows-engine android-host-tools].each do |dependency|
  assert!(
    Array(jobs.fetch('artifact-mirror').fetch('needs', [])).include?(dependency),
    "artifact-mirror must depend on #{dependency}"
  )
end
assert!(
  jobs.fetch('web-sdk').fetch('if', '').to_s.include?("github.event_name == 'workflow_dispatch'") &&
    jobs.fetch('web-sdk').fetch('if', '').to_s.include?('inputs.run_unsupported_web_build') &&
    inputs.dig('run_unsupported_web_build', 'default') == false,
  'unsupported web SDK build must be disabled by default and manual-only'
)
assert!(
  Array(jobs.fetch('artifact-mirror').fetch('needs', [])).none? { |dependency| dependency == 'web-sdk' },
  'artifact-mirror must not depend on the unsupported web SDK build'
)
%w[server-artifacts custom-dart-sdk custom-dart-sdk-macos custom-dart-sdk-macos-x64 custom-dart-sdk-windows].each do |dependency|
  assert!(
    Array(jobs.fetch('artifact-mirror').fetch('needs', [])).include?(dependency),
    "artifact-mirror must depend on #{dependency} so release manifest covers it"
  )
end

%w[linux-runtime-smoke android-runtime-smoke].each do |job_name|
  condition = jobs.fetch(job_name).fetch('if', '').to_s
  assert!(
    condition.include?('workflow_dispatch') && condition.include?('run_runtime_smokes'),
    "#{job_name} must be gated by manual run_runtime_smokes dispatch"
  )
  assert!(
    !condition.include?('full_sdk_build'),
    "#{job_name} must not require full_sdk_build"
  )
end

cli_matrix = matrix_include(jobs.fetch('cli-artifacts'))
cli_steps = jobs.fetch('cli-artifacts').fetch('steps')
archive_test_index = cli_steps.index { |step| step['name'] == 'Test native archive guards' }
archive_evidence_index = cli_steps.index { |step| step['name'] == 'Upload native archive test evidence' }
cli_compile_index = cli_steps.index { |step| step['name'] == 'Compile Shorebird CLI and open patch tools' }
assert!(
  [archive_test_index, archive_evidence_index, cli_compile_index].all? &&
    archive_test_index < archive_evidence_index && archive_evidence_index < cli_compile_index,
  'CLI native archive tests and evidence must precede artifact compilation and packaging'
)
cli_package = cli_steps.fetch(cli_compile_index).fetch('run')
pin_write = 'python3 scripts/write_cli_toolchain_pins.py write --workspace "$PWD" --package artifacts/cli'
pin_verify = 'python3 scripts/write_cli_toolchain_pins.py verify --workspace "$PWD" --package artifacts/cli'
pin_verify_extracted = 'python3 scripts/write_cli_toolchain_pins.py verify --workspace "$PWD" --package "$cli_extract_dir"'
cli_pin_order = [
  pin_write,
  'dart compile exe packages/shorebird_cli/bin/shorebird.dart',
  'cat > artifacts/cli/manifest.json',
  pin_verify,
  'tar -C artifacts/cli -czf open-shorebird-cli-',
  'tar -C "$cli_extract_dir" -xzf open-shorebird-cli-',
  pin_verify_extracted,
  'HOME="$PWD/artifacts/cli-extracted-home" "$cli_extract_dir/bin/open_aot_patch_tools',
].map { |command| cli_package.index(command) }
assert!(
  cli_pin_order.all? && cli_pin_order.each_cons(2).all? { |before, after| before < after } &&
    [pin_write, pin_verify, pin_verify_extracted].all? { |command| cli_package.lines.count { |line| line.strip == command } == 1 },
  'CLI packaging must derive the checked-out Flutter/engine pair before compilation and verify pins plus manifest before archiving and after extraction'
)
assert!(
  !cli_package.include?('cp shorebird/bin/internal/flutter.version') &&
    !cli_package.include?('cp flutter/bin/internal/engine.version'),
  'CLI toolchain pins must come only from the checked-out Flutter gitlink pair helper, never independent stale file copies'
)
source_runs = job_runs(jobs.fetch('source-checks')).join("\n")
windows_condition = "${{ matrix.artifact_os == 'windows' }}"
sidecar_command = 'dart tools/ios_linker/test/sidecar_line_endings_test.dart'
windows_sidecar = cli_steps.find { |step| step['name'] == 'Test iOS linker sidecar line endings on native Windows' }
assert!(
  source_runs.lines.map(&:strip).include?(sidecar_command) &&
    windows_sidecar && windows_sidecar['if'] == windows_condition && !windows_sidecar['continue-on-error'] &&
    windows_sidecar['run'].to_s.strip == sidecar_command,
  'Source checks and both native Windows CLI jobs must test iOS linker sidecar line endings'
)
native_cli = cli_steps.find { |step| step['name'] == 'Verify native desktop CLI machine types' }
windows_aot = cli_steps.find { |step| step['name'] == 'Test native Windows AOT patch tools' }
mirror_build_index = cli_steps.index { |step| step['name'] == 'Build mirror patch artifact' }
assert!(
  windows_aot && windows_aot['if'] == windows_condition && !windows_aot['continue-on-error'] &&
    native_cli && mirror_build_index && cli_compile_index < cli_steps.index(native_cli) &&
    cli_steps.index(native_cli) < cli_steps.index(windows_aot) && cli_steps.index(windows_aot) < mirror_build_index,
  'Both native Windows CLI jobs must compile, verify and test the AOT patch tools in order before building the mirror artifact'
)
aot_compile = 'dart compile exe packages/open_aot_patch_tools/bin/open_aot_patch_tools.dart -o ../artifacts/cli/bin/open_aot_patch_tools${{ matrix.extension }}'
native_check = native_cli.fetch('run').gsub(/[ \t]*\\\r?\n[ \t]*/, ' ').strip
assert!(
  !cli_steps.fetch(cli_compile_index)['if'] && !cli_steps.fetch(cli_compile_index)['continue-on-error'] &&
    cli_package.gsub(/[ \t]*\\\r?\n[ \t]*/, ' ').lines.map(&:strip).include?(aot_compile) &&
    native_cli['if'] == "${{ matrix.artifact_os == 'linux' || matrix.artifact_os == 'windows' }}" && !native_cli['continue-on-error'] &&
    native_check.start_with?("python scripts/verify_native_desktop_arch.py --require-native-host --platform '${{ matrix.artifact_os }}' --arch '${{ matrix.artifact_arch }}' ") &&
    native_check.include?(" --binary 'artifacts/cli/bin/open_aot_patch_tools${{ matrix.extension }}'"),
  'CLI jobs must compile the AOT patch tool and verify its native machine type'
)
assert!(
  windows_aot.dig('env', 'SHOREBIRD_TEST_AOT_TOOLS_EXECUTABLE') == '${{ github.workspace }}/artifacts/cli/bin/open_aot_patch_tools.exe',
  'Windows AOT tests must use the verified executable by absolute workspace path'
)
windows_aot_commands = windows_aot.fetch('run').gsub(/[ \t]*\\\r?\n[ \t]*/, ' ').lines.map(&:strip)
assert!(
  windows_aot_commands == [
    'set -euo pipefail',
    '(cd shorebird/packages/open_aot_patch_tools && dart test --reporter expanded)',
    "python scripts/test_windows_aot_roundtrip.py --arch '${{ matrix.artifact_arch }}' --tool artifacts/cli/bin/open_aot_patch_tools.exe",
  ],
  'Windows CLI jobs must run the patch tool tests and round-trip a native AOT patch with the matching executable'
)
assert!(
  source_runs.include?('python3 -m py_compile scripts/write_cli_toolchain_pins.py scripts/test_cli_toolchain_pins.py') &&
    source_runs.include?('python3 scripts/test_cli_toolchain_pins.py -v'),
  'Source checks must exercise actual CLI toolchain pin generation and archive verification in an isolated gitlink fixture'
)
assert!(
  source_runs.include?('python3 -m py_compile scripts/inventory_release_binaries.py scripts/test_inventory_release_binaries.py') &&
    source_runs.include?('python3 scripts/test_inventory_release_binaries.py -v') &&
    source_runs.include?('python3 -m py_compile scripts/validate_hardening_contracts.py scripts/test_hardening_contracts.py') &&
    source_runs.include?('python3 scripts/test_hardening_contracts.py -v'),
  'Source checks must exercise the binary inventory parser and the hardening contract v1 schemas/validator'
)
assert!(
  source_runs.include?('python3 -m py_compile scripts/release_trust.py scripts/test_release_trust.py') &&
    source_runs.include?('python3 scripts/test_release_trust.py -v') &&
    source_runs.include?('python3 scripts/validate_hardening_contracts.py release-trust scripts/testdata/release-trust/release-trust.DEVELOPMENT-ONLY.json'),
  'Source checks must exercise the contract v2 release root of trust (reference tool, cross-language fixtures, role separation)'
)
assert!(
  source_runs.include?('python3 -m py_compile scripts/diversification_profile.py scripts/test_diversification_profile.py dart-sdk/runtime/tools/bytecode_profile.py') &&
    source_runs.include?('python3 scripts/test_diversification_profile.py -v') &&
    source_runs.include?('python3 scripts/validate_hardening_contracts.py diversification-profile scripts/testdata/diversification/profile.DEVELOPMENT-ONLY.json'),
  'Source checks must exercise the contract v3 diversification reference tool, its agreement with the VM build generator and the cross-repo DEVELOPMENT-ONLY fixture'
)
assert!(
  source_runs.include?('python3 -m py_compile scripts/provision_release_keys.py scripts/test_provision_release_keys.py') &&
    source_runs.include?('python3 scripts/test_provision_release_keys.py -v') &&
    source_runs.include?('python3 shorebird-server/deploy/linux/build_installer.py --check') &&
    source_runs.include?('python3 shorebird-server/deploy/linux/test_install.py -v'),
  'Source checks must exercise release key provisioning (fake gh, order, refusals) and the signed shorebird-server installer'
)
%w[android_native_app.py android_native_cache_e2e.py owned_host_processes.py android_native/compile_check.py].each do |path|
  assert!(source_runs.include?("python3 -m py_compile testapps/license_flavor_patch_test/tool/#{path}"), "Source checks must syntax-check the Android host fixture #{path}")
end
%w[test_android_native_cache_e2e.py test_android_native_app.py test_owned_host_processes.py].each do |suite|
  assert!(source_runs.include?("python3 -m unittest discover -s testapps/license_flavor_patch_test/tool -p #{suite} -v"), "Source checks must run the pure Android host fixture suite #{suite}")
end
variant_index = source_steps.index { |step| step['name'] == 'Verify variant fixture source contracts' }
assert!(!variant_index.nil?, 'Source checks must include the variant fixture source gate')
variant_step = source_steps.fetch(variant_index)
assert!(!variant_step.key?('if') && !variant_step['continue-on-error'] &&
        !jobs.fetch('source-checks').key?('if'), 'Variant fixture source checks must be required on every source-checks run')
java_index = source_steps.index do |step|
  step['uses'] == 'actions/setup-java@v4' &&
    step.dig('with', 'distribution') == 'temurin' &&
    step.dig('with', 'java-version') == '${{ env.JAVA_VERSION }}' &&
    !step.key?('if') && !step['continue-on-error']
end
android_index = source_steps.index do |step|
  step['uses'] == 'android-actions/setup-android@v3' &&
    step.dig('with', 'cmdline-tools-version') == '12266719' &&
    step.dig('with', 'packages') == 'platforms;android-35' &&
    !step.key?('if') && !step['continue-on-error']
end
assert!(workflow.fetch('env').fetch('JAVA_VERSION') == '17' && java_index && android_index &&
        java_index < android_index && android_index < variant_index,
        'Variant Java controls must provision Java 17 and Android API 35 before testing')
variant_run = variant_step.fetch('run')
%w[macos_variant_e2e.py macos_variant_lifecycle.py ios_variant_e2e.py ios_variant_adversarial.py test_ios_variant_launch_context.py
   android_variant_app.py android_variant_e2e.py native_variant_e2e.py
   native_variant_adversarial.py native_variant_desktop.py linux_variant_e2e.py windows_variant_e2e.py].each do |path|
  assert!(variant_run.lines.any? { |line| line.strip.start_with?('python3 -m py_compile ') &&
          line.split.include?("testapps/license_flavor_patch_test/tool/#{path}") },
          "Required variant source gate must syntax-check #{path}")
end
%w[test_macos_variant_e2e.py test_macos_variant_lifecycle.py test_ios_variant_e2e.py test_ios_variant_adversarial.py
   test_android_variant_app.py test_android_variant_e2e.py native_variant_test.py].each do |suite|
  assert!(variant_run.include?("python3 -m unittest discover -s testapps/license_flavor_patch_test/tool -p #{suite} -v"),
          "Required variant source gate must run #{suite}")
end
%w[
  set\ -euo\ pipefail
  export\ ANDROID_VARIANT_ANDROID_JAR="${ANDROID_HOME:?}/platforms/android-35/android.jar"
  export\ ANDROID_VARIANT_JSON_JAR="${RUNNER_TEMP:?}/native-variant-host-java/json-20180813.jar"
  test\ -s\ "$ANDROID_VARIANT_ANDROID_JAR"
  test\ -x\ "${JAVA_HOME:?}/bin/javac"
  test\ -x\ "$JAVA_HOME/bin/java"
  --output\ "$ANDROID_VARIANT_JSON_JAR"
  https://repo.maven.apache.org/maven2/org/json/json/20180813/json-20180813.jar
  518080049ba83181914419d11a25d9bc9833a2d729b6a6e7469fa52851356da8
  sha256sum\ --check\ --strict
].each do |control|
  assert!(variant_run.include?(control), "Variant JVM gate must retain explicit verified host input control #{control}")
end
assert!(variant_run.include?(%q{printf '%s  %s\n' 518080049ba83181914419d11a25d9bc9833a2d729b6a6e7469fa52851356da8 "$ANDROID_VARIANT_JSON_JAR" | sha256sum --check --strict}) &&
        variant_run.index('sha256sum --check --strict') < variant_run.index('-p test_android_variant_app.py -v') &&
        !variant_run.include?('|| true'), 'The production Java context-before-cache authorization test must run after mandatory checksum verification')
{
  'macos-engine' => ['macOS provider ledger', ['test_macos_variant_e2e.VariantFixtureTest.test_actual_swift_provider_ledger_is_fresh_bounded_atomic_thread_safe_and_fail_closed'], 1],
  'ios-engine' => ['iOS cache controls', ['test_ios_variant_adversarial.NativeCacheControlsTest', 'test_ios_variant_adversarial.NativeDiagnosticTest'], 5],
}.each do |job_name, (title, suites, count)|
  steps = jobs.fetch(job_name).fetch('steps')
  index = steps.index { |step| step['name'] == "Require #{title} Swift controls" }
  configure = steps.index { |step| step['name'].to_s.start_with?('Configure ') }
  assert!(index && configure && index < configure, "#{job_name} must require actual host Swift controls before engine configuration")
  step = steps.fetch(index)
  run = step.fetch('run')
  assert!(step['if'].nil? && !step['continue-on-error'] && step['timeout-minutes'] == 10,
          "#{job_name} host Swift controls must be required and bounded")
  %w[set\ -euo\ pipefail command\ -v\ swiftc command\ -v\ xcrun].each do |control|
    assert!(run.include?(control), "#{job_name} Swift control must retain #{control}")
  end
  assert!(run.include?('test "$(uname -s)" = Darwin') && run.include?('test -x "$(xcrun --find swiftc)"') &&
          run.include?('export PYTHONPATH="$GITHUB_WORKSPACE/testapps/license_flavor_patch_test/tool${PYTHONPATH:+:$PYTHONPATH}"') &&
          run.include?("suite = unittest.defaultTestLoader.loadTestsFromNames([#{suites.map { |suite| "'#{suite}'" }.join(', ')}])") &&
          run.include?("expected = #{count}\n") && run.include?('if suite.countTestCases() != expected:') &&
          run.include?('if not result.wasSuccessful() or result.skipped or result.testsRun != expected:'),
          "#{job_name} must execute the exact real Swift inventory and reject missing, failed, or skipped controls")
end
context_steps = jobs.fetch('custom-dart-sdk-macos').fetch('steps')
context_build = context_steps.index { |step| step['name'] == 'Build patched Dart SDK' }
context_gate = context_steps.index { |step| step['name'] == 'Require iOS launch context Dart controls' }
context_package = context_steps.index { |step| step['name'] == 'Package Dart SDK artifact' }
assert!(context_build && context_gate && context_package && context_build < context_gate && context_gate < context_package,
        'Apple Dart launch context controls must run after the matching SDK build and before packaging')
assert!(context_steps.fetch(context_build).fetch('run').include?('ninja -C xcodebuild/ReleaseARM64 create_sdk'),
        'Apple Dart launch context controls require the matching built ARM64 SDK')
context_step = context_steps.fetch(context_gate)
context_run = context_step.fetch('run')
assert!(context_step['if'].nil? && !context_step['continue-on-error'] && context_step['timeout-minutes'] == 10 &&
        context_step['working-directory'].nil?, 'Apple Dart launch context controls must be required and bounded')
[
  'set -euo pipefail',
  'test "$(uname -s)" = Darwin',
  'export IOS_VARIANT_TEST_DART="$GITHUB_WORKSPACE/dart-sdk/xcodebuild/ReleaseARM64/dart-sdk/bin/dart"',
  'test -x "$IOS_VARIANT_TEST_DART"',
  'export PYTHONPATH="$GITHUB_WORKSPACE/testapps/license_flavor_patch_test/tool${PYTHONPATH:+:$PYTHONPATH}"',
  "suite = unittest.defaultTestLoader.loadTestsFromNames(['test_ios_variant_launch_context.DartLaunchContextTest'])",
  "expected = 3\n",
  'if suite.countTestCases() != expected:',
  'if not result.wasSuccessful() or result.skipped or result.testsRun != expected:',
].each do |control|
  assert!(context_run.include?(control), "Apple Dart launch context controls must retain #{control}")
end
assert!(!context_run.include?('|| true'), 'Apple Dart launch context failures must not be suppressed')
assert!(jobs.fetch('custom-dart-sdk-windows-arm64')['timeout-minutes'] == 360,
        'Windows ARM64 SDK must retain its six-hour budget for native compilation and all regression gates')
archive_gate = cli_steps.fetch(archive_test_index)
assert!(
  archive_gate['run'] == './scripts/run_native_archive_tests.sh' &&
    !archive_gate.key?('if') && !archive_gate['continue-on-error'],
  'Every CLI matrix member must require the archive regression gate'
)
archive_runner = read_repo_file(repo_root, 'scripts/run_native_archive_tests.sh')
%w[
  artifact_manager_test.dart
  portable_zip_namespace_validator_test.dart
  release_supplement_validator_test.dart
  android_archive_differ_test.dart linux_bundle_differ_test.dart
  windows_archive_differ_test.dart apple_archive_security_test.dart
  full_replacement_archive_differ_test.dart macho_test.dart
  patch_diff_checker_test.dart android_native_patch_diff_test.dart
  patch_command_test.dart windows_patcher_test.dart apple_patcher_mixin_test.dart
  apple_archive_differ_test.dart ios_patcher_test.dart macos_patcher_test.dart
  shorebird_env_test.dart shorebird_process_test.dart shorebird_cli_command_runner_test.dart
  test/src/cache_test.dart bundletool_test.dart
].each do |suite|
  assert!(archive_runner.include?(suite), "CLI archive gate must include #{suite}")
end
assert!(
  archive_runner.include?('set -euo pipefail') &&
    archive_runner.include?('"$DART_BIN" test --reporter expanded "${tests[@]}"') &&
    archive_runner.include?('"$(uname -s)" == Darwin') &&
    archive_runner.include?('tee "$RESULTS/tests.log"'),
  'CLI archive gate must execute the selected portable/macOS suites and preserve failures'
)
%w[arm64 x64].each do |arch|
  %w[false true].each do |registrant|
    selector = "test/src/artifact_builder/artifact_builder_test.dart|macos/#{arch} full profile generates portable registrant inputs: #{registrant}"
    assert!(archive_runner.include?(selector), "CLI archive gate must select each macOS #{arch} registrant=#{registrant} case")
  end
end
assert!(archive_runner.include?("'test/src/commands/release/release_command_test.dart|refuses the legacy all-in-one artifact mirror'"),
        'CLI archive gate must run the hardened legacy-mirror refusal case')
assert!(archive_runner.include?('"$DART_BIN" test --reporter expanded --plain-name "$test_name" "$test_file"'),
        'CLI archive gate must run each exact expected case separately and fail when none match')
archive_upload = cli_steps.fetch(archive_evidence_index)
assert!(
  archive_upload['if'] == 'always()' &&
    archive_upload['uses'] == 'actions/upload-artifact@v4' &&
    archive_upload.dig('with', 'name') == 'native-archive-tests-${{ matrix.artifact_os }}-${{ matrix.artifact_arch }}' &&
    archive_upload.dig('with', 'path') == 'artifacts/cli-native-archive-tests/tests.log',
  'CLI archive evidence must retain the exact test log on success or failure'
)
mapping_test_index = cli_steps.index { |step| step['name'] == 'Test native mapping build integration' }
mapping_evidence_index = cli_steps.index { |step| step['name'] == 'Upload native mapping build test evidence' }
assert!([mapping_test_index, mapping_evidence_index].all? && mapping_test_index < mapping_evidence_index && mapping_evidence_index < cli_compile_index, 'Native mapping build tests and evidence must precede CLI packaging')
mapping_test = cli_steps.fetch(mapping_test_index)
assert!(!mapping_test.key?('if') && !mapping_test['continue-on-error'] && mapping_test.dig('env', 'FLUTTER_ROOT') == '${{ github.workspace }}/flutter', 'Native mapping tests must run on every CLI host with an explicit Flutter root')
%w[
  test/general.shard/shorebird/shorebird_native_assets_test.dart
  test/general.shard/shorebird/shorebird_interpreter_test.dart
  test/general.shard/shorebird/shorebird_replacement_host_test.dart
  test/general.shard/shorebird/shorebird_build_key_test.dart
  test/general.shard/build_system/targets/assets_test.dart
  test/general.shard/build_system/targets/common_test.dart
  test/general.shard/build_system/targets/icon_tree_shaker_test.dart
  test/general.shard/build_system/targets/macos_test.dart
  test/general.shard/compile_batch_test.dart
  test/commands.shard/hermetic/build_macos_test.dart
].each do |suite|
  assert!(mapping_test.fetch('run').split.include?(suite), "Native mapping build gate must run #{suite}")
end
assert!(mapping_test.fetch('run').include?('set -euo pipefail') && mapping_test.fetch('run').include?('dart test --reporter expanded'), 'Native mapping build gate must execute tests and propagate failure')
mapping_upload = cli_steps.fetch(mapping_evidence_index)
assert!(mapping_upload['if'] == 'always()' && mapping_upload['uses'] == 'actions/upload-artifact@v4' && mapping_upload.dig('with', 'name') == 'native-mapping-build-tests-${{ matrix.artifact_os }}-${{ matrix.artifact_arch }}' && mapping_upload.dig('with', 'path') == 'artifacts/native-mapping-build-tests/tests.log', 'Native mapping build evidence must retain only the designated test log on all outcomes')
assert!(
  !cli_steps.fetch(cli_compile_index).key?('if') &&
    !cli_steps.fetch(cli_compile_index)['continue-on-error'],
  'CLI packaging must retain default success gating after archive tests'
)
jobs.fetch('artifact-mirror').fetch('steps').each do |step|
  next unless step['uses'].to_s.start_with?('actions/download-artifact@')

  pattern = step.dig('with', 'pattern')
  next unless pattern

  [archive_upload, mapping_upload].each do |upload|
    matrix_texts(upload.dig('with', 'name'), jobs.fetch('cli-artifacts')).each do |name|
      assert!(!File.fnmatch(pattern, name), 'CLI diagnostic evidence must not match release artifact download patterns')
    end
  end
end
expected_cli_targets = [
  ['ubuntu-latest', 'linux', 'x64', 'patch-linux-x64.zip', 'patch'],
  ['ubuntu-24.04-arm', 'linux', 'arm64', 'patch-linux-arm64.zip', 'patch'],
  ['macos-15-intel', 'macos', 'x64', 'patch-darwin-x64.zip', 'patch'],
  ['macos-15', 'macos', 'arm64', 'patch-darwin-arm64.zip', 'patch'],
  ['windows-latest', 'windows', 'x64', 'patch-windows-x64.zip', 'patch.exe'],
  ['windows-11-arm', 'windows', 'arm64', 'patch-windows-arm64.zip', 'patch.exe'],
]
expected_cli_targets.each do |runner_os, artifact_os, artifact_arch, patch_zip, patch_entry|
  assert!(
    cli_matrix.any? do |entry|
      entry['os'] == runner_os &&
        entry['artifact_os'] == artifact_os &&
        entry['artifact_arch'] == artifact_arch &&
        entry['patch_zip'] == patch_zip &&
        entry['patch_entry'] == patch_entry
    end,
    "missing CLI target #{artifact_os}/#{artifact_arch} on #{runner_os} with #{patch_zip}"
  )
end
assert!(
  upload_names(jobs.fetch('cli-artifacts')).include?('cli-${{ matrix.artifact_os }}-${{ matrix.artifact_arch }}'),
  'CLI artifacts must be uploaded'
)
assert!(
  upload_names(jobs.fetch('cli-artifacts')).include?('mirror-${{ matrix.patch_zip }}'),
  'mirror patch artifacts must be uploaded'
)
assert!(
  upload_names(jobs.fetch('cli-artifacts')).include?('mirror-metadata'),
  'mirror artifact metadata must be uploaded'
)
assert!(
  step_uses(jobs.fetch('cli-artifacts'), 'dtolnay/rust-toolchain@stable'),
  'CLI artifact job must install a stable Rust toolchain'
)
assert!(
  job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('cargo build --release --manifest-path updater/patch/Cargo.toml --bin patch'),
  'CLI artifact job must build the public updater patch binary'
)
assert!(
  job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('names = archive.namelist()') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('names != [expected_entry]') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('info.file_size <= 0') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('${{ matrix.patch_entry }}'),
  'CLI artifact job must verify patch mirror ZIPs contain the exact patch entry expected by the cache'
)
assert!(
  job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('mirror_patch_dir="artifacts/mirror/shorebird/$engine_revision"') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('cp "artifacts/mirror/${{ matrix.patch_zip }}" "$mirror_patch_dir/${{ matrix.patch_zip }}"') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('test -f "$mirror_patch_dir/${{ matrix.patch_zip }}"') &&
    jobs.fetch('cli-artifacts').fetch('steps').any? do |step|
      step.dig('with', 'path').to_s.include?('artifacts/mirror/shorebird/**/${{ matrix.patch_zip }}') &&
        step.dig('with', 'path').to_s.include?('artifacts/mirror/shorebird/**/${{ matrix.patch_zip }}.sha256')
    end,
  'CLI artifact job must upload a publish-ready shorebird/<engine>/ patch mirror subtree'
)
assert!(
  job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('scripts/write_artifact_manifest.py') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('artifacts_manifest.yaml') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('artifacts/mirror/shorebird/$engine_revision') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('base_engine_revision="${BASE_FLUTTER_ENGINE_REVISION:-$engine_revision}"') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('--flutter-engine-revision "$base_engine_revision"'),
  'CLI artifact job must generate open artifact mirror metadata'
)
assert!(
  job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('packages/artifact_proxy/bin/server.dart') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('bin/artifact_proxy${{ matrix.extension }}') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('artifact_proxy${{ matrix.extension }} --health-check'),
  'CLI artifact job must compile, package, and smoke-test the open artifact proxy binary'
)
assert!(
  job_runs(jobs.fetch('cli-artifacts')).join("\n").include?("grep -q 'https://github.com/tony-cloud/shorebird.git' <<<\"$version_output\"") &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?("grep -q 'https://github.com/tony-cloud/shorebird.git' <<<\"$extracted_version_output\"") &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?("git@github.com:shorebirdtech/shorebird.git") &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('compiled CLI still reports the official Shorebird SSH remote') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('extracted CLI still reports the official Shorebird SSH remote'),
  'CLI artifact job must assert compiled and extracted version banners report the open fork'
)
assert!(
  job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('cli_extract_dir="$(mktemp -d)"') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('tar -C "$cli_extract_dir" -xzf open-shorebird-cli-${{ matrix.artifact_os }}-${{ matrix.artifact_arch }}.tar.gz') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('test -f "$cli_extract_dir/manifest.json"') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('"$cli_extract_dir/bin/open_aot_patch_tools${{ matrix.extension }}" --help') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('"$cli_extract_dir/bin/shorebird${{ matrix.extension }}" --version') &&
    job_runs(jobs.fetch('cli-artifacts')).join("\n").include?('"$cli_extract_dir/bin/artifact_proxy${{ matrix.extension }}" --health-check'),
  'CLI artifact job must extract and smoke-test the downloadable archive layout'
)

server_matrix = matrix_include(jobs.fetch('server-artifacts'))
expected_server_targets = [
  ['linux', 'amd64'],
  ['linux', 'arm64'],
  ['darwin', 'amd64'],
  ['darwin', 'arm64'],
  ['windows', 'amd64'],
]
expected_server_targets.each do |goos, goarch|
  assert!(
    server_matrix.any? { |entry| entry['goos'] == goos && entry['goarch'] == goarch },
    "missing server target #{goos}/#{goarch}"
  )
end
assert!(
  upload_names(jobs.fetch('server-artifacts')).include?('shorebird-server-${{ matrix.goos }}-${{ matrix.goarch }}'),
  'server artifacts must be uploaded'
)
assert!(
  inputs.dig('full_sdk_build', 'default') == true &&
    inputs.dig('linux_heavy_runner', 'default') == 'ubuntu-latest' &&
    inputs.dig('macos_heavy_runner', 'default') == 'macos-15' &&
    inputs.dig('sdk_min_free_disk_gb', 'default') == 8 &&
    inputs.dig('engine_min_free_disk_gb', 'default') == 8,
  'heavy SDK/engine workflow inputs must default to managed GitHub-hosted runners and enabled full builds'
)
assert!(
  jobs.fetch('custom-dart-sdk').fetch('runs-on').to_s.include?("inputs.linux_heavy_runner || 'ubuntu-latest'") &&
    jobs.fetch('custom-dart-sdk-diversified').fetch('runs-on').to_s.include?("inputs.linux_heavy_runner || 'ubuntu-latest'") &&
    jobs.fetch('android-engine').fetch('runs-on').to_s.include?("inputs.linux_heavy_runner || 'ubuntu-latest'") &&
    jobs.fetch('web-sdk').fetch('runs-on').to_s.include?("inputs.linux_heavy_runner || 'ubuntu-latest'") &&
    jobs.fetch('custom-dart-sdk-macos').fetch('runs-on').to_s.include?("inputs.macos_heavy_runner || 'macos-15'") &&
    jobs.fetch('ios-engine').fetch('runs-on').to_s.include?("inputs.macos_heavy_runner || 'macos-15'"),
  'heavy SDK/engine jobs must default to managed GitHub-hosted runners'
)
assert!(
  workflow.dig('env', 'JAVA_VERSION').to_s == '17',
  'workflow must pin the Java version used by Android builds'
)
assert!(
  free_ci_disk_linux.include?('GITHUB_ACTIONS') &&
    free_ci_disk_linux.include?('RUNNER_ENVIRONMENT:-github-hosted') &&
    free_ci_disk_linux.include?('CI_FREE_DISK_SPACE_FORCE') &&
    free_ci_disk_linux.include?('CI_FREE_DISK_SPACE:-1') &&
    free_ci_disk_linux.include?('sudo rm -rf "$path"'),
  'Linux disk cleanup must be explicitly gated for GitHub-hosted runners and overridable on custom runners'
)
assert!(
  check_ci_capacity.include?('CI_MIN_FREE_DISK_GB') &&
    check_ci_capacity.include?('CI_CAPACITY_PATH') &&
    check_ci_capacity.include?('CI_AVAILABLE_DISK_KB_OVERRIDE') &&
    check_ci_capacity.include?('df -Pk "$CHECK_PATH"') &&
    check_ci_capacity.include?('runner has insufficient free disk'),
  'heavy runner capacity check must validate free disk with portable df output and a test override'
)
assert!(
  verify_ci_capacity.include?('CI_AVAILABLE_DISK_KB_OVERRIDE') &&
    verify_ci_capacity.include?('unexpectedly accepted insufficient disk') &&
    verify_ci_capacity.include?('unexpectedly accepted an invalid minimum') &&
    verify_ci_capacity.include?('CI_MIN_FREE_DISK_GB=0'),
  'capacity check smoke test must cover pass, fail, invalid input, and disabled modes'
)
assert!(
  step_uses(jobs.fetch('android-engine'), 'actions/setup-java@v4') &&
    workflow_text.include?('distribution: temurin') &&
    workflow_text.include?('java-version: ${{ env.JAVA_VERSION }}') &&
    job_runs(jobs.fetch('android-runtime-smoke')).join("\n").include?('java -version') &&
    android_runtime_smoke.include?('require_tool java'),
  'Android engine and runtime smoke paths must provision or verify Java explicitly'
)
server_artifact_run_text = job_runs(jobs.fetch('server-artifacts')).join("\n")
assert!(
  server_artifact_run_text.include?('GOOS" == "linux"') &&
    server_artifact_run_text.include?('GOARCH" == "amd64"') &&
    server_artifact_run_text.include?('cp internal/api/handlers/openapi.yaml') &&
    server_artifact_run_text.include?('"openapi.yaml"') &&
    server_artifact_run_text.include?('curl -fsS http://127.0.0.1:18080/health') &&
    server_artifact_run_text.include?('grep -q \'"status":"ok"\'') &&
    server_artifact_run_text.include?('grep -q \'<!DOCTYPE html>\'') &&
    server_artifact_run_text.include?('curl -fsS http://127.0.0.1:18080/openapi.yaml') &&
    server_artifact_run_text.include?("grep -q 'openapi: 3.1.0'"),
  'server artifact job must package and smoke-test the native Linux package from its archive'
)

required_uploads = {
  'custom-dart-sdk' => ['custom-dart-sdk-linux-x64'],
  'custom-dart-sdk-macos' => ['custom-dart-sdk-macos-arm64'],
  'linux-engine' => ['linux-engine-x64'],
  'android-engine' => ['android-engine-arm64'],
  'ios-engine' => ['ios-interpreter-engine'],
  'macos-engine' => ['macos-engine-arm64'],
  'artifact-mirror' => ['open-shorebird-artifact-mirror', 'open-shorebird-release-manifest'],
}
required_uploads.each do |job_name, expected_names|
  actual_names = upload_names(jobs.fetch(job_name))
  expected_names.each do |expected_name|
    assert!(actual_names.include?(expected_name), "#{job_name} must upload #{expected_name}")
  end
end

native_test_evidence_uploads = {
  'cli-artifacts' => ['native-archive-tests-${{ matrix.artifact_os }}-${{ matrix.artifact_arch }}', 'native-mapping-build-tests-${{ matrix.artifact_os }}-${{ matrix.artifact_arch }}'],
  'linux-engine' => %w[linux-native-cache-engine-tests linux-native-provider-tests linux-p4-desktop-e2e],
  'windows-engine' => %w[windows-native-cache-engine-tests windows-native-provider-tests windows-p4-desktop-e2e],
  'verify-vm-offsets' => ['vm-offsets-regenerated'],
  'macos-engine' => ['macos-build-diagnostics-${{ matrix.arch }}'],
  'macos-engine-tests' => ['macos-interpreter-engine-tests-${{ matrix.arch }}-${{ matrix.suite }}', 'macos-test-build-diagnostics-${{ matrix.arch }}-${{ matrix.suite }}'],
  'custom-dart-sdk' => ['linux-elf-memory-loader-tests'],
  'custom-dart-sdk-windows' => ['windows-elf-memory-loader-tests'],
  'custom-dart-sdk-linux-arm64' => ['linux-elf-memory-loader-tests-arm64'],
  'custom-dart-sdk-windows-arm64' => ['windows-elf-memory-loader-tests-arm64'],
  'linux-engine-arm64' => %w[linux-native-cache-engine-tests-arm64 linux-native-provider-tests-arm64 linux-p4-desktop-e2e-arm64],
  'windows-engine-arm64' => %w[windows-native-cache-engine-tests-arm64 windows-native-provider-tests-arm64 windows-p4-desktop-e2e-arm64],
}
jobs.each do |job_name, job|
  job.fetch('steps', []).each do |step|
    next unless step['uses'].to_s.start_with?('actions/upload-artifact@')

    assert!(
      step.dig('with', 'if-no-files-found') == 'error',
      "#{job_name} upload #{step.dig('with', 'name')} must fail on missing files"
    )
    # Raw native-test logs/XML are retained on failures; this narrowly named
    # diagnostic artifact is not one of the checksummed release packages.
    next if native_test_evidence_uploads.fetch(job_name, []).include?(step.dig('with', 'name'))

    if job_name == 'p6-android-arm64'
      assert!(step.dig('with', 'name') == 'p6-android-arm64-fixture' &&
        step.dig('with', 'path') == 'artifacts/p6-android-arm64-fixture/' &&
        job_runs(job).join("\n").include?('sha256sum --check --strict SHA256SUMS'),
        'P6 Android must verify and upload only the checksummed test fixture')
      next
    end

    assert!(
      step.dig('with', 'path').to_s.include?('.sha256'),
      "#{job_name} upload #{step.dig('with', 'name')} must include a checksum sidecar"
    )
  end
end

run_text_by_job = jobs.transform_values { |job| job_runs(job).join("\n") }
# Dart reverted Zone tagging after SIGILL on ARM64. The untagged allocator
# still needs 16-byte alignment for both the initial buffer and new segments.
zone_header = read_repo_file(repo_root, 'dart-sdk/runtime/vm/zone.h')
zone_source = read_repo_file(repo_root, 'dart-sdk/runtime/vm/zone.cc')
assert!(
  zone_header.include?('kAlignment = 16;') &&
    zone_header.include?('kAlignment >= alignof(std::max_align_t)') &&
    zone_header.include?('ALIGN16 uint8_t buffer_') &&
    zone_header.include?('Utils::RoundUp(size, kAlignment)') &&
    zone_source.include?('Utils::RoundUp(segments_->start(), kAlignment)') &&
    !(zone_header + zone_source).match?(/memory_tagging_enabled|__builtin_arm_(irg|stg)|\+mte/),
  'Dart Zones must retain the untagged allocator and 16-byte alignment'
)
allocator_tests = {
  'zone_test.cc' => %w[AllocateZone AllocGeneric_Success ZoneRealloc ZoneObject],
  'virtual_memory_test.cc' => %w[AllocateAlignedVirtualMemory],
}
allocator_tests.each do |file, names|
  source = read_repo_file(repo_root, "dart-sdk/runtime/vm/#{file}")
  names.each do |name|
    assert!(source.include?("VM_UNIT_TEST_CASE(#{name})"), "#{file} must define #{name}")
  end
end
sdk_outputs = {
  'custom-dart-sdk' => 'out/ReleaseX64',
  'custom-dart-sdk-linux-arm64' => 'out/ReleaseARM64',
  'custom-dart-sdk-macos' => 'xcodebuild/ReleaseARM64',
  'custom-dart-sdk-macos-x64' => 'xcodebuild/ReleaseX64',
  'custom-dart-sdk-windows' => 'out/ReleaseX64',
  'custom-dart-sdk-windows-arm64' => 'out/ReleaseARM64',
}
sdk_outputs.each do |job_name, output|
  steps = jobs.fetch(job_name).fetch('steps')
  test_index = steps.index { |step| step['run'].to_s.include?('pkg/frontend_server/test/shorebird_native_assets_descriptor_test.dart') }
  package_index = steps.index { |step| step['name'] == 'Package Dart SDK artifact' }
  assert!([test_index, package_index].all? && test_index < package_index && !steps.fetch(test_index).key?('if') && !steps.fetch(test_index)['continue-on-error'], "#{job_name} must require native mapping compiler provenance tests before SDK packaging")
  assert!(steps.fetch(test_index).fetch('run').split.include?('pkg/frontend_server/test/recorded_uses_test.dart'),
          "#{job_name} must test frontend server recorded uses before SDK packaging")
  %w[dart2bytecode frontend_server vm].each do |compiler|
    path = "pkg/#{compiler}/test/shorebird_ios_full_replacement_target_test.dart"
    assert!(steps.fetch(test_index).fetch('run').split.include?(path), "#{job_name} must test #{compiler} Apple target admission and iOS-only marker semantics")
  end
  zone_index = steps.index { |step| step['name'] == 'Run Zone allocation and alignment tests' }
  assert!(zone_index && zone_index < package_index, "#{job_name} must test Zone allocation before SDK packaging")
  zone_step = steps.fetch(zone_index)
  assert!(!zone_step.key?('if') && !zone_step['continue-on-error'], "#{job_name} Zone tests must be unconditional and required")
  assert!(zone_step['working-directory'] == "dart-sdk/#{output}", "#{job_name} must run Zone tests in dart-sdk/#{output}")
  commands = zone_step.fetch('run').lines.map(&:strip)
  assert!(commands.first == 'set -euo pipefail', "#{job_name} Zone tests must propagate failures")
  runner = job_name.start_with?('custom-dart-sdk-windows') ? './run_vm_tests.exe' : './run_vm_tests'
  allocator_tests.values.flatten.each do |test_name|
    assert!(commands.include?("#{runner} #{test_name}"), "#{job_name} must execute #{test_name}")
  end
end
assert!(run_text_by_job.fetch('custom-dart-sdk').include?('pkg/dart2bytecode/test/native_assets_profile_test.dart'), 'Linux SDK must test native-assets carrier profile and imported-component contracts')
%w[custom-dart-sdk custom-dart-sdk-linux-arm64].each do |job_name|
  assert!(run_text_by_job.fetch(job_name).include?('pkg/dart2bytecode/test/bytecode_profile_test.dart'), "#{job_name} must test the contract v3 dart2bytecode profile encoding and its refusals")
end
# Hardening P5 (contract v3): a canonical VM refuses DBP3 bytecode, and a VM
# built with the DEVELOPMENT-ONLY profile runs its own patches and refuses
# canonical and foreign-profile ones, plain and encrypted.
dev_profile = 'scripts/testdata/diversification/profile.DEVELOPMENT-ONLY.json'
canonical_refusal = jobs.fetch('custom-dart-sdk').fetch('steps').find { |step| step['name'] == 'Verify a canonical VM refuses profiled bytecode' }
assert!(
  canonical_refusal &&
    !canonical_refusal.key?('if') && !canonical_refusal['continue-on-error'] &&
    canonical_refusal['run'].to_s.include?('python3 dart-sdk/tools/test_aot_bytecode_patch.py') &&
    canonical_refusal['run'].to_s.include?("--foreign-bytecode-profile #{dev_profile}") &&
    !canonical_refusal['run'].to_s.include?('--bytecode-profile '),
  'custom-dart-sdk must prove that a canonical VM refuses profiled (DBP3) bytecode'
)
diversified = jobs.fetch('custom-dart-sdk-diversified')
diversified_steps = diversified.fetch('steps')
diversified_runs = run_text_by_job.fetch('custom-dart-sdk-diversified')
assert!(
  diversified.fetch('timeout-minutes').to_i <= 180 &&
    diversified_runs.include?("python3 scripts/diversification_profile.py encode #{dev_profile}") &&
    diversified_runs.include?('dart_enable_shorebird_interpreter=true') &&
    diversified_runs.include?('dart_enable_aot_patching=true') &&
    diversified_runs.include?('dart_dynamic_modules=false') &&
    diversified_runs.include?('dart_bytecode_profile=\"$profile\"') &&
    diversified_runs.include?('grep -F "dart_bytecode_profile = \"$profile\"" out/ReleaseX64/args.gn') &&
    diversified_runs.include?('ninja -C out/ReleaseX64 create_sdk runtime gen_snapshot dartaotruntime dart_engine_aot_shared dart gen_snapshot_product dartaotruntime_product vm_platform_product dart_engine_aot_shared_product'),
  'custom-dart-sdk-diversified must build the SDK with the DEVELOPMENT-ONLY bytecode profile and check it reached args.gn'
)
assert!(
  !diversified_runs.include?('upload-artifact') && upload_names(diversified).empty?,
  'custom-dart-sdk-diversified is a regression job: its DEVELOPMENT-ONLY SDK must never be uploaded'
)
body = diversified_steps.find { |step| step['name'] == 'Run diversified body patch regression' }
assert!(
  body && body['run'].to_s.include?('set -euo pipefail') &&
    body['run'].to_s.include?("--bytecode-profile #{dev_profile}") &&
    body['run'].to_s.include?('--foreign-bytecode-profile "$foreign"') &&
    body['run'].to_s.include?("wires[1], wires[2] = wires[2], wires[1]"),
  'custom-dart-sdk-diversified must run its own patches and refuse canonical and foreign-profile ones'
)
['', ' --structural', ' --full-replacement', ' --structural --product', ' --full-replacement --product'].each do |mode|
  expected = "python3 scripts/verify_encrypted_aot_runtime.py#{mode} --build-dir dart-sdk/out/ReleaseX64 --tooling-dart dart-sdk/out/ReleaseX64/dart-sdk/bin/dart --bytecode-profile #{dev_profile}"
  step = diversified_steps.find { |candidate| candidate['run'].to_s.strip == expected }
  assert!(step && !step.key?('if') && !step['continue-on-error'], "custom-dart-sdk-diversified must run: #{expected}")
end
macos_steps = jobs.fetch('macos-engine').fetch('steps')
macos_tests_job = jobs.fetch('macos-engine-tests')
macos_tests_steps = macos_tests_job.fetch('steps')
# The shipped-artifact job builds only phase-1 shipped targets (same LTO/gn args);
# the link-heavy unit-test binaries moved to the per-target macos-engine-tests matrix.
macos_build_run = macos_steps.find { |step| step['name'] == 'Build macOS engine' }.fetch('run')
macos_package_run = macos_steps.find { |step| step['name'] == 'Package macOS engine artifacts' }.fetch('run')
assert!(macos_package_run.include?('framework_zip=artifacts/macos-engine/FlutterMacOS.framework.zip') &&
        macos_package_run.include?('python3 scripts/package_macos_framework.py --out-dir "$out" --arch ${{ matrix.arch }} --output "$framework_zip"') &&
        macos_package_run.include?('cp "$framework_zip" "$mirror_root/darwin-${{ matrix.arch }}-release/FlutterMacOS.framework.zip"'),
        'macOS artifacts and mirror must use the same stripped release framework')
%w[flutter/shell/platform/darwin/macos:zip_macos_flutter_framework flutter/build/archives:flutter_patched_sdk create_macos_gen_snapshots create_macos_analyze_snapshots flutter/tools/font_subset:font_subset].each do |target|
  assert!(macos_build_run.include?(target), "macOS artifact build must build shipped target #{target}")
end
%w[shorebird_unittests embedder_unittests runtime_unittests flutter_desktop_darwin_unittests].each do |binary|
  assert!(!macos_build_run.include?(binary) && macos_steps.none? { |step| step['run'].to_s.include?(binary) }, "macOS artifact job must not link or run #{binary}; macos-engine-tests owns it")
end
assert!(macos_steps.none? { |step| step['name'] == 'Test macOS interpreter integration' }, 'macOS interpreter integration consumes only test binaries and belongs to macos-engine-tests')
assert!(macos_build_run.include?('artifact_jobs=(-j "$(sysctl -n hw.ncpu)")') && !macos_build_run.include?('-j 1') && jobs.fetch('macos-engine')['timeout-minutes'].to_i <= 300, 'macOS artifact build keeps ncpu ninja jobs on hosted arm64')
assert!(!workflow_text.include?('--no-lto'), 'macOS release builds and tests must keep the default LTO configuration')
%w[macos-engine macos-engine-tests].each do |name|
  configure_run = jobs.fetch(name).fetch('steps').find { |step| step['name'] == 'Configure macOS engine' }.fetch('run')
  assert!(configure_run.include?('--enable-unittests') && configure_run.include?("--gn-args='dart_dynamic_modules=false dart_enable_aot_patching=true dart_enable_shorebird_interpreter=true shorebird_enable_aot_patching=true shorebird_use_interpreter=false flutter_prebuilt_dart_sdk=false'") && configure_run.include?('--no-prebuilt-dart-sdk'), "#{name} must use the identical gn configuration (LTO unchanged)")
  verify_args = jobs.fetch(name).fetch('steps').find { |step| step['name'] == 'Verify macOS engine args' }
  assert!(verify_args && verify_args.fetch('run').include?('verify_engine_args.sh'), "#{name} must verify built engine args")
end
# Resource sampler: must survive SIGPIPE/errexit, record swap and top-RSS ld/clang, log compactly, and upload diagnostics after the build even on failure.
{
  'macos-engine' => ['Build macOS engine', 'Upload macOS build diagnostics', 'macos-build-diagnostics-${{ matrix.arch }}'],
  'macos-engine-tests' => ['Build macOS engine test target', 'Upload macOS test build diagnostics', 'macos-test-build-diagnostics-${{ matrix.arch }}-${{ matrix.suite }}'],
}.each do |name, (build_name, upload_name, artifact_name)|
  steps = jobs.fetch(name).fetch('steps')
  build_index = steps.index { |step| step['name'] == build_name }
  upload_index = steps.index { |step| step['name'] == upload_name }
  assert!(build_index && upload_index == build_index + 1, "#{name} must upload diagnostics immediately after its build step")
  assert!(steps.fetch(upload_index)['if'].to_s.include?('always()') && steps.fetch(upload_index).dig('with', 'name') == artifact_name && steps.fetch(upload_index).dig('with', 'path') == 'artifacts/macos-build-diagnostics/', "#{name} diagnostics must upload even when the build fails or times out")
  run = steps.fetch(build_index).fetch('run')
  sampler = run[/^\(\n(.*?)^\) &\n/m, 1].to_s
  assert!(!sampler.empty? && sampler.lines.first.strip == 'set +e +o pipefail', "#{name} sampler subshell must disable errexit and pipefail before looping")
  assert!(!sampler.match?(/\|\s*head\b/) && sampler.include?('sed -n 1,6p') && sampler.include?('sysctl vm.swapusage') && sampler.include?('top-rss:') && sampler.include?('ld|clang') && sampler.include?('[sampler]') && sampler.include?('sleep 120') && sampler.include?('n % 2 == 0'), "#{name} sampler must avoid head SIGPIPE, record swap and top ld/clang RSS, and log compactly at most every 5 minutes")
  assert!(run.include?('mkdir -p "$diag"') && run.include?('trap \'kill "$sampler" 2>/dev/null || true\' EXIT'), "#{name} must own and clean up its sampler")
end
# Test matrix: one test target per runner, same runner mapping as macos-engine.
macos_matrix = macos_tests_job.dig('strategy', 'matrix')
assert!(macos_matrix['arch'] == %w[arm64 x64] && macos_matrix['suite'] == %w[shorebird embedder runtime cocoa], 'macOS test matrix must cover both architectures and all four test targets')
macos_matrix_runners = macos_matrix.fetch('include').to_h { |entry| [entry['arch'], entry['runner']] }
assert!(macos_matrix_runners == jobs.fetch('macos-engine').dig('strategy', 'matrix', 'include').to_h { |entry| [entry['arch'], entry['runner']] }, 'macOS test runners must map architectures exactly like macos-engine')
assert!(macos_tests_job['runs-on'] == '${{ matrix.runner }}' && macos_tests_job['timeout-minutes'].to_i.between?(1, 360), 'macOS test jobs must fit the hosted job limit')
macos_test_build_run = macos_tests_steps.find { |step| step['name'] == 'Build macOS engine test target' }.fetch('run')
%w[
  shorebird\ |\ shorebird-hardened)\ target=flutter/shell/common/shorebird:shorebird_unittests
  embedder)\ target=flutter/shell/platform/embedder:embedder_unittests
  runtime)\ target=flutter/runtime:runtime_unittests
  cocoa)\ target=flutter/shell/platform/darwin/macos:flutter_desktop_darwin_unittests
].each do |mapping|
  assert!(macos_test_build_run.include?(mapping), "macOS test build must map suite to target: #{mapping}")
end
assert!(macos_test_build_run.include?('test_jobs=(-j 1)') && macos_test_build_run.include?('test_jobs=(-j 3)') && macos_test_build_run.include?('ninja -C "$out" ${test_jobs[@]+"${test_jobs[@]}"} "$target"'), 'macOS test builds must link one target at a time with -j 1 on hosted arm64 and -j 3 on hosted x64')
assert!(macos_test_build_run.include?('ninja -C "$out" -t inputs "$target"') && macos_test_build_run.include?("grep -E '\\.o$'") && macos_test_build_run.include?('xargs -n 2000 ninja -C "$out" -j "$(sysctl -n hw.ncpu)" < "$objects"') && macos_test_build_run.scan('[build] fallback').length == 2 && macos_test_build_run.index('[build] phase 1') < macos_test_build_run.index('[build] phase 2') && macos_test_build_run.index('xargs -n 2000') < macos_test_build_run.index('ninja -C "$out" ${test_jobs[@]+"${test_jobs[@]}"} "$target"'), 'macOS test builds must compile object files at ncpu jobs first (xargs-batched, fallback never fatal), then link the target with the capped job count')
assert!(macos_test_build_run.index('test_jobs=(-j 1)') < macos_test_build_run.index('test_jobs=(-j 3)') && macos_test_build_run[/if \[ "\$\{\{ matrix.arch \}\}" = arm64 \]; then\n\s+test_jobs=\(-j 1\)/], 'the -j 1 cap must apply to hosted arm64')
macos_tests = macos_tests_steps.index { |step| step['name'] == 'Test macOS interpreter integration' }
macos_build_test_index = macos_tests_steps.index { |step| step['name'] == 'Build macOS engine test target' }
assert!(macos_tests && macos_build_test_index && macos_build_test_index < macos_tests, 'macOS interpreter integration tests must run after the test target is built')
macos_test_step = macos_tests_steps.fetch(macos_tests)
assert!(!macos_test_step.key?('if') && !macos_test_step['continue-on-error'], 'macOS interpreter tests must be unconditional and required')
macos_run = macos_test_step.fetch('run')
assert!(macos_run.include?('set -euo pipefail') && macos_run.include?('scripts/verify_macos_interpreter_engine_tests.py'), 'macOS tests must propagate failures and validate executed inventories')
assert!(macos_run.include?('python3 scripts/verify_macos_interpreter_engine_tests.py "$results" --arch=${{ matrix.arch }} --suite="$SUITE"'), 'macOS per-target inventory validator must receive the actual matrix architecture and suite')
assert!(run_text_by_job.fetch('source-checks').include?('python3 scripts/test_macos_interpreter_engine_tests.py -v'), 'source checks must execute macOS architecture inventory regression controls')
%w[shorebird_unittests embedder_unittests runtime_unittests flutter_desktop_darwin_unittests].each do |binary|
  assert!(macos_run.include?(binary) && run_text_by_job.fetch('macos-engine-tests').include?(":#{binary}"), "macOS engine tests must build and execute #{binary}")
end
runtime_controls = %w[DartIsolateTest.UncommittedInterpreterGroupSuppressesApplicationShutdownCallback DartIsolateTest.CommittedInterpreterGroupRetainsApplicationShutdownCallback]
assert!(macos_run[/^runtime_filter='([^']+)'$/, 1].to_s.split(':') == runtime_controls, 'macOS runtime isolate gate must execute the exact committed/uncommitted interpreter shutdown controls')
macos_commands = macos_run.lines.map(&:strip)
[
  'export FLUTTER_BUILD_DIRECTORY="$out"',
  'test -x "$out/runtime_unittests"',
  'rm -f "$results/runtime-list.txt" "$results/runtime.xml" "$results/runtime-tests.log" "$results/runtime-list-stderr.log"',
  '"$out/runtime_unittests" --gtest_filter="$runtime_filter" --gtest_list_tests > "$results/runtime-list.txt" 2> "$results/runtime-list-stderr.log"',
  '"$out/runtime_unittests" --gtest_filter="$runtime_filter" --gtest_repeat=1 --gtest_output="xml:$results/runtime.xml" > "$results/runtime-tests.log" 2>&1',
  %q{embedder_filter='ShorebirdInterpreterEmbedderTest.*:EmbedderTest.InvalidAOTDataSourcesMustReturnError:EmbedderTest.CanCreateAndCollectAValidElfSource:EmbedderTest.CanLaunchAndShutdownWithAValidElfSource'},
  %q{cocoa_filter='FlutterEngineTest.FullInterpreterNeverUsesNativeOrElfRoute:FlutterEngineTest.LegacyProfileKeepsPublicInitializerAndElfRoute:FlutterDartProjectShorebirdTest.*'},
  '"$out/shorebird_unittests" --gtest_list_tests > "$results/$SUITE-list.txt" 2> "$results/$SUITE-list-stderr.log"',
  '"$out/shorebird_unittests" --gtest_output="xml:$results/$SUITE.xml" > "$results/$SUITE-tests.log" 2>&1',
  '"$out/embedder_unittests" --gtest_filter="$embedder_filter" --gtest_list_tests > "$results/embedder-list.txt" 2> "$results/embedder-list-stderr.log"',
  '"$out/embedder_unittests" --gtest_filter="$embedder_filter" --gtest_output="xml:$results/embedder.xml" > "$results/embedder-tests.log" 2>&1',
  '"$out/flutter_desktop_darwin_unittests" --gtest_filter="$cocoa_filter" --gtest_list_tests > "$results/cocoa-list.txt" 2> "$results/cocoa-list-stderr.log"',
  '"$out/flutter_desktop_darwin_unittests" --gtest_filter="$cocoa_filter" --gtest_output="xml:$results/cocoa.xml" > "$results/cocoa-tests.log" 2>&1',
].each do |command|
  assert!(macos_commands.include?(command), "macOS runtime isolate gate must preserve fresh inventory/XML/log evidence and execute controls: #{command}")
end
runtime_source = read_repo_file(repo_root, 'flutter/engine/src/flutter/runtime/dart_isolate_unittests.cc')
macos_validator = read_repo_file(repo_root, 'scripts/verify_macos_interpreter_engine_tests.py')
assert!(macos_validator.match?(/["']runtime["']\s*:\s*frozenset/), 'macOS execution validator must validate the runtime test inventory and XML')
runtime_controls.each do |control|
  name = control.split('.').last
  assert!(runtime_source.match?(/TEST_F\s*\(\s*DartIsolateTest\s*,\s*#{Regexp.escape(name)}\s*\)/) && macos_validator.include?(control), "macOS runtime isolate control must exist in source and required execution oracle: #{control}")
end
macos_upload = macos_tests_steps.find { |step| step['name'] == 'Upload macOS interpreter test evidence' }
assert!(macos_upload && macos_upload['if'].to_s.include?('always()') && macos_upload.dig('with', 'name') == 'macos-interpreter-engine-tests-${{ matrix.arch }}-${{ matrix.suite }}' && macos_upload.dig('with', 'path') == 'artifacts/macos-interpreter-tests/', 'macOS interpreter test logs and XML must survive test failure')
# Aggregation keeps the strict all-suite inventory (including both MacArchitectures Arm64/X64 natively executed cases).
macos_verify_job = jobs.fetch('macos-engine-tests-verify')
macos_verify_run = job_runs(macos_verify_job).join("\n")
macos_verify_download = macos_verify_job.fetch('steps').find { |step| step['uses'].to_s.start_with?('actions/download-artifact@') }
assert!(Array(macos_verify_job['needs']).sort == %w[macos-engine-tests source-checks] && macos_verify_download.dig('with', 'pattern') == 'macos-interpreter-engine-tests-${{ matrix.arch }}-*' && macos_verify_download.dig('with', 'merge-multiple') == true, 'macOS inventory aggregation must wait for and download every per-target evidence artifact for its architecture')
assert!(macos_verify_run.include?('suites="shorebird embedder runtime cocoa"') && macos_verify_run.include?('for suite in $suites; do') && macos_verify_run.include?('python3 scripts/verify_macos_interpreter_engine_tests.py macos-test-evidence/${{ matrix.arch }} --arch=${{ matrix.arch }}') && !macos_verify_run.include?('--suite') && macos_verify_job.fetch('steps').none? { |step| step.key?('continue-on-error') || step.key?('if') }, 'macOS inventory aggregation must run the unrestricted all-suite validator with no skips')
assert!(macos_validator.include?('"X64"') && macos_validator.include?('"Arm64"') && macos_validator.include?('MacArchitectures/MacInterpreterSelectionV2Test.'), 'macOS validator must still require natively executed MacArchitectures Arm64 and X64 controls')
# Acceptance gates must wait for the artifact build, every test target, and the aggregated inventory.
%w[macos-engine macos-engine-tests macos-engine-tests-verify].each do |gate|
  %w[macos-engine-universal artifact-mirror].each do |consumer|
    assert!(Array(jobs.fetch(consumer)['needs']).include?(gate), "#{consumer} must wait for #{gate}")
  end
end
{
  'custom-dart-sdk' => 'x64',
  'custom-dart-sdk-macos' => 'arm64',
  'custom-dart-sdk-macos-x64' => 'x64',
  'custom-dart-sdk-windows' => 'x64',
}.each do |job_name, architecture|
  run_text = run_text_by_job.fetch(job_name)
  assert!(
    run_text.include?('run_ffi_unit_tests') &&
      run_text.include?("tools/test.py --mode=release --arch=#{architecture} --tasks=2 --progress=line ffi_unit"),
    "#{job_name} must build and execute the shared FFI ABI golden suite"
  )
end
ffi_test_suite = File.read(repo_path(repo_root, 'dart-sdk/pkg/test_runner/lib/src/test_suite.dart'))
%w[arm64_ios_product_aot x64_linux_product_aot].each do |variant|
  assert!(ffi_test_suite.include?("\"#{variant}\""),
          "FFI test discovery must include #{variant}")
end
assert!(
  run_text_by_job.fetch('cli-artifacts').include?('"flutter_revision": "${flutter_revision}"') &&
    run_text_by_job.fetch('cli-artifacts').include?('"engine_revision": "${engine_revision}"'),
  'CLI artifact manifest must record Flutter and engine revisions'
)
assert!(
  run_text_by_job.fetch('server-artifacts').include?('server_revision="$(git rev-parse HEAD)"') &&
    run_text_by_job.fetch('server-artifacts').include?('"server_git_sha": "${server_revision}"'),
  'server artifact manifest must record the server source revision'
)
%w[custom-dart-sdk custom-dart-sdk-macos].each do |job_name|
  assert!(
    run_text_by_job.fetch(job_name).include?('dart_sdk_revision="$(git -C dart-sdk rev-parse HEAD)"') &&
      run_text_by_job.fetch(job_name).include?('"dart_sdk_git_sha": "${dart_sdk_revision}"'),
    "#{job_name} manifest must record the Dart SDK source revision"
  )
end
{
  'custom-dart-sdk' => 'custom-dart-sdk-linux-x64',
  'custom-dart-sdk-macos' => 'custom-dart-sdk-macos-arm64',
}.each do |job_name, artifact_name|
  run_text = run_text_by_job.fetch(job_name)
  assert!(
    run_text.include?('sdk_extract_dir="$(mktemp -d)"') &&
      run_text.include?("tar -C \"$sdk_extract_dir\" -xzf #{artifact_name}.tar.gz") &&
      run_text.include?("test -f \"$sdk_extract_dir/#{artifact_name}/manifest.json\"") &&
      run_text.include?("test -f \"$sdk_extract_dir/#{artifact_name}/args.gn\"") &&
      run_text.include?("test -x \"$sdk_extract_dir/#{artifact_name}/dart-sdk/bin/dart\"") &&
      run_text.include?("test -x \"$sdk_extract_dir/#{artifact_name}/gen_snapshot\"") &&
      run_text.include?("test -x \"$sdk_extract_dir/#{artifact_name}/dartaotruntime\"") &&
      run_text.include?("\"$sdk_extract_dir/#{artifact_name}/dart-sdk/bin/dart\" --version"),
    "#{job_name} must extract and smoke-test the downloadable Dart SDK archive layout"
  )
end
release_sdk_assets = {
  'custom-dart-sdk' => 'dart-sdk-linux-x64.zip',
  'custom-dart-sdk-macos' => 'dart-sdk-darwin-arm64.zip',
}
release_sdk_assets.each do |job_name, asset_name|
  run_text = run_text_by_job.fetch(job_name)
  upload_text = jobs.fetch(job_name).fetch('steps', []).map do |step|
    next unless step['uses'].to_s == 'actions/upload-artifact@v4'

    step.dig('with', 'path').to_s
  end.compact.join("\n")
  assert!(
    run_text.include?(asset_name) &&
      run_text.include?("#{asset_name}.sha256") &&
      run_text.include?('release_sdk_extract_dir="$(mktemp -d)"') &&
      upload_text.include?(asset_name) &&
      upload_text.include?("#{asset_name}.sha256"),
    "#{job_name} must package, smoke-test, checksum, and upload updater-compatible #{asset_name}"
  )
end
assert!(!jobs.key?('publish-sdk-release'), 'legacy CI must not publish SDK assets or bootstrap pins')
artifact_mirror_job = jobs.fetch('artifact-mirror')
artifact_mirror_runs = job_runs(artifact_mirror_job).join("\n")
assemble_mirror_step = artifact_mirror_job.fetch('steps').find { |step| step['name'] == 'Assemble mirror' }
assert!(
  assemble_mirror_step &&
    assemble_mirror_step.dig('env', 'OPEN_SHOREBIRD_ARTIFACT_CATALOG_PROFILE') == 'legacy' &&
    %w[OPEN_SHOREBIRD_ARTIFACT_CATALOG_SIGNING_KEY OPEN_SHOREBIRD_RELEASE_TRUST OPEN_SHOREBIRD_RELEASE_ROOT].none? { |key| assemble_mirror_step.dig('env', key) } &&
    artifact_mirror_runs.include?('./scripts/publish_artifact_catalog.sh') &&
    artifact_mirror_runs.index('./scripts/publish_artifact_catalog.sh') < artifact_mirror_runs.index('tar -C artifacts -czf open-shorebird-artifact-mirror.tar.gz') &&
    artifact_mirror_runs.include?('python3 scripts/artifact_catalog.py verify'),
  'artifact-mirror must use only the development signer before packaging and verify the catalog after extraction'
)
# Contract v2 (P4): no CI step may compile a bare build-manifest key list or
# hand a release root or signing key to a build through a hardcoded value.
assert!(
  !workflow_text.include?('shorebird_build_manifest_keys') &&
    !workflow_text.include?('SHOREBIRD_BUILD_MANIFEST_KEYS'),
  'shorebird_build_manifest_keys is retired by contract v2; pin shorebird_release_root instead'
)
%w[SHOREBIRD_RELEASE_ROOT SHOREBIRD_RELEASE_TRUST SHOREBIRD_BUILD_MANIFEST_SIGNING_KEY SHOREBIRD_BUILD_MANIFEST_SIGNER].each do |name|
  jobs.each do |job_name, job|
    (job['steps'] || []).each do |step|
      value = step.dig('env', name) || step.dig('env', "OPEN_#{name}")
      next if value.nil?
      assert!(
        value.to_s.match?(/\A\$\{\{ (secrets|vars)\.[A-Z_]+ \}\}\z/),
        "#{job_name} step #{step['name']} must take #{name} from a secret or repository variable, not a literal"
      )
    end
  end
end
assert!(
  run_text_by_job.fetch('cli-artifacts').include?('test/general.shard/shorebird/shorebird_artifact_catalog_test.dart') &&
    run_text_by_job.fetch('cli-artifacts').include?('test/general.shard/cache_test.dart'),
  'cli-artifacts must run the flutter_tools artifact catalog/origin and cache tests on every host'
)
cli_artifact_steps = jobs.fetch('cli-artifacts').fetch('steps')
integrity_step = cli_artifact_steps.find { |step| step['name'] == 'Test updater integrity gate' }
assert!(
  integrity_step &&
    integrity_step['working-directory'] == 'updater' &&
    integrity_step['if'].to_s.include?("matrix.artifact_os != 'windows'") &&
    integrity_step['run'].to_s.include?('cargo test -p updater --locked -- --test-threads=1') &&
    %w[integrity release_trust module_measurement package_identity security_inputs hardened_admission diversif].all? { |filter| integrity_step['run'].to_s.include?(filter) } &&
    integrity_step['run'].to_s.match?(/^\s*integrity release_trust module_measurement package_identity security_inputs hardened_admission diversif\s*$/) &&
    cli_artifact_steps.index(integrity_step) > cli_artifact_steps.index { |step| step['name'] == 'Set up Rust' },
  'cli-artifacts must run the P3 updater integrity tests on the Linux and macOS hosts (real ELF/Mach-O loaders)'
)
assert!(
  run_text_by_job.fetch('cli-artifacts').include?('test/general.shard/shorebird/shorebird_build_manifest_test.dart') &&
    run_text_by_job.fetch('cli-artifacts').include?('test/general.shard/shorebird/shorebird_yaml_test.dart') &&
    run_text_by_job.fetch('cli-artifacts').include?('test/general.shard/shorebird/shorebird_release_trust_test.dart') &&
    run_text_by_job.fetch('cli-artifacts').include?('test/general.shard/shorebird/shorebird_replacement_test.dart'),
  'cli-artifacts must run the flutter_tools build-manifest (P3), release-trust (P4), replacement (P5) and shorebird.yaml tests on every host'
)
source_check_runs = job_runs(jobs.fetch('source-checks')).join("\n")
[
  'bash -n flutter/bin/internal/shorebird_dart_sdk.sh',
  'python3 scripts/test_artifact_catalog.py -v',
  'python3 scripts/test_artifact_producer.py -v',
  'python3 scripts/dart_sdk_lock.py check flutter',
  'python3 scripts/artifact_catalog.py check-trust',
  './scripts/test_dart_sdk_bootstrap.sh',
].each do |command|
  assert!(source_check_runs.include?(command), "source-checks must run #{command} (P2 origin, integrity and bootstrap tests)")
end
%w[linux-engine android-engine ios-engine macos-engine].each do |job_name|
  assert!(
    run_text_by_job.fetch(job_name).include?('engine_revision="$(cat flutter/bin/internal/engine.version)"') &&
      run_text_by_job.fetch(job_name).include?('"engine_revision": "${engine_revision}"'),
    "#{job_name} manifest must record the Flutter engine revision"
  )
end
engine_archive_checks = {
  'linux-engine' => [
    'engine_extract_dir="$(mktemp -d)"',
    'tar -C "$engine_extract_dir" -xzf linux-engine-x64.tar.gz',
    'test -f "$engine_extract_dir/linux-engine/manifest.json"',
    'test -f "$engine_extract_dir/linux-engine/linux_release_x64.args.gn"',
    'test -f "$engine_extract_dir/linux-engine/linux-x64-flutter-gtk.zip"',
    'test -f "$engine_extract_dir/linux-engine/flutter_patched_sdk_product.zip"',
    'test -f "$engine_extract_dir/linux-engine/artifacts.zip"',
    'test -f "$engine_extract_dir/linux-engine/mirror/shorebird/flutter_infra_release/flutter/$engine_revision/linux-x64-release/linux-x64-flutter-gtk.zip"',
    'test -f "$engine_extract_dir/linux-engine/mirror/shorebird/flutter_infra_release/flutter/$engine_revision/linux-x64-release/artifacts.zip"',
    'test -f "$engine_extract_dir/linux-engine/mirror/shorebird/flutter_infra_release/flutter/$engine_revision/flutter_patched_sdk_product.zip"',
  ],
  'android-engine' => [
    'engine_extract_dir="$(mktemp -d)"',
    'tar -C "$engine_extract_dir" -xzf android-engine-arm64.tar.gz',
    'test -f "$engine_extract_dir/android-engine/manifest.json"',
    'test -f "$engine_extract_dir/android-engine/android_release_arm64.args.gn"',
    'test -f "$engine_extract_dir/android-engine/artifacts.zip"',
    'test -f "$engine_extract_dir/android-engine/symbols.zip"',
    'test -f "$engine_extract_dir/android-engine/flutter.jar"',
    'test -f "$engine_extract_dir/android-engine/libflutter.so"',
    'test -f "$engine_extract_dir/android-engine/gen_snapshot_arm64"',
    'test -f "$engine_extract_dir/android-engine/analyze_snapshot_arm64"',
    'test -f "$engine_extract_dir/android-engine/mirror/shorebird/flutter_infra_release/flutter/$engine_revision/android-arm64-release/artifacts.zip"',
    'test -f "$engine_extract_dir/android-engine/mirror/shorebird/flutter_infra_release/flutter/$engine_revision/android-arm64-release/symbols.zip"',
  ],
  'ios-engine' => [
    'engine_extract_dir="$(mktemp -d)"',
    'tar -C "$engine_extract_dir" -xzf ios-interpreter-engine.tar.gz',
    'test -f "$engine_extract_dir/ios-engine/manifest.json"',
    'test -d "$engine_extract_dir/ios-engine/Flutter.framework"',
    'test -d "$engine_extract_dir/ios-engine/Flutter.xcframework"',
    'test -f "$engine_extract_dir/ios-engine/ios-release/artifacts.zip"',
    'test -f "$engine_extract_dir/ios-engine/ios_release.args.gn"',
    'test -f "$engine_extract_dir/ios-engine/host_release_arm64.args.gn"',
    'test -x "$engine_extract_dir/ios-engine/host_release_arm64/gen_snapshot"',
    'test -f "$engine_extract_dir/ios-engine/mirror/shorebird/flutter_infra_release/flutter/$engine_revision/ios-release/artifacts.zip"',
    '"Flutter.xcframework/Info.plist"',
    '"Flutter.xcframework/ios-arm64/Flutter.framework/Flutter"',
    '"gen_snapshot_arm64"',
    '"analyze_snapshot_arm64"',
    '"entitlements.txt"',
    '"without_entitlements.txt"',
    '"unsigned_binaries.txt"',
  ],
  'macos-engine' => [
    'tar -C "$engine_extract_dir" -xzf macos-engine-arm64.tar.gz',
    'test -f "$engine_extract_dir/macos-engine/manifest.json"',
    'test -f "$engine_extract_dir/macos-engine/macos_release_arm64.args.gn"',
    'test -f "$engine_extract_dir/macos-engine/FlutterMacOS.framework.zip"',
    'test -f "$engine_extract_dir/macos-engine/flutter_patched_sdk_product.zip"',
    'test -f "$engine_extract_dir/macos-engine/mirror/shorebird/flutter_infra_release/flutter/$engine_revision/darwin-arm64-release/FlutterMacOS.framework.zip"',
  ],
}
engine_archive_checks.each do |job_name, expected_texts|
  run_text = run_text_by_job.fetch(job_name)
  missing_texts = expected_texts.reject { |expected_text| run_text.include?(expected_text) }
  assert!(
    missing_texts.empty?,
    "#{job_name} must extract and smoke-test downloadable engine archive layout: #{missing_texts.join(', ')}"
  )
end
expected_outputs = {
  'cli-artifacts' => [
    'open-shorebird-cli-${{ matrix.artifact_os }}-${{ matrix.artifact_arch }}.tar.gz',
    'artifacts/mirror/${{ matrix.patch_zip }}',
    'artifacts_manifest.yaml',
  ],
  'server-artifacts' => [
    'shorebird-server-${GOOS}-${GOARCH}.tar.gz',
  ],
  'custom-dart-sdk' => [
    'custom-dart-sdk-linux-x64.tar.gz',
  ],
  'custom-dart-sdk-macos' => [
    'custom-dart-sdk-macos-arm64.tar.gz',
  ],
  'linux-engine' => [
    'linux-engine-x64.tar.gz',
  ],
  'android-engine' => [
    'android-engine-arm64.tar.gz',
  ],
  'ios-engine' => [
    'ios-interpreter-engine.tar.gz',
  ],
  'macos-engine' => [
    'macos-engine-arm64.tar.gz',
  ],
  'artifact-mirror' => [
    'open-shorebird-artifact-mirror.tar.gz',
    'open-shorebird-release-manifest.json',
  ],
}
expected_outputs.each do |job_name, outputs|
  run_text = run_text_by_job.fetch(job_name)
  outputs.each do |output|
    assert!(run_text.include?(output), "#{job_name} must create #{output}")
    assert!(
      run_text.include?("#{output}.sha256"),
      "#{job_name} must create checksum sidecar for #{output}"
    )
  end
end
%w[
  cli-artifacts
  server-artifacts
  custom-dart-sdk
  custom-dart-sdk-macos
  custom-dart-sdk-macos-x64
  custom-dart-sdk-windows
  linux-engine
  android-engine
  ios-engine
  macos-engine
  macos-engine-universal
  windows-engine
  android-host-tools
  artifact-mirror
].each do |job_name|
  assert!(
    run_text_by_job.fetch(job_name).include?('write_sha256.sh'),
    "#{job_name} must use scripts/write_sha256.sh for checksum sidecars"
  )
end
assert!(
  run_text_by_job.fetch('custom-dart-sdk').include?('verify_dart_sdk_args.sh dart-sdk/out/ReleaseX64/args.gn'),
  'Linux Dart SDK job must verify patched SDK args'
)
assert!(
  run_text_by_job.fetch('custom-dart-sdk-macos').include?('verify_dart_sdk_args.sh dart-sdk/xcodebuild/ReleaseARM64/args.gn'),
  'macOS Dart SDK job must verify patched SDK args'
)
%w[custom-dart-sdk custom-dart-sdk-macos].each do |job_name|
  run_text = run_text_by_job.fetch(job_name)
  assert!(run_text.include?('dart_dynamic_modules=false'), "#{job_name} must disable DDM")
  assert!(run_text.include?('dart_enable_aot_patching=true'), "#{job_name} must enable AOT patching")
  assert!(run_text.include?('dart_enable_shorebird_interpreter=true'), "#{job_name} must enable the interpreter route")
  assert!(run_text.include?('DartAPI_AotPatchingConfiguration'), "#{job_name} must run AOT patching VM tests")
  assert!(run_text.include?('DartAPI_BytecodePatchReloadConfiguration'), "#{job_name} must run bytecode reload VM tests")
  assert!(run_text.include?('DartAPI_SnapshotRegionSizes') &&
    run_text.include?('DartAPI_SnapshotRegionSizesRejectInvalidHeaders'),
    "#{job_name} must run snapshot region size VM tests")
end

ios_engine_steps = jobs.fetch('ios-engine').fetch('steps')
ios_run = run_text_by_job.fetch('ios-engine')
obsolete_ios_args = /\bshorebird_(?:use_interpreter|enable_aot_patching)\b/
assert!(!ios_run.match?(obsolete_ios_args) && !verify_ios_interpreter_route.match?(obsolete_ios_args),
        'iOS checks and manifests must omit obsolete Shorebird route flags')
ios_dart_args = 'dart_dynamic_modules=false dart_enable_aot_patching=true dart_enable_shorebird_interpreter=true flutter_prebuilt_dart_sdk=false'
ios_mixed_args = 'dart_mixed_mode=true shorebird_mixed_mode=true shorebird_mixed_dev_patch=false'
{
  'Configure host snapshotter' => ['--mac-cpu=arm64', '--target-dir=host_release_arm64', "--gn-args='#{ios_dart_args}'"],
  'Configure iOS engine' => ['--ios', '--target-dir=ios_release', "--gn-args='#{ios_dart_args} #{ios_mixed_args}'"],
}.each do |name, flags|
  configure = ios_engine_steps.find { |step| step['name'] == name }
  assert!(configure && (flags + %w[--runtime-mode=release --no-prebuilt-dart-sdk]).all? { |flag| configure.fetch('run').include?(flag) },
          "#{name} must use a source-built release SDK and required Dart flags")
end
assert!(
  ios_run.include?('rustup target add aarch64-apple-ios aarch64-apple-darwin') &&
    ios_run.include?('ninja -C out/host_release_arm64 gen_snapshot') &&
    ios_run.include?('create_macos_gen_snapshots') &&
    ios_run.include?('create_macos_analyze_snapshots') &&
    ios_run.include?('require_executable flutter/engine/src/out/host_release_arm64/gen_snapshot') &&
    ios_run.include?('require_directory flutter/engine/src/out/ios_release/Flutter.xcframework') &&
    ios_run.include?('require_executable flutter/engine/src/out/ios_release/analyze_snapshot_arm64') &&
    ios_run.include?('missing required path: $path') &&
    ios_run.include?('mirror/shorebird/flutter_infra_release/flutter/${engine_revision}/ios-release/artifacts.zip'),
  'Apple engine job must build, verify and package the iOS interpreter host snapshotter'
)
ios_package_run = ios_engine_steps.find { |step| step['name'] == 'Package iOS engine artifacts' }
ios_manifest_body = ios_package_run && ios_package_run.fetch('run')[%r{cat > artifacts/ios-engine/manifest\.json <<EOF\n(.*?)\nEOF}m, 1]
assert!(ios_manifest_body, 'iOS engine must package its capability manifest')
begin
  ios_manifest = JSON.parse(ios_manifest_body)
rescue JSON::ParserError => error
  fail!("invalid iOS engine manifest JSON template: #{error.message}")
end
{
  'runtime_mode' => 'release', 'target_os' => 'ios', 'target_arch' => 'arm64',
  'shorebird_interpreter' => true, 'interpreter_evidence' => 'generated-ninja', 'runtime_verified' => false,
  'dart_dynamic_modules' => false, 'dart_enable_aot_patching' => true, 'dart_enable_shorebird_interpreter' => true,
  'dart_mixed_mode' => true, 'shorebird_mixed_mode' => true, 'shorebird_mixed_dev_patch' => false,
}.each do |key, expected|
  assert!(ios_manifest[key] == expected, "iOS engine manifest must record #{key}=#{expected}")
end
ios_required_checks = [
  'python3 "$ROOT/scripts/ios_interpreter_route.py" "$IOS_ENGINE_DIR"',
  'verify_host_engine_args', 'verify_app_bundle', 'verify_patch_artifact',
]
assert!(verify_ios_interpreter_route.lines.map(&:chomp).each_cons(ios_required_checks.length).include?(ios_required_checks),
        'iOS route gate must require generated Ninja evidence, host SDK, bundle and patch checks')
[
  'target_os \'"mac"\'', 'dart_dynamic_modules false', 'dart_enable_aot_patching true',
  'dart_enable_shorebird_interpreter true', 'flutter_prebuilt_dart_sdk false',
].each do |requirement|
  assert!(verify_ios_interpreter_route.include?('require_gn_value "$args_file" ' + requirement),
          "iOS host compiler check must require #{requirement}")
end
assert!(
  verify_ios_interpreter_route.include?('json.load(file)') &&
    verify_ios_interpreter_route.include?('metadata = artifact.get("metadata")') &&
    verify_ios_interpreter_route.include?('sub("[[:space:]]*$", "", value)') &&
    verify_ios_interpreter_route.include?('require(metadata, "runtime_mode", "dart-bytecode-interpreter", "metadata")') &&
    verify_ios_interpreter_route.include?('require(metadata, "target_os", "ios", "metadata")') &&
    verify_ios_interpreter_route.include?('require(metadata, "target_arch", "arm64", "metadata")') &&
    verify_ios_interpreter_route.include?('require(artifact, "payload_kind", "full-snapshot", "artifact")') &&
    verify_ios_interpreter_route.include?('require(encryption, "algorithm", "AES-256-GCM", "encryption")') &&
    verify_ios_interpreter_route.include?('require_base64(artifact, "encrypted_payload_base64", "artifact")') &&
    verify_ios_interpreter_route.include?('payload_sha256') &&
    verify_ios_interpreter_route.include?('aad_sha256'),
  'iOS route gate must parse and validate encrypted interpreter artifact metadata, not grep raw strings'
)
assert!(
  verify_ios_interpreter_route_validator.include?('write_artifact "$valid_artifact" "dart-bytecode-interpreter"') &&
    verify_ios_interpreter_route_validator.scan('dart_enable_aot_patching = true').length >= 2 &&
    verify_ios_interpreter_route_validator.include?('dart_enable_aot_patching = false') &&
    verify_ios_interpreter_route_validator.include?('python3 -B "$ROOT/scripts/test_ios_interpreter_route.py"') &&
    verify_ios_interpreter_route_validator.include?('unexpectedly accepted missing framework Ninja evidence') &&
    verify_ios_interpreter_route_validator.include?('unexpectedly accepted host $key') &&
    verify_ios_interpreter_route_validator.include?('unexpectedly accepted a bundled patch') &&
    verify_ios_interpreter_route_validator.scan('flutter_prebuilt_dart_sdk = false').length >= 2 &&
    verify_ios_interpreter_route_validator.include?('write_artifact "$bad_runtime" "dart-dynamic-modules"') &&
    verify_ios_interpreter_route_validator.include?('write_artifact "$bad_target" "dart-bytecode-interpreter" "android"') &&
    verify_ios_interpreter_route_validator.include?('unexpectedly accepted malformed JSON') &&
    verify_ios_interpreter_route_validator.include?('unexpectedly accepted a Mach-O patch artifact'),
  'iOS route validator smoke test must cover valid interpreter artifacts and invalid native/DDM/malformed cases'
)
assert!(
  [verify_engine_args, verify_dart_sdk_args, verify_ios_interpreter_route].all? do |script|
    script.include?('read_gn_value()') &&
      script.include?('sub("[[:space:]]*$", "", value)') &&
      script.include?('print value')
  end,
  'GN arg verifiers must read the final assignment so default and explicit args match GN semantics'
)
assert!(
  run_text_by_job.fetch('linux-engine').include?('verify_engine_args.sh') &&
    run_text_by_job.fetch('linux-engine').include?('verify_dart_tool_sdk.sh') &&
    run_text_by_job.fetch('linux-engine').include?('--no-prebuilt-dart-sdk') &&
    run_text_by_job.fetch('linux-engine').include?('flutter/engine/src/out/linux_release_x64/args.gn') &&
    run_text_by_job.fetch('linux-engine').include?('dart_enable_aot_patching=true') &&
    run_text_by_job.fetch('linux-engine').include?('dart_enable_shorebird_interpreter=false') &&
    run_text_by_job.fetch('linux-engine').include?('shorebird_enable_aot_patching=true') &&
    run_text_by_job.fetch('linux-engine').include?('shorebird_use_interpreter=false') &&
    run_text_by_job.fetch('linux-engine').include?('flutter_prebuilt_dart_sdk=false') &&
    !run_text_by_job.fetch('linux-engine').include?('flutter/build/archives:artifacts') &&
    run_text_by_job.fetch('linux-engine').include?("zipfile.ZipInfo('gen_snapshot')") &&
    run_text_by_job.fetch('linux-engine').include?('linux-x64-flutter-gtk.zip') &&
    run_text_by_job.fetch('linux-engine').include?('flutter_patched_sdk_product.zip') &&
    run_text_by_job.fetch('linux-engine').include?('mirror/shorebird/flutter_infra_release/flutter/${engine_revision}/linux-x64-release/artifacts.zip') &&
    run_text_by_job.fetch('linux-engine').include?('mirror/shorebird/flutter_infra_release/flutter/${engine_revision}/flutter_patched_sdk_product.zip'),
  'Linux engine job must build and verify the native AOT patch runtime and package GTK/patched SDK artifacts'
)
# Native cache gates execute real release/AOT binaries on each target OS.
# The XML oracle checks the complete dynamically listed Shorebird inventory,
# exact platform controls, execution status, failures and skips.
native_cache_validator = read_repo_file(repo_root, 'scripts/verify_native_cache_engine_tests.py')
embedder_test_source = read_repo_file(repo_root, 'flutter/engine/src/flutter/shell/platform/embedder/tests/embedder_unittests.cc')
shorebird_test_source = read_repo_file(repo_root, 'flutter/engine/src/flutter/shell/common/shorebird/updater_unittests.cc')
common_embedder_controls = %w[PreparedMemoryImageSurvivesInputAndMultipleEngines InvalidAOTDataSourcesMustReturnError CanCreateAndCollectAValidElfSource CanLaunchAndShutdownWithAValidElfSource]
assert!(native_cache_validator.include?('choices=("linux", "windows"), default="linux"') && native_cache_validator.include?('PreparedBootSourceTest.MemoryLeaseOutlivesCallerAndEndsAfterLoader') && shorebird_test_source.match?(/TEST\s*\(\s*PreparedBootSourceTest\s*,\s*MemoryLeaseOutlivesCallerAndEndsAfterLoader\s*\)/), 'Platform-aware native cache validation must require the real memory lease lifetime control')
%w[linux windows].product(%w[x64 arm64]).each do |platform, arch|
  job_name = "#{platform}-engine#{arch == 'arm64' ? '-arm64' : ''}"
  evidence_suffix = arch == 'arm64' ? '-arm64' : ''
  title = platform.capitalize
  steps = jobs.fetch(job_name).fetch('steps')
  configure = steps.index { |step| step['name'] == "Configure #{title} engine" }
  build = steps.index { |step| step['name'] == "Build #{title} engine" }
  test = steps.index { |step| step['name'] == "Run #{title} prepared native cache engine tests" }
  evidence = steps.index { |step| step['name'] == "Upload #{title} native cache engine test evidence" }
  package = steps.index { |step| step['name'] == "Package #{title} engine artifacts" }
  assert!([configure, build, test, evidence, package].all? && configure < build && build < test && test < evidence && evidence < package, "#{title} native engine controls and evidence must precede artifact packaging")
  [configure, build, test, package].each do |index|
    step = steps.fetch(index)
    assert!(step['if'].nil? && !step['continue-on-error'], "#{title} native engine gates must not be conditional or tolerate failure")
  end
  configure_run = steps.fetch(configure).fetch('run')
  build_run = steps.fetch(build).fetch('run')
  test_step = steps.fetch(test)
  test_run = test_step.fetch('run')
  assert!(configure_run.include?('--runtime-mode=release') && configure_run.include?('--enable-unittests') && run_text_by_job.fetch(job_name).include?('enable_unittests=true'), "#{title} release engine must enable and verify unittest targets")
  %w[flutter/shell/common/shorebird:shorebird_unittests flutter/shell/platform/embedder:embedder_unittests].each do |target|
    assert!(build_run.include?(target), "#{title} engine must build #{target}")
  end
  suffix = platform == 'windows' ? '.exe' : ''
  assert!(test_step['working-directory'] == 'flutter/engine/src' && test_run.include?('export FLUTTER_BUILD_DIRECTORY="$out"') && test_run.include?('test -s "$out/gen/flutter/shell/platform/embedder/assets/app_elf_snapshot.so"'), "#{title} native engine tests must use the engine source cwd and generated real AOT fixture")
  if platform == 'linux'
    assert!(test_run.include?('export LD_LIBRARY_PATH="$out'), 'Linux native engine tests must resolve built libraries')
  else
    assert!(test_run.include?(%Q{cygpath -m "$PWD/out/windows_release_#{arch}"}) && test_run.include?(%Q{export PATH="$PWD/out/windows_release_#{arch}:$PATH"}), 'Windows native engine tests must use native fixture paths and resolve built DLLs')
  end
  assert!(test_run.include?(%Q{"$out/shorebird_unittests#{suffix}" --gtest_filter='*' --gtest_list_tests}) && test_run.include?(%Q{"$out/shorebird_unittests#{suffix}" --gtest_filter='*' --gtest_repeat=1}) && test_run.include?('--gtest_output="xml:$results/shorebird.xml"') && test_run.include?('--gtest_output="xml:$results/embedder.xml"'), "#{title} engine controls must execute the full Shorebird inventory and emit fresh XML from both binaries")
  cleanup = 'rm -f "$results/shorebird.xml" "$results/embedder.xml" "$results/shorebird-list.txt"'
  assert!(test_run.include?(cleanup) && test_run.index(cleanup) < test_run.index(%Q{"$out/shorebird_unittests#{suffix}" --gtest_filter='*' --gtest_list_tests}), "#{title} native engine controls must remove stale XML and inventory before running")
  controls = common_embedder_controls.dup
  controls << 'PreparedFDOwnershipAndImageSurviveMultipleEngines' if platform == 'linux'
  expected_filter = controls.map { |control| "EmbedderTest.#{control}" }
  actual_filter = test_run[/^embedder_filter='([^']+)'$/, 1].to_s.split(':')
  assert!(actual_filter.sort == expected_filter.sort && test_run.include?(%Q{"$out/embedder_unittests#{suffix}" --gtest_filter="$embedder_filter" --gtest_repeat=1}), "#{title} embedder filter must execute exactly its #{controls.length} release/AOT controls")
  controls.each do |control|
    assert!(native_cache_validator.include?("EmbedderTest.#{control}") && embedder_test_source.match?(/TEST_F\s*\(\s*EmbedderTest\s*,\s*#{Regexp.escape(control)}\s*\)/), "Selected real AOT native control must exist in validator and engine source: #{control}")
  end
  assert!(test_run.include?('set -euo pipefail') && test_run.include?(%Q{python3 "$GITHUB_WORKSPACE/scripts/verify_native_cache_engine_tests.py" --platform #{platform}}) && %w[--shorebird-list --shorebird-xml --embedder-xml].all? { |arg| test_run.include?(arg) }, "#{title} must enforce its strict executed XML contract and propagate pipeline failures")
  upload = steps.fetch(evidence)
  assert!(upload['if'].to_s.include?('always()') && upload['uses'] == 'actions/upload-artifact@v4' && upload.dig('with', 'name') == "#{platform}-native-cache-engine-tests#{evidence_suffix}" && upload.dig('with', 'path') == "artifacts/#{platform}-native-cache-tests/", "#{title} native logs and XML must be preserved even on build/test failure")
  next unless platform == 'windows'

  assert!(steps.fetch(build)['id'] == 'windows_native_build' &&
          upload['if'] == "${{ always() && steps.windows_native_build.outcome != 'skipped' }}",
          'Windows must retain native cache evidence only when the engine build started')
  assert!(build_run.include?('flutter/shell/platform/windows:flutter_windows_unittests'), 'Windows engine must build the actual native Windows adapter tests')
  assert!(test_run.include?('test -s "$out/icudtl.dat"') && test_run.include?('test -s "$out/gen/flutter/shell/platform/windows/assets/app_elf_snapshot.so"') && test_run.include?('rm -f "$results/windows.xml"') && test_run.include?("str(out / 'flutter_windows_unittests.exe')") && test_run.index('rm -f "$results/windows.xml"') < test_run.index("str(out / 'flutter_windows_unittests.exe')") && test_run.include?("'--gtest_filter=ShorebirdFlutterWindowsEngineTest.*'") && test_run.include?(%q{f'--gtest_output=xml:{results / "windows.xml"}'}) && test_run.include?('cwd=out, timeout=120, check=True') && test_run.include?('--windows-xml "$results/windows.xml"'), 'Windows adapter tests must use the actual release fixture and output cwd, discard stale XML, enforce a process deadline and validate the fresh report')
  windows_adapter_source = read_repo_file(repo_root, 'flutter/engine/src/flutter/shell/platform/windows/shorebird_flutter_windows_engine_unittests.cc')
  assert!(test_run.include?('--platform windows --hardened'), "#{title} hardened Windows adapter tests must pass --hardened to verify_native_cache_engine_tests.py")
  %w[
    PreparedMemoryRunsAndLaterEnginesCannotMixBase
    RefusedMemoryNeverLoadsBase
    FailedPreparationNeverLoadsBundledOrLegacyCode
    CompiledV2WithoutScopeCannotLoadUnpreparedBase
    MalformedPreparedPolicyNeverPreparesOrLoadsCode
    FailedPreparedConfigurationNeverPreparesOrLoadsCode
  ].each do |control|
    assert!(native_cache_validator.include?("ShorebirdFlutterWindowsEngineTest.#{control}") && windows_adapter_source.match?(/TEST_F\s*\(\s*ShorebirdFlutterWindowsEngineTest\s*,\s*#{Regexp.escape(control)}\s*\)/), "Windows adapter must execute and strictly validate its real native control: #{control}")
  end
  updater = steps.index { |step| step['name'] == 'Run Windows updater tests' }
  rust = steps.index { |step| step['uses'] == 'dtolnay/rust-toolchain@stable' }
  assert!(updater && rust && rust < updater && test < updater && updater < evidence, 'Windows must run native updater tests with stable Rust before evidence upload and packaging')
  updater_step = steps.fetch(updater)
  updater_run = updater_step.fetch('run')
  assert!(updater_step['if'].nil? && !updater_step['continue-on-error'] && updater_step['shell'] == 'pwsh' && updater_step['working-directory'] == 'updater' && updater_run.include?('cargo test -p updater --locked -- --test-threads=1') && updater_run.include?('Tee-Object -FilePath "$results/updater.log"') && updater_run.include?("if ($LASTEXITCODE) { throw 'Windows updater tests failed' }"), 'Windows must execute the full native updater suite and fail on any cargo error')
  assert!(build_run.include?('Remove-Item -Force -ErrorAction SilentlyContinue "$results/*.log", "$results/*.xml", "$results/shorebird-list.txt"'), 'Windows native build must discard previous-run execution evidence')
end
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile scripts/verify_native_cache_engine_tests.py') && run_text_by_job.fetch('source-checks').include?('python3 scripts/verify_native_cache_engine_tests.py --self-test'), 'Source checks must syntax-check and exercise platform-specific XML acceptance and rejection fixtures')

# The real Windows application must exercise the hardened P4 Protocol 3 lifecycle;
# component tests alone do not establish the desktop acceptance contract.
windows_steps = jobs.fetch('windows-engine').fetch('steps')
windows_gate_names = [
  'Prepare disposable P4 trust for CI',
  'Build Windows engine',
  'Run Windows prepared native cache engine tests',
  'Run Windows updater tests',
  'Prepare Windows encrypted lifecycle tools',
  'Run Windows DPAPI provider contract',
  'Run Windows P4 Protocol 3 desktop lifecycle',
  'Upload Windows native provider test evidence',
  'Upload Windows P4 desktop lifecycle evidence',
  'Clean up disposable P4 trust',
  'Package Windows engine artifacts',
]
windows_gate_indices = windows_gate_names.map { |name| windows_steps.index { |step| step['name'] == name } }
assert!(windows_gate_indices.none?(&:nil?) && windows_gate_indices == windows_gate_indices.sort, 'Windows full P4 lifecycle and evidence must precede packaging after component validation')
windows_gate_names.reject { |name| name.start_with?('Upload ') || name == 'Clean up disposable P4 trust' }.each do |name|
  step = windows_steps.find { |item| item['name'] == name }
  assert!(step['if'].nil? && !step['continue-on-error'], "Required Windows lifecycle gate cannot skip or tolerate failure: #{name}")
end
windows_lifecycle_build = windows_steps.find { |step| step['name'] == 'Build Windows engine' }.fetch('run')
%w[flutter/build/dart:dart_sdk flutter/flutter_frontend_server:frontend_server flutter/sky/packages/sky_engine:sky_engine flutter/shell/platform/windows:windows flutter/build/archives:flutter_patched_sdk flutter/impeller/compiler:impellerc].each do |target|
  assert!(windows_lifecycle_build.include?(target), "Windows lifecycle must build complete local tooling: #{target}")
end
windows_prepare = windows_steps.find { |step| step['name'] == 'Prepare Windows encrypted lifecycle tools' }.fetch('run')
assert!(windows_prepare.include?('flutter_patched_sdk_product.zip') && windows_prepare.include?('Copy-Item "$out/gen_snapshot/gen_snapshot.exe" "$out/gen_snapshot.exe"') && windows_prepare.include?('Copy-Item "$out/dart-sdk" "$cache/dart-sdk" -Recurse') && windows_prepare.include?('& "$out/dart-sdk/bin/dart.exe" pub get') && windows_prepare.include?('cargo build --release --locked -p patch --bin patch'), 'Windows lifecycle must stage actual built SDK/snapshotter/platforms and resolve the real CLI dependencies')
windows_probe = windows_steps.find { |step| step['name'] == 'Run Windows DPAPI provider contract' }.fetch('run')
assert!(windows_probe.include?('(Resolve-Path flutter/engine/src/out/windows_release_x64).Path') && windows_probe.include?('native_cache_contract_test.cpp') && windows_probe.include?('/W4 /WX /utf-8') && windows_probe.include?('/link winhttp.lib crypt32.lib bcrypt.lib') && windows_probe.include?('& ./native_cache_contract_test.exe') && windows_probe.include?("if ($LASTEXITCODE) { throw 'Native provider probe failed' }"), 'Windows must compile and execute the real DPAPI provider probe')
windows_lifecycle = windows_steps.find { |step| step['name'] == 'Run Windows P4 Protocol 3 desktop lifecycle' }
windows_lifecycle_run = windows_lifecycle.fetch('run')
assert!(windows_lifecycle['shell'] == 'pwsh' && windows_lifecycle['timeout-minutes'] == 90 && windows_lifecycle_run.include?('desktop_p4_e2e.py run --execute --platform windows --arch x64') && windows_lifecycle_run.include?('--host-engine windows_release_x64 --target-engine windows_release_x64') && windows_lifecycle_run.include?('--trust-dir $env:P4_TRUST_DIR --toolchain-security $env:P4_TOOLCHAIN_SECURITY') && windows_lifecycle_run.include?('--lifecycle-report "$results/results.json"'), 'Windows P4 lifecycle must use the real hardened built engine, disposable trust and receipt validation')
{
  'Upload Windows native provider test evidence' => ['windows-native-provider-tests', 'artifacts/windows-native-provider-tests/'],
}.each do |name, (artifact, path)|
  step = windows_steps.find { |item| item['name'] == name }
  assert!(step['if'].to_s.include?('always()') && step['uses'] == 'actions/upload-artifact@v4' && step.dig('with', 'name') == artifact && step.dig('with', 'path').to_s.strip == path && step.dig('with', 'if-no-files-found') == 'error', "#{name} must retain only its designated evidence even on failure")
end
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile testapps/license_flavor_patch_test/tool/windows_native_cache_e2e.py') && run_text_by_job.fetch('source-checks').include?('-p test_windows_native_cache_e2e.py -v') && run_text_by_job.fetch('source-checks').include?('-p test_desktop_p4_e2e.py -v'), 'Source checks must execute desktop P4 and preserved legacy lifecycle protocol controls')

# GTK app acceptance must use the real hardened P4 Protocol 3 lifecycle.
linux_steps = jobs.fetch('linux-engine').fetch('steps')
linux_gate_names = [
  'Install Linux engine dependencies',
  'Verify Linux session keyring support',
  'Prepare disposable P4 trust for CI',
  'Build Linux engine',
  'Run Linux prepared native cache engine tests',
  'Prepare Linux encrypted lifecycle tools',
  'Compile Linux session keyring provider contract',
  'Run Linux P4 Protocol 3 desktop lifecycle',
  'Upload Linux native provider test evidence',
  'Upload Linux P4 desktop lifecycle evidence',
  'Clean up disposable P4 trust',
  'Package Linux engine artifacts',
]
linux_gate_indices = linux_gate_names.map { |name| linux_steps.index { |step| step['name'] == name } }
assert!(linux_gate_indices.none?(&:nil?) && linux_gate_indices == linux_gate_indices.sort, 'Linux full P4 lifecycle and evidence must precede packaging after native component validation')
linux_gate_names.reject { |name| name.start_with?('Upload ') || name == 'Clean up disposable P4 trust' }.each do |name|
  step = linux_steps.find { |item| item['name'] == name }
  assert!(step['if'].nil? && !step['continue-on-error'], "Required Linux lifecycle gate cannot skip or tolerate failure: #{name}")
end
linux_dependencies = linux_steps.find { |step| step['name'] == 'Install Linux engine dependencies' }.fetch('run')
%w[clang cmake ninja-build libcurl4-openssl-dev libkeyutils-dev xvfb xauth dbus-x11 gnome-keyring libgl1-mesa-dri].each do |dependency|
  assert!(linux_dependencies.include?(dependency), "Linux lifecycle must install #{dependency}")
end
linux_keyring = linux_steps.find { |step| step['name'] == 'Verify Linux session keyring support' }.fetch('run')
assert!(linux_keyring.include?('keyctl_join_session_keyring(None)') && linux_keyring.include?('keyctl_setperm(keyring, 0x3f000000)') && linux_keyring.include?('keyctl_revoke(keyring)'), 'Linux must preflight a private anonymous kernel keyring and revoke only its own keyring')
linux_lifecycle_build = linux_steps.find { |step| step['name'] == 'Build Linux engine' }.fetch('run')
%w[flutter/build/dart:dart_sdk flutter/flutter_frontend_server:frontend_server flutter/sky/packages/sky_engine:sky_engine flutter/build/archives:flutter_patched_sdk flutter/impeller/compiler:impellerc].each do |target|
  assert!(linux_lifecycle_build.include?(target), "Linux lifecycle must build complete local tooling: #{target}")
end
linux_prepare = linux_steps.find { |step| step['name'] == 'Prepare Linux encrypted lifecycle tools' }.fetch('run')
assert!(linux_prepare.include?('flutter_patched_sdk_product.zip') && linux_prepare.include?('cp -a "$out/dart-sdk" "$cache/dart-sdk"') && linux_prepare.include?('"$out/dart-sdk/bin/dart" pub get') && linux_prepare.include?('cargo build --release --locked -p patch --bin patch'), 'Linux lifecycle must stage built SDK/platforms and resolve real CLI dependencies')
linux_probe = linux_steps.find { |step| step['name'] == 'Compile Linux session keyring provider contract' }.fetch('run')
assert!(linux_probe.include?('clang++ -std=c++17 -Wall -Wextra -Werror') && linux_probe.include?('-I"$out"') && linux_probe.include?('native_cache_contract_test.cpp') && linux_probe.include?('-lkeyutils') && linux_probe.include?('pkg-config --libs gtk+-3.0 libcurl'), 'Linux must compile the real public-ABI keyring provider probe with strict warnings')
linux_lifecycle = linux_steps.find { |step| step['name'] == 'Run Linux P4 Protocol 3 desktop lifecycle' }
linux_lifecycle_run = linux_lifecycle.fetch('run')
assert!(linux_lifecycle['timeout-minutes'] == 90 && linux_lifecycle_run.include?('set -euo pipefail') && linux_lifecycle_run.include?('dbus-run-session -- xvfb-run -a python3') && linux_lifecycle_run.include?('desktop_p4_e2e.py run --execute --platform linux --arch x64') && linux_lifecycle_run.include?('--host-engine linux_release_x64 --target-engine linux_release_x64') && linux_lifecycle_run.include?('--trust-dir "$P4_TRUST_DIR" --toolchain-security "$P4_TOOLCHAIN_SECURITY"') && linux_lifecycle_run.include?('--lifecycle-report "$results/results.json"'), 'Linux P4 lifecycle must use the real hardened built engine, disposable trust and strict receipt validation')
linux_provider = linux_steps.find { |step| step['name'] == 'Upload Linux native provider test evidence' }
assert!(linux_provider['if'].to_s.include?('always()') && linux_provider['uses'] == 'actions/upload-artifact@v4' &&
        linux_provider.dig('with', 'name') == 'linux-native-provider-tests' &&
        linux_provider.dig('with', 'path').to_s.strip == 'artifacts/linux-native-provider-tests/build.log' &&
        linux_provider.dig('with', 'if-no-files-found') == 'error',
        'Upload Linux native provider test evidence must retain only its designated sanitized evidence')
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile testapps/license_flavor_patch_test/tool/linux_native_cache_e2e.py') && run_text_by_job.fetch('source-checks').include?('-p test_linux_native_cache_e2e.py -v'), 'Source checks must exercise Linux lifecycle protocol and process ownership controls')

# Windows preflight and lifecycle use native commands in PowerShell. Each one
# must propagate its own failure before another command resets LASTEXITCODE.
def checked_windows_commands?(lines, commands)
  indices = commands.map { |command| lines.index(command) }
  indices.all? && indices.each_cons(2).all? { |before, after| before < after } &&
    indices.all? { |index| lines[index + 1].to_s.match?(/\Aif \(\$LASTEXITCODE\) \{ throw '[^']+' \}\z/) }
end

source_tests = jobs.fetch('source-checks').fetch('steps').find { |step| step['name'] == 'Verify CI scripts' }
%w[
  test_p6_linux_launcher test_p6_linux_repair test_p6_linux_acceptance
  test_p6_windows_repair test_windows_arm64_runtime test_windows_fixture_dirs test_windows_fixture_access_probe
  test_verify_p6_android_observations test_verify_p5_transport_security test_verify_p6_acceptance_gate test_verify_p6_paid_gate
].each do |test|
  assert!(File.file?(repo_path(repo_root, "scripts/#{test}.py")) &&
          source_tests && source_tests['if'].nil? && !source_tests['continue-on-error'] &&
          source_tests.fetch('run').lines.map(&:strip).include?("python3 scripts/#{test}.py -v"),
          "source-checks must run scripts/#{test}.py")
end

def verify_linux_repair!(gate, arch, job_name)
  python = arch == 'arm64' ? '"$NATIVE_PYTHON"' : 'python3'
  commands = [
    'set -euo pipefail',
    'export RUNNER_ENVIRONMENT="$P6_RUNNER_ENVIRONMENT"',
  ]
  if arch == 'x64'
    # A manual runner override keeps P4, but only disposable hosted VMs run repair.
    commands.concat([
      'case "$RUNNER_ENVIRONMENT" in',
      'github-hosted) repair=(--linux-p6-repair) ;;',
      'self-hosted) repair=() ;;',
      %q{*) echo 'Unknown Linux runner environment' >&2; exit 1 ;;},
      'esac',
    ])
    repair = '"${repair[@]}"'
  else
    commands << 'test "$RUNNER_ENVIRONMENT" = github-hosted'
    repair = '--linux-p6-repair'
  end
  commands.concat([
    'engine="$GITHUB_WORKSPACE/flutter/engine/src"',
    %Q{out="$engine/out/linux_release_#{arch}"},
    %q{work="$RUNNER_TEMP/shorebird-linux-p4-e2e-$(python3 -c 'import uuid; print(uuid.uuid4())')"},
    'results="$GITHUB_WORKSPACE/artifacts/linux-p4-desktop-e2e"',
    'export GDK_BACKEND=x11 LIBGL_ALWAYS_SOFTWARE=1',
    [
      "dbus-run-session -- xvfb-run -a #{python} testapps/license_flavor_patch_test/tool/desktop_p4_e2e.py",
      %Q{run --execute --platform linux --arch #{arch} --engine-src "$engine" --host-engine linux_release_#{arch} --target-engine linux_release_#{arch}},
      '--tooling-dart "$out/dart-sdk/bin/dart" --patch-tool "$GITHUB_WORKSPACE/updater/target/release/patch" --pub-cache "$PUB_CACHE"',
      %Q{--trust-dir "$P4_TRUST_DIR" --toolchain-security "$P4_TOOLCHAIN_SECURITY" #{repair} --work "$work" --results "$results" 2>&1 | tee "$results.log"},
    ].join(' '),
    %Q{#{python} scripts/verify_native_desktop_arch.py --platform linux --arch #{arch} --require-native-host --lifecycle-report "$results/results.json"},
  ])
  commands << 'if [[ "$RUNNER_ENVIRONMENT" == self-hosted ]]; then exit 0; fi' if arch == 'x64'
  commands.concat([
    %Q{#{python} scripts/verify_p6_acceptance_gate.py --require-in-place-repair --lifecycle "linux-#{arch}:hardened=$results/p6-lifecycle.json" --output "$results/p6-acceptance.json"},
    %Q{#{python} - "$results/p6-acceptance.json" <<'PY'},
  ])
  lines = gate.fetch('run').lines.map(&:strip)
  assert!(gate.dig('env', 'P6_RUNNER_ENVIRONMENT') == '${{ runner.environment }}' &&
          lines.take(commands.length) == commands && lines.last == 'PY',
          "#{job_name} must run Linux P6 repair only on GitHub-hosted runners and validate P4 then P6 receipts with native Python")
end

def verify_desktop_repair_evidence!(gate, upload, platform, arch, job_name)
  lines = gate.fetch('run').lines.map(&:strip)
  assert!(lines.include?("target = report['targets']['#{platform}-#{arch}:hardened']") &&
          lines.include?("if (report['valid'] is not True or report['production_ready_targets'] != []") &&
          lines.include?("or target['tier'] != 'emulator-or-vm-dev-keys'") &&
          lines.include?("or target['lifecycle_passed'] is not True") &&
          lines.include?("or target['in_place_repair_data_preserved'] is not True") &&
          lines.include?("or target['export_surface_passed'] is not True):") &&
          lines.any? { |line| line.start_with?('raise SystemExit(') },
          "#{job_name} must require VM lifecycle, repair preservation and export evidence without production credit")
  base = "artifacts/#{platform}-p4-desktop-e2e"
  receipts = %w[p6-lifecycle.json p6-acceptance.json].map { |file| "#{base}/#{file}" }
  if platform == 'linux' && arch == 'x64'
    receipts.map! { |path| "${{ runner.environment == 'github-hosted' && '#{path}' || '' }}" }
  end
  assert!(upload['uses'] == 'actions/upload-artifact@v4' && !upload['continue-on-error'] &&
          upload.dig('with', 'path').to_s.lines.map(&:strip) == ["#{base}/results.json", *receipts, "#{base}.log"],
          "#{job_name} must upload only sanitized P4 evidence and the two P6 receipts")
end

# All four desktop engine jobs (Linux/Windows x64/ARM64) must configure hardened
# engines with disposable P4 trust, execute desktop_p4_e2e.py, validate receipts
# and clean up disposable trust before packaging.
%w[linux windows].product(%w[x64 arm64]).each do |platform, arch|
  title = platform.capitalize
  suffix = arch == 'arm64' ? '-arm64' : ''
  job_name = "#{platform}-engine#{suffix}"
  steps = jobs.fetch(job_name).fetch('steps')
  names = [
    'Prepare disposable P4 trust for CI',
    "Configure #{title} engine",
    "Run #{title} P4 Protocol 3 desktop lifecycle",
    "Upload #{title} P4 desktop lifecycle evidence",
    'Clean up disposable P4 trust',
    "Package #{title} engine artifacts",
  ]
  indices = names.map { |name| steps.index { |step| step['name'] == name } }
  assert!(indices.all? && indices.each_cons(2).all? { |before, after| before < after },
          "#{job_name} must prepare disposable P4 trust, run hardened desktop P4 lifecycle, upload evidence and clean up before packaging")
  trust_step, configure_step, gate, upload, cleanup_step = steps.values_at(*indices[0, 5])
  assert!(trust_step.fetch('run').include?('scripts/provision_release_keys.py init') &&
          trust_step.fetch('run').include?('--production --root-keys 2 --threshold 2 --skip-github') &&
          trust_step.fetch('run').include?('scripts/hardened_toolchain.py --profile hardened --release-root'),
          "#{job_name} must generate disposable production-shaped P4 trust without hardcoded keys")
  assert!(configure_step.fetch('run').include?('--gn-args="$HARDENED_GN_ARGS"'),
          "#{job_name} must compile its engine with hardened P4 GN args")
  assert!(gate['if'].nil? && !gate['continue-on-error'] && gate['timeout-minutes'] == 90,
          "#{job_name} P4 desktop lifecycle must be required and bounded")
  run = gate.fetch('run')
  engine = "#{platform}_release_#{arch}"
  assert!(run.include?("desktop_p4_e2e.py run --execute --platform #{platform} --arch #{arch}") &&
          run.include?("--host-engine #{engine} --target-engine #{engine}") &&
          run.include?('--trust-dir') && run.include?('--toolchain-security') &&
          run.include?("verify_native_desktop_arch.py --platform #{platform} --arch #{arch} --require-native-host --lifecycle-report"),
          "#{job_name} P4 lifecycle must run desktop_p4_e2e.py with matching hardened engine and verify complete receipts")
  assert!(cleanup_step['if'].to_s.include?('always()') && cleanup_step.fetch('run').include?('P4_TRUST_DIR'),
          "#{job_name} must always remove its disposable P4 trust directory")
  lifecycle_id = "#{platform}_native_lifecycle#{suffix.tr('-', '_')}"
  assert!(gate['id'] == lifecycle_id && upload['if'] == "${{ always() && steps.#{lifecycle_id}.outcome != 'skipped' }}" &&
          upload.dig('with', 'name') == "#{platform}-p4-desktop-e2e#{suffix}" &&
          upload.dig('with', 'if-no-files-found') == 'error',
          "#{job_name} P4 evidence upload must run on failure without masking earlier skips")
  if platform == 'linux'
    verify_linux_repair!(gate, arch, job_name)
    verify_desktop_repair_evidence!(gate, upload, platform, arch, job_name)
    assert!(cleanup_step['if'] == '${{ always() }}' && !cleanup_step['continue-on-error'] &&
            cleanup_step.fetch('run') == 'rm -rf -- "${P4_TRUST_DIR:-}"',
            "#{job_name} must always remove disposable Linux trust")
    next
  end

  setup = steps.index { |step| step['name'] == 'Prepare native Windows build tools' }
  preflight = steps.index { |step| step['name'] == 'Build and verify Windows standard-user launcher' }
  sync = steps.index { |step| step['name'] == 'gclient sync' }
  assert!(setup && preflight && sync && setup < preflight && preflight < sync && preflight < indices.first,
          "#{job_name} must verify the standard-user launcher after VS setup and before dependency sync and builds")
  launcher = steps.fetch(preflight)
  early_python = arch == 'arm64' ? '& $env:NATIVE_PYTHON' : 'python'
  commands = launcher.fetch('run').lines.map(&:strip)
  assert!(launcher['shell'] == 'pwsh' && launcher['timeout-minutes'] == 5 && launcher['if'].nil? &&
          !launcher['continue-on-error'] &&
          commands.include?('"P6_LAUNCHER_DIR=$build" | Out-File -Append -Encoding utf8 $env:GITHUB_ENV') &&
          commands.include?('Copy-Item testapps/license_flavor_patch_test/tool/windows_native/standard_user_launcher.cpp $build') &&
          commands.include?("$launcher = Join-Path $build 'standard_user_launcher.exe'") &&
          checked_windows_commands?(commands, [
            'cl /nologo /W4 /WX /std:c++17 /EHsc /utf-8 /Fe:standard_user_launcher.exe standard_user_launcher.cpp /link Advapi32.lib',
            "#{early_python} scripts/verify_native_desktop_arch.py --platform windows --arch #{arch} --require-native-host --binary $launcher",
            "'@ | #{early_python} - $launcher",
          ]) &&
          commands.include?("child = subprocess.run([sys.argv[1], '--timeout-ms', '30000', '--', sys.executable, '-I', '-c', 'print(123)'],") &&
          commands.include?('stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=40, check=False)') &&
          commands.include?('if child.returncode:') &&
          commands.include?('for line in reversed(child.stderr.splitlines()):') &&
          commands.include?(%q|if (re.fullmatch(rb'STANDARD_USER_ERROR [a-zA-Z0-9 .<>_\[\]-]{1,80} \(win32=[0-9]{1,10}\)', line)|) &&
          commands.include?("print(line.decode('ascii'), file=sys.stderr)") &&
          commands.include?("raise SystemExit(f'Standard-user launcher exited with code {child.returncode}')") &&
          commands.include?("proof = b'STANDARD_USER_VERIFIED same_user=1 admin=0 elevated=0 integrity=medium'") &&
          commands.include?("if child.stderr.splitlines()[:1] != [proof] or child.stdout.strip() != b'123':"),
          "#{job_name} must compile and verify a native standard-user launcher and require its stderr proof and child output")

  if arch == 'arm64'
    probe = steps.index { |step| step['name'] == 'Verify ARM64 app-local Visual C++ runtime' }
    assert!(probe && preflight < probe && probe < sync && probe < indices.first,
            'Windows ARM64 must probe the app-local runtime after launcher preflight and before dependency sync')
    runtime = steps.fetch(probe)
    lines = runtime.fetch('run').lines.map(&:strip)
    assert!(runtime['shell'] == 'pwsh' && runtime['timeout-minutes'] == 5 && runtime['if'].nil? &&
            !runtime['continue-on-error'] &&
            lines.include?("$env:NATIVE_BUILD_LINKER = Join-Path $env:VCToolsInstallDir 'bin/HostARM64/ARM64/link.exe'") &&
            lines.include?("$launcher = Join-Path $env:P6_LAUNCHER_DIR 'standard_user_launcher.exe'") &&
            lines.include?("$dir = Join-Path $env:P6_LAUNCHER_DIR 'runtime-probe'") &&
            lines.include?('New-Item -ItemType Directory $dir | Out-Null') &&
            lines.include?('int main() { std::cout << "ARM64_RUNTIME_OK" << std::endl; }') &&
            checked_windows_commands?(lines, [
              'cl /nologo /W4 /WX /std:c++17 /EHsc /utf-8 /MD /Fe:runtime_probe.exe runtime_probe.cpp',
              '& $env:NATIVE_PYTHON scripts/verify_native_desktop_arch.py --platform windows --arch arm64 --require-native-host --binary $probe',
              "'@ | & $env:NATIVE_PYTHON - $launcher $probe",
            ]),
            'Windows ARM64 must build and verify a native /MD C++ runtime probe in its own directory')
    stages = [
      "env = {key: os.environ[key] for key in ('SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP')}",
      "env['PATH'] = os.path.join(env['SYSTEMROOT'], 'System32')",
      "proof = b'STANDARD_USER_VERIFIED same_user=1 admin=0 elevated=0 integrity=medium'",
      'def launch(phase):',
      "child = subprocess.run([launcher, '--timeout-ms', '30000', '--', probe],",
      'cwd=probe.parent, env=env, stdin=subprocess.DEVNULL,',
      'capture_output=True, timeout=40, check=False)',
      'code = child.returncode & 0xFFFFFFFF',
      "print(f'ARM64 runtime {phase} exit=0x{code:08X}', flush=True)",
      'if child.stderr.splitlines()[:1] != [proof]:',
      "raise SystemExit(f'{phase} probe missing standard-user token proof')",
      "if phase == 'unbundled' and code == 0xC0000135:",
      'return',
      "if code != 0 or child.stdout.splitlines() != [b'ARM64_RUNTIME_OK']:",
      "raise SystemExit(f'{phase} ARM64 runtime probe failed')",
      "launch('unbundled')",
      "subprocess.run([sys.executable, 'scripts/windows_arm64_runtime.py', probe], check=True, timeout=90)",
      "launch('staged')",
    ]
    assert!(lines.reject(&:empty?).each_cons(stages.size).include?(stages),
            'Windows ARM64 must compare standard-user launches with a System32-only PATH and require successful staged output')
    native_python = steps.find { |step| step['name'] == 'Set up native ARM64 Python' }
    assert!(native_python && native_python.dig('with', 'python-version') == '3.13' &&
            checked_windows_commands?(lines, [
              "'@ | & $env:NATIVE_PYTHON - $launcher $probe",
              '& $env:NATIVE_PYTHON scripts/windows_fixture_access_probe.py --launcher $launcher --probe $probe',
            ]),
            'Windows ARM64 must verify fixture directory access with native Python 3.13 and the staged runtime probe')
  end

  python = arch == 'arm64' ? '& $env:NATIVE_PYTHON' : 'python3'
  lines = run.lines.map(&:strip)
  drive = lines.find { |line| line.start_with?("#{python} testapps/license_flavor_patch_test/tool/desktop_p4_e2e.py run --execute ") }
  assert!(gate['shell'] == 'pwsh' && drive &&
          drive.include?('--windows-p6-repair --standard-user-launcher "$env:P6_LAUNCHER_DIR/standard_user_launcher.exe"') &&
          drive.end_with?('--work $work --results $results 2>&1 | Tee-Object "$results.log"') &&
          checked_windows_commands?(lines, [
            drive,
            %Q{#{python} scripts/verify_native_desktop_arch.py --platform windows --arch #{arch} --require-native-host --lifecycle-report "$results/results.json"},
            %Q{#{python} scripts/verify_p6_acceptance_gate.py --require-in-place-repair --lifecycle "windows-#{arch}:hardened=$results/p6-lifecycle.json" --output "$results/p6-acceptance.json"},
            %Q{'@ | #{python} - "$results/p6-acceptance.json"},
          ]),
          "#{job_name} must run Windows P6 repair and validate P4 then P6 receipts with native Python")
  verify_desktop_repair_evidence!(gate, upload, platform, arch, job_name)
  assert!(cleanup_step['if'] == '${{ always() }}' && !cleanup_step['continue-on-error'] &&
          cleanup_step.fetch('run').include?('Remove-Item -Recurse -Force $env:P4_TRUST_DIR') &&
          cleanup_step.fetch('run').include?('Remove-Item -Recurse -Force $env:P6_LAUNCHER_DIR'),
          "#{job_name} must always remove disposable trust and the standard-user launcher")
end

# These standalone SDK tests exercise the actual loader, native page protection,
# resource cleanup, and (on Windows) an isolated no-opt-out ACG refusal process.
{ 'custom-dart-sdk' => ['linux', ''], 'custom-dart-sdk-windows' => ['windows', '.exe'] }.each do |job_name, (platform, suffix)|
  steps = jobs.fetch(job_name).fetch('steps')
  sdk_build = steps.index { |step| step['name'] == 'Build patched Dart SDK' }
  build = steps.index { |step| step['name'] == 'Build ELF memory loader test' }
  test = steps.index { |step| step['name'] == 'Run ELF memory loader test' }
  evidence = steps.index { |step| step['name'] == 'Upload ELF memory loader test evidence' }
  package = steps.index { |step| step['name'] == 'Package Dart SDK artifact' }
  assert!([sdk_build, build, test, evidence, package].all? && sdk_build < build && build < test && test < evidence && evidence < package, "#{platform} SDK loader build, execution and evidence must precede SDK packaging")
  [build, test].each do |index|
    step = steps.fetch(index)
    assert!(step['if'].nil? && !step['continue-on-error'] && step['working-directory'] == 'dart-sdk' && step.fetch('run').include?('set -euo pipefail'), "#{platform} loader gates must execute unconditionally in the SDK and propagate failures")
  end
  build_run = steps.fetch(build).fetch('run')
  test_run = steps.fetch(test).fetch('run')
  binary = "out/ReleaseX64/elf_loader_memory_test#{suffix}"
  normal = "#{binary} 2>&1 | tee \"$results/loader.log\""
  assert!(build_run.include?('ninja -C out/ReleaseX64 elf_loader_memory_test 2>&1 | tee "$results/build.log"') && build_run.include?('rm -f "$results/build.log" "$results/loader.log" "$results/acg-denial.log"'), "#{platform} SDK must build the real memory loader target with fresh logs")
  assert!(test_run.include?(normal) && test_run.include?(%q{tr -d '\r' < "$results/loader.log" | grep -Fx 'ELF memory loader tests passed'}), "#{platform} SDK must require actual successful memory loader execution")
  if platform == 'windows'
    denial = "#{binary} --acg-denial 2>&1 | tee \"$results/acg-denial.log\""
    assert!(test_run.include?(denial) && test_run.index(normal) < test_run.index(denial) && test_run.include?(%q{tr -d '\r' < "$results/acg-denial.log" | grep -Fx 'ELF memory loader ACG denial test passed'}), 'Windows SDK must require normal loading and actual ACG denial in separate fresh processes with no skip')
  end
  upload = steps.fetch(evidence)
  assert!(upload['if'].to_s.include?('always()') && upload['uses'] == 'actions/upload-artifact@v4' && upload.dig('with', 'name') == "#{platform}-elf-memory-loader-tests" && upload.dig('with', 'path') == "artifacts/#{platform}-elf-memory-loader-tests/", "#{platform} SDK loader evidence must always upload before packaging")
end
elf_loader_test_build = read_repo_file(repo_root, 'dart-sdk/runtime/bin/BUILD.gn')
assert!(elf_loader_test_build.include?('executable("elf_loader_memory_test")') && elf_loader_test_build.include?('"elf_loader_memory_test.cc"'), 'SDK memory loader gates must build the real standalone loader fault-test target')

assert!(
  run_text_by_job.fetch('android-engine').include?('verify_engine_args.sh') &&
    run_text_by_job.fetch('android-engine').include?('verify_dart_tool_sdk.sh') &&
    run_text_by_job.fetch('android-engine').include?('rustup target add aarch64-linux-android') &&
    run_text_by_job.fetch('android-engine').include?('--no-prebuilt-dart-sdk') &&
    run_text_by_job.fetch('android-engine').include?('flutter/engine/src/out/android_release_arm64/args.gn') &&
    run_text_by_job.fetch('android-engine').include?('dart_enable_aot_patching=true') &&
    run_text_by_job.fetch('android-engine').include?('dart_enable_shorebird_interpreter=false') &&
    run_text_by_job.fetch('android-engine').include?('shorebird_enable_aot_patching=true') &&
    run_text_by_job.fetch('android-engine').include?('shorebird_use_interpreter=false') &&
    run_text_by_job.fetch('android-engine').include?('flutter_prebuilt_dart_sdk=false') &&
    run_text_by_job.fetch('android-engine').include?('$out/clang_x64/gen_snapshot') &&
    run_text_by_job.fetch('android-engine').include?('$out/clang_x64/analyze_snapshot') &&
    run_text_by_job.fetch('android-engine').include?('mirror/shorebird/flutter_infra_release/flutter/${engine_revision}/android-arm64-release/artifacts.zip') &&
    run_text_by_job.fetch('android-engine').include?('mirror/shorebird/flutter_infra_release/flutter/${engine_revision}/android-arm64-release/symbols.zip'),
  'Android engine job must build and verify the native AOT patch runtime without DDM or interpreter mode'
)
assert!(
  jobs.fetch('web-sdk').fetch('if', '').to_s.include?('inputs.run_unsupported_web_build') &&
  run_text_by_job.fetch('web-sdk').include?('verify_engine_args.sh') &&
    run_text_by_job.fetch('web-sdk').include?('verify_dart_tool_sdk.sh') &&
    run_text_by_job.fetch('web-sdk').include?('sync_flutter_prebuilt_dart_sdk.sh linux-x64') &&
    run_text_by_job.fetch('web-sdk').include?('flutter/engine/src/out/wasm_release/args.gn') &&
    run_text_by_job.fetch('web-sdk').include?('dart_dynamic_modules=false') &&
    run_text_by_job.fetch('web-sdk').include?('flutter_prebuilt_dart_sdk=true') &&
    run_text_by_job.fetch('web-sdk').include?('mirror/shorebird/flutter_infra_release/flutter/${engine_revision}/flutter-web-sdk.zip'),
  'unsupported web SDK recipe must remain disabled while retaining explicit DDM safeguards'
)
assert!(
  run_text_by_job.fetch('macos-engine').include?('verify_engine_args.sh') &&
    run_text_by_job.fetch('macos-engine').include?('verify_dart_tool_sdk.sh') &&
    run_text_by_job.fetch('macos-engine').include?('--no-prebuilt-dart-sdk') &&
    run_text_by_job.fetch('macos-engine').include?('flutter/engine/src/out/macos_release_arm64/args.gn') &&
    run_text_by_job.fetch('macos-engine').include?('dart_enable_aot_patching=true') &&
    run_text_by_job.fetch('macos-engine').include?('dart_enable_shorebird_interpreter=true') &&
    run_text_by_job.fetch('macos-engine').include?('shorebird_enable_aot_patching=true') &&
    run_text_by_job.fetch('macos-engine').include?('shorebird_use_interpreter=false') &&
    run_text_by_job.fetch('macos-engine').include?('flutter_prebuilt_dart_sdk=false') &&
    run_text_by_job.fetch('macos-engine').include?('FlutterMacOS.framework.zip') &&
    run_text_by_job.fetch('macos-engine').include?('flutter_patched_sdk_product.zip') &&
    run_text_by_job.fetch('macos-engine').include?('mirror/shorebird/flutter_infra_release/flutter/${engine_revision}/darwin-arm64-release/FlutterMacOS.framework.zip'),
  'macOS engine artifact must include the bytecode interpreter without enabling DDM or the legacy native interpreter route, while leaving the shared patched SDK mirror path to linux-engine'
)
assert!(
  run_text_by_job.fetch('linux-runtime-smoke').include?('test -d flutter/engine/src/out/linux_release_x64') &&
    run_text_by_job.fetch('linux-runtime-smoke').include?('scripts/linux_runtime_patch_smoke.sh'),
  'Linux runtime smoke job must require linux_release_x64 and run scripts/linux_runtime_patch_smoke.sh'
)
assert!(
  run_text_by_job.fetch('android-runtime-smoke').include?('scripts/android_runtime_patch_smoke.sh'),
  'Android runtime smoke job must run scripts/android_runtime_patch_smoke.sh'
)

artifact_mirror_run_text = run_text_by_job.fetch('artifact-mirror')
assert!(
  jobs.fetch('artifact-mirror').fetch('steps').count do |step|
    step['uses'].to_s == 'actions/download-artifact@v4'
  end >= 6,
  'artifact-mirror must download mirror patch/metadata and engine artifact producers'
)
%w[
  mirror-*
  cli-*
  shorebird-server-*
  custom-dart-sdk-linux-x64
  custom-dart-sdk-macos-arm64
  linux-engine-x64
  android-engine-arm64
  ios-interpreter-engine
  macos-engine-arm64
].each do |download_name|
  assert!(
    jobs.fetch('artifact-mirror').fetch('steps').any? do |step|
      step['uses'].to_s == 'actions/download-artifact@v4' &&
        step.fetch('with', {}).values.any? { |value| value.to_s.include?(download_name) }
    end,
    "artifact-mirror must download #{download_name}"
  )
end
assert!(
  artifact_mirror_run_text.include?('./scripts/assemble_artifact_mirror.sh') &&
    artifact_mirror_run_text.include?('downloaded-artifacts') &&
    artifact_mirror_run_text.include?('mkdir -p mirror-input') &&
    artifact_mirror_run_text.include?('cp -al downloaded-artifacts/mirror-* mirror-input/') &&
    artifact_mirror_run_text.include?('cp -al downloaded-artifacts/linux-engine-x64 mirror-input/') &&
    artifact_mirror_run_text.include?('cp -al downloaded-artifacts/android-engine-arm64 mirror-input/') &&
    artifact_mirror_run_text.include?('cp -al downloaded-artifacts/ios-interpreter-engine mirror-input/') &&
    artifact_mirror_run_text.include?('cp -al downloaded-artifacts/macos-engine-arm64 mirror-input/') &&
    artifact_mirror_run_text.match?(
      %r{\./scripts/assemble_artifact_mirror\.sh\s+\\\n\s+mirror-input\s+\\\n\s+artifacts/open-shorebird-artifact-mirror}
    ) &&
    artifact_mirror_run_text.include?('artifacts/open-shorebird-artifact-mirror') &&
    artifact_mirror_run_text.include?('tar -C artifacts -czf open-shorebird-artifact-mirror.tar.gz open-shorebird-artifact-mirror') &&
    artifact_mirror_run_text.include?('python3 scripts/safe_extract_tar.py open-shorebird-artifact-mirror.tar.gz "$mirror_extract_dir"') &&
    artifact_mirror_run_text.include?('open-shorebird-artifact-mirror.tar.gz.sha256') &&
    artifact_mirror_run_text.include?('validate_artifact_mirror.py "$mirror_extract_dir/open-shorebird-artifact-mirror"') &&
    artifact_mirror_run_text.include?('scripts/write_release_manifest.py') &&
    artifact_mirror_run_text.include?('scripts/validate_release_manifest.py') &&
    artifact_mirror_run_text.include?('"$manifest_input"') &&
    artifact_mirror_run_text.include?('open-shorebird-release-manifest.json') &&
    artifact_mirror_run_text.include?('open-shorebird-release-manifest.json.sha256') &&
    artifact_mirror_run_text.include?('--github-sha "${{ github.sha }}"'),
  'artifact-mirror must assemble, archive, checksum, and manifest a publishable mirror root'
)
%w[
  cli-linux-x64/*open-shorebird-cli-linux-x64.tar.gz
  cli-macos-x64/*open-shorebird-cli-macos-x64.tar.gz
  cli-macos-arm64/*open-shorebird-cli-macos-arm64.tar.gz
  cli-windows-x64/*open-shorebird-cli-windows-x64.tar.gz
  shorebird-server-linux-amd64/*shorebird-server-linux-amd64.tar.gz
  shorebird-server-linux-arm64/*shorebird-server-linux-arm64.tar.gz
  shorebird-server-darwin-amd64/*shorebird-server-darwin-amd64.tar.gz
  shorebird-server-darwin-arm64/*shorebird-server-darwin-arm64.tar.gz
  shorebird-server-windows-amd64/*shorebird-server-windows-amd64.tar.gz
  custom-dart-sdk-linux-x64/*custom-dart-sdk-linux-x64.tar.gz
  custom-dart-sdk-macos-arm64/*custom-dart-sdk-macos-arm64.tar.gz
  linux-engine-x64/*linux-engine-x64.tar.gz
  android-engine-arm64/*android-engine-arm64.tar.gz
  ios-interpreter-engine/*ios-interpreter-engine.tar.gz
  macos-engine-arm64/*macos-engine-arm64.tar.gz
  mirror-patch-linux-x64.zip/*patch-linux-x64.zip
  mirror-patch-darwin-x64.zip/*patch-darwin-x64.zip
  mirror-patch-darwin-arm64.zip/*patch-darwin-arm64.zip
  mirror-patch-windows-x64.zip/*patch-windows-x64.zip
  mirror-metadata/*artifacts_manifest.yaml
  open-shorebird-artifact-mirror/*open-shorebird-artifact-mirror.tar.gz
].each do |required_glob|
  assert!(
    artifact_mirror_run_text.include?("--require '#{required_glob}'"),
    "artifact-mirror release manifest must require #{required_glob}"
  )
end
%w[
  artifacts_manifest.yaml
  patch-linux-x64.zip
  patch-darwin-x64.zip
  patch-darwin-arm64.zip
  patch-windows-x64.zip
  android-arm64-release/artifacts.zip
  android-arm64-release/symbols.zip
  linux-x64-release/artifacts.zip
  linux-x64-release/linux-x64-flutter-gtk.zip
  ios-release/artifacts.zip
  darwin-arm64-release/FlutterMacOS.framework.zip
  flutter_patched_sdk_product.zip
].each do |required_path|
  assert!(
    artifact_mirror_run_text.include?(required_path),
    "artifact-mirror archive smoke must verify #{required_path}"
  )
end

expected_maven_overrides = %w[flutter_embedding_release arm64_v8a_release armeabi_v7a_release x86_64_release].product(%w[jar pom maven-metadata.xml], ['', '.sha1']).map do |artifact, extension, checksum|
  "download.flutter.io/io/flutter/#{artifact}/1.0.0-$engine/#{artifact}-1.0.0-$engine.#{extension}#{checksum}"
end
assert!(maven_overrides.sort == expected_maven_overrides.sort, 'Maven overrides must include every supported Android JAR/POM/metadata and SHA-1 route')
assert!(run_text_by_job.fetch('android-engine').include?('flutter/shell/platform/android:android_jar') && run_text_by_job.fetch('android-engine').include?('scripts/package_android_maven.py') && run_text_by_job.fetch('android-engine').include?('--include-embedding'), 'Android jobs must package real built ABI/embedding JARs through the public Flutter POM generator')
android_package = jobs.fetch('android-engine').fetch('steps').find { |step| step['name'] == 'Package Android engine artifacts' }.fetch('run')
reclaim = android_package.index('rm -rf -- "$out"')
archive = android_package.index('tar -C artifacts -czf android-engine-')
release_staging = android_package.index('rm -rf -- artifacts/android-engine')
extract = android_package.index('tar -C "$engine_extract_dir" -xzf')
assert!([reclaim, archive, release_staging, extract].all? && android_package.index('python3 scripts/package_android_maven.py') < reclaim && android_package.index('cat > artifacts/android-engine/manifest.json') < reclaim && reclaim < archive && archive < release_staging && release_staging < extract, 'Android packaging must finish staging before reclaiming build output, then release staging before archive verification')
assert!(android_package.include?('flutter/engine/src/out/android_release_arm|flutter/engine/src/out/android_release_arm64|flutter/engine/src/out/android_release_x64)') && !android_package[(reclaim + 'rm -rf -- "$out"'.length)..].match?(/\$(?:out\b|\{out\})/), 'Android cleanup must be bounded to known build paths and no later step may consume them')
assert!(run_text_by_job.fetch('source-checks').include?('python3 scripts/verify_android_maven.py'), 'source checks must exercise Maven POM generation and hashes')
assert!(run_text_by_job.fetch('server-artifacts').include?('./scripts/run_server_client_smoke.sh') && step_uses(jobs.fetch('server-artifacts'), 'dart-lang/setup-dart@v1'), 'Linux server CI must run the real Dart client smoke')
assert!(artifact_mirror_run_text.include?('cp -al downloaded-artifacts/. "$manifest_input/"'), 'release assembly must hard-link downloaded assets rather than duplicate all platform archives')

# New native coverage must be built, downloaded, and included in the release
# manifest. Requiring the exact names prevents matrix drift from falling back.
{
  'custom-dart-sdk-macos-x64' => ['custom-dart-sdk-macos-x64'],
  'custom-dart-sdk-windows' => ['custom-dart-sdk-windows-x64'],
  'android-engine' => %w[android-engine-arm android-engine-arm64 android-engine-x64],
  'macos-engine' => %w[macos-engine-arm64 macos-engine-x64],
  'macos-engine-universal' => ['macos-engine-universal'],
  'windows-engine' => ['windows-engine-x64'],
  'android-host-tools' => %w[darwin-x64 windows-x64].product(%w[arm arm64 x64]).map { |host, arch| "android-host-tools-#{host}-#{arch}" },
}.each do |job_name, artifacts|
  artifacts.each do |artifact|
    assert!(upload_names(jobs.fetch(job_name)).include?(artifact), "#{job_name} must upload #{artifact}")
    assert!(artifact_mirror_run_text.include?("--require '#{artifact}/*#{artifact}.tar.gz'"), "release manifest must require #{artifact}")
  end
end
%w[android-engine macos-engine macos-engine-tests macos-engine-tests-verify android-host-tools].each do |name|
  assert!(jobs.dig(name, 'strategy', 'fail-fast') == false, "#{name} must complete independent platform matrix members")
end
assert!(matrix_entries(jobs.fetch('android-engine')).map { |entry| entry.fetch('arch') }.sort == %w[arm arm64 x64], 'Android engine matrix must build all three supported ABIs')
assert!(matrix_entries(jobs.fetch('android-host-tools')).length == 6, 'Android host snapshotters must cover both macOS/Windows hosts and all three ABIs')
%w[custom-dart-sdk custom-dart-sdk-macos custom-dart-sdk-macos-x64].each do |name|
  regression = name == 'custom-dart-sdk' ? 'scripts/verify_encrypted_aot_runtime.py' : 'tools/test_aot_bytecode_patch.py --build-dir'
  assert!(run_text_by_job.fetch(name).include?('dart_engine_aot_shared') && run_text_by_job.fetch(name).include?(regression), "#{name} must exercise actual unannotated AOT bytecode replacement")
end
%w[custom-dart-sdk-macos custom-dart-sdk-macos-x64].each do |name|
  build_dir = name == 'custom-dart-sdk-macos' ? 'xcodebuild/ReleaseARM64' : 'xcodebuild/ReleaseX64'
  steps = jobs.fetch(name).fetch('steps')
  bytecode = steps.index { |step| step['run'].to_s.include?('test_aot_bytecode_patch.py') }
  direct = steps.index { |step| step['run'] == "python3 dart-sdk/tools/test_aot_patchable_direct_calls.py --build-dir dart-sdk/#{build_dir}" }
  assert!(bytecode && direct && bytecode < direct, "#{name} must run the patchable direct-call regression after the bytecode replacement regression")
end
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile dart-sdk/tools/test_aot_patchable_direct_calls.py'), 'source checks must syntax-check the patchable direct-call harness')
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile dart-sdk/tools/test_aot_structural_public_api.py'), 'source checks must syntax-check the structural public dart: API harness')
macos_steps = jobs.fetch('custom-dart-sdk-macos').fetch('steps')
public_api = macos_steps.map { |step| step['run'].to_s }.select { |run| run.start_with?('python3 dart-sdk/tools/test_aot_structural_public_api.py --build-dir dart-sdk/xcodebuild/ReleaseARM64') }
assert!(public_api.length == 2 && public_api.any? { |run| run.end_with?('--product') }, 'custom-dart-sdk-macos must run the structural public dart: API regression in both modes')
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile dart-sdk/tools/test_aot_structural_closed_world.py'), 'source checks must syntax-check the structural closed-world harness')
%w[custom-dart-sdk-macos custom-dart-sdk-macos-x64].each do |name|
  build_dir = name == 'custom-dart-sdk-macos' ? 'xcodebuild/ReleaseARM64' : 'xcodebuild/ReleaseX64'
  closed_world = jobs.fetch(name).fetch('steps').map { |step| step['run'].to_s }.select { |run| run.start_with?("python3 dart-sdk/tools/test_aot_structural_closed_world.py --build-dir dart-sdk/#{build_dir}") }
  assert!(closed_world.length == 2 && closed_world.any? { |run| run.end_with?('--product') }, "#{name} must run the structural closed-world devirtualization regression in both modes")
end
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile dart-sdk/tools/test_aot_structural_smi_cast.py'), 'source checks must syntax-check the structural Smi cast harness')
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile scripts/verify_vm_offsets.py'), 'source checks must syntax-check the VM offsets verifier')
%w[custom-dart-sdk-macos custom-dart-sdk-macos-x64].each do |name|
  build_dir = name == 'custom-dart-sdk-macos' ? 'xcodebuild/ReleaseARM64' : 'xcodebuild/ReleaseX64'
  smi_cast = jobs.fetch(name).fetch('steps').map { |step| step['run'].to_s }.select { |run| run.start_with?("python3 dart-sdk/tools/test_aot_structural_smi_cast.py --build-dir dart-sdk/#{build_dir}") }
  assert!(smi_cast.length == 2 && smi_cast.any? { |run| run.end_with?('--product') }, "#{name} must run the structural Smi cast regression in both modes")
end
offsets_job = jobs.fetch('verify-vm-offsets')
offsets_runs = job_runs(offsets_job).join("\n")
assert!(offsets_job['name'] == 'Verify VM runtime offsets' && offsets_job['needs'] == 'source-checks' && offsets_job['runs-on'] == 'ubuntu-latest', 'VM offsets verification must run on ubuntu-latest after source-checks')
assert!(offsets_job['timeout-minutes'].to_i.between?(60, 360), 'VM offsets verification needs a bounded timeout')
assert!(offsets_runs.include?('gclient sync --no-history') && offsets_runs.include?('./scripts/write_gclient.sh linux') && offsets_runs.include?('python3 scripts/verify_vm_offsets.py --dart-sdk dart-sdk --emit-dir vm-offsets-regenerated') && offsets_runs.include?('python3 scripts/verify_vm_offsets.py --self-test'), 'VM offsets verification must sync the SDK toolchain and run the extractor comparison')
verify_vm_offsets = read_repo_file(repo_root, 'scripts/verify_vm_offsets.py')
assert!(verify_vm_offsets.include?('dart_enable_aot_patching=true') && verify_vm_offsets.include?('dart_enable_shorebird_interpreter=true') && verify_vm_offsets.include?('DART_SHOREBIRD_INTERPRETER') && verify_vm_offsets.include?('vm_offsets.g.dart') && verify_vm_offsets.include?("CI_ARCHS = ['simarm', 'ia32', 'simriscv32', 'simarm64']"), 'VM offsets verifier must build with the interpreter GN args, handle the interpreter conditional and cover the 32-bit blocks plus the arm64 control')
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile dart-sdk/tools/test_aot_structural_compile_smoke.py'), 'source checks must syntax-check the structural compile smoke harness')
%w[custom-dart-sdk-macos custom-dart-sdk-macos-x64].each do |name|
  build_dir = name == 'custom-dart-sdk-macos' ? 'xcodebuild/ReleaseARM64' : 'xcodebuild/ReleaseX64'
  smoke = jobs.fetch(name).fetch('steps').map { |step| step['run'].to_s }.select { |run| run.start_with?("python3 dart-sdk/tools/test_aot_structural_compile_smoke.py --build-dir dart-sdk/#{build_dir}") }
  assert!(smoke.length == 2 && smoke.any? { |run| run.end_with?('--product') }, "#{name} must run the structural gen_snapshot compile smoke in both modes")
end
assert!(run_text_by_job.fetch('custom-dart-sdk').include?('dart-sdk/bin/dart pub get'), 'encrypted runtime gate requires the real public envelope producer')
{
  'custom-dart-sdk' => 'out/ReleaseX64/dart-sdk/bin/dart',
  'custom-dart-sdk-macos' => 'xcodebuild/ReleaseARM64/dart-sdk/bin/dart',
  'custom-dart-sdk-macos-x64' => 'xcodebuild/ReleaseX64/dart-sdk/bin/dart',
  'custom-dart-sdk-windows' => 'out/ReleaseX64/dart-sdk/bin/dart.exe',
}.each do |name, sdk_path|
  steps = jobs.fetch(name).fetch('steps')
  build = steps.index { |step| step['name'] == 'Build patched Dart SDK' }
  tooling = steps.index { |step| step['name'] == 'Verify built SDK developer tools' }
  package = steps.index { |step| step['name'] == 'Package Dart SDK artifact' }
  assert!(build && tooling && package && build < tooling && tooling < package, "#{name} must check developer tools after building and before packaging")
  assert!(steps.fetch(tooling).fetch('run').include?("scripts/verify_dart_sdk_tooling.py --dart \"$PWD/dart-sdk/#{sdk_path}\""), "#{name} must exercise its own production SDK for offline pub, dart run, and default-TFA exe compilation")
end
assert!(
  run_text_by_job.fetch('android-engine').include?('cp flutter/engine/src/flutter/shell/common/shorebird/shorebird_patch_encryption.h artifacts/android-engine/') &&
    run_text_by_job.fetch('android-engine').include?('archive.read("shorebird_patch_encryption.h") != expected') &&
    run_text_by_job.fetch('android-engine').include?('cp artifacts/android-engine/artifacts.zip "$mirror_root/artifacts.zip"'),
  'every Android ABI must publish and verify the canonical encryption registration header in its archive and mirrored artifacts.zip'
)
%w[linux-engine windows-engine linux-engine-arm64 windows-engine-arm64].each do |name|
  steps = jobs.fetch(name).fetch('steps')
  restore = steps.index { |step| step['run'] == 'python3 scripts/prepare_flutter_version_tag.py flutter' }
  prepare = steps.index { |step| step['name'].to_s.match?(/Prepare (Linux|Windows) encrypted lifecycle tools/) }
  assert!(restore && prepare && restore < prepare, "#{name} must restore the verified canonical Flutter version tag before lifecycle preparation")
end
assert!(run_text_by_job.fetch('source-checks').include?('python3 scripts/test_prepare_flutter_version_tag.py -v'), 'source checks must exercise Flutter tag identity and ancestry rejection')

%w[linux-engine android-engine ios-engine macos-engine macos-engine-universal windows-engine].each do |name|
  assert!(run_text_by_job.fetch(name).include?('shorebird_set_patch_decryption_key_provider'), "#{name} must verify the actual linked engine exports the patch decryption key registration API")
end
%w[linux-engine android-engine].each do |name|
  assert!(run_text_by_job.fetch(name).include?('readelf --wide --dyn-syms "$engine_library"') && run_text_by_job.fetch(name).include?('$7 != "UND"'), "#{name} must require a defined ELF dynamic export")
end
%w[ios-engine macos-engine].each do |name|
  assert!(run_text_by_job.fetch(name).include?('nm -gU "$engine_library"'), "#{name} must require a defined external Mach-O export")
end
assert!(run_text_by_job.fetch('macos-engine-universal').include?('nm -arch "$engine_arch" -gU') && run_text_by_job.fetch('macos-engine-universal').include?('for engine_arch in arm64 x86_64'), 'both universal macOS slices must retain the provider export')
assert!(run_text_by_job.fetch('windows-engine').include?('getattr(library, "shorebird_set_patch_decryption_key_provider")'), 'Windows must resolve the public provider API from the packaged loaded DLL')
%w[custom-dart-sdk-windows windows-engine android-host-tools].each do |name|
  steps = jobs.fetch(name).fetch('steps')
  install = steps.index { |step| step['name'] == 'Install depot_tools' }
  bootstrap = steps.index { |step| step['name'] == 'Bootstrap Windows depot_tools' }
  sync = steps.index { |step| step['name'] == 'gclient sync' }
  assert!(install && bootstrap && sync && install < bootstrap && bootstrap < sync, "#{name} must bootstrap the public Windows Git/Python wrappers before gclient sync")
  run = steps.fetch(bootstrap).fetch('run')
  assert!(run.include?('depot_tools\\bootstrap\\win_tools.bat') && run.include?("subprocess.check_call(['git.bat', '--version'])"), "#{name} must generate and exercise the real depot_tools git.bat wrapper")
  assert!(run.include?('python3_bin_reldir.txt') && run.include?('native python3.exe for GN') && run.include?('$pythonBin | Out-File -Append -Encoding utf8 $env:GITHUB_PATH'), "#{name} must expose the bootstrapped native Python executable to GN")
end
assert!(!workflow_text.match?(%r{flutter/tools/const_finder\b|const_finder\.dart\.snapshot|\bfont_dart\b}),
        'Remove the obsolete const finder target and snapshot probes. Flutter now reads recorded_uses.json.')
{
  'linux-engine' => %w[linux-x64],
  'linux-engine-arm64' => %w[linux-arm64],
  'macos-engine' => %w[darwin-arm64 darwin-x64],
  'windows-engine' => %w[windows-x64],
  'windows-engine-arm64' => %w[windows-arm64],
}.each do |name, hosts|
  job = jobs.fetch(name)
  steps = job.fetch('steps')
  build = steps.find { |step| step['name'].to_s.match?(/^Build (Linux|macOS|Windows) engine$/) }
  package = steps.find { |step| step['name'].to_s.match?(/^Package (Linux|macOS|Windows) engine artifacts$/) }
  assert!([build, package].all? { |step| step && !step.key?('if') && !step['continue-on-error'] } &&
          build.fetch('run').split.include?('flutter/tools/font_subset:font_subset'),
          "#{name} must build and package the font subsetter")
  artifact = "artifacts/#{name.delete_suffix('-arm64')}/font-subset.zip"
  run = package.fetch('run')
  hosts.each do |host|
    path = "flutter_infra_release/flutter/$engine/#{host}/font-subset.zip"
    assert!(generated_artifact_overrides.include?(path) &&
            matrix_texts(run, job).any? { |text| text.include?(%Q(font_zip="$out/zip_archives/#{host}/font-subset.zip")) },
            "#{host} must package the matching font subset archive for the custom SDK mirror")
  end
  python = name == 'windows-engine-arm64' ? '"$NATIVE_PYTHON"' : 'python3'
  command = %Q(#{python} - #{artifact} "$font_smoke_dir" <<'PYFONT')
  smoke = run[/^#{Regexp.escape(command)}\n(.*?)^PYFONT$/m, 1].to_s.lines.map(&:strip)
  executable = name.start_with?('windows-') ? 'font-subset.exe' : 'font-subset'
  assert!(run.include?('set -euo pipefail') && run.include?(%Q(cp "$font_zip" #{artifact})) &&
          smoke.include?(%Q(executable = "#{executable}")) &&
          smoke.include?('if archive.getinfo(executable).file_size == 0:') &&
          smoke.include?('raise SystemExit(f"empty font tool: {executable}")') &&
          smoke.include?('if not archive.read("LICENSE.font_subset.md").strip():') &&
          smoke.include?('raise SystemExit("empty font subset license")') &&
          smoke.include?('binary = Path(archive.extract(executable, work))'),
          "#{name} must check the packaged font subsetter and its license")
  assert!(smoke.include?('source_font = Path("flutter/engine/src/flutter/txt/third_party/fonts/Roboto-Regular.ttf").resolve()') &&
          smoke.include?('subprocess.run([str(binary.resolve()), str(output_font), str(source_font)],') &&
          smoke.include?('input="65 66\n", text=True, check=True)') &&
          smoke.include?('if not 0 < output_font.stat().st_size < source_font.stat().st_size:') &&
          smoke.include?('raise SystemExit("font subset did not produce a smaller non-empty font")'),
          "#{name} must run the packaged font subsetter on Roboto and verify a smaller non-empty font")
end
windows_sdk_versions = %w[
  dart-sdk/build/vs_toolchain.py
  dart-sdk/build/toolchain/win/setup_toolchain.py
].map do |path|
  read_repo_file(repo_root, path)[/^SDK_VERSION = ['"]([^'"]+)['"]$/, 1]
end
assert!(windows_sdk_versions.all? && windows_sdk_versions.uniq.length == 1, 'Dart Windows toolchain SDK_VERSION declarations must agree')
windows_sdk_generate = jobs.fetch('custom-dart-sdk-windows').fetch('steps').find { |step| step['name'] == 'Generate patched Dart SDK build files' }.fetch('run')
assert!(windows_sdk_generate.include?('gn.RunGnOnConfiguredConfigurations(options, dict(os.environ))') && windows_sdk_generate.include?("sys.argv[0] = 'tools/gn.py'"), 'Windows SDK GN must preserve its source root and inherit native Python PATH and Visual Studio environment through the public build helper')
windows_engine_build = jobs.fetch('windows-engine').fetch('steps').find { |step| step['name'] == 'Build Windows engine' }
assert!(windows_engine_build.fetch('shell') == 'pwsh' && windows_engine_build.fetch('run').include?('Get-Command link.exe -All -CommandType Application') && windows_engine_build.fetch('run').include?('$linker.StartsWith($env:GYP_MSVS_OVERRIDE_PATH'), 'Windows engine updater must use the native Visual Studio linker rather than Git Bash GNU link.exe')
[['windows-engine', 'Hostx64\\x64'], ['windows-engine-arm64', 'HostARM64\\ARM64']].each do |linker_job, linker_dir|
  linker_run = jobs.fetch(linker_job).fetch('steps').find { |step| step['name'] == 'Build Windows engine' }.fetch('run')
  assert!(linker_run.include?("'bin\\#{linker_dir}'") && linker_run.include?('$candidates.Count -ne 1') && linker_run.include?('$env:VCToolsInstallDir'),
          "#{linker_job} must resolve exactly one MSVC link.exe for its host/target and fail on zero or several candidates")
end
%w[windows linux].each do |lp|
  [['', lp == 'windows' ? 'windows-engine' : 'linux-engine'], ['_arm64', lp == 'windows' ? 'windows-engine-arm64' : 'linux-engine-arm64']].each do |sfx, jn|
    job_steps = jobs.fetch(jn).fetch('steps')
    %w[provider lifecycle].each do |kind|
      sid = "#{lp}_native_#{kind}#{sfx}"
      assert!(job_steps.any? { |step| step['id'] == sid } && job_steps.any? { |step| step['if'] == "${{ always() && steps.#{sid}.outcome != 'skipped' }}" && step.dig('with', 'if-no-files-found') == 'error' },
              "#{jn} #{kind} evidence upload must be skipped only when its producing step was skipped and must still require files")
    end
  end
end
windows_configure = jobs.fetch('windows-engine').fetch('steps').find { |step| step['name'] == 'Configure Windows engine' }.fetch('run')
assert!(windows_configure.include?('--windows-cpu=x64') && !windows_configure.match?(/--windows(?:\s|$)/), 'native Windows engine must use the host recipe so Flutter applies its ANGLE Vulkan dependency mappings')
assert!(flutter_engine_archives_build.include?('if (build_analyze_snapshot) {') && read_repo_file(repo_root, 'flutter/engine/src/flutter/BUILD.gn').include?('if (build_analyze_snapshot) {'), 'global host artifact groups must exclude Dart analyzers unsupported on 32-bit Windows Android toolchains')
{
  'custom-dart-sdk' => 'out/ReleaseX64',
  'custom-dart-sdk-macos' => 'xcodebuild/ReleaseARM64',
  'custom-dart-sdk-macos-x64' => 'xcodebuild/ReleaseX64',
}.each do |name, build_dir|
  steps = jobs.fetch(name).fetch('steps')
  startup = steps.index { |step| step['name'] == 'Run PRODUCT no-TFA startup regression' }
  structural = steps.index { |step| step['name'] == 'Run boot-time structural patch regression' }
  product_structural = steps.index { |step| step['name'] == 'Run PRODUCT structural patch regression' }
  full_replacement = steps.index { |step| step['name'] == 'Run PRODUCT full replacement regression' }
  package = steps.index { |step| step['name'] == 'Package Dart SDK artifact' }
  assert!(structural && package && structural < package && steps.fetch(structural).fetch('run').include?("test_aot_structural_patch.py --build-dir dart-sdk/#{build_dir}"), "#{name} must run the actual structural no-JIT harness before publishing its SDK")
  assert!(run_text_by_job.fetch(name).include?('dart_engine_aot_shared'), "#{name} structural harness requires the native AOT embedding library")
  assert!(product_structural && package && product_structural < package && steps.fetch(product_structural).fetch('run').include?("test_aot_structural_patch.py --build-dir dart-sdk/#{build_dir} --product"), "#{name} must prove structural replacement through the production AOT embedding library")
  assert!(full_replacement && package && full_replacement < package && steps.fetch(full_replacement).fetch('run').include?("test_aot_full_replacement.py --build-dir dart-sdk/#{build_dir} --product"), "#{name} must prove the experimental full-domain profile through the production AOT embedding library")
  assert!(startup && package && startup < package && steps.fetch(startup).fetch('run').include?("test_aot_no_tfa_startup.py --build-dir dart-sdk/#{build_dir}"), "#{name} must exercise PRODUCT standalone no-TFA bootstrap before publishing its SDK")
  prerequisite_tests = {
    'Run PRODUCT interpreter metadata regression' => 'test_aot_product_metadata.py',
    'Run PRODUCT host resolver regression' => 'test_aot_host_resolvers.py',
  }
  if name == 'custom-dart-sdk-macos'
    prerequisite_tests['Run interpreter native-call regression'] = 'test_interpreter_ffi_calls.py'
    prerequisite_tests['Run PRODUCT interpreter native-call regression'] = 'test_aot_product_ffi.py'
    prerequisite_tests['Run PRODUCT interpreter callback regression'] = 'test_aot_product_ffi_callbacks.py'
    assert!(steps.find { |step| step['name'] == 'Build patched Dart SDK' }.fetch('run').split.include?('product_ffi_test'), 'macOS ARM64 must build the PRODUCT interpreter native-call harness')
    assert!(steps.find { |step| step['name'] == 'Build patched Dart SDK' }.fetch('run').split.include?('product_ffi_callback_test'), 'macOS ARM64 must build the PRODUCT interpreter callback harness')
    assert!(steps.find { |step| step['name'] == 'Build patched Dart SDK' }.fetch('run').split.include?('product_full_ffi_test'), 'macOS ARM64 must build the PRODUCT full replacement FFI harness')
    encrypted_ffi = steps.index { |step| step['name'] == 'Run PRODUCT encrypted full replacement FFI regression' }
    encryption_tools = steps.index { |step| step['name'] == 'Resolve public encryption tooling' }
    assert!(encryption_tools && encrypted_ffi && package && encryption_tools < encrypted_ffi && encrypted_ffi < package, 'macOS ARM64 must resolve the real producer and prove encrypted full replacement FFI before publishing')
    ffi_run = steps.fetch(encrypted_ffi).fetch('run')
    assert!(ffi_run.include?('scripts/verify_encrypted_aot_runtime.py --full-replacement-ffi') && ffi_run.include?("--build-dir dart-sdk/#{build_dir}") && ffi_run.include?("--tooling-dart dart-sdk/#{build_dir}/dart-sdk/bin/dart"), 'macOS ARM64 full FFI must use the real encryption producer and matching PRODUCT artifacts')
  end
  prerequisite_tests.each do |step_name, harness|
    regression = steps.index { |step| step['name'] == step_name }
    assert!(regression && package && regression < package && steps.fetch(regression).fetch('run').include?("#{harness} --build-dir dart-sdk/#{build_dir}"), "#{name} must run #{harness} before publishing its SDK")
  end
  %w[dart dartvm product_metadata_test gen_snapshot_product dartaotruntime_product vm_platform_product dart_engine_aot_shared_product].each do |target|
    assert!(steps.find { |step| step['name'] == 'Build patched Dart SDK' }.fetch('run').split.include?(target), "#{name} standalone startup harness requires explicit #{target} build output")
  end
end
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile dart-sdk/tools/test_aot_structural_patch.py'), 'source checks must syntax-check the structural runtime harness')
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile dart-sdk/tools/test_aot_full_replacement.py'), 'source checks must syntax-check the full replacement runtime harness')
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile dart-sdk/tools/test_aot_no_tfa_startup.py'), 'source checks must syntax-check the PRODUCT standalone startup harness')
%w[test_aot_product_metadata.py test_aot_host_resolvers.py test_interpreter_ffi_calls.py test_aot_product_ffi.py test_aot_product_ffi_callbacks.py test_aot_full_replacement_ffi.py].each do |harness|
  assert!(run_text_by_job.fetch('source-checks').include?("python3 -m py_compile dart-sdk/tools/#{harness}"), "source checks must syntax-check #{harness}")
end
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile testapps/license_flavor_patch_test/tool/ios_device_e2e.py') && run_text_by_job.fetch('source-checks').include?('python3 -m unittest discover -s testapps/license_flavor_patch_test/tool -p test_ios_device_e2e.py -v'), 'Source checks must validate the physical iOS fixture report and export gates without device access')
assert!(!run_text_by_job.fetch('custom-dart-sdk-windows').include?('test_aot_no_tfa_startup.py'), 'Windows compile/tooling evidence must remain distinct from the unsupported PRODUCT startup harness')
assert!(run_text_by_job.fetch('custom-dart-sdk').include?('scripts/verify_encrypted_aot_runtime.py --structural') && run_text_by_job.fetch('custom-dart-sdk').include?('--tooling-dart dart-sdk/out/ReleaseX64/dart-sdk/bin/dart'), 'Linux SDK must prove encrypted structural replacement through the real producer and native runtime')
linux_sdk_steps = jobs.fetch('custom-dart-sdk').fetch('steps')
full_encrypted = linux_sdk_steps.index { |step| step['name'] == 'Run PRODUCT encrypted full replacement regression' }
product_encrypted = linux_sdk_steps.index { |step| step['name'] == 'Run PRODUCT encrypted structural patch regression' }
linux_sdk_package = linux_sdk_steps.index { |step| step['name'] == 'Package Dart SDK artifact' }
assert!(full_encrypted && linux_sdk_package && full_encrypted < linux_sdk_package && linux_sdk_steps.fetch(full_encrypted).fetch('run').include?('scripts/verify_encrypted_aot_runtime.py --full-replacement --product'), 'Linux SDK must prove encrypted full-domain replacement before publishing')
assert!(product_encrypted && linux_sdk_package && product_encrypted < linux_sdk_package && linux_sdk_steps.fetch(product_encrypted).fetch('run').include?('scripts/verify_encrypted_aot_runtime.py --structural --product'), 'Linux SDK must prove encrypted structural replacement with the PRODUCT runtime and snapshotter before publishing')
assert!(!run_text_by_job.fetch('custom-dart-sdk-windows').include?('test_aot_structural_patch.py'), 'Windows compilation/tooling evidence must remain distinct from the unsupported PE structural harness')
assert!(inputs.dig('windows_heavy_runner', 'default') == 'windows-2022', 'Windows heavy jobs must select the VS2022 image supported by the Dart/Chromium toolchain')
%w[custom-dart-sdk-windows windows-engine android-host-tools].each do |name|
  assert!(jobs.dig(name, 'env', 'DEPOT_TOOLS_WIN_TOOLCHAIN') == '0' && jobs.dig(name, 'env', 'MSYS') == 'winsymlinks:nativestrict', "#{name} must use the installed public Windows toolchain and native directory links")
end
%w[linux-engine android-engine ios-engine macos-engine macos-engine-tests windows-engine android-host-tools].each do |name|
  assert!(step_uses(jobs.fetch(name), 'dtolnay/rust-toolchain@stable'), "#{name} must select stable Rust before installing targets")
end
assert!(run_text_by_job.fetch('macos-engine-universal').include?('create_macos_framework.py') && run_text_by_job.fetch('macos-engine-universal').include?('lipo macos-composed/framework/FlutterMacOS.framework/Versions/A/FlutterMacOS -verify_arch arm64') && run_text_by_job.fetch('macos-engine-universal').include?('lipo macos-composed/framework/FlutterMacOS.framework/Versions/A/FlutterMacOS -verify_arch x86_64'), 'macOS assembly must compose and verify a universal framework')

assert!(
  !workflow_text.match?(/\bdart_dynamic_modules\s*=\s*true\b/),
  'workflow must not enable DART_DYNAMIC_MODULES'
)
assert!(
  !workflow_text.include?('aot-tools.dill'),
  'workflow must not publish the legacy closed/native AOT tools artifact'
)
assert!(
  !workflow_text.include?('shasum'),
  'workflow must use scripts/write_sha256.sh instead of runner-specific shasum'
)
assert!(
  workflow_text.include?('scripts/write_sha256.sh'),
  'workflow must use the workspace checksum helper'
)


# Native ARM64 producers use official native runner labels. Never accept an x64
# runner plus an ARM64 filename as proof of native execution.
arm64_labels = { 'linux' => 'ubuntu-24.04-arm', 'windows' => 'windows-11-vs2026-arm' }
arm64_labels.each do |platform, label|
  sdk_job = "custom-dart-sdk-#{platform}-arm64"
  engine_job = "#{platform}-engine-arm64"
  [sdk_job, engine_job].each do |name|
    assert!(jobs.key?(name), "missing native ARM64 producer #{name}")
    job = jobs.fetch(name)
    runs = job_runs(job).join("\n")
    assert!(job['runs-on'] == label, "#{name} must use the verified native ARM64 runner #{label}")
    if platform == 'windows'
      assert!(job.dig('env', 'GYP_MSVS_VERSION') == '2026', "#{name} must align the Windows ARM64 runner with VS2026 toolchain environment")
      prepare = job.fetch('steps').find { |step| step['name'] == 'Prepare native Windows build tools' }
      prepare_run = prepare&.fetch('run', '').to_s
      assert!(prepare_run.include?(%q{-version '[18.0,19.0)'}) && prepare_run.include?('Microsoft.VisualStudio.Component.VC.Tools.ARM64') && prepare_run.include?('"GYP_MSVS_OVERRIDE_PATH=$vs"') && prepare_run.include?('"vs2026_install=$vs"') && prepare_run.include?('-arch=arm64 -host_arch=arm64'), "#{name} must discover VS18 ARM64 and export its matching installation for Dart, GN and Flutter")
    end

    assert!(Array(job['needs']).include?('source-checks'), "#{name} must depend on source checks")
    assert!(job['if'].to_s.include?("github.event_name != 'workflow_dispatch'") && job['if'].to_s.include?('inputs.full_sdk_build'), "#{name} must be a default full-build gate")
    assert!(runs.include?('scripts/check_ci_capacity.sh') && runs.include?('gclient sync --no-history'), "#{name} must provision and check capacity")
    python = job.fetch('steps').find { |step| step['name'] == 'Set up native ARM64 Python' }
    assert!(python && python['uses'] == 'actions/setup-python@v5' && python.dig('with', 'architecture') == 'arm64', "#{name} must use native Python for runtime verification")
    assert!(runs.include?('scripts/verify_native_desktop_arch.py') && runs.include?('--require-native-host') && runs.include?('--arch arm64'), "#{name} must verify native host and binary machine types")
    assert!(Array(jobs.fetch('artifact-mirror')['needs']).include?(name), "artifact mirror must wait for #{name}")
    artifact = name == sdk_job ? "custom-dart-sdk-#{platform}-arm64" : "#{platform}-engine-arm64"
    assert!(upload_names(job).include?(artifact), "#{name} must upload its ARM64 package")
    assert!(run_text_by_job.fetch('artifact-mirror').include?("--require '#{artifact}/*#{artifact}.tar.gz'"), "release manifest must require #{artifact}")
  end
  sdk_runs = run_text_by_job.fetch(sdk_job)
  assert!(sdk_runs.include?('ReleaseARM64/args.gn') && sdk_runs.include?(%q{'target_cpu="arm64"'}) && sdk_runs.include?(%q{'host_cpu="arm64"'}) && sdk_runs.include?('verify_dart_sdk_args.sh'), "#{sdk_job} must verify explicit ARM64 GN and patching flags")
  engine = jobs.fetch(engine_job)
  if platform == 'linux'
    sync_config = engine.fetch('steps').find { |step| step['name'] == 'Write gclient config' }
    assert!(sync_config.dig('env', 'INCLUDE_ENGINE_DEPS') == '1' && sync_config.dig('env', 'INCLUDE_ANDROID_DEPS') == '0', 'Linux ARM64 engine sync must exclude unavailable Android host packages while retaining engine dependencies')
  else
    prepare = engine.fetch('steps').find { |step| step['name'] == 'Prepare native Windows build tools' }.fetch('run')
    assert!(prepare.include?('VC/Tools/Llvm/ARM64/bin/clang.exe') && prepare.include?('VC/Tools/Llvm/ARM64/bin/clang++.exe') && prepare.include?('"CC_aarch64_pc_windows_msvc=$clang"') && prepare.include?('"CXX_aarch64_pc_windows_msvc=$clangxx"'), 'Windows ARM64 updater must pin native GNU-style clang drivers for its static CRT flags')
  end
  configure = engine.fetch('steps').find { |step| step['name'] == "Configure #{platform.capitalize} engine" }
  assert!(configure && configure.fetch('run').include?('NATIVE_PYTHON'), "#{engine_job} must configure GN using a native Python process so host_cpu cannot silently become x64")
  engine_runs = run_text_by_job.fetch(engine_job)
  assert!(engine_runs.include?("--#{platform}-cpu=arm64") && engine_runs.include?(%q{'target_cpu="arm64"'}) && engine_runs.include?(%q{'host_cpu="arm64"'}) && engine_runs.include?(platform == 'linux' ? 'aarch64-unknown-linux-gnu' : 'aarch64-pc-windows-msvc'), "#{engine_job} must configure explicit ARM64 engine and Rust targets")
  assert!(engine_runs.include?('--build-tool') && engine_runs.include?('NATIVE_PYTHON'), "#{engine_job} must distinguish emulated build tools from native runtime binaries")
  gate = engine.fetch('steps').find { |step| step['name'] == "Run #{platform.capitalize} P4 Protocol 3 desktop lifecycle" }
  assert!(gate && gate['if'].nil? && !gate['continue-on-error'] && gate.fetch('run').include?("--execute --platform #{platform} --arch arm64") && gate.fetch('run').include?("--host-engine #{platform}_release_arm64 --target-engine #{platform}_release_arm64"), "#{engine_job} must execute the real ARM64 P4 app lifecycle, never a plan/build-only substitute")
  assert!(gate.fetch('run').include?('--lifecycle-report') && gate.fetch('run').include?('--require-native-host'), "#{engine_job} must require ARM64 runtime receipts and owned cleanup")
  if platform == 'windows'
    package = engine.fetch('steps').find { |step| step['name'] == 'Package Windows engine artifacts' }.fetch('run')
    assert!(package.include?(%q{"$NATIVE_PYTHON" - "$engine_extract_dir/windows-tools/flutter_windows.dll"}) && package.include?('ctypes.WinDLL'), 'Windows ARM64 archive smoke must load the actual ARM64 DLL from native Python')
  end
  assert!(gate.fetch('run').include?('--lifecycle-report'), "#{engine_job} must validate complete native machine and lifecycle stage receipts")
  names = engine.fetch('steps').map { |step| step['name'] }
  assert!(names.index(gate['name']) < names.index("Package #{platform.capitalize} engine artifacts"), "#{engine_job} must pass runtime before packaging")
end
assert!(run_text_by_job.fetch('cli-artifacts').include?('--target "${{ matrix.rust_target }}"') && run_text_by_job.fetch('cli-artifacts').include?('--require-native-host'), 'CLI patch producers must use explicit Rust targets and native machine checks')
assert!(source_runs.include?('python3 scripts/test_native_desktop_arch.py -v'), 'source checks must execute the portable native-machine oracle tests')


# iOS linked-AOT + mixed-mode interpreter route (docs/ios-linker/RUNTIME.md
# sections 10-15): the macOS arm64 SDK job proves the PRODUCT mixed runtime with
# the linker, and the iOS engine ships mixed mode without the development hook.
mixed_sdk_steps = jobs.fetch('custom-dart-sdk-macos').fetch('steps')
mixed_build = mixed_sdk_steps.index { |step| step['name'] == 'Build PRODUCT baseline and mixed-mode runtime' }
mixed_test = mixed_sdk_steps.index { |step| step['name'] == 'Run PRODUCT mixed-mode AOT patch regression with the iOS linker' }
mixed_package = mixed_sdk_steps.index { |step| step['name'] == 'Package Dart SDK artifact' }
assert!(mixed_build && mixed_test && mixed_package && mixed_build < mixed_test && mixed_test < mixed_package, 'macOS ARM64 must build the PRODUCT mixed runtime and run the mixed-mode regression before publishing its SDK')
mixed_build_run = mixed_sdk_steps.fetch(mixed_build).fetch('run')
assert!(mixed_build_run.include?('--mode product') && mixed_build_run.include?('--arch arm64') &&
  mixed_build_run.include?("--gn-args='dart_dynamic_modules=false dart_enable_aot_patching=true dart_enable_shorebird_interpreter=true'") &&
  mixed_build_run.include?('ninja -C xcodebuild/ProductARM64 gen_snapshot dartaotruntime vm_platform.dill') &&
  mixed_build_run.include?("printf 'dart_mixed_mode = true\\n' >> xcodebuild/ProductMixedARM64/args.gn") &&
  mixed_build_run.include?('cp xcodebuild/ProductARM64/args.gn xcodebuild/ProductMixedARM64/args.gn') &&
  mixed_build_run.include?('buildtools/gn gen xcodebuild/ProductMixedARM64') &&
  mixed_build_run.include?('ninja -C xcodebuild/ProductMixedARM64 dartaotruntime') &&
  mixed_build_run.include?('xcodebuild/ProductMixedARM64/args.gn dart_mixed_mode=true is_product=true'),
  'PRODUCT mixed runtime must share the baseline arguments and only add dart_mixed_mode')
mixed_test_run = mixed_sdk_steps.fetch(mixed_test).fetch('run')
assert!(mixed_test_run.include?('dart-sdk/tools/test_aot_mixed_mode.py') &&
  mixed_test_run.include?('--release-dir dart-sdk/xcodebuild/ProductARM64') &&
  mixed_test_run.include?('--mixed-dir dart-sdk/xcodebuild/ProductMixedARM64') &&
  mixed_test_run.include?('--linker tools/ios_linker/bin/ios_linker.dart') &&
  mixed_test_run.include?('--dart dart-sdk/xcodebuild/ReleaseARM64/dart-sdk/bin/dart'),
  'mixed-mode regression must run PRODUCT part A and the linker part B')
assert!(jobs.fetch('custom-dart-sdk-macos')['timeout-minutes'].to_i >= 240, 'macOS ARM64 SDK job needs time for the extra PRODUCT builds')
assert!(run_text_by_job.fetch('source-checks').include?('python3 -m py_compile dart-sdk/tools/test_aot_mixed_mode.py') &&
  run_text_by_job.fetch('source-checks').include?('dart tools/ios_linker/test/dd_select_packages_test.dart'),
  'source checks must compile the mixed-mode harness and run the ios_linker unit test')
ios_route_check = ios_engine_steps.index { |step| step['name'] == 'Verify iOS interpreter route' }
ios_mixed_check = ios_engine_steps.index { |step| step['name'] == 'Verify iOS mixed-mode engine' }
ios_build = ios_engine_steps.index { |step| step['name'] == 'Build iOS engine' }
ios_package = ios_engine_steps.index { |step| step['name'] == 'Package iOS engine artifacts' }
assert!(ios_build && ios_route_check && ios_package && ios_build < ios_route_check && ios_route_check < ios_package &&
  ios_engine_steps.fetch(ios_route_check).fetch('run', '').strip == './scripts/verify_ios_interpreter_route.sh' &&
  !ios_engine_steps.fetch(ios_route_check).key?('if') && !ios_engine_steps.fetch(ios_route_check)['continue-on-error'],
  'iOS engine must require interpreter verification after building and before packaging')
assert!(ios_mixed_check && ios_build < ios_mixed_check && ios_mixed_check < ios_package, 'iOS engine must verify mixed mode after building and before packaging')
ios_mixed_run = ios_engine_steps.fetch(ios_mixed_check).fetch('run')
assert!(ios_mixed_run.include?('dart_mixed_mode=true shorebird_mixed_mode=true shorebird_mixed_dev_patch=false') &&
  ios_mixed_run.include?("strings -a \"$engine_binary\" > \"$engine_strings\"") &&
  !ios_mixed_run.include?('| grep -q') &&
  ios_mixed_run.include?("grep -qF 'DART_MIXED_UNLINK_BELOW' \"$engine_strings\"") &&
  ios_mixed_run.include?("grep -qF 'mixed-mode patch rejected' \"$engine_strings\"") &&
  ios_mixed_run.include?("if grep -qF 'mixed_dev_patch' \"$engine_strings\"; then") &&
  ios_mixed_run.include?('flutter/engine/src/out/ios_release/Flutter.framework/Flutter'),
  'iOS engine must contain mixed mode and must not contain the mixed_dev_patch hook')

# P6 (HARDENING_CONTRACTS.md section 12): the hardened toolchain is exercised in CI.
# One extra macos-engine-tests leg (arm64 only) configures the identical engine as a
# hardened toolchain with the DEVELOPMENT-ONLY release root and runs shorebird_unittests.
hardened_legs = macos_matrix.fetch('include').select { |entry| entry['suite'] == 'shorebird-hardened' }
assert!(hardened_legs.length == 1 && hardened_legs.first['arch'] == 'arm64' &&
  hardened_legs.first['runner'] == macos_matrix_runners['arm64'] && hardened_legs.first['rust_target'] == 'aarch64-apple-darwin',
  'macos-engine-tests must add exactly one arm64 shorebird-hardened leg on the arm64 runner')
hardened_configure = macos_tests_steps.find { |step| step['name'] == 'Configure macOS engine' }
assert!(hardened_configure.dig('env', 'SUITE') == '${{ matrix.suite }}' &&
  hardened_configure['run'].include?('if [ "$SUITE" = shorebird-hardened ]; then') &&
  hardened_configure['run'].include?('security_args=(--gn-args="$(python3 "$GITHUB_WORKSPACE/scripts/hardened_toolchain.py" --profile hardened --development gn-args)")') &&
  hardened_configure['run'].include?('${security_args[@]+"${security_args[@]}"}'),
  'the hardened leg must append scripts/hardened_toolchain.py GN args to the identical base configuration')
hardened_args = macos_tests_steps.find { |step| step['name'] == 'Verify macOS engine args' }
assert!(hardened_args.dig('env', 'SUITE') == '${{ matrix.suite }}' && hardened_args['run'].include?('set -euo pipefail') &&
  hardened_args['run'].include?('verify-args flutter/engine/src/out/macos_release_${{ matrix.arch }}/args.gn') &&
  hardened_args['run'].include?('toolchain-security --output artifacts/macos-interpreter-tests/toolchain_security.json'),
  'the hardened leg must verify its args.gn and publish its toolchain_security.json as evidence')
hardened_controls = macos_validator[/^REQUIRED\["shorebird-hardened"\] = REQUIRED\["shorebird"\] \| \{\n(.*?)^\}/m, 1].to_s
assert!(macos_run.include?('shorebird | shorebird-hardened)') &&
  hardened_controls.include?('"UpdaterSecurityProfile.CanonicalHardenedEngineAndRustProfilesMatch"') &&
  hardened_controls.include?('"ShorebirdHardenedAdmissionDeathTest.EngineProfileMismatchRefusesBeforePolicy"') &&
  macos_verify_run.include?('suites="$suites shorebird-hardened"') &&
  macos_verify_run.include?('test -s "macos-test-evidence/arm64/toolchain_security.json"'),
  'the hardened leg must validate the full shorebird inventory, exact linked profiles, and typed mismatch refusal')
[
  'python3 -m py_compile scripts/hardened_toolchain.py scripts/test_hardened_toolchain.py scripts/hardened_lifecycle.py scripts/test_hardened_lifecycle.py',
  'python3 scripts/test_hardened_toolchain.py -v',
  'python3 scripts/test_hardened_lifecycle.py -v',
].each do |command|
  assert!(source_check_runs.include?(command), "source-checks must run #{command} (P6 hardened toolchain and lifecycle tooling)")
end
assert!(run_text_by_job.fetch('cli-artifacts').include?('test/general.shard/shorebird/shorebird_release_artifact_test.dart'),
  'cli-artifacts must run the P6 final-artifact re-verification tests on every host')
publish_catalog = read_repo_file(repo_root, 'scripts/publish_artifact_catalog.sh')
assert!(publish_catalog.include?('${OPEN_SHOREBIRD_ARTIFACT_CATALOG_PROFILE:-legacy}" != legacy') &&
  publish_catalog.include?('legacy mirror inputs lack authenticated producer records') &&
  publish_catalog.include?('artifact-catalog-signing-key.DEVELOPMENT-ONLY.pem'),
  'publish_artifact_catalog.sh must restrict engine-keyed mirror catalogs to development')

hardened_path = File.join(repo_root, '.github/workflows/hardened-artifact-producers.yml')
hardened = YAML.load_file(hardened_path)
hardened_jobs = hardened.fetch('jobs')
hardened_builds = matrix_entries(hardened_jobs.fetch('builders'))
assert!(hardened_jobs.keys.sort == %w[bootstrap-tooling builders macos-composition] &&
  (hardened['on'] || hardened[true]).keys == ['workflow_call'] &&
  hardened.dig('permissions', 'contents') == 'read' &&
  hardened.dig('permissions', 'attestations') == 'write' && hardened.dig('permissions', 'id-token') == 'write',
  'authenticated producer workflow must run only through the release caller and grant attestations but no publication authority')
assert!(hardened_builds.select { |entry| entry['family'] == 'native' }.map { |entry| entry['host'] }.sort ==
  %w[darwin-arm64 darwin-x64 linux-arm64 linux-x64 windows-arm64 windows-x64] &&
  hardened_builds.select { |entry| entry['family'] == 'android' }.map { |entry| entry['host'] }.sort ==
  %w[darwin-x64 linux-x64 windows-x64],
  'native SDK matrix and Android snapshotter matrix must describe their distinct host coverage')
hardened_jobs.each do |name, job|
  assert!(job.fetch('steps').any? { |step| step['uses'].to_s.start_with?('actions/attest-build-provenance@') } &&
    job.fetch('steps').any? { |step| step['uses'].to_s.start_with?('actions/upload-artifact@') },
    "#{name} must attest and retain its measured records")
end
assert!(job_runs(hardened_jobs.fetch('builders')).join("\n").include?('scripts/build_hardened_artifact_inputs.py') &&
  job_runs(hardened_jobs.fetch('macos-composition')).join("\n").include?('gh attestation verify') &&
  job_runs(hardened_jobs.fetch('bootstrap-tooling')).join("\n").include?('scripts/toolchain_bootstrap_bundles.py'),
  'hardened producer workflow must build real inputs and verify cross-job evidence')

puts "workflow yaml ok: #{workflow_path}"
puts "workflow run blocks ok: #{scripts.length} checked"
puts "workflow artifact contract ok"
