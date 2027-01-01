# GitHub CI

The root workflow at `.github/workflows/open-shorebird-ci.yml` validates the
combined open Shorebird workspace rather than any single submodule in isolation.

## Default CI

Push and pull request runs perform source-level checks and build distributable
binaries:

1. `source-checks` runs the bootstrap test path with `SKIP_GCLIENT_SYNC=1`,
   including CLI, code push client, artifact proxy, updater library, open patch
   tooling, and server tests.
   This checks the Shorebird CLI focused tests, code push client open-server
   default tests, open patch tools, server tests, and the root shell scripts
   without downloading the full engine dependency graph. It also runs
   `scripts/verify_ci_workflow.sh`, which parses the
   workflow YAML, checks every workflow `run:` block with `bash -n`, and
   verifies the expected open SDK/CLI/server artifact contract, including
   archive creation and checksum sidecar generation. It also checks
   `.gitmodules`, `docs/REPOSITORIES.md`, and generated `.gclient` files so a
   fresh GitHub checkout uses open HTTPS remotes instead of local paths, SSH
   remotes, or official closed Shorebird repositories. The verifier also scans
   runtime/build-sensitive CLI, updater, artifact-proxy, Flutter tool, Gradle,
   engine metadata, and web UI artifact-copy sources to reject hosted Shorebird
   endpoints and official `shorebirdtech` GitHub dependencies. It also reads
   the forked engine BUILD files and checks that the GN targets and archive
   names referenced by the manual engine jobs still exist.
   Before uploading the workspace, run `scripts/verify_upload_readiness.sh`.
   It invokes the same workflow contract verifier in upload-ready mode, which
   requires every listed CI support file to be tracked in its owning checkout
   and requires the root plus required submodule checkouts to be clean.
   `scripts/verify_sync_open_sources.sh` also exercises the source-link helper
   in an isolated temporary workspace so clean generated engine checkouts are
   replaced by the workspace Dart/updater submodules and dirty targets are not
   overwritten.
   `scripts/verify_open_infrastructure_defaults.sh` independently scans
   build-sensitive Flutter, Shorebird CLI, artifact-proxy, updater, `.gclient`,
   and submodule metadata for closed Shorebird endpoints, official
   `shorebirdtech` dependency remotes, and private prebuilt buckets, while
   requiring the open local server and artifact mirror defaults.
   `scripts/verify_powershell_open_defaults.sh` checks the Windows launcher and
   Flutter Dart SDK updater PowerShell scripts for open Flutter/artifact
   defaults and parses them with `pwsh` when it is available.
   `scripts/verify_write_sha256.sh` smoke-tests the portable checksum helper
   used by every artifact job.
   `scripts/verify_ios_interpreter_route_validator.sh` runs the generated
   Ninja graph tests and exercises the iOS gate with synthetic device and
   host outputs. It rejects missing framework link evidence, unsafe host
   flags, bundled patches, and invalid encrypted interpreter artifacts.
2. All artifact and runtime-smoke jobs declare `needs: source-checks`, so no
   uploaded CLI, server, SDK, or engine artifact is produced before the
   source-level open-replacement contract passes.
3. `cli-artifacts` compiles:
   - `shorebird` for Linux x64, macOS x64, macOS arm64, and Windows x64
   - `open_aot_patch_tools` for Linux x64, macOS x64, macOS arm64, and
     Windows x64
   - `artifact_proxy` for Linux x64, macOS x64, macOS arm64, and Windows x64
   - public updater `patch` binaries packaged as CLI-cache mirror artifacts:
     `patch-linux-x64.zip`, `patch-darwin-x64.zip`,
     `patch-darwin-arm64.zip`, and `patch-windows-x64.zip`
   - `mirror-metadata`, containing
     `shorebird/<engine-revision>/artifacts_manifest.yaml`
   The job provisions stable Rust before building the updater `patch` binary,
   so those mirror artifacts do not depend on preinstalled runner state.
   CI opens each generated patch mirror ZIP before upload and verifies it has
   exactly the cache-facing entry name (`patch` on Unix, `patch.exe` on
   Windows) with a non-empty payload.
   Each CLI upload is an `open-shorebird-cli-<os>-<arch>.tar.gz` archive with
   `bin/shorebird`, `bin/open_aot_patch_tools`, `bin/artifact_proxy`,
   `bin/internal` version metadata, `manifest.json`, and a `.sha256` sidecar.
   The manifest records the Flutter revision and engine revision used by the
   bundled CLI cache metadata. The macOS CLI split is intentional: macOS x64
   runs on `macos-15-intel`, and macOS arm64 runs on `macos-15`. Before upload,
   CI extracts the archive and runs `shorebird --version`,
   `open_aot_patch_tools --help`, and `artifact_proxy --health-check` from the
   extracted layout. The `shorebird --version` smoke must report the open
   `https://github.com/tony-cloud/shorebird.git` fork and rejects the old
   official Shorebird SSH remote.
4. `server-artifacts` runs `go test ./...` and cross-compiles
   `shorebird-server` for Linux x64/arm64, macOS x64/arm64, and Windows x64
   targets. Each uploaded archive contains the server binary, `web/` dashboard
   assets, `.env.example`, `README.md`, `openapi.yaml`, `manifest.json`, and a
   `.sha256` sidecar. The manifest records both the root workflow commit and
   the server submodule commit. Keep `web/` beside the executable when
   unpacking; the server looks for dashboard assets relative to its working
   directory and executable path.
   The Linux x64 archive is extracted and smoke-tested in CI by starting the
   packaged binary with SQLite/local storage, checking `/health`, fetching the
   dashboard HTML from `/`, and verifying `/openapi.yaml`.

The CLI/server artifacts are uploaded from each workflow run. CLI archives are
intended for installation or release attachments; patch mirror ZIPs are separate
because the Shorebird CLI cache expects the `patch-*.zip` names and a `patch`
or `patch.exe` entry inside each ZIP. The patch mirror ZIPs include `.sha256`
sidecars and can be copied under
`/shorebird/<engine-revision>/` on the host referenced by
`SHOREBIRD_ARTIFACT_BASE_URL`. Each `mirror-patch-*.zip` GitHub artifact also
includes a publish-ready `shorebird/<engine-revision>/patch-*.zip` copy and
matching `.sha256` sidecar, so mirror publication can copy the `shorebird/`
subtree directly. The `mirror-metadata` artifact provides the matching
`artifacts_manifest.yaml` for the artifact proxy.
Manual engine artifacts also include a `mirror/` subtree whose contents are
already laid out under `shorebird/flutter_infra_release/...`; copy that subtree
to the same artifact mirror root to satisfy the generated
`artifacts_manifest.yaml` overrides.
On `full_sdk_build=true` runs, `artifact-mirror` downloads the mirror metadata,
all platform patch ZIPs, and the Linux/Android/iOS/macOS engine artifacts,
then uploads `open-shorebird-artifact-mirror`. It also downloads the CLI,
server, and custom Dart SDK artifacts and uploads
`open-shorebird-release-manifest`, a JSON manifest that verifies every archived
release artifact has a matching checksum sidecar and records its SHA-256 digest,
size, relative path, downloaded artifact group, file name, and workflow commit.
Zero-byte release artifacts are rejected even when their sidecars match.
The manifest job also requires every
expected CLI, server, custom Dart SDK, engine, patch-tool, metadata, and mirror
artifact family to be present. The mirror archive is the checked publish-ready
mirror root for `SHOREBIRD_ARTIFACT_BASE_URL`; the release manifest is the
provenance index for the full SDK/CLI/server/engine output set.
The artifact-mirror job validates the generated manifest with
`scripts/validate_release_manifest.py` before upload. After downloading workflow
artifacts, the same validator can audit the manifest against the downloaded
artifact directory and will reject missing files, duplicate or unsafe paths,
checksum/size mismatches, sidecar mismatches, orphan sidecars, mismatched
artifact group or file-name provenance fields, and artifacts that are present on
disk but missing from the manifest.
Use the wrapper below after downloading a completed `full_sdk_build=true` run:

```sh
gh run download <run-id> --dir downloaded-artifacts
./scripts/verify_downloaded_release_artifacts.sh \
  --github-sha <run-head-sha> \
  downloaded-artifacts
```

It verifies the release manifest sidecar, validates the manifest against every
downloaded artifact, optionally requires the manifest commit to match the
expected run SHA, verifies the mirror archive sidecar, safely extracts
`open-shorebird-artifact-mirror.tar.gz` after rejecting unsafe archive members,
and validates the extracted mirror root before anything is published.

After the workspace is uploaded to GitHub, the end-to-end proof can be driven
from a local checkout with:

```sh
./scripts/verify_hosted_full_sdk_build.sh \
  --repo owner/repo \
  --ref main
```

That helper dispatches `open-shorebird-ci.yml` with `full_sdk_build=true`,
waits for the hosted workflow run to succeed, downloads all artifacts, and runs
`scripts/verify_downloaded_release_artifacts.sh` against the downloaded output
with the workflow run's `headSha`.
It uses GitHub CLI when `gh` is installed; otherwise it uses the GitHub REST API
with `GITHUB_TOKEN` or `GH_TOKEN` plus `curl`, `jq`, and `unzip`.
Use `--linux-heavy-runner`, `--macos-heavy-runner`, and the disk-threshold flags
when the repository uses custom larger/self-hosted runner labels.
For local release assembly or reassembly after downloading workflow artifacts,
run:

```sh
./scripts/assemble_artifact_mirror.sh downloaded-artifacts public-mirror
```

The assembler scans direct artifact contents plus `*.tar.gz` engine archives,
validates archive member paths, rejects links/devices before extraction, copies
every `shorebird/` mirror subtree into `public-mirror`, rejects conflicting
files with different bytes, validates that each
`artifacts_manifest.yaml` override resolves to a copied non-empty file, verifies
every platform `patch-*.zip` contains exactly the cache-facing `patch` or
`patch.exe` entry, and writes missing `.sha256` sidecars.
`scripts/validate_artifact_mirror.py public-mirror` can be run independently
after safely extracting `open-shorebird-artifact-mirror.tar.gz`; the
`artifact-mirror` job safe-extracts and validates the assembled archive before
upload.
`scripts/verify_assemble_artifact_mirror.sh` keeps the low-level assembler
covered in default source checks. `scripts/verify_artifact_mirror_workflow_assembly.sh`
also dry-runs the full `artifact-mirror` aggregation flow with fake downloaded
artifacts, including the mirror-only input subset, extracted mirror validation,
and release manifest requirements. This catches path-layout regressions before
the hosted `full_sdk_build=true` run.
CI writes checksum sidecars through `scripts/write_sha256.sh` so the artifact
jobs do not depend on platform-specific checksum tools.
The workflow defaults all `run` steps to Bash, including Windows matrix jobs,
because the workspace scripts and packaging commands use Bash syntax.

On June 25, 2026, the Darwin arm64 CLI artifact path was smoke-tested locally:
the workflow-equivalent commands compiled `shorebird`, `open_aot_patch_tools`,
and `artifact_proxy`; built the Rust updater `patch` binary; produced
`open-shorebird-cli-macos-arm64.tar.gz` and `patch-darwin-arm64.zip`; wrote both
checksum sidecars; extracted the CLI archive; and verified the compiled tools
could run from the extracted layout.
The patch mirror ZIP contained a single `patch` entry, matching the CLI cache
contract.

The Darwin arm64 server artifact path was smoke-tested locally the same day:
the workflow-equivalent packaging command produced
`shorebird-server-darwin-arm64.tar.gz`, wrote a `.sha256` sidecar, extracted
the archive, started the packaged server with SQLite and local storage, and
verified `/health` returned `status=ok` while `/` served the packaged dashboard
HTML from the sibling `web/` directory. The packaged server also serves the
checked OpenAPI contract at `/openapi.yaml`.

## Open Artifact Hosts

The CLI can be used with a self-hosted server and open artifact mirror without
changing source code. When no project `base_url`, user config, or environment
override is present, the open CLI defaults API/auth traffic to the local
self-hosted server at `http://localhost:8080` instead of Shorebird's hosted
service:

```sh
export SHOREBIRD_HOSTED_URL=https://updates.example.com
export SHOREBIRD_ARTIFACT_BASE_URL=https://artifacts.example.com/open
export FLUTTER_STORAGE_BASE_URL=https://storage.googleapis.com
export SHOREBIRD_FLUTTER_GIT_URL=https://github.com/example/open-flutter.git
```

`SHOREBIRD_HOSTED_URL` points API calls at the self-hosted server and is also
written into new `shorebird.yaml` files as `base_url`. The bundled updater
library also defaults to `http://localhost:8080` when a legacy app omits
`base_url`. The self-hosted server publishes its checked OpenAPI contract at
`http://localhost:8080/openapi.yaml`. The artifact mirror keeps the same path
layout as Shorebird's default storage bucket:

```text
$SHOREBIRD_ARTIFACT_BASE_URL/shorebird/<engine-revision>/patch-linux-x64.zip
$SHOREBIRD_ARTIFACT_BASE_URL/shorebird/<engine-revision>/patch-darwin-x64.zip
$SHOREBIRD_ARTIFACT_BASE_URL/shorebird/<engine-revision>/patch-darwin-arm64.zip
$SHOREBIRD_ARTIFACT_BASE_URL/shorebird/<engine-revision>/patch-windows-x64.zip
$SHOREBIRD_ARTIFACT_BASE_URL/shorebird/<engine-revision>/artifacts_manifest.yaml
```

When `SHOREBIRD_ARTIFACT_BASE_URL` is not set, the open CLI defaults CLI-managed
artifact downloads to `http://localhost:8080/artifacts`. Use that local mirror
root for development, or set `SHOREBIRD_ARTIFACT_BASE_URL` to the public mirror
where the CI-produced `patch-*.zip` artifacts are hosted.

Direct Flutter and CLI-managed Flutter default to split mode.
`FLUTTER_STORAGE_BASE_URL` serves official-compatible artifacts (default
`https://storage.googleapis.com`). `SHOREBIRD_ARTIFACT_BASE_URL` selects the
custom store. `SHOREBIRD_FLUTTER_GIT_URL` changes the CLI's Flutter fork
(default `https://github.com/tony-cloud/flutter.git`). The compatibility
settings `SHOREBIRD_DOWNLOAD_URL`, `SHOREBIRD_FLUTTER_STORAGE_BASE_URL` and
`FLUTTER_STORAGE_BASE_URL=http://localhost:8080/download.flutter.io` select
a legacy all-in-one proxy and conflict with explicit split mode.

### Bootstrapping a source checkout

For Flutter 3.50.4 and patched Dart 3.14.4, the checked-in v1 lock at
`flutter/bin/internal/shorebird_dart_sdk.pins` contains only revision pins.
On a cold start the shell bootstrap needs both an archive location and
a digest. It checks these locations in order:

1. `SHOREBIRD_DART_SDK_RELEASE_BASE_URL/<zip>` in a flat directory.
2. An explicitly configured
   `$SHOREBIRD_ARTIFACT_BASE_URL/shorebird/flutter_infra_release/flutter/<engine>/<zip>`.
3. The immutable `base_url` in a published v1 lock matching
   `flutter/bin/internal/engine.version` and the Dart revision in `flutter/DEPS`.

A matching published lock supplies the host archive's SHA-256 and size.
For a local development build, use an independently trusted checksum from
the matching build. The explicit SHA-256 takes precedence over v1 lock
digests. Mutable GitHub `releases/latest` URLs are rejected.

Run this Bash example from the workspace root on macOS or Linux. Adjust
the host, SDK directory, trusted checksum file and extracted mirror root.
Use the host ZIP containing `dart-sdk/`, not the outer workflow archive.

```bash
(
  set -eu
  host=darwin-arm64
  sdk_dir=/absolute/path/to/sdk-zips
  mirror=/absolute/path/to/extracted-mirror
  zip="dart-sdk-$host.zip"
  checksum="/absolute/path/to/trusted-checksums/$zip.sha256"
  engine=$(cat flutter/bin/internal/engine.version)
  catalog="$mirror/shorebird/$engine/artifact-catalog.v1.json"
  test -s "$catalog" && test -s "$catalog.sig" || exit 1
  expected=$(awk 'NR == 1 {print $1}' "$checksum")
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || exit 1
  if command -v sha256sum >/dev/null; then
    actual=$(sha256sum "$sdk_dir/$zip")
  else
    actual=$(shasum -a 256 "$sdk_dir/$zip")
  fi
  [[ "${actual%% *}" == "$expected" ]] || { echo "SDK checksum mismatch" >&2; exit 1; }
  export SHOREBIRD_ORIGIN_MODE=split
  export SHOREBIRD_DART_SDK_SHA256="$expected"
  base=$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve().as_uri())' "$sdk_dir")
  export SHOREBIRD_DART_SDK_RELEASE_BASE_URL="$base"
  export SHOREBIRD_ARTIFACT_CATALOG="$catalog"
  flutter/bin/dart --version
  flutter/bin/flutter --version
)
```

The bootstrap checks the ZIP again before extraction. Flutter verifies
the development catalog and adjacent `.sig` when resolving custom routes.
Without an explicit catalog, Flutter requests the pair under
`<custom-store>/shorebird/<engine>/`. A local catalog does not serve the
payloads. Point `SHOREBIRD_ARTIFACT_BASE_URL` at a running mirror for
custom downloads. With an empty package cache, Flutter tools need Git
access to `https://github.com/tony-cloud/shorebird.git` for the pinned
`shorebird_build_trace` dependency. Pub and official-compatible downloads
may also need network access. Version output alone does not verify those routes.

The mirror's development signing key is public. For a hardened release,
use the [authenticated installer and distribution pins](HARDENING_CONTRACTS.md#83-dart-sdk-bootstrap-and-installed-bytes).
The v2 lock binds the SDK archive and member index to a toolchain and a
release-authorized v4 catalog under
`<custom-store>/shorebird/toolchains/<toolchain-hex>/`. An environment
digest can only assert the pinned value in that installation.

### Patch tools and runtime smokes

The open CI currently does not publish `aot-tools.dill`. That file is a
different Shorebird linker artifact used by the legacy native-AOT iOS linker
path. The iOS route under development for performance is the linked AOT patch
run by the mixed-mode interpreter (above); the encrypted Dart bytecode
interpreter remains the fallback and the currently published iOS route,
and is superseded for iOS performance once the mixed-mode route is device
accepted. Both iOS routes use encrypted artifacts instead, and Android/Linux/macOS/Windows patch creation uses the
public updater `patch` binaries above.
The CLI cache does not download `aot-tools.dill` by default. Set
`SHOREBIRD_ENABLE_LEGACY_AOT_TOOLS=1` only when deliberately validating the
development-only legacy native-AOT linker path.

Runtime smoke scripts that need external targets are kept out of default CI:
`scripts/android_runtime_patch_smoke.sh` requires an attached Android
device/emulator with app-private storage access, and
`scripts/linux_runtime_patch_smoke.sh` requires a Linux desktop runtime or
`xvfb-run`. Use them on suitable self-hosted runners when extending runtime
coverage beyond the artifact build matrix.

Use `workflow_dispatch` with `run_runtime_smokes=true` to run those external
runtime smokes from CI. The runtime jobs are intentionally separate from
`full_sdk_build=true`: they are for provisioned runners that already have the
matching local engine build outputs in the checkout workspace. Runtime checkout
uses `clean: false` so self-hosted runners can preserve those `out/` directories
between preparation and smoke runs.

| Input | Default | Used by |
| --- | --- | --- |
| `run_runtime_smokes` | `false` | Enables `linux-runtime-smoke` and `android-runtime-smoke` |
| `linux_runtime_runner` | `self-hosted` | Runner label for `scripts/linux_runtime_patch_smoke.sh` |
| `android_runtime_runner` | `self-hosted` | Runner label for `scripts/android_runtime_patch_smoke.sh` |
| `android_serial` | empty | Optional `adb` serial passed as `ANDROID_SERIAL` |

The Linux runtime runner must provide
`flutter/engine/src/out/linux_release_x64`. The Android runtime runner must provide
`flutter/engine/src/out/android_release_arm64` and
`flutter/engine/src/out/host_release_arm64`, plus an Android target where either
`adb shell run-as` works for the test package or `adb root` works. It must also
provide Java on `PATH` because the smoke builds APKs before seeding the patch.

## P5 transport evidence

On manual dispatches with `full_sdk_build=true`, `source-checks` runs the
transport probe once after the regular source tests. The same check runs for
every target filter, including `windows` and `p6-android-arm64`. Pushes, pull
requests and manual runs with `full_sdk_build=false` keep the transport unit
tests and skip the live probe.

The job installs Dart once before the workspace tests. Manual full SDK runs
use Dart 3.14.4 for Flutter 3.50.4 throughout the job. Other runs use
`DART_SDK_CHANNEL`, which defaults to `stable`. The probe resolves
`open_aot_patch_tools` through `shorebird/.dart_tool/package_config.json`.
It tests Dart HTTPS and envelope authentication on loopback, checks SPKI pin
rotation offline, and runs the Rust updater and Go provider TLS tests. Both
native checkouts must stay clean at the revisions pinned by the workspace.

CI passes the resulting v3 receipt to
`scripts/verify_p6_acceptance_gate.py --p5-transport`. The `p5-transport`
artifact contains only `p5-transport.json`, `p6-acceptance.json` and their
verified SHA-256 sidecars. CI uploads them after a valid replay with
`p5_transport_status=passed_native_and_dart`
and an empty `production_ready_targets` list. These checks do not establish
device lifecycle coverage, plugin transport behavior or production readiness.

## Heavy SDK Builds

Default push and pull request runs build the custom SDK and engine artifacts.
Manual `workflow_dispatch` runs also build them by default because
`full_sdk_build=true` is the default input value; set `full_sdk_build=false`
only for source/CLI/server-only manual runs.

The heavy jobs install Chromium's `depot_tools` into the workflow workspace
before running `gclient`, so they can bootstrap from a clean runner. The
workflow defaults heavy jobs to managed GitHub-hosted runners:

- `ubuntu-latest` for Linux SDK, Linux engine, and Android engine builds
- `macos-15` for macOS Dart SDK, iOS engine, and macOS engine builds

Override `linux_heavy_runner` / `macos_heavy_runner` when a repository wants
larger or self-hosted runners. Every SDK/engine job also runs
`scripts/check_ci_capacity.sh` before `gclient sync` or `ninja`; SDK-only jobs
and engine jobs require at least 8 GiB free by default. Raise the dispatch
thresholds for runner images where a larger preflight budget should be enforced.
The hosted Android engine job also provisions Temurin Java 17 before building
Android JAR/APK-related engine artifacts. Every SDK/engine job verifies
`python3`, `gclient`, and `ninja` before generating build files, so
PATH/toolchain problems fail before a long build starts. CI sets
`DEPOT_TOOLS_UPDATE=0`, and the local bootstrap scripts default the same way,
so depot_tools uses the pinned submodule revision unless explicitly overridden.

Manual dispatch accepts these workflow inputs:

| Input | Default | Used by |
| --- | --- | --- |
| `linux_heavy_runner` | `ubuntu-latest` | `custom-dart-sdk`, `linux-engine`, `android-engine`; also the manual unsupported web recipe |
| `macos_heavy_runner` | `macos-15` | `custom-dart-sdk-macos`, `ios-engine`, `macos-engine` / Apple engine artifacts |
| `sdk_min_free_disk_gb` | `8` | Minimum free disk GiB for `custom-dart-sdk` and `custom-dart-sdk-macos` |
| `engine_min_free_disk_gb` | `8` | Minimum free disk GiB for Linux, Android, iOS, and macOS engine builds |
| `run_unsupported_web_build` | `false` | Explicitly opt into the experimental web recipe; web is not part of supported-platform CI or the artifact mirror |
| `base_flutter_engine_revision` | empty | Optional upstream Flutter engine revision recorded in `artifacts_manifest.yaml` for non-overridden artifact proxy fallbacks |

Use these inputs to move the SDK/engine jobs onto different larger or
self-hosted runners without editing the workflow file. The Linux heavy jobs also run
`scripts/free_ci_disk_linux.sh`, which removes unrelated preinstalled toolchain
caches only when `GITHUB_ACTIONS=true` and `RUNNER_ENVIRONMENT=github-hosted`.
Self-hosted runners skip that cleanup by default. Set `CI_FREE_DISK_SPACE=0` to
skip cleanup anywhere, or `CI_FREE_DISK_SPACE_FORCE=1` to opt in on a
self-hosted runner.
When `base_flutter_engine_revision` is empty, `mirror-metadata` records the
same revision as `flutter/bin/internal/engine.version`. Set it when the open
Shorebird engine revision is a custom fork revision and unchanged artifacts
should be proxied back to a different upstream Flutter engine revision.

The engine jobs perform two syncs when `run_gclient_sync=true`: the root
workspace sync for the Dart SDK checkout, then a second sync from `flutter/` for
Flutter engine dependencies written by `scripts/write_gclient.sh`. Linux engine
jobs use `INCLUDE_ENGINE_DEPS=1` to include Flutter engine dependencies,
Android dependencies, and emsdk; the Apple engine job uses the same flag to
include iOS, Android, and emsdk
dependencies on macOS.
Before building, `scripts/sync_open_sources.sh` links
`flutter/engine/src/flutter/third_party/dart` to the `dart-sdk` submodule
and `flutter/engine/src/flutter/third_party/updater` to the `updater`
submodule. It does not clone the official `shorebirdtech/updater` repository by
default; set `UPDATER_URL` explicitly only when testing a different updater
fork. The helper rejects known unpatched upstream Dart SDK remotes and official
Shorebird updater remotes so CI does not accidentally build from the wrong
component checkout.
The Flutter fork's `DEPS` file also points its Dart SDK and updater dependency
URLs at the open mirrors and does not reference Shorebird's private
`shorebird-dart-sdk-prebuilt` bucket; custom SDK jobs build and archive the
open Dart SDK fork directly.

The four host SDK jobs (`custom-dart-sdk`, `custom-dart-sdk-macos`,
`custom-dart-sdk-macos-x64`, and `custom-dart-sdk-windows`) build the Dart SDK fork with:

```gn
dart_dynamic_modules = false
dart_enable_aot_patching = true
dart_enable_shorebird_interpreter = true
```

They run `scripts/verify_dart_sdk_args.sh`, then the focused VM patch API
tests. The jobs upload `custom-dart-sdk-linux-x64`,
`custom-dart-sdk-macos-arm64`, `custom-dart-sdk-macos-x64`, and
`custom-dart-sdk-windows-x64`. The Unix jobs also build `dart_engine_aot_shared`
and run `tools/test_aot_bytecode_patch.py`: an unannotated AOT caller must
observe the replacement function, while rejected patches preserve prior bodies.
That native harness currently requires Unix linker flags and does not run on Windows.

`custom-dart-sdk-macos` additionally covers the iOS linked-AOT plus mixed-mode
interpreter route (`docs/ios-linker/RUNTIME.md` sections 10-15):

- `Build PRODUCT baseline and mixed-mode runtime` builds `xcodebuild/ProductARM64`
  (`gen_snapshot`, `dartaotruntime`, `vm_platform.dill`) with the same GN
  arguments as the Release build, then copies its `args.gn` to
  `xcodebuild/ProductMixedARM64`, appends `dart_mixed_mode = true`, runs
  `buildtools/gn gen` and builds `dartaotruntime` there. The two builds must
  share sources and arguments (snapshot hash); only `dart_mixed_mode` differs.
- `Run PRODUCT mixed-mode AOT patch regression with the iOS linker` runs
  `dart-sdk/tools/test_aot_mixed_mode.py` with `--release-dir
  dart-sdk/xcodebuild/ProductARM64 --mixed-dir
  dart-sdk/xcodebuild/ProductMixedARM64 --linker
  tools/ios_linker/bin/ios_linker.dart` and the freshly built Release `dart`.
  Part A (identity linking, fail-closed cases) and part B (the linker end to
  end) both run; locally the same invocation passed 38 of 38 checks.
- The job timeout is 240 minutes to cover the two extra PRODUCT builds. The
  Release configuration and the compressed-pointer robustness build are not run
  in CI.

`source-checks` byte-compiles `test_aot_mixed_mode.py` and runs the plain-script
linker unit test `tools/ios_linker/test/dd_select_packages_test.dart` (the
package has no `package:test` dependency, so `dart test` does not apply).
`tools/ios_linker/scripts/run_negative_tests.py` is not in CI: it needs the
`run_matrix.py` Mach-O profile, which depends on an iPhoneOS SDK, a Flutter host
SDK and a closed-world engine build at fixed local paths. The gate and
format/identity failures it covers remain local-only evidence
(`docs/ios-linker/COMPILER_LINKER.md` section 8).
Each archive contains the Dart SDK,
`gen_snapshot`, `dartaotruntime`, `args.gn`, and a `manifest.json` that records
the root workflow commit, Dart SDK source commit, and patch-related build
flags. The workflow also uploads `.sha256` sidecars for the SDK archives.
Before writing the checksum, each SDK job extracts the archive, verifies
`manifest.json`, `args.gn`, `gen_snapshot`, `dartaotruntime`, and
`dart-sdk/bin/dart`, then runs the extracted `dart --version`.

The SDK jobs also package six host-specific `dart-sdk-<host>.zip` files with
checksum sidecars for the development mirror. Windows executable names include
`.exe`. `artifact-mirror` assembles the engine-keyed development mirror and
signs its v1 catalog with the development key. It carries no production catalog
signing authority and produces no SDK release or hardened bootstrap pins.
Prepare hardened distributions from separately attested producer outputs using
the [artifact producer procedure](HARDENING_ARTIFACT_PRODUCER.md).

Apple engines run on separate runners so iOS outputs do not exhaust the disk before the macOS build.

The macOS engine job reclaims runner caches, records disk/memory pressure every
two minutes during `ninja` (uploaded as `macos-build-diagnostics-<arch>`), and builds
shipped artifacts and unit-test binaries as two ninja phases with the same targets
and gates. This was added after the arm64 build repeatedly lost runner
communication mid-build with no retrievable logs; the cause (disk vs. memory vs.
runner infrastructure) is unconfirmed until a diagnostics artifact is captured.

The `ios-engine` job builds the arm64 host snapshotter and iOS device engine
in release mode with a source-built Dart SDK. Both builds set
`dart_dynamic_modules=false`, `dart_enable_aot_patching=true` and
`dart_enable_shorebird_interpreter=true`. The device build also sets
`dart_mixed_mode=true`, `shorebird_mixed_mode=true` and
`shorebird_mixed_dev_patch=false`.

Before packaging, `scripts/verify_ios_interpreter_route.sh` checks the host
compiler arguments and runs `scripts/ios_interpreter_route.py` on the complete
`ios_release` output directory. The helper checks the target GN arguments,
the generated Ninja compile definitions and source inputs for Shorebird and
the Dart AOT runtime, and the interpreter and mixed-mode objects on the
`libFlutter.dylib` link command. A copy of `args.gn` alone cannot establish
these capabilities.

The `Verify iOS mixed-mode engine` step checks the mixed-mode arguments and
inspects `Flutter.framework/Flutter` for `DART_MIXED_UNLINK_BELOW` and
`mixed-mode patch rejected`. It rejects the `mixed_dev_patch` hook. CI also
checks that the archived device framework exports the patch decryption key
provider registration function.

The `ios-interpreter-engine` archive contains `Flutter.framework`,
`Flutter.xcframework`, the host `gen_snapshot`, both GN argument files and
`manifest.json`. Its mirror-ready `ios-release/artifacts.zip` contains the
xcframework, `gen_snapshot_arm64`, `analyze_snapshot_arm64` and Flutter's
code-signing configuration files. The manifest records the engine revision,
Dart and mixed-mode flags, `shorebird_interpreter: true` and
`interpreter_evidence: "generated-ninja"`. These checks establish build
capabilities. The job does not launch an app or apply a patch, so it records
`runtime_verified: false`.

Before checksum upload, CI extracts the iOS engine archive and verifies
`Flutter.framework`, `Flutter.xcframework`, `ios-release/artifacts.zip`, the
mirror copy under `mirror/shorebird/flutter_infra_release/flutter/<engine>`,
both args files, `manifest.json`, and the executable host `gen_snapshot`.
When an app or IPA is supplied to the gate, strict mode also rejects bundled
patch payloads, executable-memory entitlements, and raw `aot_patch_key_hex`
material in `shorebird.yaml`.

The separate `macos-engine` job builds `macos_release_arm64` with
`dart_dynamic_modules=false`, `dart_enable_aot_patching=true`,
`shorebird_enable_aot_patching=true` and `shorebird_use_interpreter=false`.
It uploads a `macos-engine-arm64` artifact containing
`FlutterMacOS.framework.zip`, `flutter_patched_sdk_product.zip`, the macOS
`args.gn`, a mirror-ready copy of the macOS framework override, a manifest with
the Flutter engine revision, and a `.sha256` sidecar. The shared
`flutter_patched_sdk_product.zip` mirror override is published only by the Linux
engine job to avoid duplicate producers for the same mirror path. The macOS
build is checked with
`scripts/verify_engine_args.sh` so CI fails if `dart_dynamic_modules=true`
appears or if the native AOT patch runtime flags are missing from the generated
args. CI extracts the macOS engine archive before upload and verifies the
framework zip, patched SDK zip, args file, manifest, and framework mirror
subtree.

`linux-engine` builds `linux_release_x64` on Ubuntu with
`dart_dynamic_modules=false`, `dart_enable_aot_patching=true`,
`shorebird_enable_aot_patching=true`, and `shorebird_use_interpreter=false`. It
uploads `linux-x64-flutter-gtk.zip`, `flutter_patched_sdk_product.zip`,
`artifacts.zip`, mirror-ready copies of those engine override files, `args.gn`,
a manifest with the Flutter engine revision, and a `.sha256` sidecar. CI
extracts the archive before upload and verifies the GTK zip, patched SDK zip,
artifacts zip, args file, manifest, and mirror subtree.
The release build also enables unit tests and runs the complete Shorebird suite
plus four AOT embedder controls, including descriptor ownership and image reuse
across engines. A strict inventory/XML check rejects missing, skipped, partial,
or failed tests before packaging. The separate
`linux-native-cache-engine-tests` artifact retains build logs, test logs and XML
even when a test fails; it is diagnostic evidence, not a release package.

`android-engine` builds `android_release_arm64` on Ubuntu with
`dart_dynamic_modules=false`, `dart_enable_aot_patching=true`,
`shorebird_enable_aot_patching=true`, and `shorebird_use_interpreter=false`. It
uploads `artifacts.zip`, `symbols.zip`, `flutter.jar`, `libflutter.so`, host
`gen_snapshot_arm64`, `analyze_snapshot_arm64`, mirror-ready copies of the
Android engine override files, `args.gn`, a manifest with the Flutter engine
revision, and a `.sha256` sidecar. CI extracts the archive before upload and
verifies the Android artifacts/symbols zips, `flutter.jar`, `libflutter.so`,
host snapshot/analyzer tools, args file, manifest, and mirror subtree.

Shorebird does not support web patching, so `web-sdk` is excluded from push and
pull-request CI, is not an `artifact-mirror` dependency, and is disabled on
manual runs by default. Setting `run_unsupported_web_build=true` during a
manual dispatch runs the retained experimental recipe. It builds the Flutter
web SDK archive from `wasm_release` with
`dart_dynamic_modules=false` and `flutter_prebuilt_dart_sdk=true`, then uploads
`flutter-web-sdk.zip`, a mirror-ready copy of that SDK archive, `args.gn`, a
manifest with the Flutter engine revision, and a `.sha256` sidecar. The web job
does not download Flutter's private prebuilt Dart SDK; it links
`dart-sdk/tools/sdks/dart-sdk` into Flutter's expected prebuilt path before
running GN. Native engine jobs use `--no-prebuilt-dart-sdk` because the open
workspace builds those SDK artifacts from the linked Dart checkout instead. Web
is still not a Shorebird CodePush release platform in this CLI/protocol; this
job exists to keep the open Flutter SDK/web artifacts buildable from the
workspace. When explicitly enabled, the recipe extracts the web SDK archive
before upload and verifies the SDK zip, args file, manifest, and mirror subtree;
its output is intentionally not published as a supported Shorebird artifact.

Set `run_gclient_sync=false` only for debugging a runner image that already has
all gclient-managed dependencies restored.


### Linux P4 and paid P6 in-place repair

Dispatch **Open Shorebird CI** with `target_filter=linux` for both native
architectures, or select one row below. Keep `full_sdk_build=true` and
`run_gclient_sync=true`. Leave `p6_public_root` empty. The Linux engine jobs
generate disposable trust and run the desktop lifecycle under Xvfb.

| `target_filter` | Job | GitHub-hosted runner | Evidence artifact |
| --- | --- | --- | --- |
| `linux-x64` | `linux-engine` | `ubuntu-latest` | `linux-p4-desktop-e2e` |
| `linux-arm64` | `linux-engine-arm64` | `ubuntu-24.04-arm` | `linux-p4-desktop-e2e-arm64` |

On GitHub-hosted VMs, `desktop_p4_e2e.py` runs with `--linux-p6-repair`.
If `linux_heavy_runner` selects a self-hosted x64 runner, the job stops the
lifecycle check after native P4 validation and omits both P6 reports. ARM64
requires a GitHub-hosted runner. The separate `run_runtime_smokes` input
does not control these checks.

Only the fixture installer uses elevated privileges to create, enroll,
modify, restore and remove the protected installation on the disposable VM.
The app runs under the same nonzero UID throughout, with private home and
XDG directories. Before each launch, the launcher records a fresh nonce,
checks that the process has no inheritable, permitted, effective or ambient
capabilities and verifies `NoNewPrivs=1`.

P4 rotates the online signer and verifies the paid grant at the next
generation. A writable copy with a modified `shorebird.yaml` must report
`config_digest_mismatch` before Dart starts. The original installation
must still run `pro` with its release files unchanged.

P6 stops the fixture server and proxy and uses that same enrolled installation
offline. It requires five `pro` launches, then tests a modified configuration
(`config_digest_mismatch`) and, after restoring the configuration, a replaced
engine (`module_mismatch`). For each refusal the protected installation must
start bundled Dart with `base` content, no selection and both patch numbers
at zero. Reinstalling the original release in place must restore five `pro`
launches with the same grant and patch. The app data marker must survive
every launch. The signed hardened release, final-host verification, protected
file hashes and native ELF export inventory must match before and after repair.

Both downloaded artifacts use the same paths relative to the archive root,
including the unsuffixed directory on ARM64.

| Path | Contents |
| --- | --- |
| `linux-p4-desktop-e2e.log` | Lifecycle log |
| `linux-p4-desktop-e2e/results.json` | P4 stages, outcome and cleanup status |
| `linux-p4-desktop-e2e/p6-lifecycle.json` | Paid repair observations after successful cleanup |
| `linux-p4-desktop-e2e/p6-acceptance.json` | Acceptance gate report for the selected architecture |

Even after a failure, the driver attempts to stop services and remove its
installation, enrollment receipt, private XDG tree and work directory. If it
cannot confirm ownership or cleanup, it marks the run failed and withholds the P6
lifecycle receipt. CI uploads available diagnostics and separately removes
disposable trust.

After native P4 validation, CI replays the lifecycle receipt through
`scripts/verify_p6_acceptance_gate.py --require-in-place-repair` for
`linux-x64:hardened` or `linux-arm64:hardened`. A valid report must confirm
the lifecycle, data preservation and export checks at tier
`emulator-or-vm-dev-keys`, with an empty `production_ready_targets`.
Replay checks recorded observations only. A completed hosted run provides
VM evidence. Physical hardware and production keys require separate validation.

### Windows P6 in-place repair

`windows-engine` (x64) and `windows-engine-arm64` run the repair check on
their native Windows runners. Immediately after Visual Studio setup, each job
builds `standard_user_launcher.exe`, checks the PE architecture and launches a
small Python child. CI requires the child's output and the launcher's stderr
proof that the child runs under the same account at medium integrity without
administrator privileges or elevation. A failed preflight stops the job
before dependency sync and the engine build.

On ARM64, CI then compiles a disposable C++ program with `/MD` to check
dynamic Visual C++ runtime loading. The standard-user launcher runs it twice
with only `System32` on `PATH`. The job logs both exit codes and requires the
token proof on both launches. The first launch may succeed or report a
missing DLL (`0xC0000135`). After `scripts/windows_arm64_runtime.py` stages
the required runtime DLLs from the selected Visual Studio installation
beside the executable, the same program must exit successfully and print
`ARM64_RUNTIME_OK`. Before the engine build, native Python 3.13 also runs
`scripts/windows_fixture_access_probe.py` to verify that the same standard
user can read and run the staged probe from the fixture directory.

The 90-minute desktop lifecycle runs `desktop_p4_e2e.py` with
`--windows-p6-repair` and `--standard-user-launcher`. CI validates the P4
receipt first, then runs `scripts/verify_p6_acceptance_gate.py` with
`--require-in-place-repair` for the matching `windows-<arch>:hardened` target.
The report must confirm the lifecycle, data preservation and export surface.
Disposable keys qualify only for the `emulator-or-vm-dev-keys` tier.
`production_ready_targets` must stay empty.

The `windows-p4-desktop-e2e` and `windows-p4-desktop-e2e-arm64` artifacts
retain the sanitized P4 log and `results.json`, plus `p6-lifecycle.json` and
`p6-acceptance.json` when produced. CI removes the temporary launcher build
and disposable trust even on failure.

### P6 Android arm64 test fixture

Dispatch Open Shorebird CI with `target_filter=p6-android-arm64` alone,
`full_sdk_build=true` and `run_gclient_sync=true`. Set `p6_public_root` to
the canonical base64 payload of a disposable public release root. Workflow
inputs are visible to others. Keep all private keys and signing operations
local. Leave publishing, runtime smokes and the web build disabled.

After source checks, one Ubuntu job builds the native release engine with
the hardened profile, no development exceptions and a delegation floor of 1.
It checks the packaged arm64 library's v3 provider exports and retains
`p6-android-arm64-fixture` for seven days. The artifact contains the
`arm64_v8a_release` and `flutter_embedding_release` JARs and POMs under
`download.flutter.io/io/flutter/<module>/1.0.0-sb.<toolchain-id-hex>/`.
It also contains the public build flags in `args.gn`, `toolchain_security.json`,
the source revisions and `testing_only: true` in `manifest.json`, and
`SHA256SUMS`. Verify the downloaded files with `sha256sum -c SHA256SUMS`.
This job never publishes releases or supplies the artifact mirror.

### macOS engine job layout

`macos-engine` builds and packages only the shipped artifacts
(`zip_macos_flutter_framework`, `flutter_patched_sdk`, the gen/analyze snapshot
tools and `font_subset`) with the unchanged gn configuration and LTO.
`macos-engine-tests` is an arch (arm64, x64) by test-target (shorebird, embedder,
runtime, cocoa) matrix that builds exactly one gtest binary per runner (`-j 1` on
hosted arm64, `-j 3` on hosted x64), runs that target's exact gtest filters and
validates its own inventory. `macos-engine-tests-verify` downloads every
per-target evidence artifact for an architecture and runs the unrestricted
`verify_macos_interpreter_engine_tests.py`, so the full required inventory
(including the natively executed `MacArchitectures/*/Arm64` and `/X64` cases)
is still enforced. `macos-engine-universal` and `artifact-mirror` (and therefore
publication) need all three jobs. Both build jobs run a resource sampler
(disk, memory pressure, `vm.swapusage`, top-RSS `ld`/`clang`) and upload its
log with `if: always()` immediately after the build step, so a lost runner still
leaves earlier diagnostics.

### Native platform distribution coverage

The Android engine matrix builds arm, arm64, and x64 with independent Linux
runners and `fail-fast: false`. Each member publishes its engine, symbols, and
Linux `gen_snapshot` archive. `android-host-tools` adds independent macOS and
Windows snapshotter builds for each Android ABI using the public
`flutter/shell/platform/android:gen_snapshot` and
`flutter/build/archives:archive_win_gen_snapshot` targets. The historical
`darwin-x64.zip` contains a universal arm64/x64 executable and serves both
macOS host architectures. Dart does not support `analyze_snapshot` for ARM32;
that optional tool is omitted while the ARM32 engine and snapshotter remain required.

The macOS engine matrix builds arm64 and x64 on separate runners. Its
`macos-engine-universal` successor uses the public framework and snapshotter
assembly scripts to produce the exact Flutter cache URLs:
`darwin-x64-release/framework.zip`, `gen_snapshot.zip`, and `artifacts.zip`.
It checks both framework architectures with `lipo`; each target also publishes
its universal `analyze-snapshot-macos-<arch>` tool. The Windows desktop job
builds the public `windows_flutter` target and checks the DLL, import library,
headers, and snapshotter in `windows-x64-release/windows-x64-flutter.zip`.

Intel macOS jobs default to `macos-15-intel` and accept
`macos_x64_heavy_runner`. Windows x64 jobs default to `windows-2022` (Visual
Studio 2022) and accept `windows_heavy_runner`. The Windows ARM64 engine job
uses `windows-11-vs2026-arm`, Visual Studio 2026 and native ARM64 Python.
Windows uses SDK 10.0.26100.0 with `DEPOT_TOOLS_WIN_TOOLCHAIN=0` and
native links so gclient's Python process sees the workspace source checkouts.
Engine jobs select stable Rust before installing target libraries.

Every added producer is required by artifact assembly and the release
manifest. The generated override list, matrix-aware workflow verifier, and
assembly fixture cover all four host SDKs and every supported target/host
snapshotter. Source checks validate Bash syntax and parse PowerShell blocks
when PowerShell is available. Local fixture success proves packaging and
manifest contracts; hosted job completion is required to establish platform
build success, and device execution remains a separate runtime check.

Android producers also publish the actual ABI and shared embedding JARs under
`download.flutter.io/io/flutter/`, with POMs and metadata produced by Flutter's
public generator and SHA-1 sidecars for Maven consumers. Only arm64 publishes
the shared embedding artifact. `verify_android_maven.py` checks real POM
generation, unchanged JAR bytes, checksums, and missing-payload rejection.
The Linux server job provisions Dart and runs `run_server_client_smoke.sh`
against the built Go server using the real Dart client.

Mirror assembly frees hosted-runner disk, hard-links downloaded archives while
creating its input and release-manifest views, and removes each temporary
engine extraction after collecting its mirror files. This avoids duplicating
the expanded platform distribution on the assembly runner.

All six SDK builds run `scripts/verify_dart_sdk_tooling.py` before packaging.
The script resolves packages offline and runs a Dart fixture. It uses the
SDK's AOT frontend server to compile the fixture, checks the kernel magic and
the first ten characters of the SDK revision in the header, then runs the
kernel with the same SDK. It also builds and runs a native executable with
default TFA. The separate no-TFA body-patch regression remains required.
