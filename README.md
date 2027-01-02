# Open Shorebird Workspace

This repository is a meta-workspace for the open Shorebird replacement work. It
pins the source repositories used by the SDK, Flutter/engine, CLI, updater, and
self-hosted server work as git submodules, while keeping local test fixtures and
platform scripts in this root repository.

## Submodules

| Path | Role | Remote | Branch |
| --- | --- | --- | --- |
| `dart-sdk` | Dart SDK fork with AOT patch runtime work | `https://github.com/tony-cloud/dart-sdk.git` | `tonycloud/dev` |
| `flutter` | Flutter fork used by app and engine integration tests; engine sources live under `flutter/engine/src/flutter` | `https://github.com/tony-cloud/flutter.git` | `tonycloud/dev` |
| `shorebird` | CLI, protocol/client packages, open patch tools | `https://github.com/tony-cloud/shorebird.git` | `main` |
| `shorebird-server` | Self-hosted CodePush/auth/management server | `https://github.com/tony-cloud/shorebird-server.git` | `main` |
| `updater` | Runtime updater and patch package tooling | `https://github.com/tony-cloud/shorebird-updater.git` | `main` |
| `depot_tools` | Chromium/Dart checkout tooling | `https://chromium.googlesource.com/chromium/tools/depot_tools.git` | `main` |

The Dart SDK checkout has additional gclient-managed dependencies under
`dart-sdk/third_party`. They are intentionally not top-level submodules.

## First Checkout

```bash
git submodule update --init --recursive
```

For Linux:

```bash
./scripts/bootstrap_linux.sh
```

For macOS and iOS-preparation checks:

```bash
./scripts/bootstrap_macos.sh
```

By default the bootstrap scripts run `gclient sync`, which can download a large
toolchain/dependency set. Set `SKIP_GCLIENT_SYNC=1` when the checkout is already
synced or when you only want source-level tests.

## First Flutter launch

This source checkout targets Flutter 3.50.4 and patched Dart 3.14.4. Its
`flutter/bin/internal/shorebird_dart_sdk.pins` records the revisions but
has no archive URL or digest. On an empty cache, supply a matching host ZIP
and a trusted SHA-256 before running Flutter. See the
[local bootstrap example](docs/CI.md#bootstrapping-a-source-checkout) for
the archive and signed development catalog paths. For a hardened release,
use the [authenticated distribution](docs/HARDENING_CONTRACTS.md#83-dart-sdk-bootstrap-and-installed-bytes).

## GitHub CI

The root workflow `.github/workflows/open-shorebird-ci.yml` is the upload-ready
CI entry point for the combined workspace. Default push and pull request runs
execute source-level checks and build distributable CLI/server artifacts:

- compiled `shorebird`, `open_aot_patch_tools`, and `artifact_proxy` archives
  for Linux x64, macOS x64/arm64, and Windows x64
- public updater `patch-*.zip` mirror artifacts for the CLI cache
- `mirror-metadata` with `artifacts_manifest.yaml` for the artifact proxy
- self-hosted `shorebird-server` archives for Linux, macOS, and Windows

Default push and pull request runs also build the large SDK and engine outputs:
patched Dart SDK archives for Linux x64, macOS x64/arm64, and Windows x64;
Linux/Windows desktop engines; Android arm/arm64/x64 engines and host
snapshotters; and Apple iOS/macOS engine artifacts. Shorebird does not support web patching, so web is excluded from the
default build and artifact mirror. A successful full SDK run also uploads
`open-shorebird-artifact-mirror`, a publish-ready mirror archive assembled from
the produced patch-tool, metadata, and native engine artifacts, plus
`open-shorebird-release-manifest`, a checksum-verified provenance index for the
CLI, server, SDK, engine, and mirror archives. Manual `workflow_dispatch` runs
keep `full_sdk_build=true` by default; set it to `false` only when you want a
source/CLI/server-only run. The unsupported web recipe is manual-only and
requires `run_unsupported_web_build=true`.

CI packages host SDK ZIPs with checksums and signs the development mirror's
v1 catalog with a public test key. This workflow does not publish a Dart SDK
release or production bootstrap pins. Hardened distributions require
[separately attested outputs](docs/HARDENING_ARTIFACT_PRODUCER.md).

Use `scripts/validate_release_manifest.py` to audit a downloaded manifest
against the downloaded workflow artifacts before publishing or mirroring them.
The wrapper `scripts/verify_downloaded_release_artifacts.sh` runs that manifest
sidecar check, verifies the mirror archive sidecar, and validates the extracted
artifact mirror from a downloaded workflow run.
Before pushing the workspace and submodule forks, run
`scripts/verify_upload_readiness.sh`; it fails if any required CI support file
is untracked or if a required root/submodule checkout still has uncommitted
changes.
After upload, `scripts/verify_hosted_full_sdk_build.sh --repo owner/repo --ref main`
dispatches the hosted full SDK workflow, waits for it, downloads artifacts, and
runs the downloaded-release verifier. It uses `gh` when available, or the
GitHub REST API with `GITHUB_TOKEN`/`GH_TOKEN`, `curl`, `jq`, and `unzip`.
The heavy SDK/engine jobs default to managed GitHub-hosted runners
`ubuntu-latest` and `macos-15`, then run an early disk-capacity preflight.
Override `linux_heavy_runner` / `macos_heavy_runner` only when you want larger
or self-hosted runners. The dispatch inputs `sdk_min_free_disk_gb` and
`engine_min_free_disk_gb` control the preflight thresholds.
The CI contract is validated by
`scripts/verify_ci_workflow.sh`; it rejects `dart_dynamic_modules=true`,
legacy `aot-tools.dill` publishing, missing checksum sidecars, and missing
required artifacts.
Manual `workflow_dispatch` runs with `run_runtime_smokes=true` run the Android
and Linux seeded runtime patch smokes on provisioned runners. These jobs are not
part of default push/PR CI because they require local engine build directories;
the Android smoke also requires an attached device or emulator.
The open CLI defaults vended Flutter installs to this workspace's open Flutter
fork and can be pointed at a future GitHub mirror with
`SHOREBIRD_FLUTTER_GIT_URL`. When no `base_url` or hosted URL override is
configured, API/auth traffic defaults to the local self-hosted server at
`http://localhost:8080` instead of Shorebird's hosted service.
The bundled updater library uses the same default when `shorebird.yaml` does not
include `base_url`.
CLI-managed patch-tool artifact downloads default to the local open mirror root
`http://localhost:8080/artifacts`; set `SHOREBIRD_ARTIFACT_BASE_URL` for a
public mirror populated with the CI-produced `patch-*.zip` files and
`artifacts_manifest.yaml`. The patch artifacts and manual engine artifacts
include publish-ready `shorebird/` mirror subtrees that can be copied to that
same mirror root. Full SDK workflow runs upload the already assembled
`open-shorebird-artifact-mirror` archive; after downloading workflow artifacts
manually, use
`scripts/assemble_artifact_mirror.sh <downloaded-artifacts-dir> <mirror-root>`
to merge those subtrees, reject conflicting artifact bytes, validate
`artifacts_manifest.yaml` overrides, verify all platform `patch-*.zip` files,
and write missing checksum sidecars. If your open engine revision differs from
the upstream Flutter engine revision used for unchanged artifacts, set the
workflow `base_flutter_engine_revision` input when generating mirror metadata.

Flutter uses split mode by default. Official-compatible downloads use
`FLUTTER_STORAGE_BASE_URL` (default `https://storage.googleapis.com`).
Custom artifacts use a separate store and signed catalog. Setting
`SHOREBIRD_FLUTTER_STORAGE_BASE_URL` or pointing `FLUTTER_STORAGE_BASE_URL`
at `http://localhost:8080/download.flutter.io` selects the legacy all-in-one
proxy and conflicts with explicit split mode. In split mode, the Dart SDK
bootstrap requires its own archive pin before Dart can run. See
[artifact hosts and bootstrap](docs/CI.md#open-artifact-hosts).

The iOS candidate route uses encrypted Dart bytecode interpreted inside a
precompiled runtime with `DART_DYNAMIC_MODULES=false`. Current host tests prove
body replacement, opted-in additive structural updates, and encrypted-envelope
rejection in matching development and PRODUCT AOT runtimes.
An October 31 physical iPad test exercised the signed release, encrypted
structural patch download, restart, wrong-key fallback, and recovery update. See
[the current validation boundary](docs/PLATFORM_TESTING.md#october-2026-validation-boundary)
for evidence and limitations. App Store acceptance is not established by these
tests.

An experimental SDK full-replacement profile now passes local PRODUCT and
development host tests for changed const layouts, constructor defaults, statics,
removals and inheritance, including encrypted payloads. It still needs
Flutter/CLI integration and device validation; see
[the profile and remaining work](docs/FULL_REPLACEMENT.md).

CI builds Linux, Android, macOS, and Windows native engines plus the iOS
interpreter engine. Use `scripts/android_runtime_patch_smoke.sh` on an attached
Android device or emulator and `scripts/linux_runtime_patch_smoke.sh` on a Linux
desktop runner for their seeded native patch tests.

## Local Test Fixture

`testapps/license_flavor_patch_test` is kept in the root repository because it
tests the open AOT patch and license/flavor behavior across the nested repos.
Generated build output under that app is ignored by this meta-repository.

## Documents

- [Deploy a Linux test server](docs/PUBLIC_TEST_SERVER.md) with
  `bash deploy-shorebird-test.sh`. The wizard runs the server natively or
  in Docker and generates a route for an existing HAProxy or standalone Caddy.
  You can also keep it on loopback for local HTTP tests.
- `docs/CI.md` describes the GitHub Actions jobs for source checks, CLI/server
  artifacts, manual custom SDK/engine builds, and opt-in runtime smokes.
- `docs/REPOSITORIES.md` records the remote URL inventory and cleanup policy.
- `docs/RELEASE_KEYS.md` is the operator quickstart: one command provisions the
  release keys, repository pins and GitHub secrets; one script installs
  shorebird-server.
- `docs/PLATFORM_TESTING.md` documents the Linux, macOS, and later iOS test
  flow.

## License

Root-owned workspace scripts, documentation, and fixtures are dual-licensed
under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option. Each
submodule and third-party dependency retains its own license and notices.
