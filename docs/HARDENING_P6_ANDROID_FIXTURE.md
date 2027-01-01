# Direct Android paid transitions and repair with Flutter 3.50.4

Use the v2 driver to exercise `android-arm64:hardened` against SQLite and
PostgreSQL on an Apple silicon Mac. Each run uses a fresh API 34 emulator,
a disposable native AOT APK and a loopback Go service. The runs share
verified inputs and create independent installs. Record the driver revision
alongside the CI engine revision.

For the **historical v1 repair procedure**, use a separate prepared checkout
at `892be08` for all driver steps below. Use the same input preparation and
database commands, then follow [v1 verification](#verify-historical-v1-repair).

## Prepare the host and sources

Use a non-root login with hardware virtualization and support for running the
Darwin x64 snapshot tool. Use Bash from the workspace root. Set the variables
below to absolute paths on the same separate, non-system volume as the
checkout. Use real directories and files, including every parent component.
Avoid links, `..`, other volumes, SD media and Application Support. The NDK
and PostgreSQL exceptions are described below.

Treat existing `.build` inputs as immutable. Read verified copies in place or
stage them in a fresh private directory outside Git. Keep generated files,
caches, trust and run outputs outside the source tree. Do not refresh a
shared checkout or run machine-specific preparation scripts against it.
Use an already prepared workspace with the six submodules at their gitlinks,
including Git metadata and the CI fixture commit in local history. The
driver compares `dart-sdk`, `depot_tools`, `flutter`, `shorebird`,
`shorebird-server` and `updater` against both revisions. It records dirty
flags. Use clean sources and keep them unchanged through both runs.

Before running any commands, set `$PREP` to a short, private directory on
`/Volumes/TonyCL6APFS` outside Git. It must belong to the caller with mode
0700. Start with empty private `home` and `tmp` directories inside it and
these verified inputs already in place. Record tool versions and checksums.

* Check the installed system and Apple silicon Homebrew tools, including
  Git, `lsof`, the Apple command line tools, Go, Cargo, rustc and Python.
  Verify executable paths and their link targets before use. Exclude tools
  that depend on the login home, Application Support or SD media. Use Cargo
  and rustc independent of rustup and Python 3.11 or newer with PyYAML and
  cryptography available without user-site packages.
* All archived runs used server binaries built with Go 1.25.0, the minimum
  in `shorebird-server/go.mod`. For fresh runs the module suggests Go 1.26.10.
  Set `$GO_BIN` to the absolute path of an installed, verified `go` executable
  before entering the clean shell. Choose Go 1.25.0 to match the archived
  build version. If unavailable, stop that reproduction without downloading
  or changing host tools. The driver separately needs `go version -m` on
  its reset PATH (JDK, Android build tools, `/opt/homebrew/bin` and system
  directories) to read the binary's build metadata.
* Stage a private Go module cache in `$PREP/gomod` for the pinned server
  module and a private Cargo home in `$PREP/cargo` with the registry index,
  crates and any Git dependencies needed by the updater lockfile. Use
  verified dependency snapshots without credentials or host configuration.
  Keep all paths, including link targets, on CL6. Stop if inputs are missing.

From the workspace root, enter a clean Bash shell. This discards inherited
tool and cache settings. Set all remaining variables inside this shell and
keep it open through verification.

```bash
umask 077
/usr/bin/env -i PREP="${PREP:?}" GO_BIN="${GO_BIN:?}" HOME="$PREP/home" CFFIXED_USER_HOME="$PREP/home" \
  TMPDIR="$PREP/tmp" TMP="$PREP/tmp" TEMP="$PREP/tmp" \
  PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
  PYTHONNOUSERSITE=1 GIT_OPTIONAL_LOCKS=0 /bin/bash --noprofile --norc
```

```bash
set -euo pipefail
export GOPATH="$PREP/gopath" GOMODCACHE="$PREP/gomod" GOCACHE="$PREP/gocache"
export GOTMPDIR="$TMPDIR" GOENV=off GOTOOLCHAIN=local GOPROXY=off
export CARGO_HOME="$PREP/cargo" CARGO_NET_OFFLINE=true
export XDG_CACHE_HOME="$PREP/cache" PUB_CACHE="$PREP/pub" GRADLE_USER_HOME="$PREP/gradle"
PYTHON_BIN=$(command -v python3)
OUT="$PREP/out"
mkdir "$OUT" "$GOPATH" "$GOCACHE" "$XDG_CACHE_HOME"
"$PYTHON_BIN" -B -c 'import sys, yaml, cryptography
assert sys.version_info >= (3, 11)'
"$GO_BIN" version
cargo --version
rustc --version
```

## Match the CI engine to disposable trust

The reference engine came from workspace `7db4a1f`,
[Actions run 53027104372, artifact 18357249170](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53027104372/artifacts/18357249170).
Both this commit and historical driver commit `892be08` pin Flutter
`d3e05edbf6a60122a6d1aa57bd1f34e498c91419`.
For a new engine, choose a fresh private `$TRUST` outside Git and run once.

```bash
"$PYTHON_BIN" -B scripts/p4_lifecycle.py --prepare-trust "$TRUST"
```

This creates a disposable two-of-two root, signed delegations and local keys.
Keep the entire store private, including `p4-root.json`,
`p4-release-trust.json` and `keys/build-manifest-1.pem`. Only the canonical
base64 **public** value at `gn_args.shorebird_release_root` in
`p4-producer-pins.json` goes into the visible `p6_public_root` workflow input.
Never upload the store or use production keys. For an existing artifact use
its original matching store. If that store is unavailable, build another
engine with a fresh disposable root.

Follow [the CI dispatch instructions](CI.md#p6-android-arm64-test-fixture)
on the pinned source with only `target_filter=p6-android-arm64`,
`full_sdk_build=true` and `run_gclient_sync=true`. Disable publishing,
runtime smokes and web builds. Record the run, commit and artifact digest.
Within seven days download the original Actions artifact ZIP named
`p6-android-arm64-fixture`. Save it as `$FIXTURE.zip` beside the extraction
directory `$FIXTURE`. Retain the independently supplied archive SHA-256 as
`$ARCHIVE_SHA` (64 lowercase hex digits). Verify it before extracting.
Repacking changes the archive digest.

```bash
printf '%s  %s\n' "$ARCHIVE_SHA" "$FIXTURE.zip" | shasum -a 256 -c -
unzip -q "$FIXTURE.zip" -d "$FIXTURE"
(cd "$FIXTURE" && shasum -a 256 -c SHA256SUMS)
```

The ZIP has exactly eight files at their relative paths, with no enclosing
directory or extra entries and at most 512 MiB unpacked. Expect `args.gn`,
`manifest.json`, `toolchain_security.json`, `SHA256SUMS` and both
`<module>-<version>.jar` and `<module>-<version>.pom` under
`download.flutter.io/io/flutter/<module>/<version>/` for each of
`arm64_v8a_release` and `flutter_embedding_release`. The version is
`1.0.0-sb.<toolchain-id-hex>`. Check `testing_only: true`, the pinned engine
revision, hardened profile, no development exceptions and delegation floor 1.

Derive `$TOOLCHAIN_ID` independently from a checkout at the dispatched
workspace commit, using the same function as the CI producer. Keep the
`sha256:` prefix. A different workspace commit can change the ID even if all
six gitlinks match. Run the remaining steps from the driver checkout.

```bash
TOOLCHAIN_ID=$("$PYTHON_BIN" -B -c 'import sys
from pathlib import Path
sys.path.insert(0, "scripts")
from artifact_catalog import toolchain_id_from_checkout
print(toolchain_id_from_checkout(Path.cwd(), "hardened"))')
```

## Stage the offline APK inputs

The engine ZIP supplies only the two Maven modules and metadata. Obtain the
following separately from verified 3.50.4 build outputs and dependencies.
Keep source revisions, archive checksums and dependency versions with the
private preparation record. The pair verifier does not inventory every
compiler, package or cache entry.

* `$DART_SDK` is the extracted patched Dart 3.14.4 host SDK with `bin/dart`,
  `bin/dartaotruntime`, the frontend snapshot and a `revision` file matching
  `e5239acff8f2e3ec3cc2cc90aa072ae44cff5b32`. See
  [source checkout bootstrap](CI.md#bootstrapping-a-source-checkout) for
  archive and checksum selection.
* The Darwin x64 `gen_snapshot` came from the earlier workspace `b490af6`,
  [Actions run 52645377429, artifact 18213099610](https://github.com/tony-cloud/shorebird-workspace/actions/runs/52645377429/artifacts/18213099610).
  The `android-host-tools-darwin-x64-arm64` outer ZIP had SHA-256
  `0a267e8bb6e270cab85373dba75cd3ec40d19f81088fbcde0b3fc9f4929da690`.
  Check the enclosed tarball against its `.sha256` file, unpack it and
  extract `android-host-tools/mirror/shorebird/flutter_infra_release/flutter/<engine>/android-arm64-release/darwin-x64.zip`
  into `$PAYLOAD/tools`. The engine key is
  `abce8153932c84e0322803c3dfd16611150945b2`.
  From the matching verified `macos-engine-arm64` tarball extract
  `macos-engine/flutter_patched_sdk_product.zip` into `$PAYLOAD`, retaining
  the `flutter_patched_sdk_product` directory.
* Prepare two Dart package config v2 files from resolved dependency graphs
  in disposable staging. Use the pinned Flutter tools dependencies for
  `$FLUTTER_PACKAGES` and the `ANDROID_PUBSPEC` in
  [p4_lifecycle.py](../scripts/p4_lifecycle.py) for `$APP_PACKAGES`.
  The latter is the `p4_live` app with the Flutter SDK dependency. Resolve
  relative roots against each original config before relocating it. Give
  every unique package a direct absolute local `file:///` root URI and
  `packageUri` of `lib/`. Keep package sources free of links. Point
  `flutter_tools` and `flutter` respectively at the actual checkout's
  `flutter/packages/flutter_tools` and `flutter/packages/flutter`. Include
  transitive dependencies such as `sky_engine` for the app. An empty
  snapshot smoke-test config cannot compile this app.

[The APK builder](../scripts/p6_android_apk.py) checks these exact SHA-256
values. A rebuilt archive may differ, but its required files must match.

| Input | SHA-256 |
| --- | --- |
| `$DART_SDK/bin/snapshots/frontend_server_aot.dart.snapshot` | `9485e07109e812dedebf0a0db4dc9ae55204429950087f04776008cec4556cb6` |
| `$PAYLOAD/tools/gen_snapshot` | `42771bec819a5b773556fbbec0d552155858303b6fe6f9a622038fd0e5f46d15` |
| `$PAYLOAD/flutter_patched_sdk_product/platform_strong.dill` | `c12e9cf2bed890f47f174980fbbd752350fad70e7993dfca3ba8bfbbe8b90183` |

## Prepare Android and Kotlin

Use a JDK home `$JDK` with Java, javac and keytool. Stage `$SDK` with
`platforms/android-36/android.jar`, Build Tools 36.0.0 including aapt, aapt2,
D8, apksigner, their supporting JARs and zipalign, platform-tools with
`adb --one-device` support, `cmdline-tools/latest/bin/avdmanager`, the
emulator with netsimd and `system-images;android-34;google_apis;arm64-v8a`.
Set `$STRIP` to the NDK executable named `llvm-strip`. Its only permitted
link is the relative sibling `llvm-objcopy`. Preserve the entry point name.

The Android dependency from `flutter/DEPS` is the CIPD
`flutter/android/embedding_bundle` pinned by `download_android_deps`.
Have its 43 runtime JARs already staged in
`flutter/engine/src/flutter/third_party/android_embedding_dependencies/lib`.
Use matching AndroidX and ReLinker AARs from a verified Maven or Gradle
cache, matching each JAR basename and version. For each AAR containing
resource files, extract `res/` into its own directory `$UNPACKED` and read
`$PACKAGE` from that AAR's AndroidManifest.xml. Compile once per package
into a fresh `$RESOURCES` directory.

```bash
"$SDK/build-tools/36.0.0/aapt2" compile --dir "$UNPACKED/res" \
  -o "$RESOURCES/$PACKAGE.zip"
```

Supply the compiled AndroidX ZIPs including `androidx.core.zip` and
`androidx.window.zip`. The driver generates resource classes and runs D8.
Point `$KOTLIN_CACHE` at a staged Gradle `modules-2/files-2.1` tree with one
`<group>/<artifact>/<version>/<hash>/<artifact>-<version>.jar` per dependency.
Use `org.jetbrains.kotlin` 2.2.21 for `kotlin-compiler-embeddable`,
`kotlin-script-runtime`, `kotlin-reflect`, `kotlin-stdlib` and
`kotlin-daemon-embeddable`, plus `org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.8.0`
and `org.jetbrains:annotations:23.0.0`.

## Build the service and native diff tool

Build once from the pinned Git submodules. Set `$SERVER` to a fresh output
file and `$RUST_OUT` to a private Cargo target directory outside Git. Build
inside the clean server submodule. Explicitly scope Git to that submodule
for the Go build. The unscoped command recorded the wrong revision.
Keep the preparation shell's offline settings. Cargo's `--frozen` requires
the existing lockfile and disables network access.

```bash
(
  cd shorebird-server || exit 1
  GIT_DIR="$(git rev-parse --absolute-git-dir)" GIT_WORK_TREE="$PWD" \
    GIT_OPTIONAL_LOCKS=0 "$GO_BIN" build -mod=readonly -buildvcs=true -o "$SERVER" ./cmd/server
)
"$GO_BIN" version -m "$SERVER"
(cd updater && cargo build --release --frozen -p patch --bin patch --target-dir "$RUST_OUT")
PATCH_TOOL="$RUST_OUT/release/patch"
```

With `GOTOOLCHAIN=local`, the selected executable uses its bundled toolchain.
Check that the first line of `version -m` reports the chosen build version
(`go1.25.0` for archived runs). Require `github.com/shorebird-server/cmd/server`, `vcs.modified=false` and
`vcs.revision` equal to the `shorebird-server` gitlink. The
[publisher](../scripts/p6_android_publisher.py) runs the Rust tool once per
paid image, always diffing against the base ELF. Use the same binaries for
both databases.

## Run the pair

Use a dedicated SDK with idle netsimd. The driver creates a private
foreground ADB server and fresh headless AVD with restricted user-mode
networking, no SD card and an unprivileged shell (UID 2000). It checks
listener ownership and app UIDs. Leave other servers, devices and emulators
alone. Run serially and wait for cleanup before starting the next database.

Set `$PG_BIN` to the real directory containing native `initdb`, `postgres`
and `pg_isready` on the workspace volume or in a direct Homebrew installation
under `/opt/homebrew` or `/usr/local`. Use the versioned directory without
symlinks. The driver starts a private throwaway cluster. The full
`$OUT/pg/r-XXXXXXXX/pg-socket` directory must fit in 80 filesystem bytes.

Start each driver and the verifier with a fresh home and temporary directory
on the workspace volume (CL6 for the reference run). Use a Python interpreter
with the dependencies installed independently of user-site packages.
The wrapper drops inherited cache overrides. The driver creates its own
per-run Android, Gradle, Pub and XDG directories under the work directory.
Keep all package roots and tool caches on the same volume.

```bash
run_fixture_python() {
  local scratch
  scratch=$(mktemp -d "$OUT/host.XXXXXXXX")
  mkdir "$scratch/home" "$scratch/tmp"
  env -i PATH="$PATH" HOME="$scratch/home" CFFIXED_USER_HOME="$scratch/home" \
    TMPDIR="$scratch/tmp" TMP="$scratch/tmp" TEMP="$scratch/tmp" \
    PYTHONNOUSERSITE=1 GIT_OPTIONAL_LOCKS=0 "$PYTHON_BIN" -B "$@"
}
common=(
  --fixture "$FIXTURE" --fixture-archive-sha256 "$ARCHIVE_SHA"
  --toolchain-id "$TOOLCHAIN_ID" --trust-dir "$TRUST"
  --android-sdk "$SDK" --java-home "$JDK" --llvm-strip "$STRIP"
  --server-bin "$SERVER" --patch-tool "$PATCH_TOOL"
  --payload "$PAYLOAD" --dart-sdk "$DART_SDK"
  --android-resources "$RESOURCES" --kotlinc "$KOTLIN_CACHE"
  --flutter-packages "$FLUTTER_PACKAGES" --app-packages "$APP_PACKAGES"
)
run_fixture_python scripts/p6_android_fixture.py "${common[@]}" \
  --database sqlite --work-dir "$OUT/sqlite"
run_fixture_python scripts/p6_android_fixture.py "${common[@]}" \
  --database postgres --postgres-bin "$PG_BIN" --work-dir "$OUT/pg"
```

Each work directory must be new or empty and private. Successful cleanup
and gate replay leave `p6-android-fixture.json`, `p6-android-repair.json`
and `p6-android-gate.json` in each directory. Keep failed runs private.
Use fresh directories for retries. Never copy keys, sessions, scratch
contents or raw logs into evidence.

## Verify v2 transitions and repair

The [driver](../scripts/p6_android_fixture.py) builds distinct `paid-first`
and `paid-second` AOT images. It publishes them in increasing patch order.
Each database run requires 18 launches with distinct process IDs and nonces.
An update selects the image for the next cold start. Offline starts must
render that image without contacting the service.

| Launches | Driver action and required observation |
| --- | --- |
| 1, 2 | Check the clean base, then enroll the installation while running base. |
| 3, 4 | Assign `paid-first`, then start it offline. |
| 5, 6 | Assign `paid-second`, then start it offline. |
| 7, 8 | Explicitly assign the lower-numbered `paid-first`, then start it offline. |
| 9, 10 | Authorize rollback of `paid-first` through the API. Check for the replacement base grant and start base offline. |
| 11 | Roll forward eligibility. The check must retain the same base grant without restoring paid content. |
| 12, 13 | Explicitly reassign `paid-first` and start it offline under the new grant. |
| 14 | Reject an unsigned statement before download or key provisioning. Keep the installed paid grant. |
| 15 | Confirm the offline paid baseline. |
| 16, 17 | Install the tampered config and replaced engine APKs in turn. Each must display base and refuse updates. |
| 18 | Reinstall the original APK in place. Confirm `paid-first` offline with the same grant and app data. |

The fixture waits for the emulator clock to reach the signed `not_before`
time before forwarding the first base grant and before each paid update
check. For enrollment and the four paid updates, it checks each HTTP 200
challenge response and waits up to ten seconds for the device to enter
the strict 60-second window ending at `expires_at`. Only the fixture waits.
Do not change either clock or retry a mutation to compensate for skew.

```bash
run_fixture_python scripts/verify_p6_android_pair.py --require-transitions \
  --sqlite "$OUT/sqlite" --postgres "$OUT/pg" --output "$OUT/pair.json"
```

Require exit zero, `version: 2` and `valid: true` in `pair.json`. The
[transition checks](../scripts/p6_android_transition_evidence.py) tie the
two publications and signed selections to the observed launches and final
repair. The verifier rejects mixed versions. With `--require-transitions`
it also rejects a pair of v1 receipts.

## Verify historical v1 repair

At `892be08` the driver publishes only `paid-first` and records ten distinct
processes per database. Verify those receipts without the v2 flag.

```bash
run_fixture_python scripts/verify_p6_android_pair.py \
  --sqlite "$OUT/sqlite" --postgres "$OUT/pg" --output "$OUT/pair.json"
```

Require exit zero, `version: 1` and `valid: true` in `pair.json`. This covers
the signed paid check, offline launch, unsigned statement probe and
in-place repair with app data preserved.

## Evidence limits

Both versions replay the saved gates and check matching source, engine,
root and binary identities across separate apps, signers, grants and APKs.
These unsigned receipts support only
`emulator-or-vm-dev-keys`. They provide no managed SDK or CLI lifecycle,
physical-device or production acceptance. The P4 matrix remains `missing`
and `production_ready_targets` stays empty.
