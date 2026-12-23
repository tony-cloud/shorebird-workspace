# P4 live Android fixture

The app displays the content marker compiled into its current Dart source. It calls the public updater C exports from a worker isolate for enrollment and updates. Its Android activity reports AndroidKeyStore security levels and counts grant-wrapping objects. It reads metadata without exporting keys. Each cold launch reports a digest of the same app-owned preferences marker, including after an in-place APK replacement. The driver also checks the rendered content through Android UI automation.

The lifecycle driver generates an Android project with the selected managed Flutter tool and overlays the fixture files. The driver provisions a disposable app-account session for enrollment. The app submits the public installation context to that account endpoint over HTTPS. The authenticated backend verifies the app, release, target and observed installation context. It returns the service's correlated binding receipt. The updater owns the challenge, proof, redemption and key storage. The compiled app-account session is scoped to this disposable loopback fixture. Publisher credentials stay outside the APK.

## Prepare the producer

Choose a private directory on an external volume outside any Git checkout (no sparseimage or disk image is required). Use a filesystem that enforces ownership and mode 0700. Redirect the launching Python process's temporary files there and prepare a disposable release root, build-manifest delegate and catalog delegate.

```sh
P4_DIR="${P4_DIR:-/Volumes/TonySD2TAPFS/p4-live}"
mkdir -m 700 -p "$P4_DIR" "$P4_DIR/tmp"
export TMPDIR="$P4_DIR/tmp" TMP="$P4_DIR/tmp" TEMP="$P4_DIR/tmp"
python3 -B scripts/p4_lifecycle.py --prepare-trust "$P4_DIR/p4-operator"
```

Use the public pin and floor from `p4-producer-pins.json` for the production-policy engine and producer build. The private directory also contains the matching `p4-root.json`, `p4-release-trust.json` and role-separated signer inputs. Keep this directory separate from real deployment keys. Assemble the signed P2 transfer store and independently provisioned selection and catalog signer policy. Install it using [the managed offline installer](../../docs/HARDENING_MANAGED_INSTALL.md), with the actual artifact cache writer and caller-specific Gradle state.

Build the Shorebird Go service from the clean P4 server revision with VCS stamping enabled. The driver verifies the build revision against the server checkout and records the Go version and executable SHA-256. Provide a JDK, compatible local Gradle, and an Android SDK with the ARM64 emulator image, platform tools, cmdline tools under `cmdline-tools/latest`, and the named build tools. The driver starts a new emulator with hardware acceleration and the SwiftShader renderer. It verifies the foreground ADB process and private loopback TCP listener with `lsof`, attaches directly to its emulator, checks the guest's AVD name, and waits for Android's package manager. ADB uses SDK-managed authentication with private run state.

The offline P2 install supplies the tools and verified catalog. Point `--transfer-store` at the producer's complete signed `store/`, including the custom engine archives, host patch tool, member indexes, and release Maven files. Before starting Go or Android, the driver serves the catalog's custom files from a temporary loopback build origin and runs the stock Flutter resolver and precache. The resolver checks the catalog, object digests, and archive members through the managed install's authorized writable cache paths. `--build-artifact-origin` optionally selects a WebPKI HTTPS warm source serving the same pinned layout.

For a locally built Darwin ARM64 producer scoped to the Android ARM64 native runtime, also pass `--local-scope /path/to/independent/local-scope.json`. Keep this installer-controlled file outside the transfer store and managed install. The driver verifies the scope and matching producer records against the protected installation inventory, selection, signed catalog, signer policy, and release trust. The receipt records the local producer scope and measured record digest.

The driver closes the temporary origin after warming. It verifies the custom patch tool and Maven repository with the stock resolver's `--offline` option and repeats stock precache with a reserved, unavailable custom origin. The latter origin stays selected during the lifecycle. Flutter, Pub, Google Maven, and Gradle can still fetch their official dependencies over normal HTTPS. Stock Shorebird verifies bundletool on demand using its source-pinned digest. The Android and Apple drivers use Python `cryptography` to issue fresh 24-hour server certificates for `127.0.0.1`. Each run verifies the public test roots and signing keys against the pinned TLS corpus, keeps the update and provider roots separate, and records the SHA-256 digests of both leaf PEM files. Use these public test keys only for disposable loopback traffic.

## Run one database row

Use a new short work directory with mode 0700 and a fresh output path. Repeat with `--database postgres --postgres-bin /path/to/postgresql/bin` and fresh paths to collect the PostgreSQL row. The latter starts a disposable loopback database with a private socket and SCRAM credentials.

```sh
python3 -B scripts/p4_lifecycle.py \
  --work-dir "$P4_DIR/p4-sqlite" \
  --database sqlite \
  --runtime native-aot \
  --output "$P4_DIR/p4-sqlite-receipt.json" \
  --trust-dir "$P4_DIR/p4-operator" \
  --managed-install /path/to/protected/installs/TOOLCHAIN/darwin-arm64 \
  --selection /path/to/independent/selection.json \
  --signer-trust /path/to/independent/shorebird_artifact_trust.json \
  --transfer-store /path/to/transfer-store \
  --server-bin /path/to/shorebird-server \
  --android-sdk /path/to/android-sdk \
  --android-build-tools 35.0.0 \
  --gradle-bin /path/to/gradle/bin/gradle \
  --java-home /path/to/jdk
```

Android subprocesses use `home/`, `home/.android/`, `tmp/` and `gradle-home/` under the work directory. The driver sets JVM `user.home` and `java.io.tmpdir` before warming dependencies. The managed artifact cache still uses the installer's authorized writer.

The Android image defaults to `system-images;android-34;google_apis;arm64-v8a`. Use `--android-image` for another installed ARM64 image. Use `--preflight-only` to verify the production closure and prepare its signed build dependencies before running the lifecycle. The bounded offline step uses the actual host clock and `--offline-window` seconds. Each run uses temporary role keys, a disposable APK signing identity and the hash-checked [TLS fixture corpus](../../testdata/first-party-tls/README.md). The app reaches the literal signed loopback HTTPS origin over an emulator-scoped `adb reverse` route. The recorder verifies Go's TLS listener using the fixture CA. Its faults exercise response rejection, unavailable download and a pause between challenge signing and Go redemption. An authority-ordering case holds the former independently signed authority at the standalone authority endpoint until a genuine newer revocation arrives in a check with missing or forged selection content. Normal policy and grant transactions run in the Go service.

Read the receipt and its `events.ndjson` reference for the observed phase outcomes. The recorder keeps redemptions, bearer credentials and presigns in memory. The test output records app observations, verified public document digests, command metadata, and whether a storage request contained an Authorization header. The APK's authenticated YAML scope must match the signed authority and each actual patch AAB must carry the admitted YAML unchanged. The driver checks stock rollback and rollforward receipts against the admitted authority, Go's recorded patch state, and the next cold boot. Wrong-signer and downgrade observations record the updater error, unchanged accepted grant and provider metadata, and any HTTP download or provisioning attempt. The revocation cases require a cold offline BASE boot and the new durable authority generation before recovery. Java storage observations report security levels supplied by Android. Provider callback counters and hardware measurements require their respective checks.

The driver removes its private temporary signing inputs and shuts down its own services. Treat the remaining work tree and APKs as disposable fixture state. A single native row leaves the overall gate open. `--runtime interpreter` records a blocked row pending an authorized, genuinely signed and provisioned Apple fixture with the matching interpreter producer. [P4 live exit conditions](../../docs/HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions)
