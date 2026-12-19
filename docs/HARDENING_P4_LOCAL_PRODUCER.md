# Local P4 producer for Android arm64

Run the local producer on native Apple Silicon for the Android arm64 P4 lifecycle with the canonical hardened native runtime. The transfer contains the Darwin arm64 SDK, patch executable, host tools and font subsetter, both patched platform dill archives, and the protected source and Pub dependency bundles. Flutter's Android precache uses three custom release snapshotter routes for Android arm, arm64 and x64. Their `darwin-x64.zip` filenames follow Flutter's cache layout, and each ZIP contains arm64 and x64 Mach-O program slices. The corresponding profile snapshotters use Flutter's existing official upstream routes. Gradle uses all four release Maven POM/JAR pairs. The two official Darwin archives sharing the host tools' cache directory retain their upstream revision and signed digests.

## Build a private transfer

Freeze clean workspace and submodule commits containing the P4 code and the catalog public key. Set Flutter's `DEPS` Dart and updater revisions to those same gitlinks before freezing. Prepare the pinned Dart and Flutter engine build dependencies in this checkout, with the engine's Dart and updater paths pointing to the frozen workspace checkouts. Use a fresh Dart `xcodebuild/ReleaseARM64` and make Xcode, Ninja, Android engine build dependencies, Cargo with the three Android Rust targets, OpenSSL and PyYAML available. The producer allocates fresh Flutter engine GN output directories and records their paths alongside the exact measured GN file digests. It checks the actual Darwin GN inputs for the two dills.

To pin the macOS SDK, add `--mac-sdk-path "$mac_sdk_path"` with an absolute SDK path. The pin applies to Dart, the macOS engine tools and the Mac host tools built for Android arm, arm64 and x64. Android target binaries still use the NDK. The producer checks the generated SDK path and the engine's active Xcode platform, host toolchain and Swift toolchain after GN generation and again before publication. Explicit Metal toolchain and shader SDK paths apply only to macOS engine targets.

Use the real locked `flutter_tools` dependency file with its independently selected SHA-256. Supply the Flutter version metadata expected by the [managed installer](HARDENING_MANAGED_INSTALL.md), with revisions matching the frozen Flutter checkout. Use the P4 operator root, signed release chain and the catalog key authorized by that chain and pinned in the frozen Flutter source. Choose the same custom HTTPS origin that the lifecycle will use to serve the private transfer.

```sh
python3 scripts/p4_local_producer.py \
  --release-pins "$release_pins" \
  --release-trust "$release_trust" \
  --signing-key "$catalog_signing_key" \
  --upstream-engine-revision "$upstream_engine_revision" \
  --artifact-origin "$custom_https_origin" \
  --flutter-pubspec-lock "$flutter_tools_lock" \
  --flutter-pubspec-lock-sha256 "$flutter_tools_lock_sha256" \
  --flutter-version-metadata "$flutter_version_metadata" \
  --output "$private_parent/transfer"
```

Run this command from the frozen workspace's producer script. It fetches exact workspace and fork commits from the local checkouts into fresh bare repositories and runs `fsck`. It checks the tracked build inputs against those trees before and after compilation, including file modes and contents. For the source bundle it exports the pinned CLI and Flutter trees. The workspace gitlinks and canonical `.gitmodules` URLs still select those sources. Nested Git and Pub dependencies follow the normal locked HTTPS resolution. The build also trusts the operator-prepared local environment, including `dart-sdk/build/config/gclient_args.gni`, synced gclient and CIPD dependencies, and host build tools and SDKs.

The same invocation builds the SDK, engine tools and Android outputs, measures and rechecks them, and signs the catalog. Use `operator-receipt.json` to locate the GN outputs. Keep the receipt and transfer in operator-controlled storage under a parent with protected ancestors.

## Install the selected scope

Provision `installer-selection.json`, `local-scope.json`, `signer-trust.json` and `release-trust.json` independently of transfer-store access. The canonical scope binds the selection, signer policy, release chain, measured producer record and catalog digest. The catalog remains v4. The managed local overlay writes SDK lock v3, which names exactly one indexed Darwin arm64 SDK and the digest of the protected scope.

```sh
python3 scripts/install_toolchain.py \
  --host darwin-arm64 --offline \
  --managed-root "$protected_installs" \
  --selection "$operator/installer-selection.json" \
  --signer-trust "$operator/signer-trust.json" \
  --release-trust "$operator/release-trust.json" \
  --local-scope "$operator/local-scope.json" \
  --bundle "$private_parent/transfer/store" \
  --cache-writer "$cache_gid" --cache-writer-uid "$cache_writer_uid" \
  --gradle-state-root "$protected_gradle_state" --gradle-user "$gradle_uid"
```

Use the existing protected installer, cache writer and Gradle state enrollment. Pass the resulting installation and the independent `--local-scope` to the P4 lifecycle harness along with its other inputs. A successful local P4 run records `locally-controlled-build` provenance. The six-host P2 distribution continues to use SDK lock v2 and the GitHub-attested production staging procedure. [P2 producer guide](HARDENING_ARTIFACT_PRODUCER.md)
