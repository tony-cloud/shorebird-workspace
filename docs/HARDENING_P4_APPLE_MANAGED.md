# Managed macOS ARM64 interpreter producer

Use this scope to build a hardened macOS ARM64 release with the full-replacement Dart bytecode interpreter. Build it on native Apple Silicon. The protected toolchain serves `shorebird release macos` and the matching patch workflow for an explicit `--target-platform=darwin-arm64` PRODUCT build.

## Produce the transfer

Freeze the workspace and fork commits after updating the Flutter `DEPS` and CLI Flutter pins. Prepare the synced build dependencies, including Xcode, Ninja, Cargo, OpenSSL, PyYAML and a fresh Dart `xcodebuild/ReleaseARM64` output. The engine's Dart and updater links must resolve to the frozen workspace checkouts. The producer fetches the frozen Git objects into fresh bare repositories, verifies the object graph, and checks the tracked bytes and modes before and after compilation.

Select the operator's release pins, signed release delegations and delegated production catalog signer. Pin the signer's public key in the frozen Flutter source. Supply the locked Flutter tools dependencies and version metadata described in the managed installer guide. [Managed installer guide](HARDENING_MANAGED_INSTALL.md)

```sh
python3 scripts/p4_local_producer.py \
  --scope darwin-arm64-macos-arm64-interpreter-full \
  --release-pins "$release_pins" --release-trust "$release_trust" \
  --signing-key "$catalog_signing_key" \
  --upstream-engine-revision "$upstream_engine_revision" \
  --artifact-origin "$custom_https_origin" \
  --flutter-pubspec-lock "$flutter_tools_lock" \
  --flutter-pubspec-lock-sha256 "$flutter_tools_lock_sha256" \
  --flutter-version-metadata "$flutter_version_metadata" \
  --output "$private_parent/transfer"
```

The scope and producer record use contract v2. They bind the native `darwin-arm64` producer, `macos-arm64` target, hardened profile, null diversification, selection, catalog and release trust. The signed catalog uses v4 and the SDK lock uses v3.

The required custom route is `flutter_infra_release/flutter/$engine/darwin-arm64-release/shorebird-interpreter-full.zip`, with host and platform `darwin-arm64`. It contains the single-slice `FlutterMacOS.xcframework`, the regular versioned engine library, and runnable `gen_snapshot_arm64` and `analyze_snapshot_arm64` programs. The producer measures the actual release `args.gn`, validates the Mach-O architecture and framework links, and hashes the archive and member index. The PRODUCT platform dill comes from the same release output. The signed SDK archive supplies `dartaotruntime`, `dart2bytecode` and the frontend server snapshot.

The producer transfers `sky_engine.zip` and `flutter_gpu.zip` from the selected upstream revision and pins them in the signed catalog. It also transfers the official Material Fonts archive using the route from the frozen Flutter commit's `bin/internal/material_fonts.version`. The independent scope binds the producer record, which pins the fonts route, digest and size.

### Select a macOS build SDK

Add `--mac-sdk-path /Library/Developer/CommandLineTools/SDKs/MacOSX14.0.sdk` to the producer command to use that installed Apple SDK for Dart and both engine builds. The resolved SDK path must be safe to embed in Ninja command lines. The producer checks the SDK identifier, build, library stubs and Dart's existing minimum SDK version of 14.0.

Keep full Xcode active and the synced engine platform and toolchain paths pointed at that installation. The engine uses that Xcode toolchain for Swift. The producer verifies the generated GN configuration and records the resolved SDK path, version, build, metadata digests and active Xcode in `operator-receipt.json`.

## Install and resolve the signed artifacts

Provision `installer-selection.json`, `local-scope.json`, `signer-trust.json` and `release-trust.json` through the operator's protected path, outside the transfer and installation trees. Use a root installer and enroll an existing non-root build account by numeric UID. Place the installation on a local macOS volume with ownership enabled. The build account needs search access through the ancestors of the managed root.

Prepare a source archive from the reviewed workspace revision as your ordinary account. The installer needs both its local Python modules in `scripts/` and its schemas in `docs/schemas/`.

```sh
git archive --format=tar "$reviewed_revision" scripts docs/schemas > "$installer_source_tar"
```

Use a new absolute `$installer_code` directory on a volume that enforces ownership. Its ancestors must be root-owned and grant non-root accounts no write or replacement access through modes or ACLs. Set `$reviewed_archive_sha256` to the digest of the source archive from the review. Verify the root-owned copy before extracting it.

```sh
/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/sh -eu -c '
  umask 022
  /bin/mkdir -m 0755 "$1"
  /usr/sbin/chown root:wheel "$1"
  /usr/bin/install -o root -g wheel -m 0444 "$2" "$1/source.tar"
  printf "%s  %s\n" "$3" "$1/source.tar" | /usr/bin/shasum -a 256 -c -
  /usr/bin/tar --no-same-owner --no-same-permissions -xf "$1/source.tar" -C "$1"
' sh "$installer_code" "$installer_source_tar" "$reviewed_archive_sha256"
```

After the archive verifies and extracts, run the installer with Apple's Python from the protected Command Line Tools installation. The command pins the developer directory and adds only the reviewed snapshot to Python's isolated import path. Keep the interpreter, its standard library and their ancestors under root control.

```sh
/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \
  DEVELOPER_DIR=/Library/Developer/CommandLineTools \
  /usr/bin/python3 -I -S -B -c '
import pathlib
import runpy
import sys

script = pathlib.Path(sys.argv.pop(1))
sys.path.insert(0, str(script.parent))
runpy.run_path(str(script), run_name="__main__")
' "$installer_code/scripts/install_toolchain.py" \
  --host darwin-arm64 --offline \
  --managed-root "$protected_installs" \
  --selection "$operator/installer-selection.json" \
  --signer-trust "$operator/signer-trust.json" \
  --release-trust "$operator/release-trust.json" \
  --local-scope "$operator/local-scope.json" \
  --bundle "$private_parent/transfer/store" \
  --apple-build-uid "$build_uid"
```

The installer verifies private copies of the transfer archives and publishes the complete payload atomically. The root-owned installation contains the Dart SDK, common platform dills, host tools, ARM64 release framework and tools, Flutter packages, Material Fonts and patch tool. The ARM64 release archive is projected into `flutter/bin/cache/artifacts/engine/darwin-x64-release` for CocoaPods. Managed directories and executables have mode `0755`, and other files have mode `0644`.

Run Flutter and Shorebird as the enrolled build account. Its writable directory is `flutter/bin/cache/shorebird/state`, owned by that UID with mode `0700`. The installer inventory includes the protected payload and cache authority and skips the contents of the state directory. The commands below verify the installed payload and resolve the canonical tool files offline.

```sh
"$install/flutter/bin/flutter" --no-version-check precache --macos --offline
"$install/flutter/bin/flutter" --no-version-check shorebird-resolve-artifacts \
  --offline --tool macos-full-engine --host darwin-arm64 --target arm64
"$install/flutter/bin/flutter" --no-version-check shorebird-resolve-artifacts \
  --offline --tool macos-full-gen-snapshot --host darwin-arm64 --target arm64
"$install/flutter/bin/flutter" --no-version-check shorebird-resolve-artifacts \
  --offline --tool patch --host darwin-arm64
```

Run `flutter pub get --offline` with the installed Flutter in the application project before staging a release. The enrolled account needs the application's locked packages and CocoaPods dependencies available locally. Flutter build-time Pub resolution uses its offline mode.

Use the installed `shorebird` executable and the application's full-replacement interpreter policy for release staging. The CLI and Flutter verify the selected regular engine, snapshot compiler and PRODUCT dill against signed members, confirm the Dart compiler and runtime, and compute the host ABI from the actual bytes. The managed scope requires an explicit ARM64 release and rejects alternate modes, architectures and local-engine overrides before baseline compilation. The Flutter compiler invocation reserves the pinned frontend, SDK root and PRODUCT dill. Follow the Apple provider guide for the Developer ID distribution profile, strict Hardened Runtime signing and app-scoped installation enrollment. [Apple provider guide](HARDENING_P4_APPLE_PROVIDER.md)

For repair, stop all users of the installation and rerun the installer with the same producer scope and build UID, adding `--repair --quiesced`. The installer replaces damaged payloads atomically and initializes a fresh state directory. Python installer fixtures check archive and inventory validation. A distinct root installer and enrolled build account still need a live permission and application lifecycle run.
