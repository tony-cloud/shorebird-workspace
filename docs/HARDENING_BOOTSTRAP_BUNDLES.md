# Build the bootstrap source and package bundles

Run the bundle producer after freezing the workspace and its submodule revisions. The selected workspace, CLI, Flutter and Git package commits must be fetchable by their full IDs from the pinned HTTPS repositories. Use a macOS producer with `sandbox-exec` or a Linux producer with user and network namespace support. The producer also needs Git, Python and PyYAML.

Pass the native Dart SDK ZIP and SHA-256 from the authenticated SDK producer. Supply the exact `flutter_tools` lock and its SHA-256 from the authenticated dependency build input. Use the same profile and release inputs as the other artifact producers.

```bash
python3 scripts/toolchain_bootstrap_bundles.py \
  --profile hardened --release-pins "$release_pins" \
  --upstream-engine-revision "$upstream_engine_revision" \
  --sdk-host darwin-arm64 --sdk-archive "$sdk_archive" --sdk-sha256 "$sdk_sha256" \
  --flutter-pubspec-lock "$flutter_lock" --flutter-pubspec-lock-sha256 "$flutter_lock_sha256" \
  --output "$bootstrap_bundle_inputs"
```

For `hardened-diversified`, also pass the selected `--diversification-profile`. To transport hosted packages through an explicit Pub v2 repository mirror, pass `--pub-mirror https://pub.dev https://your-pub-mirror.example`. Repeat the option for other locked repositories. Pub archive SHA-256 pins apply to every transport.

The source producer verifies the workspace gitlinks and rehashes the complete commit, tree and blob content in fresh Git object stores. A shallow fetch saves history transfer. The shipping roots are defined in `toolchain_bootstrap_bundles.py` and cover the CLI workspace, Flutter framework and tools, Gradle included build, templates, Apple build integration and version metadata. The producer leaves Git state, local build products, package test fixtures and installer-owned files out of the ZIP. The shared archives require portable regular files. Review their route and installation requirements before shipping files that need links or host-specific bytes.

The source archive includes `flutter/pubspec.lock` from the pinned Flutter commit. `flutter create` reads it when generating a project's lockfile, even with `--no-pub`. The dependency archive carries the independently pinned `flutter/packages/flutter_tools/pubspec.lock` used to resolve the tool's own packages.

The dependency producer validates Pub v2 version listings, downloads and hashes the actual hosted archives, exports Git packages from verified locked subdirectories and runs the native SDK's locked resolution with network access disabled. It preserves package resources and fixture files below each dependency's installed root. A private Pub cache holds only verified dependencies. Both generated package configurations point to their installed roots using relative URIs. The producer deletes its resolution caches and runs the relocated Dart SDK against both configurations with an empty Pub cache and networking disabled. The Flutter probe imports the locked Git package and reads a hosted Flutter template image resource.

The output contains `payload/tools/bootstrap-sources.zip`, `payload/tools/bootstrap-packages.zip` and `records/bootstrap-tooling.json`. Attest that record in the allowlisted workflow that ran this producer. Merge the payloads and the attested record into the artifact assembly inputs using the ordinary staging procedure. The assembly job cross-checks the dependency record's SDK digest against the matching SDK producer record before signing the catalog. [Artifact staging](HARDENING_ARTIFACT_PRODUCER.md)

## Local verification

```bash
DART_TOOLING_FIXTURE_DART=/path/to/a/real/dart-sdk/bin/dart \
  python3 -m unittest discover -s scripts -p test_toolchain_bootstrap_bundles.py -v
```

The real Dart fixture resolves a workspace member, a path dependency, a hosted archive and a Git subdirectory. It moves the installation, imports all four packages, reads the hosted resource and attempts a connection to a live loopback listener in the network-blocked process. Its local source archives and SDK are fixture inputs. Production uses the independently authenticated SDK and Flutter lock.
