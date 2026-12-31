# Flutter 3.50.4 Android ARM64 validation on 2027-01-01

The hardened APK passed the [P6 lifecycle](hardening-p6-android-lifecycle-3504-20270101.json)
and export checks on an Android API 34 ARM64 emulator with SwiftShader.
The [gate report](hardening-p6-android-gate-3504-20270101.json) assigns
`android-arm64:hardened` the tier `emulator-or-vm-dev-keys`. All other
targets remain unadvertised. No target qualified for production.

## Inputs and verification

Workspace `7db4a1f` used the hardened engine, embedding and public metadata from
[Actions run 53027104372](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53027104372)
(artifact `18357249170`) and Darwin `gen_snapshot` from artifact `18213099610`
at `b490af6`. Both downloaded ZIPs matched their Actions SHA-256 metadata.
The local build on CL6 compiled the Dart fixture to an AOT payload with
the verified 3.50.4 SDK, patched platform and Darwin `gen_snapshot`.
It packaged and signed the APK on CL6 using one native embedder, AAPT2
and D8. The stock Flutter tool signed the test manifest. The direct fixture
build used disposable keys. It did not exercise the managed CLI publisher.
Final-host verification passed both content and distribution checks.

| Input | SHA-256 |
| --- | --- |
| Original and reinstalled APK | `14d5c45ac3d17cd357c2a437f08a4a5658f9fd5cd49ddddb75aae645b36d6bde` |
| Packaged `libflutter.so` | `833f943b8b4f3731cc85c28cb5e45c63953a2704affb7a927fa95823757d04f6` |
| Measured engine module | `2fdde2e012b5cc47fe4d2a297736f0d4ad7dabf2dd95ec2ac8fdd0b3cebdbe22` |

The engine had 97 exports, including 75 Flutter embedder symbols, 17
Shorebird symbols and one JNI entry. The inventory found no ELF debug
information, Dart API exports or BoringSSL exports.

## Launches and timing

The [installed APK digests](hardening-p6-android-installed-3504-20270101.jsonl)
track four installs. The [observations](hardening-p6-android-observations-3504-20270101.json)
cover 12 distinct user-mode processes in launch order.

| Installed APK | Processes | Updater admission |
| --- | ---: | --- |
| Original | 5 | Passed all five |
| Altered configuration | 1 | Refused with `config_digest_mismatch` |
| Replaced engine | 1 | Refused with `module_mismatch` |
| Original reinstalled in place | 5 | Passed all five |

All 12 processes showed the [same captured 720 × 400 region](hardening-p6-android-screen-3504-20270101.png),
including both processes where the updater refused admission. The first
successful admission in each of the ten passing processes took 32,193 µs
at p50 and 218,388 µs at p95, including the first launch. These figures
measure only the integrity gate. The native first-frame callback took
128 to 955 ms across all 12 launches. The observations record Dart
first-frame and raster timings separately.

The app created its private sentinel once. Its digest stayed unchanged
through both altered installs and the in-place reinstall. This diagnostic
is separate from the lifecycle receipt, where the sentinel fields are
null. The gate leaves `in_place_repair_data_preserved` unset. This run
does not establish paid grant recovery, production signing or key custody,
store distribution, or physical device behavior.

## Replay

To retrieve the original inputs while Actions retains them, run these
commands in an empty directory with repository read access.

```sh
for id in 18357249170 18213099610; do
  api="repos/tony-cloud/shorebird-workspace/actions/artifacts/$id"
  digest=$(gh api "$api" --jq '.digest') || exit 1
  gh api "$api/zip" > "$id.zip" || exit 1
  printf '%s  %s.zip\n' "${digest#sha256:}" "$id" | shasum -a 256 -c - || exit 1
done
```

From the workspace root, replay the decision and cross-check the saved
observations against the receipt, install history and captured region.
These commands do not launch the app.

```sh
base=docs/validation/hardening-p6-android
python3 scripts/verify_p6_acceptance_gate.py \
  --lifecycle "android-arm64:hardened=$base-lifecycle-3504-20270101.json" \
  | diff - "$base-gate-3504-20270101.json"
python3 scripts/verify_p6_android_observations.py \
  --lifecycle "$base-lifecycle-3504-20270101.json" \
  --observations "$base-observations-3504-20270101.json" \
  --installed "$base-installed-3504-20270101.jsonl" \
  --screen "$base-screen-3504-20270101.png"
```

## Separate macOS measurement check

On macOS 26.7.2 ARM64, the [Mach-O probe](hardening-p6-macho-3504-20270101.json)
produced the same measurement in live Rust and in the Rust and Dart disk
readers. Both readers also agreed on a legacy FlutterMacOS framework and
detected a one-byte change in `__TEXT,__cstring`. Only the native probe
ran. The framework and its changed copy stayed on disk. This check gives
no macOS app lifecycle evidence.
