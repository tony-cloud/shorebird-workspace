# External P4 operator handoff

The [four-pair P4 live gate](validation/hardening-p4-cross-platform-live-20261229.json) is open. This handoff follows the [December 4 pause](HARDENING_PAUSE_20261204_EXTERNAL_P4.md).

Keep all new work, including caches, logs and temporary files, on external storage.
For guarded macOS runs, use an external APFS workspace with ownership enabled.
Run as the logged-in user without root privileges. Use a signed, read-only
image for the installation and a separate disposable image for each run's
publisher home directory.

Earlier work could use external storage directly without a disk image.
Historical entries below preserve the `/Volumes/P4AppleProducer` and `/Volumes/P4Android` paths recorded on `TonyCL6APFS` at the time of those runs.

## Cross-platform live gate on 2026-12-29

The unmodified `scripts/p4_matrix.py` at `aaac217` verified all four receipt
and event pairs in one invocation and reported `live_gate=open`. The Android
API 34 ARM64 emulator ran the native AOT fixture on December 29. The validator
rechecked the signed macOS ARM64 interpreter runs from December 27 under
App Sandbox in a guarded foreground login. Each platform passed 17/17 stages
and completed cleanup on both SQLite v1.33.1 and PostgreSQL 15.14.

All four targets used clean workspace `8b717bc` and the same server build.

- Server revision `e0c89a04aa1770c963d11cc1f4502ef5153842fc`
- Binary SHA-256 `938a179d39d5472a22e7c7e5a3daf288b662bf982405d1435d41f6b63c4ec68d`

The evidence is unsigned. Provider callbacks were unobserved. Physical
Android testing and production acceptance remain open.

## macOS host evidence on 2026-12-27

The [merged macOS ARM64 matrix](validation/hardening-p4-macos-live-20261227.json)
opens `macos_gate`. Both the baseline and the merged interpreter passed
17/17 live stages on SQLite v1.33.1 and 17/17 on PostgreSQL 15.14.
Each of the four runs verified cleanup and 41 guarded launches. On every
launch, both read and write probes on a synthetic external path returned
`EPERM`.

The baseline at `b59a89e` used private producer `df807c0` based on
`41d58b6`. After Windows candidate `30c7262` merged as `8b717bc`, the
fresh macOS build used matching private freeze `2477d0ed`, Dart `9781b104`
and server `e0c89a0`.

- Toolchain ID `sha256:08f6d3877007f7f38368ab813d59598843320b13d14f72b444b61a7df5eccd38`
- Engine code SHA-256 `2c6d511256146ae82d992e5a9adac0996253e6b5f2c5fc8e09806826696cf9cf`

The disposable signed fixture ran as the logged-in user with standard
App Sandbox alone. It kept Shorebird state under `Library/ShorebirdHostTest`
and did not access the user’s actual Application Support directory. macOS
could still use paths inside the app’s private container. With sandboxing
disabled, compatibility coverage is limited to CLI and pure storage tests.

After the merge, the [Windows x64 job](https://github.com/tony-cloud/shorebird-workspace/actions/runs/52071270325)
in the push workflow passed all 16 signed lifecycle stages and confirmed
that seven binaries were native x64.

The [historical Android pairs](validation/hardening-p4-android-live-20261224.json)
used server `a50b202`. The December 29 matrix excludes those pairs because
the macOS runs used `e0c89a0`.

### Earlier launch failure on 2026-12-27

The user-only SQLite run `sql-live1` at `d87eedf` finalized the release
for the signed P4 Live test app. On first launch, macOS rejected the
combination of `sandbox-exec` and App Sandbox with
`forbidden-sandbox-reinit` before `main`. The run stopped at 3/17 stages.
The guard probes used synthetic processes without App Sandbox, so they
did not cover this launch path. Neither database had a valid macOS live
receipt at that point. The App Sandbox runs above supersede this result.

After the publisher `HOME` and empty-shell checks were addressed, preflight
passed on both SQLite and PostgreSQL 15.14 at `5e4d944`. These checks
stopped before live execution.

The signed, read-only macOS installation was verified against private
producer `df807c0`, based on `41d58b6` with a disposable issuer and updated
pins. It used Dart `0527e36` and updater `5fa4bfb` and predates the LTS
trust change. The engine had 292 exports, including all five v3 provider
exports.

- Toolchain ID `sha256:389c7f53da87f8205c472f4e56619e95260c70822764695bb82965b093a26fd9`
- Normalized engine SHA-256 `e349b2c165da2e14aa849ac71170bb6e03c9645ade2e4c6c86dce5e7d2bfd7dd`

## Host diagnostic and operator evidence on 2026-12-26

Both [historical Android receipt and event pairs](validation/hardening-p4-android-live-20261224.json)
passed rechecking. The macOS SQLite receipt for `sqlive11` records an
interruption at `stock-interpreter-release`. There was no macOS PostgreSQL
run. The guest was stopped, and the four-pair P4 gate had not passed.

On this host, use only the opt-in [disposable interpreter fixture](../testapps/license_flavor_patch_test/tool/macos_interpreter/README.md)
as the logged-in user. The original guard blocked the app and its descendants from
accessing `Application Support` in the synthetic probes. The older fixed-identity DaliMaster workflow
is excluded on this host.

All 77 macOS fixture tests passed, including a real Seatbelt probe with a
child and grandchild using synthetic paths. The standalone resolver passed.
Two hardened ARM64 translation units compiled against an older Dart tree.
No signed app ran. Launch requires a rebuilt interpreter framework matching
the merged sources, a signed fixture and a pinned Developer ID identity.

## macOS signing and startup

### 2026-12-21 producer, guest install, and P5/P6 milestone

- **macOS `e5e931e` frozen producer & guest install**: Rebuilt the frozen macOS ARM64 interpreter toolchain from `e5e931e` (Dart `c0a6eabca08`, Flutter `a77f25a7f61`, CLI `6132b14e`) with local development signatures (no production key custody). Verified transfer at `/Volumes/P4AppleProducer/producer/run-e5e931e/transfer`:
  - Toolchain ID `sha256:15b8686f08708424932d3fab59a52aa952ac5b680c7f5d619d4a24582fb4fba1`
  - Catalog SHA-256 `54f8dbbea9fa055a1cf1caa334cf4ef391fa4abcb1ea7d94687a221286775f16`
  - `FlutterMacOS` SHA-256 `4c8e834e4086f68401882e2a16c2dec5da410c3d2a5c0ec75509ca2dd5c0525e` (`24,857,040` bytes, `debug_info: false`, `292` exports: `boringssl: 0`, `dart_api: 0`, `rust_internal: 2`, `shorebird: 36`, `flutter_embedder: 135`)
  - Host signing pins verified in `private/p4-host-public-e5e931e/pins.json` (`engine_sha256: ddf58498d1f989268a50c0e81caa51d34dc81a42f9590fec551384e723904a08`, `libusb_sha256: 1a6be0d655c141bb9b84e1b187f6ab99bfa751285ee267fc8985adbda2195dc0`).
  - Offline guest installation verified at `/Library/P4E5E/managed/15b8686f08708424932d3fab59a52aa952ac5b680c7f5d619d4a24582fb4fba1/darwin-arm64` in clone `625c4ee5-249d-4028-8b33-5f82f079aa91`, with guest lifecycle scripts updated to include `4197ef3` and `60d0d33`.
  - Live SQLite run `sqlive11` (`session=de4cb8c5c4dd1a93bdd8d34d535bd235`) passed all three offline artifact resolvers, `precache --macos --offline`, and `flutter pub get --enforce-lockfile`, and entered `stock-interpreter-release`; PostgreSQL run (`pglive1`) follows.
- **Android `c0ffab3` lifecycle driver fixes & live SQLite retry**: Added `--allow-build-flag-diffs` (`4197ef3`) and preserved `first_query` across conflict retries (`60d0d33`) in `scripts/p4_lifecycle.py` (35/35 tests in `scripts/test_p4_lifecycle.py`). Run r6 failed transiently at `connect-private-loopback`; run r7 passed emulator boot and `connect-private-loopback` and entered `stock-native-release` (`bundleRelease` via Gradle 9.3.1); PostgreSQL run follows.
- **P5 & P6 host/unit/surface milestones (parallel)**:
  - Completed P5 host runtime, diversified PRODUCT full-replacement FFI wiring, operator SPKI pinning (`updater` `d50e7c5`, 539 passed / 1 ignored), Dart `dart:io` HTTPS verification (5/5), and 25-sample interleaved benchmark (`docs/validation/hardening-p5-20261221.json`).
  - Recorded P6 packaged binary/export surfaces (Android `c0ffab3` APK `libflutter.so` + macOS `e5e931e` `FlutterMacOS`) and tooling test results (`docs/validation/hardening-p6-20261221.json`).

Run `sqlive9` completed signing, approval and finalization, then timed out before the owner marker appeared. An isolated guest probe matched the signed app’s UUID and confirmed that `ListBase._compareAny` was unavailable in `dart:collection`. The guest recorded the rejection in `/opt/p4/work/probe9-e207f4/rejection.txt`.

Dart `81a15c98bff` includes direct SDK mixin dependencies. All 13 structural tests and the ordinary annotator check passed. The matching `SBInlineReleaseARM64` PRODUCT full replacement passed with the default `ListMixin.sort` and patch-only `MapMixin.values`. Preflight rejected `67aeb01` because Flutter DEPS changed the bootstrap `dart_revision` instead of `dart_sdk_revision`. Flutter `d9e4cccc3d` restores the bootstrap pin and selects the corrected SDK. CLI `189eebe3` pins this Flutter revision.

Run `sqlive10` (from `348d2f9`) passed signing and approval, then rejected `shorebird_replacement_base.sbr` at startup because `dart:io::_StdSink` and `dart:io::_StdStream` (private superclasses of public `Stdout` and `Stdin`) were pruned from `dart:io`'s library dictionary in PRODUCT builds. Dart `c0a6eabca08` annotates private `dart:` supertypes of public `dart:` classes with `dyn-module:can-be-used-as-type` and marks their inherited public instance members callable and dynamically callable. All 14 structural annotator tests, the ordinary annotator test, and the `SBInlineReleaseARM64` PRODUCT full replacement test (exercising `Stdout.lineTerminator`, `Stdout.write`, `Stdin.listen`, and `Rectangle.intersects` in the update) passed. Flutter `a77f25a7f61` and CLI `6132b14e` pin this revision. The guest retry is pending.

Run `sqlive8` staged the release with `/Library/P4FA`. After the signing claim, `codesign` failed and no signed app was delivered. The planned follow-up build specified `f98e4c4`, freeze `b660588d35fb838833c955de4f9df096b9f8a03a`.

Revision `6477c3c` corrected argument handling (Flutter `f8e043a8`, CLI `5ca0d822`). The host passed 44 of 46 Python tests. The two Apple Data mount cases passed separately in the guest under UID 502.

An isolated signing diagnostic used an independently verified copy of the `sqlive8` app. All 12 code objects passed verification, along with the signature, secure timestamps, expected team ID, pinned leaf certificate and nine reviewed entitlements. The private diagnostic copy was discarded without launch or delivery. This result does not establish a unique cause for the original failure.

## Android signing and SQLite retry

Protected installation of `65e4c010` passed. The stock CLI staged the AAB and APK, and final host verification and `apksigner` checks passed. The issuer lost the virtual environment when it resolved the Python symlink. Revision `f98e4c4` preserves the interpreter path. Replaying YAML validation with the same APK passed through the pre-signing checks only.

SQLite retry harness `6b901a03` applies only the two script changes from `f98e4c4` to `65e4c010`. The signed tools are unchanged. See `build/p4-android-runtime-fa504dd/retry-provenance.txt`.

The retry staged signed release `1.0.0+1` and finalized generation 1 after independent approval. The installed BASE app crashed in `DispatchPlatformMessage`. Two fresh diagnostic launches each passed all four integrity checks and reported a zero JNI holder. The signed `libapp.so` exports only underscored snapshot symbols.

Flutter `19ec7daecab` uses `SymbolMapping` with origin checks. The standalone macOS fixture passed. Android ARM64 validation covered compilation only. Flutter `40652bbc339` handles a zero JNI holder and cleans up registration. All 19 Robolectric tests passed. CLI `c43ae985` pins this revision.

The primary checkout also avoids Python’s `-P` flag, which requires Python 3.11 or later. All 29 lifecycle tests passed on Python 3.13.7. Python 3.10 remains untested.

## Android authority journal

The team signed and installed freeze `05e1ebd9` from `bc3b457`. The live SQLite release passed approval and finalization. After a clean install, BASE rendered and passed the integrity checks. The authority request returned HTTP 200, but the server received no patch check. Public verification and TLS replay passed. The APK’s `libflutter.so` journal routine references `lock() not supported`, and the library has no `flock` import.

Updater `6581ade` uses `flock` on Android. All seven host journal tests passed and the Android arm64 release build compiled. Flutter `8173722e` pins that updater and CLI `14d67976` pins Flutter. The fixture diagnostics in `aaabac8` passed 35 Python tests and 45 Dart tests. A signed device rerun was pending at that point.

## Verified builds from `fa504dd`

Both production profiles built and passed verification with local development signatures. No production keys or deployment were involved.

### macOS

The guest verified 29 files and installed the toolchain offline at `/Library/P4FA`. Offline precache and all three artifact resolvers passed. See `build/p4-merged-fa504dd` and `build/p4-installFA`.

- Freeze `054eedb5cc5fef0d5d3a8806bc76c1411cc49bb6`
- Toolchain ID `sha256:37388f0ce063a9917ad59d8f7096c06d06a03291381d8757f7bc8be8ec0c6013`
- Catalog SHA-256 `3401d677695b5baa370ad915ac5386a49fe5be372476e0ff051c71fece43583b`

### Android

Verification covered 19 custom artifacts, two official entries and engine exports for all three ABIs. See `/Volumes/P4Android/job-fa504dd` and the runtime preflight in `build/p4-android-runtime-fa504dd`.

- Freeze `65e4c0104f2b49465af66406cd80b90747fad242`
- Toolchain ID `sha256:891f74dd27c1aeb1cf98ab4a078afbcc18fc43567d70e547c5ed18eaa4b6b394`
- Catalog SHA-256 `1666dfbf9555a78df318d05d66de3c36f78f681c160c48acfd69248f0b843f61`

## Earlier signing preflight

Run `sqlive7` staged the stock CLI release, then stopped before the signing claim because PyYAML was missing. After provisioning the external wheel, an independent preflight passed against all 308 frozen entries. Follow the [host signing procedure](HARDENING_P4_EXTERNAL_SIGNING.md) for the live retry.

## Release and signing fixes included in `fa504dd`

Run `sqlive6` passed the stock DaliMaster build and hardened package verification. After creating a fresh v3 release, the CLI failed on the legacy draft `PATCH` before host signing. The server recorded no grant or artifact rows.

CLI `944845fd` removes that `PATCH`. All 204 wrapper tests passed. The validator now reads release status from the canonical `platforms` field. All 65 focused tests passed.

Flutter `3872c53d2d5` signs canonical protocol 3 manifest bytes for both hardened profiles. All 67 producer tests passed, including six new cases. An independent Python regression test confirmed that verification rejects a noncanonical manifest even when its signature is valid. CLI `8ba1276f` authenticates the baseline before comparing replacement archives. All 124 focused CLI tests passed.

## Earlier workspace and frozen inputs

[Workspace](REPOSITORIES.md) milestone `c04af1f` added the matrix validator after `096a702` updated the pins for a test-only updater change.

The earlier Android production build used freeze `b0f4fce1ed8d9c7e59505c493327743f4c2ff283` from the packaging fix at `4b92bda` (Flutter `b739fe30c1d`, CLI `0ae1cb00`).

The macOS rerun used the production profile with a local development signer and freeze `82ce69b` at `build/p4-apple-source-978228c`. It involved no production key custody or deployment. The build compiled the Dart guard and passed checks for the exact packaged binary, engine exports, all 11 payloads, fonts and signed catalog. Evidence is in `build/p4-merged-978228c`.

- Transfer at `/Volumes/P4AppleProducer/producer/run-978228c/transfer`
- Catalog SHA-256 `7966c3e0b5ec8e001980e95175c04689e6465f5cb9467c7c6997e577feb34b5c`
- Toolchain ID `sha256:a35d36ed2134792049de673f2b42a3e34e8110f52d93b4b28d96062521c3debe`

All 30 transfer files passed verification in the root-owned copy on the external VM clone. Offline installation of this toolchain succeeded at `/Library/P4978`. The command `flutter --no-version-check precache --macos --offline` and all three offline artifact resolvers passed. See `build/p4-install978` for logs.

The host pins at `private/p4-host-public-978228c` passed validation. The normalized engine SHA-256 is `9021f746715151014b3f0d3d41665bd3ea219bb91d4aeac48bb74e4b59ce6d13`.

Workspace `978228c` pinned Dart `adc517ba05e`, Flutter `7929231d919`, Shorebird CLI `6c76b704` and server `ef0455c`. It included the CLI precache fix (`94c8cdc`), native fixture fixes (`ba2bd87`), private diagnostics (`94242ad`) and the Dart compiler guard.

## Previous managed installations

Both transfers from `94c8cdc` were signed, verified and installed under separate managed IDs. Pair each with server `ef0455c` and keep the evidence separate.

| Platform | Freeze | Installation |
| --- | --- | --- |
| macOS | `bdc2d24` | `/Library/P494` |
| Android | `c50f190e` | `/Volumes/P4Android/operator-94c8cdc` |

## macOS compiler failure

Ruby, CocoaPods and build dependency checks passed in the guest clone. Run `sqlive5` reached a 42,699,133-byte baseline. The compiler crashed in `AllocationSinking::IsSafeUse` when a `StoreIndexed` receiver was not an array.

Four VM unit tests passed with the guard in Dart `adc517ba05e`. An isolated diagnostic compiler built from the original SDK revision with only the guard diff compiled the same 167 MB `app.dill` into 911,342,422 bytes of assembly. See `build/fixed_snapshot/{diagnosis.log,guard.patch,check2.sh}`. The live app lifecycle remains pending.

## Earlier frozen inputs

Workspace revision `4fa7ba9` added early checks for Flutter archive layouts and dependency locks. All 25 focused preflight cases passed. The earlier macOS producer and guest used server `0b717c26`. The Android `a31a354` run used `abb280a`.

The packaged engines passed export checks for all three Android ABIs and macOS ARM64. See `build/p4-exports-a31a354/check.log`.

## Server validation

Server `c05dfe8` added revocable sessions and organization-scoped service keys. Revision `e78ff3e` checks app ownership during writes and concurrent transfers. Revision `abb280a` exchanges verified GitHub Actions tokens for short-lived service access. At that revision, 193 tests passed across SQLite and PostgreSQL 15, including simulated GitHub requests.

At `ef0455c`, the test for competing assignment and revocation passed four times on SQLite and four times on PostgreSQL 15.14. See `build/race.NvmnVv`.

The native macOS ARM64 [server self-update](../shorebird-server/docs/SELF_UPDATE.md) smoke run used development signatures with migrations 016 and 017. It rejected tampering with HTTP 422 and verified rollback, watchdog quarantine and a healthy update. Evidence is in `build/self-update-abb280a.BuaMME9M`. The app updater lifecycle remains open.

## Earlier macOS producer

The first frozen producer at `69d5b0f` completed the native builds but rejected the official Flutter license notices during installation. It discarded staging and produced no transfer.

The rerun used `build/p4-apple-source-69d5b0f-r2` at `5e02fbabed1592d85a08d5019261ef384efcee25`. It applied only the notice handling fix from `89ddc8e` over `69d5b0f`, retaining development Flutter `d39860bd` and CLI `c33c01b4`.

The production profile produced a 355 MiB transfer signed with local development keys at `/Volumes/P4AppleProducer/producer/run-69d5b0f-r2/transfer`. All 11 payloads passed verification. The toolchain ID is `c274b44686f313300e4cb6f80327c034dbb144cdca794684f88151320d199975`.

Use official Flutter 3.47.8 engine revision `cf636b1dfb818dd6a3ff16e390e93b1a036969c8` for unchanged upstream artifacts. The producer builds the custom engine `44a553c3b3c7797c7f0f20961d46a8b17e06444c` separately with the [external Metal toolchain](HARDENING_P4_APPLE_MANAGED.md#select-an-external-metal-toolchain). The corrected environment is in `build/p4-preflight-8b24fea/producer-env-next.sh`.

## macOS guest

Keep the original VM stopped. It shares its `macid` with the independent clone. Use only clone UUID `625c4ee5-249d-4028-8b33-5f82f079aa91` at `build/p4-macos-guest-20261204/Shorebird P4 macOS.macvm`.

The guest has accepted the Xcode 27 license and completed first-launch setup. The build account is `p4build` (UID 502). Host staging at `/Volumes/P4AppleProducer/guest-inputs-24796a4/` includes DaliMaster `4e515e0e02ec3fbd00beec6cab15c76bbf0682a8` and the stamped server.

The earlier guest fixture was staged at `/opt/p4/work/f/src`. It used the `p4build`-owned DaliMaster copy at `/opt/p4/work/f/dm` and the server at `/opt/p4/src/server`. Use `/opt/p4/work/v/bin/python` for the fixture and `/opt/homebrew/opt/postgresql@15/bin` for PostgreSQL. The CocoaPods CLI check passed. The Ruby API reported version 1.16.2.

Four boot Data tests passed in the guest using the user-owned copy at `/opt/p4/work/gi89`. Never run that copy with elevated privileges.

All 29 files matched on readback from the clone under `/opt/p4/work/r2/{store,provision,source.tar}`. The temporary SFTP service has stopped. The initial [managed installation](HARDENING_P4_APPLE_MANAGED.md) exited 0 after restoring the full frozen scripts and schemas, including the public test fixture vector.

The first offline precache rejected the parent directory `flutter/bin/cache/shorebird` because it was missing from the inventory. The installer repair at workspace revision `6cd484a` succeeded with the corrected inventory. The layout file has mode `0644` and the private state directory has mode `0700`. All four offline checks passed for precache, the ARM64 engine, `gen_snapshot_arm64` and the patch resolver. See `/Library/P4R2/repair.log` and `/Library/P4R2/check2.log` in the guest.

The earlier guest workflow specifies the [host signing procedure](HARDENING_P4_EXTERNAL_SIGNING.md) and [DaliMaster runtime guide](HARDENING_P4_DALIMASTER_SIGNING.md) for macOS ARM64 interpreter runs, including Keychain enrollment and reopen.

## Earlier Android producer

The private Android image is `build/p4-android-readiness/P4Android.sparseimage`. Use `/Volumes/P4Android/operator-env.zsh` after verifying the mount. Keep Android signing and trust inputs separate from Apple's.

The successful run used `build/p4-android-source-a31a354` at `796f7e5707ad2518b14c457efd3537bcb500c6c7`, derived from `a31a354` with Flutter `d7a42fb997c0`, CLI `2dec3e53` and server `abb280a`. It exited 0 after 75 minutes 8 seconds. All three GN targets used macOS SDK 14 for Darwin host tools.

The 480 MiB transfer is at `/Volumes/P4Android/job-a31a354/transfer`. The catalog SHA-256 is `87e1476d128674eeed33c16460ea915edc9f43646511685e80f1d28e39bf800f`. Trust, catalog, scope, record and all 19 custom artifact checks passed. The catalog also lists two official entries. See `verified-transfer.log` and `producer1.log` in `/Volumes/P4Android/job-a31a354/`.

The earlier freeze `663320a2` produced no transfer because macOS SDK 27 TAPI stubs blocked the host `flatc` link. With the SDK fix, all 29 tests and the ARM64 host `flatc` build passed. All 9,959 Android target compile commands stayed unchanged.

The matching `a31a354` server and launch instructions are in `/Volumes/P4Android/job-a31a354/runtime-inputs`. The lifecycle parser verified a clean `abb280a` build with SHA-256 `abc842b38a3d750dd5ccbb343c906c243dd129355f7b60ba37035e55ecea5219`. The protected installer exited 0 using a temporary user and group. Keep the authority directory outside the installation and transfer store.

## Runtime tests

All 12 Rust runtime tests passed, including the cases added in `bff5e3f`. With seeded enrollment, both native and interpreter tests counted zero provider operations for a wrong signer or a downgrade. The positive control stopped at download. These counts come from the test provider. Installed OS observations are still required.

## Live evidence

For future runs, use separate work directories. Record redacted receipts for stock release and patch publication, cold launch, offline use, expiry, revocation, rejection and recovery under the [P4 exit conditions](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions). Keep VM and emulator results separate from physical-device and store evidence in the [phase contract](HARDENING_IMPLEMENTATION_CONTRACT.md).

Run `python3 scripts/p4_matrix.py` with `--pair RECEIPT EVENTS` four times in one invocation, once per platform and database combination. The validator checks receipts against installed observations. The validator does not authenticate receipts. All four pairs must use the same server revision.
