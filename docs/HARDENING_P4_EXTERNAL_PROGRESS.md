# External P4 operator handoff

The macOS app build hit a Dart compiler crash. Rerun the production profile using freeze `82ce69b` from workspace `978228c` at `build/p4-apple-source-978228c`. P4 remains open until both platforms pass the live release, patch and updater lifecycle. P5 and P6 depend on those results. This handoff follows the [December 4 pause](HARDENING_PAUSE_20261204_EXTERNAL_P4.md).

Keep all new work, including caches, logs and temporary files, on TonyCL6APFS-backed storage. Verify the backing images before using paths under `/Volumes/P4AppleProducer` or `/Volumes/P4Android`.

## Workspace and frozen inputs

Workspace `978228c` [pins](REPOSITORIES.md) Dart `adc517ba05e`, Flutter `7929231d919`, Shorebird CLI `6c76b704` and server `ef0455c`. It includes the CLI precache fix (`94c8cdc`), native fixture fixes (`ba2bd87`), private diagnostics (`94242ad`) and the Dart compiler guard.

Both transfers from `94c8cdc` were signed, verified and installed under separate managed IDs. Pair each with server `ef0455c` and keep the evidence separate.

| Platform | Freeze | Installation |
| --- | --- | --- |
| macOS | `bdc2d24` | `/Library/P494` |
| Android | `c50f190e` | `/Volumes/P4Android/operator-94c8cdc` |

## macOS compiler failure

Ruby, CocoaPods and build dependency checks passed in the guest clone. Run `sqlive5` reached a 42,699,133-byte baseline. The compiler crashed in `AllocationSinking::IsSafeUse` when a `StoreIndexed` receiver was not an array.

Four VM unit tests passed with the guard in Dart `adc517ba05e`. An isolated diagnostic compiler built from the original SDK revision with only the guard diff compiled the same 167 MB `app.dill` into 911,342,422 bytes of assembly. See `build/fixed_snapshot/{diagnosis.log,guard.patch,check2.sh}`. The production rerun and live app lifecycle remain pending.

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

Follow the [host signing procedure](HARDENING_P4_EXTERNAL_SIGNING.md) and [DaliMaster runtime guide](HARDENING_P4_DALIMASTER_SIGNING.md) for the macOS ARM64 interpreter runs. Include Keychain enrollment and reopen.

## Earlier Android producer

The private Android image is `build/p4-android-readiness/P4Android.sparseimage`. Use `/Volumes/P4Android/operator-env.zsh` after verifying the mount. Keep Android signing and trust inputs separate from Apple's.

The successful run used `build/p4-android-source-a31a354` at `796f7e5707ad2518b14c457efd3537bcb500c6c7`, derived from `a31a354` with Flutter `d7a42fb997c0`, CLI `2dec3e53` and server `abb280a`. It exited 0 after 75 minutes 8 seconds. All three GN targets used macOS SDK 14 for Darwin host tools.

The 480 MiB transfer is at `/Volumes/P4Android/job-a31a354/transfer`. The catalog SHA-256 is `87e1476d128674eeed33c16460ea915edc9f43646511685e80f1d28e39bf800f`. Trust, catalog, scope, record and all 19 custom artifact checks passed. The catalog also lists two official entries. See `verified-transfer.log` and `producer1.log` in `/Volumes/P4Android/job-a31a354/`.

The earlier freeze `663320a2` produced no transfer because macOS SDK 27 TAPI stubs blocked the host `flatc` link. With the SDK fix, all 29 tests and the ARM64 host `flatc` build passed. All 9,959 Android target compile commands stayed unchanged.

The matching `a31a354` server and launch instructions are in `/Volumes/P4Android/job-a31a354/runtime-inputs`. The lifecycle parser verified a clean `abb280a` build with SHA-256 `abc842b38a3d750dd5ccbb343c906c243dd129355f7b60ba37035e55ecea5219`. The protected installer exited 0 using a temporary user and group. Keep the authority directory outside the installation and transfer store.

## Live evidence

Run the macOS ARM64 interpreter and Android ARM64 native-AOT fixtures against SQLite and PostgreSQL in separate work directories. Record redacted receipts for stock release and patch publication, cold launch, offline use, expiry, revocation, rejection and recovery under the [P4 exit conditions](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions). Keep VM and emulator results separate from physical-device and store evidence in the [phase contract](HARDENING_IMPLEMENTATION_CONTRACT.md).
