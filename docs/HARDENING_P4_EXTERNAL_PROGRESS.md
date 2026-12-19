# External P4 operator handoff

P4 remains open. Neither platform has completed the live release, patch and updater lifecycle. P5 and P6 depend on those results. Use this handoff to resume after the [December 4 pause](HARDENING_PAUSE_20261204_EXTERNAL_P4.md). The independent VM clone now exists.

Keep all new work, including caches, logs and temporary files, on TonyCL6APFS-backed storage. Verify the backing images before using paths under `/Volumes/P4AppleProducer` or `/Volumes/P4Android`.

## Frozen inputs

Workspace `1fac01f` pins Shorebird CLI `392def6b`, which merges upstream 1.6.159 at `9cbfa1ae`. The frozen server input is `0b717c26`, with [signed self-updates and rollback safeguards](../shorebird-server/docs/SELF_UPDATE.md). Later server revision `c05dfe8` adds revocable sessions and organization-scoped service keys. Keep its binaries and evidence separate from these runs. Check the [repository pins](REPOSITORIES.md) before freezing new inputs.

## macOS producer

The frozen macOS producer uses workspace `69d5b0f`, Flutter `d39860bd` and CLI `c33c01b4`. These are isolated development pins. Use official Flutter 3.47.8 engine revision `cf636b1dfb818dd6a3ff16e390e93b1a036969c8` for unchanged upstream artifacts. The producer builds the custom engine `44a553c3b3c7797c7f0f20961d46a8b17e06444c` separately with the [external Metal toolchain](HARDENING_P4_APPLE_MANAGED.md#select-an-external-metal-toolchain).

Use the corrected environment in `build/p4-preflight-8b24fea/producer-env-next.sh`. Check the existing run at `/Volumes/P4AppleProducer/producer/run-392def6b` before restarting anything. Dart, lockfile and patch tool checks passed locally. The engine build was still in progress at this checkpoint.

## macOS guest

Keep the original VM stopped. It shares its `macid` with the independent clone. Use only clone UUID `625c4ee5-249d-4028-8b33-5f82f079aa91` at `build/p4-macos-guest-20261204/Shorebird P4 macOS.macvm`.

Xcode 27 is installed. Command-line Git in the guest still requires Xcode license acceptance. The build account is `p4build` (UID 502). Host staging at `/Volumes/P4AppleProducer/guest-inputs-24796a4/` includes DaliMaster `4e515e0e02ec3fbd00beec6cab15c76bbf0682a8` and the stamped server.

The guest has the server and app sources at `/opt/p4/src/server` and `/opt/p4/src/dalimaster`. Use `/opt/p4/work/v/bin/python` for the fixture and `/opt/homebrew/opt/postgresql@15/bin` for PostgreSQL. The CocoaPods Ruby API reported version 1.16.2.

Once the producer supplies a signed transfer, verify guest boot Data and complete the [managed installation](HARDENING_P4_APPLE_MANAGED.md). Enroll the foreground build account by UID. Follow the [host signing procedure](HARDENING_P4_EXTERNAL_SIGNING.md) and [DaliMaster runtime guide](HARDENING_P4_DALIMASTER_SIGNING.md) for the macOS ARM64 interpreter runs. Include Keychain enrollment and reopen.

## Android producer

The private Android image is `build/p4-android-readiness/P4Android.sparseimage`. Use `/Volumes/P4Android/operator-env.zsh` after verifying the mount. The frozen tree at `build/p4-android-source-1fac01f` uses workspace `663320a2` based on `1fac01f`, Flutter `beeaa1a2` and CLI `c4313e79`. Android uses its own signing authority. Keep its trust inputs separate from the Apple producer's.

Check `/Volumes/P4Android/job/producer2.log` before starting another writer. The intended transfer destination is `/Volumes/P4Android/job/transfer`. Verify that the producer completed and the signed transfer is valid before starting the Android ARM64 native-AOT runs.

## Live evidence

Run each platform against SQLite and PostgreSQL in separate work directories. Record redacted receipts for stock release and patch publication, cold launch, offline use, expiry, revocation, rejection and recovery under the [P4 exit conditions](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions). Keep VM and emulator results separate from physical-device and store evidence in the [phase contract](HARDENING_IMPLEMENTATION_CONTRACT.md).
