# Flutter 3.50.4 Android paid patch and repair, 2027-01-01

Both direct APK runs passed the hardened Android ARM64 lifecycle and export
checks. Each app installed paid patch 1, rendered `paid-first` offline and
recovered the same grant and private app data after an in-place repair.

| Local database | Run evidence | Offline launch PID | Integrity admission in µs, baseline / repaired |
| --- | --- | ---: | ---: |
| SQLite (`modernc.org/sqlite v1.33.1`) | [Fixture](android-paid-3504-20270101/sqlite/p6-android-fixture.json), [repair](android-paid-3504-20270101/sqlite/p6-android-repair.json), [gate](android-paid-3504-20270101/sqlite/p6-android-gate.json) | 4767 | 27,587 / 29,552 |
| PostgreSQL 15.14 (private disposable server) | [Fixture](android-paid-3504-20270101/postgres/p6-android-fixture.json), [repair](android-paid-3504-20270101/postgres/p6-android-repair.json), [gate](android-paid-3504-20270101/postgres/p6-android-gate.json) | 4915 | 27,142 / 70,758 |

The [paired report](android-paid-3504-20270101/pair.json) records clean
workspace `892be08` and all six clean pins shared with CI fixture `7db4a1f`.
The pins were Flutter `d3e05ed`, Dart SDK `e5239ac`, depot_tools `e154c8e`,
Shorebird `b6da772`, shorebird-server `e0c89a0` and updater `1238364`.
Both runs used the same Go 1.25.0 server binary built from that server pin.
The packaged engine matched the fixture byte for byte. Each run independently
verified the signed disposable authorization and release inputs, including
the final APK content and distribution signature.

## What ran

Each run used a separate API 34 ARM64 virtual device, app ID, APK signer,
patch signer and grant. The driver required shell UID 2000 at runtime.
Both receipts record app UID 10192 and ten distinct app processes per
device. AndroidKeyStore reported software signing and wrapping, with one
wrapped entry on each successful repair baseline and reinstall.

The local Go API returned HTTP 200 for both authority requests, challenge
and redemption during enrollment. Paid selection and delivery then returned
HTTP 200 for authority, check, delivery, challenge and redemption in order.
Within each run, the grant digest matched across assignment, signed selection,
offline recovery and repair. Selection v3 reported generation 1, epoch 2
and patch 1 for both running and next on the offline launches.

With all statement signatures removed, the update returned `-1` after
authority and check. No delivery followed. The app kept its original
selection and rendered `paid-first`. Provider metadata stayed unchanged.
The probe did not observe provider callbacks directly.

The modified configuration produced `config_digest_mismatch` and the
replacement engine produced `module_mismatch`. Both launches rendered
`base` with running and next at 0 and no service attempts. Reinstalling
the original APK in place restored `paid-first` offline. The app-private
sentinel digest stayed constant across all four repair launches. Both
runs reported complete cleanup.

An earlier trial with a dirty checkout failed an aggregate paid activation
assertion. Neither clean run reproduced it. As a precaution, the driver
polls the device clock against the grant's `not_before` with a 15-second
deadline before the single update. The cause remains unknown.

## Replay the saved evidence

From the workspace root, recompute both gates and compare the pair with
the saved report. The commands succeed silently when the files agree.

```bash
set -eo pipefail
evidence=docs/validation/android-paid-3504-20270101
python3 -B scripts/verify_p6_android_pair.py \
  --sqlite "$evidence/sqlite" --postgres "$evidence/postgres" \
  | cmp - "$evidence/pair.json"
```

For fresh runs, follow the [Android fixture procedure](../HARDENING_P6_ANDROID_FIXTURE.md).
These unsigned receipts support only `emulator-or-vm-dev-keys`. The runs
did not exercise a managed SDK or CLI lifecycle or physical devices.
The P4 matrix is missing, no target qualifies for production and the
two admission samples per database establish no performance benchmark.
This evidence provides no certification.
