# Flutter 3.50.4 Android paid patch transitions, 2027-01-01

SQLite and PostgreSQL both passed the Android ARM64 transition and repair
checks. Each app moved from base to patch 1, then to patch 2 and back to
patch 1. Rollback returned the app to base. Rollforward restored eligibility
but left the app on base until an explicit grant selected patch 1 again.
That grant survived offline restart and in-place repair.

| Local database | Run evidence |
| --- | --- |
| SQLite (`modernc.org/sqlite v1.33.1`) | [Fixture](android-transitions-3504-20270101/sqlite/p6-android-fixture.json), [repair](android-transitions-3504-20270101/sqlite/p6-android-repair.json), [gate](android-transitions-3504-20270101/sqlite/p6-android-gate.json) |
| PostgreSQL 15.14 (private disposable server) | [Fixture](android-transitions-3504-20270101/postgres/p6-android-fixture.json), [repair](android-transitions-3504-20270101/postgres/p6-android-repair.json), [gate](android-transitions-3504-20270101/postgres/p6-android-gate.json) |

The [paired report](android-transitions-3504-20270101/pair.json) records clean
workspace `3d7631084dd5e52cb765dcbb2a2f8ace4814578e`. All six clean submodule
pins matched CI fixture `7db4a1f`. Both APKs packaged the fixture engine
byte for byte. The runs used the same local Go 1.25.0 server binary and
separate app IDs, APK signers and patch signers.

## Selection and restart

Each API 34 ARM64 emulator run used shell UID 2000 and app UID 10192 in
user mode. Each run recorded 18 distinct app PIDs across 13 transition
launches, one unsigned statement probe and four repair launches. The
client ID hash, target ID, delegation digest and generation 1 stayed fixed
within each run. Enrollment established binding revision 1 and the binding
digest stayed unchanged thereafter.

| Action | Selection v3 epoch | Running / next | Offline restart |
| --- | ---: | --- | --- |
| Check clean base | 1 | 0 / 0 | |
| Enroll | 1 | 0 / 0 | |
| Assign patch 1 | 2 | 0 / 1 | `paid-first` |
| Assign patch 2 | 3 | 1 / 2 | `paid-second` |
| Assign lower patch 1 | 4 | 2 / 1 | `paid-first` |
| Roll back patch 1 | 5 | 1 / 0 | `base` |
| Roll forward patch 1 | 5 | 0 / 0 | |
| Reassign patch 1 | 6 | 0 / 1 | `paid-first` |

The API returned HTTP 200 for every recorded operation. Clean base,
rollback and rollforward called `authority` then `check`. Enrollment called
`authority` twice, then `challenge` and `redeem`. Each paid assignment called
`authority`, `check`, `delivery`, `challenge` and `redeem` in order. On each
offline restart, running and next matched the selected patch or base, with
no service attempts.

Each paid assignment, signed check and persisted selection agreed on the
grant digest, epoch, generation and patch number. The three grants for
patch 1 had distinct digests and reused the same published artifact,
statement and transport digests. Rollback selected a free grant with no
patch. Rollforward retained that grant and epoch. Only reassignment issued
the epoch 6 grant that the app recovered offline.

## Refusal and repair

Removing all statement signatures made the update return `-1` after
`authority` and `check`. Neither app requested delivery. Both kept the
epoch 6 selection and rendered `paid-first`. Provider metadata stayed
unchanged. The probe did not observe provider callbacks directly.

The modified configuration produced `config_digest_mismatch` and the
replacement engine produced `module_mismatch`. Both launches rendered
`base` with running and next at 0 and no service attempts. Reinstalling
the original APK in place restored the baseline epoch 6 grant and
`paid-first` offline. AndroidKeyStore reported software signing and
wrapping with four wrapped entries at baseline and after repair. The
app-private sentinel digest stayed constant through the transitions and
all four repair launches. Both runs reported complete cleanup.

## Challenge timing

An earlier SQLite trial at `a5d4bd8` stopped during `assign-second` after
`challenge` returned HTTP 200. No `redeem` followed. The cause remains
unknown. At `3d76310` the driver found all five challenges ready on the
first device clock poll in each run. Initial and final clock deltas were
zero seconds throughout, so the driver observed no clock lag.

| Elapsed time including ADB (ms) | Enroll | First | Second | Lower | Regrant |
| --- | ---: | ---: | ---: | ---: | ---: |
| SQLite | 221 | 177 | 180 | 180 | 197 |
| PostgreSQL 15.14 | 210 | 199 | 185 | 193 | 182 |

These driver observations are outside the saved receipts and provide no
performance benchmark.

## Repeat after limiting challenge diagnostics

The [second pair](android-transitions-3504-bf9a06a/pair.json) passed on clean
revision `bf9a06a7d1c03dd13d82fab276654d253d5672e0`. SQLite and PostgreSQL
each repeated all 13 transitions and the unsigned statement and repair
checks across 18 distinct app PIDs. Both recovered patch 1 offline with
the epoch 6 grant and preserved app data through repair.

The driver found all ten challenges ready on the first poll. Initial and
final clock deltas were both +1 second for SQLite `reassign-first` and
zero for the other nine challenges. The driver observed no clock lag.

## Replay the saved evidence

From the workspace root, recompute both database gates for each revision,
require transition evidence and compare each pair with its saved report.

```bash
set -eo pipefail
for evidence in docs/validation/android-transitions-3504-20270101 \
                docs/validation/android-transitions-3504-bf9a06a
do
  python3 -B scripts/verify_p6_android_pair.py --require-transitions \
    --sqlite "$evidence/sqlite" --postgres "$evidence/postgres" \
    | cmp - "$evidence/pair.json"
done
```

The [Android fixture procedure](../HARDENING_P6_ANDROID_FIXTURE.md) covers
fresh runs. These unsigned receipts support only `emulator-or-vm-dev-keys`
for direct test APKs with disposable keys and a local API. The runs did
not exercise physical devices or a managed SDK or CLI lifecycle. The P4
matrix is missing and no target qualifies for production.
