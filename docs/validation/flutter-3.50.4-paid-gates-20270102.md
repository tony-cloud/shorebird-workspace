# Flutter 3.50.4 paid repair gates on 2027-01-02

The [SQLite](paid-gate-3504-20270102/sqlite.json) and
[PostgreSQL](paid-gate-3504-20270102/postgres.json) reports passed at
`24bfb5e188607c6e6e1249354ed5754adcdb61e8`. Android ARM64, Windows x64 and
ARM64, and Linux x64 and ARM64 passed lifecycle and export checks. All five
preserved data through in-place repair at the `emulator-or-vm-dev-keys` tier.
The full P4 matrix is missing. No target qualified for production.

Each report records SHA-256 hashes for 11 inputs. Only
[Android](flutter-3.50.4-android-transitions-20270101.md) ran against both
databases. The [v2 pair](android-transitions-3504-bf9a06a/pair.json) selects
a different Android repair receipt for each database. Both reports reuse the
same four desktop receipts.

The replay combines separate workflow revisions. All six submodule pins
matched across Android (`bf9a06a`), [paired Windows](flutter-3.50.4-paid-gates-20270101.md)
(`9dba83f`), [paired Linux](flutter-3.50.4-linux-20270102.md) (`24bfb5e`),
the benchmark base (`2fe84a2`) and the compiler run (`892be08`).

The [profile B v4 benchmark](flutter-3.50.4-profile-b-p96-20270102.md)
passed the opt-in idle budget using the January 2 measurement. The
[historical extraction receipt](hardening-p5-extraction-3504-20261230.json)
covers a different profile and reports `export_surface_passed: null`. The
five export results come from the platform receipts.

## Reproduce the reports

Run from the workspace root in Bash or Zsh. Each `cmp` exits silently on a
byte-for-byte match.

```sh
(
set -o pipefail
for db in sqlite postgres
do
  python3 -B scripts/verify_p6_paid_gate.py \
    --p5-receipt docs/validation/hardening-p5-profile-b-3504-20270101/host.json \
    --p5-benchmark docs/validation/hardening-p5-profile-b-3504-20270102/idle.json \
    --p5-transport docs/validation/hardening-p5-transport-3504-20270101.json \
    --p5-extraction docs/validation/hardening-p5-extraction-3504-20261230.json \
    --p5-multiseed docs/validation/hardening-p5-multiseed-3504-20270101.json \
    --android-pair docs/validation/android-transitions-3504-bf9a06a/pair.json \
    --database "$db" \
    --windows-x64 docs/validation/windows-paired-3504-20270101/x64/p6-lifecycle.json \
    --windows-arm64 docs/validation/windows-paired-3504-20270101/arm64/p6-lifecycle.json \
    --linux-x64 docs/validation/linux-paired-3504-20270102/x64/p6-lifecycle.json \
    --linux-arm64 docs/validation/linux-paired-3504-20270102/arm64/p6-lifecycle.json |
    cmp - "docs/validation/paid-gate-3504-20270102/$db.json" || exit 1
done
)
```
