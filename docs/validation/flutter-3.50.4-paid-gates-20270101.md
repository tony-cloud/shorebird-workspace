# Flutter 3.50.4 paid repair gates on 2027-01-01

The [SQLite](paid-gate-3504-20270101/sqlite.json) and
[PostgreSQL](paid-gate-3504-20270101/postgres.json) gates each passed for
Android ARM64, Windows x64 and Windows ARM64. All three targets passed
lifecycle and export checks, preserved data through in-place repair and
qualified for `emulator-or-vm-dev-keys`. Both Windows targets reported the
same toolchain ID.
Each report combines revisions. The full P4 matrix is missing, no physical
device was tested and no target qualified for production.

## Windows jobs at the same revision

[Run 53139869225](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53139869225)
tested both architectures at `9dba83f`. The [earlier Windows runs](flutter-3.50.4-windows-20270101.md)
used separate revisions. The downloaded ZIP hashes matched GitHub's artifact digests.

| Job | P6 receipts | Artifact | ZIP SHA-256 |
| --- | --- | --- | --- |
| [x64](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53139869225/job/164564037880) | [Lifecycle](windows-paired-3504-20270101/x64/p6-lifecycle.json), [gate](windows-paired-3504-20270101/x64/p6-acceptance.json) | [18409682108](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53139869225/artifacts/18409682108) | `0e16a49a4577df9cd6f1212764c460547696166b2b6cc736921f6e5f645b815a` |
| [ARM64](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53139869225/job/164564037863) | [Lifecycle](windows-paired-3504-20270101/arm64/p6-lifecycle.json), [gate](windows-paired-3504-20270101/arm64/p6-acceptance.json) | [18414225197](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53139869225/artifacts/18414225197) | `a42d100e726aef38248c8af8c1b93ba9e29e95fd4215287b7e4031cbe3cdd678` |

Each job passed all 16 P4 stages, eight binary architecture checks and
the DPAPI checks. The three engine suites passed 187, 4 and 6 tests
respectively. The updater passed 560 tests and ignored one per architecture.

Each VM recorded ten successful standard-user launches and two expected
refusals before Dart started, with zero failures. The altered configuration
and replaced engine triggered `config_digest_mismatch` and `module_mismatch`.
The jobs used distinct engine Authenticode certificates. Every launch
matched its job's signer. Both jobs completed in-place repair and cleanup.

## Combined inputs and replay

The [Android v2 pair](android-transitions-3504-bf9a06a/pair.json) at `bf9a06a`
covered [paid transitions and offline repair](flutter-3.50.4-android-transitions-20270101.md)
on direct test APKs. Each gate uses the corresponding database's repair
receipt. The pair records the database details. The combined reports omit
those details and have identical verdicts and toolchain IDs. Both have SHA-256
`983dd1abc163cbd21f6ffc5384b0cab94f24868ad66342c02b068d14cc8d6260`.

All six submodule pins matched across Android (`bf9a06a`), Windows and
the P5 host (`9dba83f`), the compiler probe (`892be08`) and replay
(`87666f6`). Both gates use the January 1 [P5 profile A host and idle
results](flutter-3.50.4-p5-20270101.md), compiler and transport checks.
Profile B performance remains open. The historical [December 30 format
check](hardening-p5-extraction-3504-20261230.json) used a separate profile,
recorded no workspace revision and reported a null export result.

Run from the workspace root in Bash. The macOS replay compared gate reports
byte for byte after normalizing Windows line endings to LF. The local
architecture check omitted `--require-native-host`. Only CI ran the Windows
binaries. The archive includes the P6 receipts and omits raw P4 results.

```bash
set -eo pipefail
v=docs/validation
w=$v/windows-paired-3504-20270101
a=$v/android-transitions-3504-bf9a06a
p=$v/hardening-p5
for arch in x64 arm64
do
  python3 -B scripts/verify_p6_acceptance_gate.py --require-in-place-repair \
    --lifecycle "windows-$arch:hardened=$w/$arch/p6-lifecycle.json" \
    | cmp - "$w/$arch/p6-acceptance.json"
done
python3 -B scripts/verify_p6_android_pair.py --require-transitions \
  --sqlite "$a/sqlite" --postgres "$a/postgres" | cmp - "$a/pair.json"
for db in sqlite postgres
do
  python3 -B scripts/verify_p6_acceptance_gate.py \
    --require-idle-benchmark --require-in-place-repair \
    --p5-receipt "$p-host-3504-20270101.json" \
    --p5-benchmark "$p-benchmark-idle-3504-20270101.json" \
    --p5-extraction "$p-extraction-3504-20261230.json" \
    --p5-multiseed "$p-multiseed-3504-20270101.json" \
    --p5-transport "$p-transport-3504-20270101.json" \
    --lifecycle "windows-x64:hardened=$w/x64/p6-lifecycle.json" \
    --lifecycle "windows-arm64:hardened=$w/arm64/p6-lifecycle.json" \
    --lifecycle "android-arm64:hardened=$a/$db/p6-android-repair.json" \
    | cmp - "$v/paid-gate-3504-20270101/$db.json"
done
```
