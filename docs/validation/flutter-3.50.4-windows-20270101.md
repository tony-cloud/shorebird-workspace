# Flutter 3.50.4 Windows acceptance on 2027-01-01

Windows x64 and ARM64 each passed offline in-place repair on a hosted VM
using disposable keys. Both gates assigned `emulator-or-vm-dev-keys`.
The jobs used different revisions. Physical Windows hardware, production
signing and the full matrix at one revision remain unverified.

| CI job | Workspace | Result | P6 evidence |
| --- | --- | --- | --- |
| [x64](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53046496692/job/164267119101) | `cb6c312` | Passed. ARM64 failed in the same run. | [Lifecycle](hardening-p6-windows-x64-lifecycle-3504-20270101.json), [gate](hardening-p6-windows-x64-gate-3504-20270101.json) |
| [ARM64](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53107269541/job/164460202018) | `d5c3dbe` | Passed. This run targeted ARM64 only. | [Lifecycle](hardening-p6-windows-arm64-lifecycle-3504-20270101.json), [gate](hardening-p6-windows-arm64-gate-3504-20270101.json) |

Each job passed all 16 P4 Protocol 3 cases, checked eight PE entries and
passed 197 native tests, 560 updater tests and the DPAPI checks. The updater
ignored one test. Both jobs completed cleanup.

After authority rotation from generation 1 to 2, each job recorded 12 distinct
standard-user launches with services stopped. Five launches ran Pro patch 1.
The altered configuration and replaced engine each caused a refusal before
Dart started (`config_digest_mismatch` and `module_mismatch`, respectively).
After in-place repair, five more launches ran Pro patch 1 with the same data
sentinel and grant. The receipts include engine Authenticode, export checks
and artifact verification before and after repair.

## ARM64 startup failure

The clean base exited with `0xc0000135` on ARM64. Bundling the C runtimes at
[`9778b2d`](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53077373402)
still produced the same failure. At `d5c3dbe`, both the unbundled and staged
`/MD` probes passed before the directory comparison. The original ACL denied the
standard account read and execute access to the EXE and two DLLs and blocked
writes to both data and cache directories. The adjusted ACL allowed those
operations for the same account. Bundle writes and `WRITE_DAC` remained
denied, and the private file remained inaccessible. The staged probe then
ran successfully from the bundle with the adjusted ACL.

## Receipt provenance and replay

The repository retains the JSON receipts with LF line endings. It does not
retain the signed binaries. The SHA-256 values identify the Actions archives.

| Architecture | Artifact ID | SHA-256 |
| --- | --- | --- |
| x64 | `18373986656` | `bb8966b9f21254a3e6e205cfded125bb1cdf7f3ec25774a5ca2f8eff4a234c2d` |
| ARM64 | `18395832264` | `4ac77172e828e8ef201b8a17557e0513d390eb6c315d90285dd37966f318e5fc` |

From the workspace root, replay both decisions and compare each report with
the saved gate. This reads the embedded surface verdicts without launching
the apps or rechecking the signed binaries.

```sh
for arch in x64 arm64; do
  base=docs/validation/hardening-p6-windows-$arch
  python3 scripts/verify_p6_acceptance_gate.py --require-in-place-repair \
    --lifecycle "windows-$arch:hardened=$base-lifecycle-3504-20270101.json" \
    | diff - "$base-gate-3504-20270101.json" || exit 1
done
```

The [combined gate](hardening-p6-combined-3504-20270101.json) passed all five
P5 checks with the idle benchmark required. It combines receipts from
different revisions and omits the older P4 matrix. Requiring in-place repair
passed for both Windows targets. Applying that requirement to all three
targets rejected only Android ARM64, which lacks paid repair evidence.

```sh
base=docs/validation/hardening
python3 scripts/verify_p6_acceptance_gate.py --require-idle-benchmark \
  --p5-receipt "$base-p5-host-3504-20261230.json" \
  --p5-benchmark "$base-p5-benchmark-idle-3504-20261230.json" \
  --p5-extraction "$base-p5-extraction-3504-20261230.json" \
  --p5-multiseed "$base-p5-multiseed-3504-20261230.json" \
  --p5-transport "$base-p5-transport-3504-20270101.json" \
  --lifecycle "windows-x64:hardened=$base-p6-windows-x64-lifecycle-3504-20270101.json" \
  --lifecycle "windows-arm64:hardened=$base-p6-windows-arm64-lifecycle-3504-20270101.json" \
  --lifecycle "android-arm64:hardened=$base-p6-android-lifecycle-3504-20270101.json" \
  | diff - "$base-p6-combined-3504-20270101.json"
```
