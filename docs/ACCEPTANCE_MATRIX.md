# Replacement acceptance matrix

This is the canonical acceptance matrix for the full replacement goal. Historical
records linked here remain evidence for their recorded revisions, not current
release certification. **The goal is incomplete.** A build, host harness, mocked
integration, or emulated run never substitutes for native app/device acceptance.

The [protocol 3 iOS mixed-mode validation notes](ios-linker/PROTOCOL_3.md)
track the new production route separately. IOS-P3 records physical frame
measurements, rollback and tamper rejection. Full production acceptance remains open. Earlier iOS results
apply only to their recorded configurations.

The [repository inventory](REPOSITORIES.md) lists the active pins. References
to the “current candidate” in the historical results below refer to CI-9.
That build used engine `2dea141505e6803c9b0a1796bf1b53f4f72fdb6b`,
SDK `eaefa0a0c7cb4e9043770795bf6b8cdcaf1ab612`, Flutter
`d1fc719e1d7ff068600a4303d4094088aface8e6`, CLI
`3d6fc05cd88eec9843d5084355eb5b9bb3abe0a1`, updater
`9d79a58bf49014af9f358cfa0d30d38d881dba2b`, and server
`3479ee0445a4db67eb223d8abbbaaf65202a909b`.
IOS-5 is physical iOS ARM64 runtime evidence at exactly these component pins. MAC-6
remains macOS ARM64 evidence for its recorded UNICODE-CI component pins, and IOS-4
remains evidence for its older component pins.

## Flutter 3.50.4 Linux and combined paid repair gates on 2027-01-02

[Run 53205362068](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53205362068)
at `24bfb5e` passed 16 P4 stages and 12 offline P6 launches on each
[GitHub-hosted Linux VM](validation/flutter-3.50.4-linux-20270102.md).
The [x64 app](validation/linux-paired-3504-20270102/x64/p6-lifecycle.json)
ran on `ubuntu-latest` and the
[ARM64 app](validation/linux-paired-3504-20270102/arm64/p6-lifecycle.json)
on `ubuntu-24.04-arm`. A separate installer managed the protected files.
Both apps ran as UID 1001 without capabilities and with `no_new_privs` set.
Each app ran Pro five times before repair and five times after in-place
reinstallation with the same data. Altering the configuration or replacing
the engine made the app run the bundled base in each of the other two launches.
The packaged GTK engine on each architecture matched the installed and
repaired engine by SHA-256. Both engines had 337 exports and no debug info.

The [combined gates](validation/flutter-3.50.4-paid-gates-20270102.md)
passed lifecycle, data preservation and export checks for five targets.
The [SQLite](validation/paid-gate-3504-20270102/sqlite.json) and
[PostgreSQL](validation/paid-gate-3504-20270102/postgres.json) reports
use different Android ARM64 receipts and share the same Windows and Linux
x64 and ARM64 runs. Android at `bf9a06a`, Windows at `9dba83f` and Linux at
`24bfb5e` shared all six submodule pins. All five P5 checks passed, including
the fresh profile B p96 benchmark below. The December 30 extraction
receipt covers only a format check with a different profile and records
no source revisions. All five targets earned only `emulator-or-vm-dev-keys`.
The full P4 matrix is missing. No target qualified for production.

## Flutter 3.50.4 P5 profile B host performance on 2027-01-02

Profile B [passed the strict idle check](validation/hardening-p5-profile-b-3504-20270102/strict.json)
on macOS ARM64 under the opt-in v4 policy `flutter-3.50.4-profile-b`.
In [100 fresh pairs](validation/hardening-p5-profile-b-3504-20270102/idle.json),
startup p96 fell 4.86085%, workload CPU p95 rose 0.08951% and peak RSS
p95 fell 0.39277%. The [run notes](validation/flutter-3.50.4-profile-b-p96-20270102.md)
distinguish this measurement from the v4 replay of January 1 samples.
The original v3 failure stands. This pass covers host performance only.

## Flutter 3.50.4 combined paid repair gates on 2027-01-01

Both [strict paid repair gates](validation/flutter-3.50.4-paid-gates-20270101.md)
passed lifecycle, data preservation and export checks for Android ARM64,
Windows x64 and Windows ARM64. The [SQLite](validation/paid-gate-3504-20270101/sqlite.json)
and [PostgreSQL](validation/paid-gate-3504-20270101/postgres.json) reports
are identical by design. The [Android v2 pair](validation/android-transitions-3504-bf9a06a/pair.json)
keeps the database-specific evidence. Android ran at `bf9a06a` and Windows
at `9dba83f` with the same six submodule pins.

All five P5 inputs passed. The gates used profile A for the host runtime
comparison and idle benchmark, plus the December 30 format check, the
multi-seed compiler check and transport results. These gates excluded
profile B. All three targets qualified only for `emulator-or-vm-dev-keys`.
The full P4 matrix is missing and no target qualified for production.

## Flutter 3.50.4 Windows x64 and ARM64 on 2027-01-01

[CI run 53139869225](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53139869225)
tested [x64](validation/windows-paired-3504-20270101/x64/p6-lifecycle.json)
and [ARM64](validation/windows-paired-3504-20270101/arm64/p6-lifecycle.json)
at `9dba83f` with the same toolchain ID. Each VM passed 16 P4 stages.
Each recorded ten successful offline P6 launches as a standard user
and two expected refusals before Dart started.

### Earlier Windows and combined gates

The [earlier Windows CI jobs](validation/flutter-3.50.4-windows-20270101.md)
also passed 16 P4 cases per architecture and recorded ten successful P6
launches and two expected refusals each. The
[x64 gate](validation/hardening-p6-windows-x64-gate-3504-20270101.json) at
`cb6c312` and [ARM64 gate](validation/hardening-p6-windows-arm64-gate-3504-20270101.json)
at `d5c3dbe` confirmed that in-place repair preserved the standard user's
data and paid patch after authority rotation. Both targets earned
`emulator-or-vm-dev-keys`. Physical hardware, production signing and a full
matrix at one revision remain open.

The [earlier combined gate](validation/hardening-p6-combined-3504-20270101.json)
passed all five P5 checks with the idle benchmark required. It used the
Android admission fixture and included neither the separate Android paid
repair receipts below nor a P4 matrix.

## Flutter 3.50.4 Android ARM64 on 2027-01-01

The [v2 transition runs](validation/flutter-3.50.4-android-transitions-20270101.md)
passed 18 launches per database on ARM64 emulators with SQLite and
PostgreSQL 15.14 at both [`3d76310`](validation/android-transitions-3504-20270101/pair.json)
and [`bf9a06a`](validation/android-transitions-3504-bf9a06a/pair.json).
Both revisions used the six v1 component pins listed below. Both pairs
passed strict verification with `--require-transitions`.
[Source CI](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53147898595/job/164580228254)
passed the Android pair checks and three targeted P4 tests.

Each app switched from `paid-first` to `paid-second` and back to the lower
patch number. Rollback selected signed free `BASE`. Rollforward restored
eligibility but left `BASE` active until an explicit regrant restored
`paid-first`. Each app rejected the unsigned statement and recovered
`paid-first` offline after in-place repair with the same epoch 6 grant and
private data. These direct APK runs qualify only for
`emulator-or-vm-dev-keys`. They cover no P4 matrix, managed SDK or CLI
lifecycle, physical hardware or production signing.

An earlier SQLite attempt at `a5d4bd8` failed after challenge and before
redemption. The cause remains unknown. The driver observed no clock lag
in either successful pair.

The [v1 paid patch runs](validation/flutter-3.50.4-android-paid-20270101.md)
passed the hardened lifecycle and export checks with both
[SQLite](validation/android-paid-3504-20270101/sqlite/p6-android-gate.json)
and [PostgreSQL 15.14](validation/android-paid-3504-20270101/postgres/p6-android-gate.json).
On separate API 34 emulators, each app rejected an unsigned artifact
statement and kept paid patch 1. Altering the configuration or engine
forced the bundled base. Reinstalling the original signed APK in place
restored `paid-first` offline with the same grant and app-private data.

The [paired report](validation/android-paid-3504-20270101/pair.json)
records workspace `892be08` and the six pins shared with CI fixture
`7db4a1f`. Both runs used Flutter `d3e05ed`, Dart SDK `e5239ac`,
depot_tools `e154c8e`, Shorebird `b6da772`, server `e0c89a0` and updater
`1238364`. The [direct APK procedure](HARDENING_P6_ANDROID_FIXTURE.md)
used disposable keys and software AndroidKeyStore. The unsigned receipts
support only `emulator-or-vm-dev-keys`. They cover no managed SDK or CLI
lifecycle, P4 matrix, physical hardware or production signing.
An earlier paid activation failure in a dirty checkout remains unexplained.
Neither clean run reproduced it.

The separate [admission fixture](validation/flutter-3.50.4-android-arm64-20270101.md)
passed five launches before and five after an in-place reinstall on an API 34
emulator. The updater refused both altered APKs. All 12 launches showed
the [same captured 720 × 400 region](validation/hardening-p6-android-screen-3504-20270101.png). The
[P6 gate](validation/hardening-p6-android-gate-3504-20270101.json) recorded
`emulator-or-vm-dev-keys` for admission alone.
The [Mach-O measurements](validation/hardening-p6-macho-3504-20270101.json)
cover a running native probe and disk reads of a legacy framework only.

## Flutter 3.50.4 P5 host checks on 2027-01-01

The [macOS ARM64 host runs](validation/flutter-3.50.4-p5-20270101.md)
at `9dba83f` passed all 12 encrypted runtime cases, six each for canonical
and diversified profile A builds. Profile A
[passed the strict idle benchmark](validation/hardening-p5-benchmark-idle-3504-20270101.json)
for startup, CPU and peak RSS across 100 cold processes per variant.
At `892be08`, 16 seeds produced 16 distinct
component bodies and repeating a seed reproduced identical bytes.

[Profile B](validation/hardening-p5-profile-b-3504-20270101/receipt.json)
passed six additional encrypted runtime cases at `bf9a06a`. Each VM
rejected the other profile's bytecode and canonical input without
changing the original value, then applied its own matching patch.

**Profile B failed the v3 startup budget.** In the
[first 100 pairs](validation/hardening-p5-profile-b-3504-20270101/strict.json),
startup p95 rose 5.436% against a 5% budget. Both 2,000-pair repeats
returned `noisy_host` in the
[second](validation/hardening-p5-profile-b-3504-20270101/precision-strict.json)
and [final](validation/hardening-p5-profile-b-3504-20270101/quality-strict.json)
strict checks.
These development-profile checks measured no device frame times and
establish neither extraction resistance nor production readiness.

## Flutter 3.50.4 transport checks on 2027-01-01

All 17 [P5 transport checks](validation/hardening-p5-transport-3504-20270101.json)
passed with `--include-native`. Six exercised Dart 3.14.4 (`e5239acff8`) over
loopback HTTPS, four checked SPKI policy offline, five exercised the Rust
updater (`12383642`) and two exercised the Go provider (`e0c89a04`).
After loading a signed fixture, the updater test used the production
`grant_key` path to provision and cache a native grant key through a test
provider with a loopback trust policy.

The full updater library suite at `c2b549bf` passed 581 tests with
`linked_aot_host_e2e` ignored. Only Cargo configuration line endings
changed before the final 17-check probe at `12383642`.
All 32 gate tests passed on each of Python 3.12.11, 3.13.7 and 3.15.1.
The [transport-only P6 report](validation/hardening-p6-transport-3504-20270101.json)
recorded `passed_native_and_dart` and left every target unadvertised.
[Source CI](https://github.com/tony-cloud/shorebird-workspace/actions/runs/53139869225/job/164554953352)
at `9dba83f` reproduced both the P5 and P6 transport receipts unchanged.
These checks did not verify app or plugin transports, production pins,
public dependency isolation or artifact admission. Paid repair requires
separate lifecycle evidence.

## Flutter 3.50.4 P5 and P6 on 2026-12-30

The [platform validation notes](validation/flutter-3.50.4-platforms-20261230.md)
record Windows P4 runtime results, native CLI checks and the remaining
macOS ARM64 CI gaps at the revisions tested.

The [P5 host and unit checks](validation/hardening-p5-host-3504-20261230.json)
used Flutter `9e2ac86`, engine `abce815`, Dart 3.14.4 `e5239ac`, CLI
`2c5b757` and updater `fd56a27`. The macOS ARM64
[control](validation/hardening-p5-control-host-3504-20261230.json) ran at
workspace `31ad141` and the [diversified build](validation/hardening-p5-diversified-host-3504-20261230.json)
at `fff45a7`. Only P6 changed between them. All 12 encrypted host cases
passed with development profiles, six per build including PRODUCT
full-replacement FFI. The control recorded 31 direct loader rejections and
62 fresh base recoveries. The diversified build recorded 32 and 64 respectively.

The [16-seed compiler checks](validation/hardening-p5-multiseed-3504-20261230.json)
passed. The [format probe](validation/hardening-p5-extraction-3504-20261230.json)
found 213 of 1,533 body bytes changed and 174 of 176 public opcodes remapped.
The [transport checks](validation/hardening-p5-transport-3504-20261230.json)
passed six loopback HTTPS and four offline SPKI checks. The updater suite
passed 579 tests with one ignored.

Across [100 pairs under load](validation/hardening-p5-benchmark-3504-20261230.json),
diversification reduced p95 in-process cold start by 1.39% and increased p95
workload CPU time by 2.18% and peak RSS by 0.08%. All three met their budgets
(5% for startup and CPU, 10% for RSS). The [P6 report](validation/hardening-p6-acceptance-3504-20261230.json)
at `a72c58f` recorded `passed_noisy_host`. With `--require-idle-benchmark`,
the same check exited 1 solely because the host was busy.

On the [100-pair idle rerun](validation/hardening-p5-benchmark-idle-3504-20261230.json),
the diversified build increased p95 in-process cold start by 0.39%, workload
CPU time by 3.47% and peak RSS by 0.08%. The [strict P6 check](validation/hardening-p6-acceptance-idle-3504-20261230.json)
at `7a61653` recorded `passed_idle` with `--require-idle-benchmark`.
Both variants matched their PRODUCT binary hashes and earlier harness hashes.
The rerun regenerated the snapshots and SBR files. The host reports retain
CLI `2c5b757`. CLI `ab69ca9` changed only the end-to-end scripts and workflow.

[Static inspection](validation/hardening-p6-macos-arm64-3504-20261230.json)
verified the legacy macOS ARM64 framework signature and counted 314 exports.
P6 classified diversified macOS ARM64 as `host-or-unit-only`. No hardened
app lifecycle ran. These results add no P4 matrix, physical device, independent
extraction or hook-resistance evidence. No target qualified for production.

## P5 and P6 on 2026-12-30

The [P5 host and unit gate](validation/hardening-p5-20261230.json) passed
at workspace `a00f5cc`. Fresh macOS ARM64 [control](validation/hardening-p5-control-host-20261230.json)
and [diversified](validation/hardening-p5-diversified-host-20261230.json)
builds each passed six encrypted runtime modes, including PRODUCT
full-replacement FFI. The [16-seed compiler checks](validation/hardening-p5-multiseed-20261230.json)
and [transport checks](validation/hardening-p5-transport-20261230.json)
passed. Dart exercised HTTPS on loopback and the SPKI policy checks ran
offline. The updater suite passed 579 tests with one ignored.

Both macOS ARM64 runs compared 100 pairs on the pre-3.50.4 baseline
(Dart `87a054f6`). [Under load](validation/hardening-p5-benchmark-20261230.json),
the diversified build increased p95 in-process cold start by 4.72%, workload
CPU time by 2.89% and peak RSS by 0.004% relative to the control. The
[first P6 gate](validation/hardening-p6-acceptance-20261230.json) recorded
`passed_noisy_host`. On the [idle rerun](validation/hardening-p5-benchmark-idle-20261230.json),
p95 cold start fell 0.81%, workload CPU time rose 2.42% and peak RSS stayed
unchanged. The [second P6 gate](validation/hardening-p6-acceptance-idle-20261230.json)
recorded `passed_idle`. Neither run qualified any target for production.

| P6 target | Evidence and scope |
| --- | --- |
| [Universal macOS engine](validation/hardening-p6-macos-universal-20261230.json) | Static inspection of existing binaries passed with 292 exports per slice on ARM64 and x64. Neither slice ran in this check. |
| [Android ARM64, API 34 emulator, SQLite](validation/hardening-p6-android-repair-20261230.json) | Workspace `df3e731` used the earlier signed P4 producer. The app rejected an unsigned artifact statement and retained the paid grant. Config and engine changes each forced bundled base. Reinstalling the original signed APK in place restored `paid-first` offline. The app-private data sentinel matched across all four launches. |

Provider callbacks were unobserved on Android. These checks add no physical
device, production custody or independent extraction and hook-resistance evidence.

## Cross-platform P4 on 2026-12-29

The [four-pair matrix](validation/hardening-p4-cross-platform-live-20261229.json)
reports `live_gate=open`. The API 34 Android ARM64 emulator ran native AOT
on December 29. The validator rechecked the December 27 signed macOS ARM64
App Sandbox interpreter runs. Both platforms passed 17/17 stages and
completed cleanup on each database, SQLite v1.33.1 and PostgreSQL 15.14.

All four runs used clean workspace `8b717bc` and the same
[server binary](HARDENING_P4_EXTERNAL_PROGRESS.md#cross-platform-live-gate-on-2026-12-29).
The evidence is unsigned. Provider callbacks were unobserved. Physical
Android and production acceptance remain open.

## macOS P4 on 2026-12-27

The [merged macOS ARM64 matrix](validation/hardening-p4-macos-live-20261227.json)
opens `macos_gate`. Baseline `b59a89e` and merge `8b717bc` each passed
17/17 live interpreter stages on SQLite v1.33.1 and PostgreSQL 15.14.
The [P4 handoff](HARDENING_P4_EXTERNAL_PROGRESS.md#macos-host-evidence-on-2026-12-27)
records the signed App Sandbox runs and the earlier double-sandbox failure.
Only CLI and pure storage tests covered sandbox-disabled compatibility.

After the merge, the [Windows x64 job](https://github.com/tony-cloud/shorebird-workspace/actions/runs/52071270325)
in the push workflow passed all 16 signed lifecycle stages and confirmed
that seven binaries were native x64.

## Merge validation on 2026-12-26

All 13 Go server packages with tests passed on SQLite and PostgreSQL 15,
including coverage for `activation_groups` and linked iOS updates. The Rust
updater suite passed 578 tests and ignored one. The final CLI run passed
6,814 tests and skipped three. The analyzer reported existing informational
diagnostics.

The iOS host tests passed. They did not verify app signing. The merge includes
the physical iPad results from `abeb9de`. No hardware run followed the merge.

The [P4 handoff](HARDENING_P4_EXTERNAL_PROGRESS.md) records the recheck of
both historical Android receipt pairs and the guarded macOS host tests.
No signed macOS app ran during this validation. The four-pair P4 gate
was still closed on December 26.

## Required end state

For each supported app target, retain one installed app and persistent data while
proving release → publish → download → activate, partial method replacement,
method addition, and repeated free → pro → enterprise → pro → free switching.
Variant selection must be independent of immutable content/patch numbering and
must preserve authenticated selection, monotonic replay protection, and explicit
rollback authorization. Test offline restart, ciphertext/signature tampering,
missing/wrong keys, restoration, rollback and recovery at every relevant boundary.

All compiler/runtime, engine, CLI, updater, server and artifact-production inputs
must be open source and pinned. Record actual CPU architecture, signing settings,
FFI/callback/loader behavior, key-store behavior, binary/package hashes, CI run,
and test outputs. Host tools and server binaries are separate from app targets.

## App target matrix

`Historical` means a real run at an older recorded revision; it does not satisfy
current acceptance. `Build` and `unit` deliberately do not mean app lifecycle.
All targets below require the full lifecycle and variant sequence above.

| App target | Release/publication/activation | Offline and key/tamper recovery | Rollback / rollforward | Native FFI, loader and key storage | Variant round trip preserving data | Current acceptance |
| --- | --- | --- | --- | --- | --- | --- |
| Android ARM64 | ANDROID-1 release→publish→download→activate passed twice on a native arm64-v8a emulator at the current candidate pins | ANDROID-1 offline content, missing/wrong-key fallback and recovery, signature/ciphertext tamper with real redownload, platform-clock lease expiry and stale-response rejection passed (combined nonce/epoch/signature limitation) | ANDROID-1 enterprise rollback→signed free, rollforward without implicit paid restoration and explicit reauthorization passed. The [3.50.4 v2 emulator runs](validation/flutter-3.50.4-android-transitions-20270101.md) retained signed free BASE after rollforward until explicit regrant | Emulator only. Physical ARM64 hardware, hardware-backed AndroidKeyStore and MTE remain unverified | ANDROID-1 free/pro/enterprise loops on one disposable package with baseline package preserved. Separate [3.50.4 direct APK runs](validation/flutter-3.50.4-android-paid-20270101.md) preserved the paid grant and private data through in-place repair with SQLite and PostgreSQL | Incomplete. Emulator runtime passed, physical device and final CI pending |
| Android ARMv7 | CI-9 engine build passed | Unproven | Unproven | App runtime unproven | V2 fixture implemented; runtime unproven | Incomplete |
| Android x64 | CI-9 engine build passed | Unproven | Unproven | App runtime unproven | V2 fixture implemented; runtime unproven | Incomplete |
| iOS ARM64, physical device, no JIT/debugger | IOS-5 distribution-signed release→publish→download→cold activate passed at the current candidate pins | IOS-5 both paid key failures/recovery, four tamper repairs, offline paid, real lease expiry and delivered old-response replay rejection passed; IOS-4's replay clock failure is superseded for these pins | IOS-5 authenticated rollback→free, rollforward without implicit paid restoration, explicit paid reauthorization and final signed/offline free passed | IOS-5 40 paid reports with 16 FFI checks and 41 free with 3; same original signed executable and 14 native exports; keys in native Keychain | IOS-5 free/pro/enterprise loops, schema 1→3 and sentinel/fields preserved across 81 reports in one installation | IOS-5 runtime passed at the current candidate pins; final integration-revision CI and the other targets remain unqualified |
| macOS ARM64, hardened, no executable-memory/library-validation exceptions | MAC-6 signed v2 release→publish→download→cold activate passed | MAC-6 offline, key restoration, no-reset tamper repairs, expiry and delivered replay rejection passed | MAC-6 revocation→free and explicit rollforward authorization passed | MAC-6 16 paid FFI checks, same signed bundle, native Keychain; fresh direct provider ledgers audited | MAC-6 free/pro/enterprise loops, schema/fields preserved through epoch 19 | MAC-6 runtime passed at UNICODE-CI pins; later candidate and final CI remain unqualified |
| macOS x64, same hardened policy | NATIVE-X64 source integrates full interpreter profile; fresh native Intel proof pending | Unproven | Unproven | NATIVE-X64 implements signed-host x64 FFI; native execution pending | Prepared app consumer implemented and reviewed; actual native lifecycle unproven | Incomplete |
| Windows x64 | CI-1 built the engine but failed during app preparation. [Hosted VM CI](validation/flutter-3.50.4-paid-gates-20270101.md) passed hardened P4 and P6 at `9dba83f` after the [earlier pass at `cb6c312`](validation/flutter-3.50.4-windows-20270101.md) | Hosted P4 cold-started Pro offline. P6 refused the altered configuration and engine, then recovered Pro offline with the same grant and data after in-place repair. Earlier native cache unit controls passed. | Hosted P4 rolled Pro back to base, then restored Pro after rollforward and explicit reassignment. | Hosted VM checks passed for DPAPI and the engine Authenticode signer. Earlier engine suites passed 87+4+4 tests. | Hosted P4 switched from Pro to Enterprise and back to the lower Pro patch. P6 preserved the data sentinel through repair. | VM only. The full replacement lifecycle, physical hardware and final-revision CI remain open. |
| Windows ARM64, native execution | ARM64-PRODUCERS pipeline added. WIN-ARM64-VM-1: the real CLI/server release→publish→download→activate path passed on a Parallels VM (Windows 11 ARM64 guest on Apple silicon; a VM, not physical hardware), executing native aarch64 PE binaries, repeatedly across root revisions. [Hosted VM CI](validation/flutter-3.50.4-paid-gates-20270101.md) passed hardened P4 and P6 at `9dba83f` after the [earlier pass at `d5c3dbe`](validation/flutter-3.50.4-windows-20270101.md) | Hosted P4 cold-started Pro offline. P6 refused the altered configuration and engine, then recovered Pro offline with the same grant and data after in-place repair. WIN-ARM64-VM-1 encrypted lifecycle: offline cold start of the activated patch, missing-key and wrong-key fallback to the base with recovery to the patch, and a signed rollback received online then an offline cold start on the base; V2 variant lifecycle: a real ciphertext flip and a cached-signature flip, platform-clock lease expiry, a server-returned older response and a combined corrupt/stale response rejected. The tamper cases are in the variant lifecycle only | Hosted P4 rolled Pro back to base, then restored Pro after rollforward and explicit reassignment. WIN-ARM64-VM-1 signed rollback to base (encrypted) and enterprise rollback to signed free, rollforward alone staying free, explicit enterprise reauthorization and final offline free (variant) | ARM64-PRODUCERS routes the native Runner/engine/DPAPI lifecycle. WIN-ARM64-VM-1 executed it on the VM: aarch64 PE `flutter_windows.dll`, `gen_snapshot`, `patch.exe` and dart; `.dpapi` key files in the audited cache and owned provider keys removed at cleanup; released bundle unchanged. That earlier VM run did not establish app Authenticode signing or hardened-profile acceptance. Hosted P6 verified the engine signer | Hosted P4 switched from Pro to Enterprise and back to the lower Pro patch. WIN-ARM64-VM-1 free/pro/enterprise loops over 102 stages and 45 launches of one installation, with the schema-3 sentinel and pro/enterprise fields preserved | VM only. The full replacement lifecycle, physical hardware and final-revision CI remain open. |
| Linux x64 | [Hosted P4](validation/flutter-3.50.4-linux-20270102.md) passed 16 stages at `24bfb5e` | P6 ran Pro offline and fell back to base on both mutations. CI-9 previously failed the V1 cache audit after key recovery. | P4 rolled back to base and restored Pro after rollforward and reassignment. | Protected install and [GTK engine checks](validation/linux-paired-3504-20270102/x64/package.json) passed. CI-9 used the native keyring. | P4 switched Pro to Enterprise and back to the lower Pro patch. P6 preserved data through repair. | Hosted VM only. Full replacement, physical hardware and final CI remain open. |
| Linux ARM64, native execution | [Hosted P4](validation/flutter-3.50.4-linux-20270102.md) passed 16 stages at `24bfb5e` | P6 ran Pro offline and fell back to base on both mutations. | P4 rolled back to base and restored Pro after rollforward and reassignment. | Protected install and [GTK engine checks](validation/linux-paired-3504-20270102/arm64/package.json) passed. | P4 switched Pro to Enterprise and back to the lower Pro patch. P6 preserved data through repair. | Hosted VM only. Full replacement, physical hardware and final CI remain open. |

macOS universal packaging requires both constituent native runtime results; an
ARM64-only run does not establish x64 support. iOS simulator results do not
substitute for physical no-JIT ARM64 execution. ARM64 server artifacts do not
establish ARM64 Flutter app or host-tool support.

## Cross-component requirements

| Requirement | Evidence / present gap | Completion evidence required |
| --- | --- | --- |
| Fully open compiler/runtime and engine | Public full-interpreter and native routes implemented in forks; architecture and plugin gaps remain | Rebuild exact released toolchain from public source; no proprietary compiler/runtime dependency |
| Partial method replacement and method addition | SDK/host and earlier device records exist; not uniformly accepted per app target | Each target executes changed existing methods and newly added callable methods, including FFI interactions |
| Independent variant selection | MAC-6 proves signed macOS ARM64 and IOS-5 physical iOS ARM64 variant/data loops. NATIVE-X64 integrates native producers; other target loops remain pending | Signed selector separate from patch number, durable anti-replay state, same-base payloads, all directed variant transitions |
| Signature verification and encryption | IOS-1/MAC-1 positive encrypted paths; updater/SDK rejection suites | Negative tamper, wrong-context, replay, expired authorization and wrong-key controls on native apps, with usable recovery |
| Same installed app and preserved data | MAC-6 proves unchanged signed app and retained sentinel/schema/pro/enterprise fields through 54 full-runtime cold-process launches; IOS-5 proves the same through 81 launches of one iOS installation; other targets pending | Stable installed bundle/package identity and persistent sentinel across every transition, rollback and restart |
| iOS performance route (linked AOT + mixed-mode interpreter) | IOS-P3 recorded 14,404 frame timings across V0, P0, P1 and P2 on one iPad. See [performance results](PATCH_PERFORMANCE.md#protocol-3-on-a-physical-ipad-2026-12-20-utc). The [November signed run](validation/ios-mixed-mode-signed-device-fastinterp-20261104.json) used SDK `0f4fcf3f694` and engine `3de9503a936` and recorded no frames. See also the [earlier signed](validation/ios-mixed-mode-signed-device-20261104.json) and [initial device](validation/ios-mixed-mode-device-20261104.json) runs. | Require signed release, patch delivery, activation and rollback through the public CLI at the final integration pins, the full variant/data loop and green CI on that revision. The structural bytecode route remains the fallback. |
| Reproducible artifacts | Pinned manifests/checksum tooling and CI artifacts exist; CI-1 mirror aggregate failed with lifecycle jobs | Clean-source build manifest, exact component pins and package hashes; repeat-build equivalence under documented signing/timestamp normalization |
| Self-hosted server and CLI lifecycle | Real Go server/CLI used in IOS-1 and MAC-1 | Current pinned server/CLI prove every matrix flow without hosted proprietary services |
| Recovery and rollback | MAC-2 proves restored-key recovery; V2-COMPONENTS adds concurrency commitment and lease/transport-refresh recovery controls | Review and test typed key-failure deferral, non-destructive I/O handling, concurrent engine startup, then fresh signed app proof |
| CI and packaging | CI-9 failed the Linux V1 fixture. The separate [Linux P4 and P6 jobs](validation/flutter-3.50.4-linux-20270102.md) passed on both architectures at `24bfb5e` | Every required job on the final integration revision passes, including ARM64 app runtime gates |

## Host tools and services — separate evidence

| Artifact category | Declared/current evidence | Remaining qualification |
| --- | --- | --- |
| CLI/patch tools: Linux x64, Windows x64, macOS x64/ARM64 | CI-1 artifact jobs passed | Final-revision packaging and actual app lifecycle consumption |
| Custom SDKs: Linux x64, Windows x64, macOS x64/ARM64 | CI-1 SDK jobs passed | Final typed-status changes, exported API checks and matching engine builds |
| Android host snapshotters on supported desktop hosts | CI-1 jobs passed | Final pins and per-app architecture consumption |
| Windows/Linux ARM64 host tools | ARM64-PRODUCERS adds native SDK/engine/CLI/patch jobs and machine checks; builds pending | Explicit native/cross-host support contract, package/run tests; report any emulation separately |
| Server: Linux x64/ARM64, macOS x64/ARM64, Windows x64 | CI-1 artifact jobs passed | Final protocol migration/variant-selection tests and native deployment claims only where executed |

## Security hardening (HARDENING_AND_UPSTREAM_DEPENDENCY_PLAN.md)

Stage status for the [hardening plan](HARDENING_AND_UPSTREAM_DEPENDENCY_PLAN.md);
decisions and reject/accept matrices are in [HARDENING_CONTRACTS.md](HARDENING_CONTRACTS.md).
Every stage below is unit, integration, build, host-runtime, VM or desktop-install
evidence with DEVELOPMENT-ONLY keys. **None is device acceptance or release
certification, and no row retires the incomplete goal above.** The Windows
column is WIN-ARM64-VM-1: the legacy encrypted and V2 variant lifecycles ran on
the Windows ARM64 VM at each stage's root revision. Those results do not record
a hardened-profile engine, so they show the stage did not regress the Windows
ARM64 lifecycle; they are not hardened-profile Windows lifecycle evidence
(the P6 Authenticode adapter and integrity suite are the exception, below).

| Stage | Delivered (client side unless stated) | Root commits | Windows ARM64 VM | CI | Remaining operator / device / future work |
| --- | --- | --- | --- | --- | --- |
| P0 Freeze evidence and contracts | Duplicated `updater_rev` and CLI `flutter.version` pins realigned under verifier contracts; 11 engine artifacts inventoried by digest, architecture, exports and origin; contract v1 and JSON Schemas ([§§2-6](HARDENING_CONTRACTS.md)) | `7ed2510`, `8c6f0c1`, `2d9f90a` | Not applicable (no runtime change) | Green, CI-T (run 42531328331) | Findings for later stages: about 11k exported Rust updater symbols on Apple/Linux engines; unstripped `libflutter.so` in Android Maven jars |
| P1 Secure release admission | Opt-in hardened profile compiled into the updater; startup admission on every init path; `shorebird release --security-profile=hardened` refuses missing roots, HTTP and mismatched toolchains (§7) | `8237afb` | Lifecycle passed at `8237afb` (`20261108T173937Z`) | Green, CI-T | Hardened-profile device lifecycle (P6 operator actions) |
| P2 Official-source resolution and signed toolchain supply | Ed25519-signed artifact catalog verified before unpacking; one origin-precedence model; digest-pinned Dart SDK bootstrap; immutable SDK tags (§8) | `1300a1e`, `e985e6d`, `0fe06f9` | Lifecycle passed at `e985e6d` (`20261108T193439Z`) | Green, CI-T | Production catalog key, pins publication and deferred resolver hooks (§8.6) |
| P3 Updater self-integrity | Signed build manifest as the last line of the bundled `shorebird.yaml`; engine-module measurement; Android APK signer and macOS team ID checks when declared; fail-closed with typed codes (§9) | `78bbd83`, `f6a172c` | Lifecycle passed at `8bdbcb2` (`20261108T212737Z`, which contains P3) | Green, CI-T (root `f6a172c`) | Final-artifact re-verification and lifecycle negatives moved to P6 |
| P4 Signing separation and installation trust | [Android and macOS ARM64](#cross-platform-p4-on-2026-12-29) passed 17/17 on each database with the same server binary. Offline k-of-n release root delegating `build-manifest`, `artifact-catalog`, `patch-artifact`, and `online-selection` roles; protocol 3 update delegation, offline-approved artifact statement, online selection, authenticated per-install P-256 key enrollment; `c0ffab3` Android and `e5e931e` macOS frozen producers verified and installed offline ([handoff](HARDENING_P4_EXTERNAL_PROGRESS.md)); Android ARM64 emulator live P4 Protocol 3 lifecycle passed on both SQLite and PostgreSQL 15 ([android-p4](validation/hardening-p4-android-live-20261224.json)); all 4 legacy pre-P4 HTTP/V1 desktop CI harnesses migrated to hardened Protocol 3 HTTPS (`testapps/license_flavor_patch_test/tool/desktop_p4_e2e.py`, 16/16 stages, disposable 2-of-2 root, signed v4 catalog, Linux protected deployment + D-Bus Secret Service, Windows Authenticode + CNG/DPAPI), catching and fixing 4 cross-platform production bugs (`scripts/release_trust.py` LF stdout & `scripts/selection_v3_issue.py` CRLF strip, `flutter` `caabff4e313` Linux `gnome-keyring-daemon` `text/plain` MIME + Windows `MAX_PATH` 32-hex catalog store compaction, `shorebird` `5584c77a` Windows `runV3Signer` minimal OS bootstrap env) | `8d1444c`, `e5e931e`, `60d0d33`, `4ac84d1`, `bba389f`, `cb21511`, `b59a89e`, `8b717bc`, `aaac217` | Lifecycle passed at `8d1444c` (`20261108T234249Z`); hosted-CI native Windows ARM64 hardened P4 Protocol 3 lifecycle passed 16/16 stages on run `51805641154` ([win-arm64](validation/hardening-p4-desktop-windows-arm64-20261225.json)) | [Windows x64](https://github.com/tony-cloud/shorebird-workspace/actions/runs/52071270325) passed 16/16 after the merge. Targeted CI run [51805641154](https://github.com/tony-cloud/shorebird-workspace/actions/runs/51805641154) (`cb21511`, `target_filter=desktop`, 0 macOS runners): **all 4 desktop P4 jobs 100% GREEN** — 16/16 stages passed on Linux x64 ([linux-x64](validation/hardening-p4-desktop-linux-x64-20261225.json)), Linux ARM64 ([linux-arm64](validation/hardening-p4-desktop-linux-arm64-20261225.json)), Windows x64 ([win-x64](validation/hardening-p4-desktop-windows-x64-20261225.json)), and Windows ARM64 ([win-arm64](validation/hardening-p4-desktop-windows-arm64-20261225.json)); [four-pair live gate](validation/hardening-p4-cross-platform-live-20261229.json) passed | Physical device P4 runs and production keys via `scripts/provision_release_keys.sh` |
| P5 Optional VM diversification and transport security | `hardened-diversified` profile wired across compiler, envelope, and PRODUCT full-replacement FFI harness (`dart-sdk` `1599596cb5a`); all 6 canonical + all 6 diversified host runtime modes + foreign-profile refusal passed (`verify_encrypted_aot_runtime.py --full-replacement --product` & `--full-replacement-ffi` re-verified on `DiversifiedReleaseARM64`); 16-seed determinism & diversity verification (`16/16` production-valid profiles, `same_seed_byte_identical: true`, `16/16` unique component & bytecode body hashes, pairwise Hamming min `170`/mean `173.98` of `175`, cross-profile `--patch-base` refused; [multiseed](validation/hardening-p5-multiseed-20261223.json)); idle-host 25-sample interleaved benchmark (`cold_start_inproc` p50 +2.62%, `cold_start_wall` p50 +0.52%, `cpu_rusage` p50 +1.23%, `peak_rss` p50 +0.16%, `runtime_dylib` +64 B, `update.sbr` +46 B, `host_contended: false`; [benchmark](validation/hardening-p5-benchmark-20261223.json)); real `DBC3` vs `DBP3` extraction-resistance check (175/175 non-`Trap` opcodes remapped, 44/390 body bytes diverged, 0 secrets leaked; [extraction](validation/hardening-p5-extraction-20261223.json)); live end-to-end operator SPKI pinning (`update_service_spki_pins`) + boundary fuzzing across Rustls/ureq (`updater`, 543/543 parallel tests), `flutter_tools`, `shorebird_cli` / `open_aot_patch_tools` (93/93 incl. 600-case envelope fuzzer), `shorebird-server` (SQLite + PG15 + `e2e_self_update.sh` + 6.7M Go fuzz execs across 5 targets), and zero-dep `scripts/first_party_tls.py` CLI; Dart `dart:io` HTTPS (5/5) + transport inventory ([transport](validation/hardening-p5-transport-20261223.json), [host gate](validation/hardening-p5-20261221.json)) | `9dba2d7`, `c7ac281`, `9fb8705`, `bf5eea9`, `7bb9dcd`, `c9178a8` | Lifecycle passed at `9dba2d7` (`20261109T110429Z`) | Host/unit + 16-seed + fuzzing + idle benchmark + extraction + transport gates passed (`2026-12-23`) | Physical-device cold-start/frame benchmarks, real-device extraction/hook assessment, production diversification seed custody; `native_layout: null` retained |
| P6 Platform acceptance and rollout | Engine-module binding on every platform, Windows Authenticode adapter, final-artifact re-verification, `scripts/hardened_toolchain.py` (incl. `verify-surface --require-v3-provider-exports`), `scripts/hardened_lifecycle.py` (incl. `--in-place-repair` across desktop/Android/iOS, `--data-sentinel-file`, `--app-outcome-regex`, `--measure-surface`, `--enforce-surface`, `--verify-artifact-flutter --artifact=...`, `p95_us`), `scripts/verify_export_surface.py`, `scripts/verify_p6_acceptance_gate.py` (§12; [acceptance report](validation/hardening-p6-acceptance-20261223.json) with `--require-idle-benchmark` valid and **10/10 hardened runtime export surfaces passing** `--require-v3-provider-exports`, unverified production/physical targets honestly kept `unadvertised`). All 10 packaged hardened runtime binaries passed `verify_export_surface.py --require-v3-provider-exports` (`debug_info: false`, `boringssl: 0`, `dart_api: 0`, 0 leaked private admission exports, all 5 v3 provider exports present; P0 unstripped Android Maven jar finding retired): Android `arm64` ([android-arm64](validation/hardening-p6-android-arm64-surface-20261224.json), 87 exports), `arm` ([android-arm](validation/hardening-p6-android-arm-surface-20261225.json), 87 exports, stripped 11.06 MB), `x64` ([android-x64](validation/hardening-p6-android-x64-surface-20261225.json), 87 exports, stripped 17.51 MB); iOS `arm64` ([ios-arm64](validation/hardening-p6-ios-arm64-surface-20261225.json), 396 exports, `shorebird: 36`); macOS `arm64` ([macos-arm64](validation/hardening-p6-macos-arm64-surface-20261224.json), 292 exports) and `x64` ([macos-x64](validation/hardening-p6-macos-x64-surface-20261224.json), 292 exports); Linux `x64` ([linux-x64](validation/hardening-p6-linux-x64-surface-20261225.json), 327 exports, `shorebird: 36`, 3 stdlib stubs) and `arm64` ([linux-arm64](validation/hardening-p6-linux-arm64-surface-20261225.json), 327 exports, `shorebird: 36`, 3 stdlib stubs); Windows `x64` ([windows-x64](validation/hardening-p6-windows-x64-surface-20261225.json), 151 exports, `shorebird: 24`, `rust_internal: 0`) and `arm64` ([windows-arm64](validation/hardening-p6-windows-arm64-surface-20261225.json), 151 exports, `shorebird: 24`, `rust_internal: 0`). Android ARM64 emulator `hardened_lifecycle.py` passed ([android-lifecycle](validation/hardening-p6-android-arm64-lifecycle-20261224.json)); prior macOS arm64 real-install negatives passed (`config_digest_mismatch`, `module_mismatch`, reinstall, gate 9.0–66.1 ms; HARDENING-P6). Native ARM64 VM & emulator unit/integration + physical-style sweeps passed on Ubuntu 22.04.2 ARM64 ([linux-vm](validation/hardening-p6-linux-arm64-vm-20261223.json)), Windows 11 ARM64 ([windows-vm](validation/hardening-p6-windows-arm64-vm-20261223.json)), Android 14 API 34 ARM64 emulator ([android-emu](validation/hardening-p6-android-arm64-emulator-20261223.json)), and VM physical-style checks ([vm-physical](validation/hardening-p6-windows-linux-vm-physical-20261223.json)). Added manual `target_filter` dispatch to `.github/workflows/open-shorebird-ci.yml` (`4ac84d1`) to test targeted platforms without consuming free-tier macOS runner quota | `9f5896d`, `9fb8705`, `bf5eea9`, `7bb9dcd`, `e4302bf`, `805fbaf`, `31a8069`, `f8be2b2`, `d425648`, `44fb00d`, `a1a0eb5`, `65a63af`, `4ac84d1`, `cb21511` | Lifecycle passed at `9f5896d` (`20261109T140600Z`); full native Windows 11 ARM64 VM unit + physical-style verification passed (`2026-12-23`); hosted-CI Windows ARM64 hardened P4 Protocol 3 lifecycle + PE export surface (`151` exports, `rust_internal: 0`) passed on run `51805641154` (`2026-12-25`) | All local CI script suites + Ubuntu/Windows ARM64 VMs + Android 14 ARM64 emulator + macOS ARM64 unit/runtime suites + CI `51511526036` (stripped Android `arm64`/`arm`/`x64`, iOS `arm64`, macOS `arm64`/`x64` engines + hardened macOS tests) + targeted desktop CI [51805641154](https://github.com/tony-cloud/shorebird-workspace/actions/runs/51805641154) (`cb21511`, `target_filter=desktop`, 0 macOS runners): **all 4 hardened desktop P4 jobs 100% GREEN** (Linux x64/ARM64, Windows x64/ARM64 — engine build, C++ tests, updater tests, keyring/DPAPI contracts, 16/16 Protocol 3 HTTPS lifecycle, packaging, and export-surface verification) (`2026-12-25`) | Operator & physical-hardware actions (§12.9): physical Android/iOS/Windows/Linux device acceptance, final-artifact `hardened_lifecycle.py` + in-place repair on full production-signed GUI apps, store re-signing, production release root & catalog publication, and final full-matrix CI run |
| shorebird-server self-update and one-shot installer | Signed self-update with supervisor trial, watchdog rollback and maintenance upload (`shorebird-server` `ee1d808`); one-shot signed Linux installer (`98070fc`); host-built signing tool for cross-compiled update ZIPs (`011a30f`, rolled into the root by `b8c656e`) | Server `ee1d808`, `98070fc`, `011a30f`, `a50b202`; root `b8c656e` | Not applicable (server) | Native Ubuntu 22.04.2 ARM64 VM `e2e_self_update.sh` + `deploy/linux/test_install.py` (63 passed) green with dev keys (`2026-12-23`); production release not run | End-to-end `scripts/e2e_self_update.sh` ran on macOS arm64 and Ubuntu 22.04.2 ARM64 VM ([linux-vm](validation/hardening-p6-linux-arm64-vm-20261223.json)) with the DEVELOPMENT-ONLY key only. A production release is pending the operator's key and the `publish_server_release` dispatch ([RELEASE_KEYS](RELEASE_KEYS.md)); the installer's Linux install has only the staged-prefix `test_install.py` test |

## Evidence ledger and exact revisions

- **IOS-P3 (physical iPad, 2026-12-20 UTC)** used release `cee9517`, the
  [R2 producer](ios-linker/PROTOCOL_3.md#r2-validation-on-the-mac) with overlay
  `d641f98` and harness `375370f`. Twelve cold launches produced one V0 frame
  over 16.7 ms and no patched frames over 8.4 ms. The [17 transitions](validation/ios-mixed-mode-protocol3-20261220.json)
  included encrypted delivery and key redemption, offline P2 restart, rollback
  through BASE to P1 and back to BASE, rejection of altered ciphertext, retry
  under the same grant and a final rollback to BASE. The service and disposable
  authority ran locally. The [cycle notes](ios-linker/PROTOCOL_3.md#physical-ipad-cycle)
  describe the recorder fix and repeat check. Missing-key recovery remains
  open for these pins. IOS-5 covers variant transitions and data retention
  at its own earlier pins.

- **WIN-ARM64-VM-1 (native ARM64 execution on a Parallels VM; sanitized results; not physical hardware):** the Windows 11 ARM64 guest "CWindows 11" on Apple silicon ran the encrypted lifecycle (`windows-native-cache-e2e-v1`, 20 stages) and the V2 variant lifecycle (`native-variant-e2e-v2`, 102 stages, `runtime_acceptance=true`, 10 adversarial cases) to `passed` at root revisions `8bdbcb2` (`20261108T212737Z`), `8d1444c` (`20261108T234249Z`), `9dba2d7` (`20261109T110429Z`) and `9f5896d` (`20261109T140600Z`); earlier passes at `8237afb` (`20261108T173937Z`) and `e985e6d` (`20261108T193439Z`) cover hardening P1 and P2. Evidence: `.agents/windows-vm/results/<stamp>-encrypted` and `-variant`, and logs `.agents/windows-vm/logs/handoff-run-20261108T212737Z.log`, `p4-run-20261108T234249Z.log`, `p5-run-20261109T110429Z.log`, `p6-run-20261109T140600Z.log` (earlier: `p1-*`, `p2-*` consoles). Recorded architecture: target `arm64`, runtime `aarch64`, with `dart.exe`, `dartaotruntime.exe`, `gen_snapshot.exe`, `font-subset.exe`, `flutter_windows.dll` and `patch.exe` all native ARM64 PE. The encrypted run shows a strict released native runtime policy, actual-CLI free release, online BASE, an aarch64 managed-signature patch, a downloaded encrypted cache, offline start, missing and wrong key fallback with recovery, signed rollback and the released bundle unchanged. The variant run shows signed free/pro/enterprise assignments and ciphertext installs across 45 launches of one installation (schema 3, sentinel and pro/enterprise notes preserved), a real ciphertext flip with real redownload, a cached-signature flip that stayed valid, platform-clock lease expiry, an older server response and a combined corrupt/stale response rejected, enterprise rollback to signed free, rollforward alone staying free, explicit reauthorization and a final offline free. Owned processes, ports, app cache and provider keys were removed. Caveats: each run synced the root at the recorded HEAD as a bundle with local changes (per the runbook log), so the revision is the base of the tested tree; and there is no Authenticode-signed app, hardened-profile engine or physical ARM64 hardware in these runs. Hosted-CI Windows ARM64 jobs in CI-O and CI-T below are build jobs only.

- **CI-T (fully green, P0-P3):** [run 42531328331](https://github.com/tony-cloud/shorebird-workspace/actions/runs/42531328331), branch `tonycloud/integration-ci-20261104t`, root `f6a172c` (47 succeeded, 4 skipped). Windows ARM64 jobs present: Build Windows engine artifacts (native ARM64), Build custom Dart SDK (Windows arm64) and Build CLI artifacts (windows-11-arm). The skipped jobs are the Android and Linux runtime patch smokes, the web SDK artifact and the SDK publication. No Windows ARM64 lifecycle job is in this run.

- **CI-O (fully green baseline, attempt 2):** [run 42464951579](https://github.com/tony-cloud/shorebird-workspace/actions/runs/42464951579), branch `tonycloud/integration-ci-20261104o`, root `ae8a61a` (47 succeeded, 4 skipped; the HARDENING-P0 baseline). It contains the same three Windows ARM64 build jobs and likewise no Windows ARM64 lifecycle job.

- **CI-Y (pending, P4-P6):** [run 42644101277](https://github.com/tony-cloud/shorebird-workspace/actions/runs/42644101277), branch `tonycloud/integration-ci-20261104y`, root `9f5896d`; in progress when this entry was written, so P4, P5 and P6 have no CI result yet.

- **HARDENING-P0 (CI artifact inventory and contracts; no runtime or device claim):** stage P0 of the [hardening plan](HARDENING_AND_UPSTREAM_DEPENDENCY_PLAN.md) used fully green [run 42464951579](https://github.com/tony-cloud/shorebird-workspace/actions/runs/42464951579) at root `ae8a61a` (47 succeeded, 4 skipped) as its baseline. It inventories all 11 engine artifacts by digest, architecture, exports and origin ([inventory](validation/hardening-p0-binary-inventory-20261109.json), [CI baseline](validation/hardening-p0-ci-baseline-20261109.json), [findings](HARDENING_P0_EVIDENCE.md)). It realigns the duplicated `updater_rev` and CLI `flutter.version` pins under new verifier contracts and freezes [contract v1](HARDENING_CONTRACTS.md). Findings that later stages must address: Apple/Linux engines export about 11k Rust updater symbols, and Android release Maven jars carry an unstripped `libflutter.so` (packaged-app stripping was not measured).

- **HARDENING-P6 (platform acceptance tooling; one desktop real-install run; no device claim):** stage P6 of the [hardening plan](HARDENING_AND_UPSTREAM_DEPENDENCY_PLAN.md), decisions in `HARDENING_CONTRACTS.md` §12. A hardened macOS arm64 app was built with a local hardened engine using the DEVELOPMENT-ONLY release root. Its distributed `.app` passed `flutter shorebird-verify-artifact`. [`scripts/hardened_lifecycle.py` evidence](validation/hardening-p6-macos-lifecycle-20261109.json): baseline ×5 passed; the tampered `shorebird.yaml` was refused with `config_digest_mismatch`; the replaced (byte-flipped, ad-hoc re-signed) `FlutterMacOS` was refused with `module_mismatch`; reinstall ×5 passed. The gate cost 9.0–66.1 ms (median 36.6 ms, bimodal on page-cache state). The Windows Authenticode adapter and the integrity suite passed on the Parallels Windows ARM64 VM (28 tests). The hardened engine passed 151 `shorebird_unittests`. Android and iOS device runs, production keys and the published hardened toolchain are operator actions (§12.9). This entry is not release certification.

- **ANDROID-1 (native ARM64 emulator runtime, cleaned up):** [V2 lifecycle record](validation/android-arm64-emulator-lifecycle-20261103.json) at the current candidate pins (CLI binary from run 41401102303), driver at root `3052a4b`. Two consecutive full runs on a private API 34 Google APIs arm64-v8a emulator each passed all 88 stages and 10 adversarial cases with `runtime_acceptance=true`, including rollback, rollforward, explicit reauthorization, final offline free and baseline package preservation. Runs 1-4 exposed fixture defects fixed in `1be9bd6` (first-layout wait in the shared Android/Linux/Windows status template; wrong variants still fail) and `472cdd2` (control activity delivery). Run 5 timed out at `online-expired-server-free` under heavy host load and did not reproduce; its cause is undiagnosed. Debug-signed disposable package; no physical-device, hardware key store, ARMv7/x64 or reboot-persistence claim.

- **IOS-5 (physical runtime acceptance, cleaned up):** [fresh full lifecycle with corrected replay clock](validation/ios-final-replay-clock-physical-20261103.json) passed at the current candidate pins (SDK `eaefa0a0`, Flutter `d1fc719e`, engine `2dea1415`, CLI `3d6fc05c` from run 41401102303 binary, updater `9d79a58b`, server `3479ee04`) with fixture root `2d064cf`, which contains the iOS replay clock fix. One distribution-signed install on a physical iPad Pro 13-inch (M4) running iPadOS 26.6.1 (no debugger/JIT, get-task-allow false) completed all 134 planned stages: 81 distinct launches/processes/nonces (41 free, 21 pro, 19 enterprise; 52 cold, 29 checked), one explicit USB initial copy and 80 HTTP deliveries, all through public status and native report routes, with 14 successful target downloads (7 pro, 7 enterprise), 0 failed or foreign transfers, 10 native key-control receipts, four real tamper repairs, real lease expiry, one delivered old-response replay (host delivery start preceded device report completion by 0.040 s, so the corrected predicate accepted), authenticated rollback and rollforward, explicit paid reauthorization, and final signed and offline free. The replay combines old nonce and epoch; no isolated rejection-branch claim is made. Explicit deviations are recorded: workspace-move path migration with derived operator copies; scoped-HOME signing through read-only symlinks to the real keychain and profiles; session f is not evidence (lost initial report, one unplanned fail-closed launch, cleaned up); and for session g an adopted initial USB report, a Local Network prompt accepted by an authorized XCUITest helper, a moved-aside invalid direct initialization, and two operator stops resolved only through allowed resume paths. Native cleanup deleted both keys, uninstalled the app and removed secrets; the retained read-only signing symlinks and private session directories are the only leftovers. This is iOS ARM64 physical runtime acceptance at these pins; final CI at the integration revision, other targets and release publication remain pending.

- **IOS-4 (partial physical progress, cleaned up; superseded for the candidate pins by IOS-5):** [reporting and recovery evidence](validation/ios-status-reporting-physical-progress-20261102.json) records engine `2e1870b9576db041463e6739497125e24e718e87` and SDK `dbef3f1e9ade0e74b190c3a91e45aaffce056b19`, with all remaining pins and source hashes. One installation produced 67 accepted reports: one explicit initial USB copy and 66 normal HTTP deliveries. Structural/FFI variants, preserved data, both paid key-failure controls, four real tamper repairs and lease expiry passed. The next replay report passed core checks but failed the frozen host/device cross-clock delivery predicate; it is not counted as accepted. Both keys, app, secrets and services were cleaned. Rollback and final stages remain unrun; later source changes do not retroactively accept the failed replay.

- **CI-9 (in progress with a failed job):** [run 41401102303](https://github.com/tony-cloud/shorebird-workspace/actions/runs/41401102303) builds root `6a63eaac052e282a62dc8f54efb827a404eef904` at the current candidate pins above. Source checks and iOS/Android ARMv7, ARM64 and x64 engine jobs passed. Linux x64 built and passed 142 engine plus five embedder tests, then its native V1 lifecycle failed after wrong-key recovery because the cache audit omitted the updater's persisted `authentication.json`. Commit `174eef1` admits that exact metadata filename while retaining plaintext/key checks; its regression fails before the fix and passes afterward. This run does not contain that fix. Remaining jobs and full V2 app acceptance are not certified.

- **MAC-6:** [fresh full adversarial lifecycle](validation/macos-full-adversarial-lifecycle-20261102.json) passed at UNICODE-CI component pins: 62 distinct processes, 54 complete Dart/UI/FFI/data reports and 8 native key-control receipts. Independent audit verified all 270 raw report files, 54 fresh provider ledgers, 61 signed journals, both one-download tamper repairs, lease expiry, rollback and same-install/data transitions. The replay now retains a completed exact-body write/flush receipt tied to the actual fresh request and checked process; it tests combined stale nonce/epoch rejection, not an isolated parser branch. Ordinary effective BASE/tamper/expired/replay launches made zero key attempts; wrong-key refusal/recovery was observed separately. Keys, app payload, secrets and servers are removed; only the protected OS metadata shell remains, so cleanup_complete stays false. This is macOS ARM64 interpreter-full runtime acceptance; other targets and final CI remain pending.

- **ADVERSARIAL-FIXTURES:** [reviewed cross-platform controls](validation/full-adversarial-fixtures-20261102.json) records the full tamper, repair, expiry, delivered replay and rollback fixture changes. CI requires 61 native desktop stages and 10 completed adversarial cases, plus actual Apple Swift helper tests with no skips. Source/host checks passed; this is not device or app acceptance.

- **UNICODE-CI (earlier candidate):** [Linux C++20 compilation correction](validation/ci-unicode-path-20261102.json) updates the Unicode-path test without changing runtime behavior. Flutter source `61e4422447053bece99a6457ec004d7eeab70401`, final Flutter `3a453a2d63cc95485e3abdf8cbdaa7505801c105`, engine identity `d0343086cd8f2c6d752ea96c4b862e8532c514a1`, and CLI `01015c74206767b5a3ecea17cf44effb976a8eae` supersede NATIVE-ENCRYPTED; SDK, updater and server stay at its exact pins. Strict compilation reproduced the CI failure before the fix and passed afterward; the actual Unicode-path test passed in a privately relinked executable. The [matching Apple rebuilds](validation/ci-unicode-apple-engines-20261102.json) completed 50 macOS and 24 iOS actions; all 158 macOS engine tests passed without skips. MAC-6 passed the fresh hardened ARM64 app lifecycle; IOS-2 reached base UI/FFI but failed status reporting. Final CI remains pending.

- **NATIVE-ENCRYPTED (preceding build checkpoint):** [integrated encrypted-delivery fix and Apple engine evidence](validation/native-encrypted-opt-in-engines-20261102.json) pins SDK `dbef3f1e9ade0e74b190c3a91e45aaffce056b19`, updater `9d79a58bf49014af9f358cfa0d30d38d881dba2b`, Flutter `4f720edf68d125a545f0fdcfcf8bdaf273e424d2`, engine identity `134dc122dee913f2677e9a08e5466034c4d191d4`, CLI `2072d03c00eca7b34f719c963d3f35e925474e96`, and server `3479ee0445a4db67eb223d8abbbaaf65202a909b`. Native V2 requests now advertise encrypted delivery to the real server; 55 focused updater tests and a Go/Rust endpoint contract passed. Matching macOS and iOS engines built, and 158 macOS engine tests passed without skips. Fresh app lifecycles and final CI at these pins remain pending; MAC-5 retains evidence only for its older CACHE-RECOVERY pins.

- **IOS-BUILD:** [fresh iOS ARM64 engine](validation/variant-cache-recovery-ios-engine-20261102.json) completed 7,959 build actions at CACHE-RECOVERY pins, with the real v2 provider API and matching host tools. This is build/route-validation evidence only; the distribution app and physical device lifecycle remain pending.

- **MAC-5:** [actual no-reset cache recovery lifecycle](validation/macos-variant-cache-recovery-lifecycle-20261102.json) passed 62 distinct process launches at CACHE-RECOVERY pins: 54 fresh Dart/FFI/data reports and 8 native key-control receipts. Ciphertext and signature corruption each recovered through exactly one real download and same-content Pro activation without cache restoration. Signed variant loops, key restoration, expiry, rollback/explicit rollforward and persistent data passed through epoch 19. The replay endpoint saw the request but did not retain a successful-body receipt, so replay rejection needs a hardened rerun. App/key/secret/process cleanup succeeded; only OS metadata remains. Direct per-launch Swift provider receipts were not retained, so this does not claim measured zero callbacks.

- **CI-8 (completed failure; see classified CI-3 entry below):** [run 41342959908](https://github.com/tony-cloud/shorebird-workspace/actions/runs/41342959908) tests root `44b71648720280a1f56730147149a19648fa7c4a`, preserving UNICODE-CI component pins and setting the iOS fixture deployment target to 15 before its native-source seal. The first signed release exposed Flutter's automatic 13-to-15 project migration; the corrected fresh base export preserves the native seal. Physical runtime remains pending. Clean detached-checkout upload readiness passed again.

- **CI-7 (superseded):** [run 41341567783](https://github.com/tony-cloud/shorebird-workspace/actions/runs/41341567783) tests root `a50c22e9d84c210a72e7f7dd53d50ba87d6f291f` with UNICODE-CI component pins and the full adversarial gates. Clean detached-checkout upload readiness passed, including genuine Bash/PowerShell parsing.

- **CI-6 (superseded, cancelled):** [run 41336575995](https://github.com/tony-cloud/shorebird-workspace/actions/runs/41336575995) tests root `a519585ce69bb6d009c332334531ea3fd1fda792`, with the same CACHE-RECOVERY component pins and corrected independent V1/V2 rejection tests. It was automatically cancelled by branch concurrency after CI-7 superseded it; completed evidence remains historical.

- **CI-5 (failed source control):** [run 41335232465](https://github.com/tony-cloud/shorebird-workspace/actions/runs/41335232465) tests root `6b06278724f97a9b3294d32454f29abc2cc62a32` at CACHE-RECOVERY pins, with corrected CLI selectors and required native v2 Linux/Windows x64/ARM64 lifecycles. The ARM64 negative test accidentally mutated both V1 and V2 commands and expected only the V1 diagnostic; `a519585` scopes the two rejection controls independently. Builds were skipped.

- **CACHE-ENGINE:** [rebuilt ARM64 engine](validation/variant-cache-recovery-macos-engine-20261102.json) completed all 10,152 actions at CACHE-RECOVERY pins and passed 146 Shorebird, 5 embedder, 5 Cocoa and 2 runtime tests. Frozen earlier artifact hashes stayed unchanged. Signed application recovery remains a separate gate.

- **CACHE-RECOVERY:** [reviewed source integration](validation/variant-cache-recovery-integration-20261102.json) pins updater `45034c2f`, Flutter `7808b269` and CLI `260e3b19`. Focused regressions prove corrupted local interpreter cache can be fetched again while real quarantine remains intact. New Android/iOS/Linux/Windows v2 fixtures and required source gates are integrated; the new engine and actual no-reset app lifecycle must still pass.

- **MAC-3:** [signed protocol-2 variant lifecycle](validation/macos-variant-v2-lifecycle-20261102.json) records 46 actual ARM64 app launches at V2-ENGINE pins, release CLI `70784998` and corrected patch CLI `0b377b52`. Free/pro/enterprise switches, lower content numbers under higher epochs, same-content restart, offline keys/recovery, tamper rejection, expired grants, signed-response replay and explicit rollback/rollforward authorization passed. Persistent schema and both paid fields survive final free. All native keys, app payload, credentials and API processes were removed; an OS-owned container metadata shell remains. Two harness expectation mistakes are recorded and rerun, and cache resets between tamper controls are not automatic repair. This does not certify the newer NATIVE-X64 toolchain.

- **NATIVE-X64:** [reviewed integration](validation/native-variants-macos-x64-integration-20261102.json) pins native variant publication/admission, single-arch macOS x64 full interpreter/FFI, strict Intel proof transport and ARM64 CI fixes. CLI 4403 tests and Flutter tools 270 tests passed with one skip each. Fresh engine/SDK builds, native Intel execution and native variant app fixtures remain pending.

- **NATIVE-ENGINE:** [fresh native ARM64 engine build](validation/native-variants-macos-arm64-engine-20261102.json) uses NATIVE-X64 pins. After the build completed, all 146 Shorebird, 5 embedder, 5 Cocoa and 2 shutdown tests passed without skips. New signed-app and Intel/runtime acceptance remain pending.

- **NATIVE-SDK:** [fresh signed ARM64 PRODUCT regression](validation/native-variants-sdk-arm64-regression-20261102.json) at SDK `dbef3f1e` passed all three callout/callback/encrypted full-replacement suites. All 18 loaded/executed images have the requested Developer ID, hardened runtime and empty entitlements; original and frozen input hashes stayed unchanged. Native Intel and application/device acceptance are separate.

- **CI-3 (superseded, cancelled):** [run 41322835047](https://github.com/tony-cloud/shorebird-workspace/actions/runs/41322835047) tests root `b91a0a6526b278595eef60a9a34bcbe2f0a4d81e`. Windows ARM64 SDK failed on an unlinked FFI trampoline; Windows ARM64 engine failed on GNU Clang receiving `/MT`; Linux ARM64 sync requested unavailable Android/JDK packages. NATIVE-X64 contains reviewed fixes with focused controls; corrected native builds/runtime must still pass. Remaining task-owned jobs were cancelled after supersession to release runner capacity; completed evidence is retained.

- **V2-ENGINE:** [native ARM64 integrated engine proof](validation/variant-v2-macos-engine-20261101.json) pins the same V2-COMPONENTS inputs. Build completed all 10,151 actions, then 127 Shorebird, 5 embedder, 5 Cocoa and 2 runtime shutdown tests executed with no failures/skips. This is linked native engine-test evidence; the signed application variant/data lifecycle remains pending.

- **ARM64-PRODUCERS:** [workflow and driver validation](validation/desktop-arm64-producers-20261101.json) covers native Linux/Windows ARM64 producer routing, mandatory full lifecycle receipts before packaging, machine checks, mirrors and proxy routes. Workflow 310 blocks and 12 negative mutations passed; driver suite ran 112 tests with one skip. This is source/host-test evidence, not native ARM64 engine or app execution.

- **V2-COMPONENTS:** [reviewed source and host tests](validation/variant-v2-components-20261101.json) records exact SDK, Flutter source/final identity, CLI, updater and server pins. Updater 367 Rust + 57 Dart tests, CLI 4320 tests, protocol 563, client 230, Flutter tools 73 and focused engine 98 tests passed. V2-ENGINE now covers the integrated build and runtime teardown controls; signed v2 app validation remains pending. [Protocol foundation evidence](validation/variant-v2-foundation-20261101.json) retains the earlier component-only checkpoint.

- **CI-3 (completed failure):** [run 41342959908](https://github.com/tony-cloud/shorebird-workspace/actions/runs/41342959908), root `44b7164` / UNICODE-CI, ended with 28 successful, five failed, one cancelled and six skipped jobs. [Classified evidence](validation/ci-desktop-failures-20261102.json) distinguishes Windows C++20 unit-test compilation, Linux fixture cache namespace, native Windows ARM64 SDK timeout, and macOS runner communication loss. Windows/Linux V2 app tests remained unrun. Corrections and a new full CI run are pending validation.
- **CI-2 (completed failure):** [run 41314411707](https://github.com/tony-cloud/shorebird-workspace/actions/runs/41314411707) tests root `0bf60d78bb006567787bcb7098be977f8a020603` and RECOVERY-UNIT component pins below. Source checks passed; Windows engine failed a POSIX-only path assertion and Linux lifecycle preparation failed Flutter version constraints because the fork had no version tags. Reviewed source fixes are included in NATIVE-X64. The final macOS ARM64 job lost communication with its hosted runner; no compiler/test cause was available. This checkpoint includes the Linux/Windows fixture engine-stamp and isolated Go-cache fixes. It does not include the in-progress v2 or native ARM64 routing changes.
- **CI-1:** [run 41269768600](https://github.com/tony-cloud/shorebird-workspace/actions/runs/41269768600), completed failure: 26 successful jobs; Linux job 124741175665 and Windows job 124741175675 failed before app lifecycle. Root `ecc3e605f54cc0f3228752584cd74976a8b6ccdb`; SDK `928a00195899056e8283df710a4028e2c20e291d`; Flutter `c9400c1bb031a3c29f668c7f51eb30d42c369870`; engine identity `e15d73018ba8c6c9fdbc3a20faa7fbb2b877b3d8`; CLI `2f1f5a164e2533e304e9402cdfa226bc96c00bd5`; updater `bb4224303d18baaacd1c2316e24336813517142d`; server `8cc3148fdcb489b20faa0a544d7a6690b6536da9`. [Integration record](validation/platform-fixture-integration-20261101.json).
- **IOS-2 (earlier physical failure):** [current distribution-app record](validation/ios-current-variant-status-failure-20261102.json) at root `44b7164` / UNICODE-CI built all four phases and installed the original base once. The iPad rendered free and completed three base FFI checks, but neither public status calls nor a separate direct-native diagnostic produced the full variant report. No key/patch/cache mutation or V2 lifecycle passed. Original native cleanup receipt confirmed both keys absent; device-file transport was recorded explicitly, the app was uninstalled and owned servers/secrets removed. The later IOS-3 diagnostic isolates the fixture environment dependency.

- **IOS-3 (diagnosis and source fix):** [physical diagnostic and cleanup record](validation/ios-status-reporting-diagnosis-20261102.json) proves both public updater status calls succeed. Reporting failed afterward because iOS intentionally gives Dart an empty environment, while the fixture derived HOME and launch routing from it. Commit `7daff4f` supplies a bounded native launch context with exact session/PID/nonce/routes/path/freshness validation; SDK semantics and public API coverage stay unchanged. 67 source tests, Swift typechecking and four CFE profiles passed. Fresh distribution-device reporting and the full lifecycle remain pending.

- **IOS-1:** [frozen physical-device record](validation/full-replacement-ffi-ios-20261101.json). SDK `bdc30207c93e422dfd56d4260fa84c522cbf95b1`; Flutter `41865d0ebfc6bb3814f2e796ceafb141993d4e6e`; engine identity `0b65b0bea03ad4421928f0c0b7b8bebf97632a6b`; CLI `40ce949eb1b2dc5473e178c05362a0167db52f78`; updater `ea85ce31bd9ce57ac7518d0a8035a0e78518cd87`. The record does not independently pin every server/fixture source, so it is not a complete reproducibility proof.
- **MAC-1:** [partial signed-app record](validation/macos-full-replacement-ffi-20261101.json), stored in root checkpoint `4b6bb6f892e35e27802212a230df979a84f792f3`. SDK `4aaa43dc3eb3ea8343ddbafc34153991850c708f`; Flutter `453a9982fa84f70908856d5b3595339f4dd5fc40`; engine identity `000c71b30b60503314d4ce3d5fa8b8b09bbd2cef`; updater `bb4224303d18baaacd1c2316e24336813517142d`; baseline CLI `d846e7eb86b4fe8838a393173848cb5683b13bb8`, patch CLI `3758b0068a4c5fe07b980ee56959b03a7d9e389b`. Private isolation changes and artifact hashes are recorded; temporary build/session directories were absent when work resumed, so a fresh run is required.
- **MAC-2:** [signed recovery lifecycle](validation/macos-key-recovery-lifecycle-20261101.json) uses exactly RECOVERY-UNIT pins and fixture root `0bf60d78bb006567787bcb7098be977f8a020603`. Thirteen cold-process reports cover initial/download BASE, offline UPDATE, missing/wrong-key BASE and restored UPDATE, rollback BASE, rollforward UPDATE, and isolated ciphertext/signature rejection. Retained ciphertext/authentication matched across key refusals; released bundle stayed unchanged. Key, app payload, bootstrap credentials and servers cleaned; any OS-owned metadata shell is recorded explicitly. This supersedes MAC-1 key-recovery failure only, not missing v2/x64/data acceptance.
- **RECOVERY-UNIT:** SDK `b17e766a7f25f22f31dcaeb313c55d40945a8c8a`, Flutter `dfd36cfc65621872864de714ba3948c7c2f5596c`, engine identity `29c8889bc81cec630a83b1e05416c0d588e6b2db`, updater `92a7015bca749842de87131e354bfda626390128`, CLI `ee0480819e9d61ddf84389d3cb6400e60fc07b1e`, server `8cc3148fdcb489b20faa0a544d7a6690b6536da9`. [PRODUCT SDK crypto/admission tests](validation/sdk-typed-key-failure-product-20261101.json), [351 updater tests](validation/updater-key-recovery-20261101.json), and [105 engine + 5 embedder + 4 Cocoa native tests](validation/macos-key-recovery-engine-20261101.json) passed. Engine tests ran after the final pinned build completed. These prove typed refusal and ordered bookkeeping controls, not signed app recovery; fresh app evidence remains required.

- **MAC-4 failure:** [fresh-toolchain cache recovery failure](validation/macos-variant-cache-recovery-failure-20261102.json) records the public lifecycle runner at NATIVE-X64 pins. Normal switching and key recovery passed, but ciphertext tamper permanently quarantined P2 and blocked explicit free-to-pro reauthorization. This run deliberately did not restore cache state. The narrow updater correction requires a fresh integrated runtime rerun; later signature/expiry/replay/rollback cases were not reached. Owned keys, app payload, credentials and processes were cleaned; the OS metadata shell remains.

- **V2 fixture compilation:** the [Android JNI adapters](validation/native-variants-android-jni-build-20261102.json) cross-compile/link for ARMv7, ARM64 and x64 with exported JNI_OnLoad. The [iOS fixture sources](validation/native-variants-ios-source-20261102.json) compile all four Dart profiles and typecheck Swift against current source declarations; the frozen old framework lacks the new API. Neither result is device/runtime acceptance.

## Native-code limits

Interpreter updates replace Dart code interpreted by already signed native code.
The iOS and hardened macOS fixtures use native functions and callback entry points
shipped in the original app; a Dart patch cannot add an unshipped native plugin,
change an unavailable native ABI, or introduce a new signed native executable.
Desktop/Android native executable patch routes need their own loader, signing,
architecture, encrypted-cache and key-store acceptance. Never generalize a Dart
FFI test with pre-shipped exports into support for downloading arbitrary new
native dependencies. Requiring a store/app release for such native changes must
be explicit in the CLI and documented support contract.
