# Flutter 3.50.4 platform checks on 2026-12-30

Windows x64 and ARM64 each passed all 16 signed, hardened P4 Protocol 3
runtime cases at workspace `31ad141`. The runs below cover different revisions.
They do not establish a full matrix pass at the latest pins, mobile runtime
acceptance or production readiness.

## GitHub Actions

- [Original matrix](https://github.com/tony-cloud/shorebird-workspace/actions/runs/52645377429)
  at `b490af6` had 38 passes, 3 failures, 4 cancellations and 7 skips.
  The Windows ARM64 CLI hit its 90-second timeout. Both Windows engine jobs
  lacked `Signal`. Hosted macOS ARM64 capacity was unavailable, so the iOS
  engine and macOS ARM64 CLI, engine and test jobs were canceled before startup.
- [CLI rerun](https://github.com/tony-cloud/shorebird-workspace/actions/runs/52651508114)
  at `723192b` passed source checks and the CLI jobs for Windows x64 and
  ARM64, Intel macOS, and Linux x64 and ARM64. Both Windows jobs passed
  native AOT round trips. The macOS ARM64 job was canceled for lack of capacity.
- [Windows rerun](https://github.com/tony-cloud/shorebird-workspace/actions/runs/52664981069)
  at `31ad141` passed on [x64](https://github.com/tony-cloud/shorebird-workspace/actions/runs/52664981069/job/162990080217)
  and [ARM64](https://github.com/tony-cloud/shorebird-workspace/actions/runs/52664981069/job/162990080302).
  Each passed 197 engine tests (187 Shorebird, 4 AOT embedder and 6 Windows
  adapter), DPAPI checks and 558 updater tests. The updater ignored
  `linked_aot_host_e2e`. The `Signal` case took 45 ms on x64 and 72 ms on
  ARM64. Both jobs reported `runtime_acceptance=true` and completed cleanup.

## Local macOS ARM64 checks

Workspace `7a61653` used CLI `ab69ca9`, which merged upstream `3689722f`
with changes confined to end-to-end scripts and workflow. With Rust 1.100.1,
Dart 3.14.4 and cached dependencies, 608 mapping tests passed and 3 skipped.
Native archive guards passed 1,795 tests and 8 separately selected checks.
All four binaries passed signature and ARM64 architecture checks. The CLI
package passed cold pin checks before and after extraction.

The earlier [macOS ARM64 checks](flutter-3.50.4-macos-arm64-20261230.md)
built an unsigned release with a matching engine UUID. The app was never
launched. Separate native and PRODUCT runtime checks passed.
The [iOS ARM64 checks](flutter-3.50.4-ios-arm64-20261230.md) covered the
legacy framework, snapshot tools, native and Swift controls and mixed-mode
routing. They did not build, sign or run an iOS app on a device.
