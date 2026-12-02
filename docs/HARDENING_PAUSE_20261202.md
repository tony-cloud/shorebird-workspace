# Hardening pause checkpoint

The user resumed work on December 3, 2026. This file preserves the December 2 pause state; the P3 validation receipt records subsequent results.

P0, P1 and P2 passed their local gates. P3 implementation and source reviews are substantially complete, but its local gate is still pending. P4 through P6 have not started. Enhanced VM diversification remains optional, and existing releases need no compatibility service.

Current committed inputs:

- Workspace: `50d1655e569f7b92f9f4c746d37d9851ee5b3b1a`
- Flutter: `37be92eff43bb1fb1e5c06b3578681f6f37b1139`
- Updater: `dbead6f16caee0d3c654201380b5ccd768b3c80e`
- CLI: `a45725effbb64cc752981f987a4550a148cf023d`
- Dart: `839054e060cdeb1b5ece11d10be9a1f1dfa2c105`

Reviewed but uncommitted work adds exact canonical-hardened engine/Rust profile controls to the two common Shorebird C++ test files and updates the Python/Ruby CI validators. The validators' 19 Python checks and full Ruby workflow contract passed. The old 166-test XML cannot satisfy the new exact-profile gate; those new native controls still need execution. No production engine change is included in that pending CI correction.

Retained P3 evidence includes 509 passing updater tests with one ignored, a real child-process signed-PATCH persistence regression, 166 passing common native tests, and a canonical-hardened Android build with 16 passing JVM tests and private-export checks. Android native tests compiled but did not run on a device. Windows fixture source and VERSIONINFO resource checks passed; native Windows execution is unverified. These evidence classes are distinct.

The Shell build was intentionally interrupted at the pause request. Captured Ninja session `78762` exited 130 at action 2818 of 4487. The checker confirmed no task build, compiler or linker remained active. The earlier uncaptured attempt has unknown status. No Shell tests ran. Preserve the partial output at `flutter/engine/src/out/macos_release_arm64_p3_native_host_20261202` and log `/private/tmp/shorebird-hardening-20261202/p3-shell/shell-unittests-ninja-final.log`.

On an explicit resume, keep one writer for that shared output. Finish the actual Shell gate, then run the updated common exact-profile gate and the Cocoa gate with the existing fixture and export checks. Coordinate source pins before claiming final inputs; preserve each earlier run's actual revisions. The Shell filters are `ShellTest.RefusedCheckedStartupCannotBorrowLiveVMSnapshots` and `ShellTest.EngineRootIsolateLaunchesDontTakeVMDataSettings`. Cocoa still needs the six specified hardened cases, genuine generated Mach-O host fixture, separate ELF patch fixture, ad-hoc sealed-resource fixture and actual FlutterMacOS framework export inspection.

The macOS builds use SDK 27 with the documented local LLD override at `/private/tmp/shorebird-hardening-20261202/p3-installed-lld-check/bin`, `TOOLCHAINS=Metal`, and the narrow Metal selector wrapper at `/private/tmp/shorebird-hardening-20261202/p3-metal-selection`. Compiler module-cache access required sandbox escalation. These are recorded test-toolchain deviations, not production publication evidence.

The pending receipt is `docs/validation/hardening-p3-20261202.json`. Finish its final source-pin checks and phase status only after all remaining P3 local gates pass. Then continue P4, P5 and P6 in order, validating each phase before advancing. No remote publication or push has occurred.
