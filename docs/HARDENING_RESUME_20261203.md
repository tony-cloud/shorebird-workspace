# Hardening resumption on December 3, 2026

P0 through P3 passed their local gates. The P4 shared wire gate passed, and the overall P4 gate is **incomplete**. Phase work under the December contract has not advanced to P5 or P6. The [December 2 pause](HARDENING_PAUSE_20261202.md) records the state before the remaining P3 checks ran. See the [P0/P1](validation/hardening-p1-20261202.json), [P2](validation/hardening-p2-20261202.json), [P3](validation/hardening-p3-20261202.json) and [P4 wire](validation/hardening-p4-wire-20261203.json) receipts for the inputs and limits of those results.

## Checkout state

Workspace `c87020d` records the local wire gate for `4ee2695` after P3's `78b1beb` receipt. The workspace gitlinks still point at the immediate parents of the current server and updater commits. The [P4 resumption receipt](validation/hardening-p4-resume-20261203.json) lists the full hashes and the inputs to individual checks.

| Checkout | Committed workspace pin | Checked-out HEAD | Resumed work |
| --- | --- | --- | --- |
| Workspace | `c87020d` | `c87020d` | Uncommitted lifecycle, TLS, producer, installer and documentation changes |
| Dart SDK | `839054e0` | `839054e0` | Uncommitted VM changes |
| Flutter | `fda41a25` | `fda41a25` | Uncommitted engine, platform provider, packaging and bootstrap changes |
| CLI and Dart protocol | `c7f8dc59` | `c7f8dc59` | Uncommitted publisher, operator, client, protocol and bootstrap changes |
| Server | `7b6187b2` | `351b69194` | Unpinned P4 authority commit and uncommitted service and test fixes |
| Updater | `0322c538` | `172b276a3` | Unpinned P4 authority commit and uncommitted runtime fixes |
| depot_tools | `e154c8ed` | `e154c8ed` | Clean |

## P4 source milestone commits

The workspace source milestone has parent `c87020da6f3a102bc7813192dbfcd7fbedfb7a2d` and pins these component commits.

| Workspace path | Milestone gitlink |
| --- | --- |
| `dart-sdk` | `b92ddc2879809ef39957e0427f355391098bd4e1` |
| `depot_tools` | `e154c8eda5e63cbe85a765ae9d06e2b7af05139e` |
| `flutter` | `8066167016071373923e0b0ccc23f08c1f49dfc9` |
| `shorebird` | `08efe792cda8b51da49147d26a5fc3136371b374` |
| `shorebird-server` | `aec02fc28772413a1e2fef355ca8f2641ee3fd9f` |
| `updater` | `3c748a8d6b61c851577426a60b90e85004446c8e` |

Flutter's Shorebird Dart SDK and updater pins match the corresponding gitlinks. The Dart SDK lock is unpublished, and the Shorebird CLI pins the Flutter commit in the table.

The lifecycle harness rerun passed all 18 unit tests against the milestone source using temporary fixtures. The [resumption receipt](validation/hardening-p4-resume-20261203.json) records the command, source hashes and redacted log. Its earlier validation entries retain their recorded input states. The overall P4 gate remains incomplete.

## Resumed fixes

- A manual check reports an update when the same cached interpreter artifact lacks a usable key for the current grant. `update` provisions the key without downloading the artifact again. An identical grant with a usable cached key reports no update.
- The authenticated editor reads a previously verified, expired authority for renewal and gets a 404 for an absent authority. Historical signers retain their role reservations, and an active update key stays exclusive to its original release. A newly submitted package from a revoked build signer is refused before immutable promotion or SQL registration. A previously admitted target can learn the revocation and fall back to BASE.
- An expired staging upload can resume for the same pending artifact, including a rolled-back draft. Completing that upload alone leaves the draft ineligible. Explicit rollforward can make it eligible while the prior BASE grant remains valid.
- The typed protocol 3 `shorebird patches rollback` and `rollforward` commands verify release authority and bind writes to its generation and digest. They correlate the receipt and retry one uncertain transport result with the same request ID and body. Protocol 3 `--require-change` and `set-track` fail before mutation. The existing legacy promotion guard returns `409 selection_protocol_mismatch` before a channel write.

The source review accepted these fixes. The component and lifecycle checks below exercised parts of the dirty trees at their recorded inputs.

## Validation recorded so far

| Check | Result | Evidence |
| --- | --- | --- |
| Workspace Python | 13 release trust, 28 contract, 11 selection v3 and 4 TLS tests passed. One optional contract comparison was skipped. Both fixture comparisons matched byte-for-byte. | Reference tests and development fixtures |
| Consumer fixture parity | All 259 selection v3 files matched in each full mirror. All 104 TLS files matched in Go and Rust. The Flutter and CLI TLS mirrors contain the 59 matching CA-value and YAML fixtures those Dart tests consume. | Exact-byte and manifest comparison |
| Updater | 535 passed, one ignored. | Full Rust suite on the resumed source |
| Server | 619 passing test actions, zero failures and zero skips. PostgreSQL was required and ran alongside SQLite. | Production handlers and stores in integration tests with disposable PostgreSQL 15.14 |
| CLI operator and client | 111 CLI patch tests and four typed client tests passed. Focused analysis and formatting passed. | Dart test suites |
| Broad Dart suites | CLI passed 968, protocol passed 704, client passed 256 with one skip, and Flutter tools passed 365 with one skip. The broad runs overlap focused results. | Dart package and Shorebird Flutter tools suites |
| Lifecycle harness | 18 tests passed and the sample app's Dart format check passed. | Harness tests and source formatting |
| Dart VM | Two targeted tests passed on a build of the current Dart SDK diff. | Targeted VM build and host unit tests |
| Hardened macOS engine | 184 tests in 21 suites passed, including loader and early admission regressions. | macOS arm64 Release build and host unit tests with development exceptions enabled |
| Platform provider checks | Apple and Android source compiled for syntax checks. The Android Java test passed. One positive and six expected-negative synthetic export checks passed. | Compile and fixture evidence |
| Local producer and installer | 45 Python and 12 managed installer fixture tests passed, with three optional skips across both runs. Flutter tools passed 43 focused tests, CLI passed 119, and both analyses were clean. Bash and Perl passed the protected SDK fixture checks. | Source, bootstrap and managed installer fixtures |
| Server readiness | A baseline stock server built before the final repairs passed verified local TLS and authenticated app/bootstrap probes on fresh SQLite and PostgreSQL databases. | Database and HTTPS readiness |
| Android readiness | The API 34 arm64 emulator booted, Package Manager responded, a guest-to-host-to-guest probe passed through ADB reverse, and the harness removed the reverse rule. | Emulator and transport setup |

The [resumption receipt](validation/hardening-p4-resume-20261203.json) identifies commands, logs and source digests for these results. The earlier wire receipt remains the record for its frozen reference inputs.

## Work required to close P4

- Check real platform binary exports and runtime OS-provider behavior on the lifecycle targets. The 184 compiled macOS tests cover the local hardened common engine.
- Build and measure the [Android arm64 local producer](HARDENING_P4_LOCAL_PRODUCER.md) from frozen source pins. The new producer and scoped installer code have no native producer build or protected-install result. A protected installation requires the distinct installer and cache-writer identities, protected installation path, and protected Gradle state with its caller identity. Account and path details are pending.
- Obtain a genuinely signed and provisioned Apple fixture with the matching producer. Run independent final-archive verification and the compiled interpreter/provider lifecycle against the actual outer app. Record signing and provisioning class separately from actual Keychain enrollment and reopen. Apple artifact and producer inputs are pending. See the [Apple provider plan](HARDENING_P4_APPLE_PROVIDER.md).
- Rebuild the stock server after freezing the final source and complete the [stock P4 lifecycle](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions) for the supported native-AOT and interpreter targets and actual SQLite and PostgreSQL modes. The gate requires the stock release/patch flow, independently verified final packages, verified first-party TLS, authenticated enrollment and key storage, real loader/VM activation, cold and offline use, expiry, revocation and recovery. Record redacted logs and the public policy, target, manifest and statement digests from those runs.

No local accounts or real signing keys were changed for this checkpoint. Production signing custody, published artifacts, store processing, hardware-backed key status, and native execution on untested targets require their own evidence.

## Server probe cleanup

A `--help` probe unexpectedly started the server in the workspace. At 15:04:26 Asia/Shanghai the invocation's PID `86834` held a wildcard listener on port 8080 and had opened the new workspace `data/shorebird.db` SQLite files. Startup migrations and default-admin initialization had completed before the listener. The pre-probe workspace listing showed no `data` entry. The probe's standard output was discarded, so the exact initialization values and request history could not be recovered. The observed state supplied no evidence of API access, configuration changes or pre-existing user data.

The integration owner sent TERM to that PID, verified its exit, and removed only the newly created database, WAL and SHM files and empty directories. The subsequent check found no remaining probe listener or workspace `data` directory.
