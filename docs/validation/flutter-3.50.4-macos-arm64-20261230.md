# Flutter 3.50.4 on macOS arm64, 2026-12-30

Xcode 27 built a release of `testapps/license_flavor_patch_test` with the local custom engine and `--no-codesign`. All three inspected binaries were arm64. The bundled engine UUID matched the local engine UUID `4C4C44EE-5555-3144-A1F2-0B78C5092F84`. The app was never launched.

## Source revisions

| Component | Revision or key |
| --- | --- |
| Workspace | `b490af65b0e9304ec331f589a82a544a32994b8a` |
| Shorebird CLI | `6cecb8c0a0309a9277e5b0776050346d7da6df7c` |
| Flutter | `03292d88d5461136af25f92f740e36010023e7cf` |
| Custom engine artifact key | `abce8153932c84e0322803c3dfd16611150945b2` |
| Dart | `e5239acff8f2e3ec3cc2cc90aa072ae44cff5b32` |

## SDK and CLI checks

Regenerating stale GN output and rebuilding `create_sdk` corrected the Dart revision from `d3a238dfe0` to `e5239acff8`. Bootstrap used the locally measured SDK archive SHA-256 `d1b90d9af75f7ec275aa38f9f2f4f17007a087d3c5f257767078bef1beac480b`. The committed lock file contains no archive hash. The frontend kernel ran successfully.

A cold start with a fresh CLI installation reported version `1.6.162` and resolved the Flutter path. Checks covered the verified local ZIP and the public dev catalog for the official `engine_stamp` value `9cd60c2018612c4602571f959abc20236181c996`.

## Build and runtime checks

The build used isolated `sky_engine` and `dart-sdk` links, `LICENSE_TYPE=free` and the following options.

```text
--local-engine=macos_release_arm64
--local-engine-host=macos_release_arm64
--target-platform=darwin-arm64
--no-codesign
```

Locally, 191 native engine tests passed. The live PRODUCT runs passed 8 FFI callouts, 8 callbacks and 68 full-replacement invocations. The PRODUCT AOT round trip also passed. These checks used the same runtime sources as the build. Only test pins changed afterward.

This evidence covers local macOS arm64 validation. It does not establish physical-device behavior, hosted or cross-platform results, or release publication.
