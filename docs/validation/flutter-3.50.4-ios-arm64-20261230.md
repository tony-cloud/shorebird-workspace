# Flutter 3.50.4 on iOS arm64, 2026-12-30

The legacy iOS arm64 engine and host snapshot tools built locally after
GitHub-hosted job `162926183191` was canceled before it acquired a runner.
This run covered no app build, device execution, personal signing, release
publication or hardened build certification.

## Source revisions

Workspace `b731c53` used Dart `e5239acff8` and a scratch Flutter checkout at
`03292d88d54`. Only a Windows test differed between that revision and
`9e2ac86bf9c`. The scratch checkout lacked two metadata files,
`.dart_tool/OWNERS` and
`flutter_frontend_server/test/fixtures/.dart_tool/package_config.json`.
All 673 updater files matched `fd56a276`.

## Build and route checks

Xcode 27 targeted iPhoneOS 27 arm64. GN used the CI flags plus `--no-rbe`.
Ninja ran with `-j 6` and built `gen_snapshot` in `out/host_release_arm64`
and the following targets in `out/ios_release`.

```text
flutter/shell/platform/darwin/ios:flutter_framework
create_macos_gen_snapshots
create_macos_analyze_snapshots
```

All nine native bootstrap controls and five Swift controls passed. The
framework contained the markers `mixed-mode patch rejected: %s` and
`DART_MIXED_UNLINK_BELOW` and exported
`_shorebird_set_patch_decryption_key_provider`.

Regenerating without the obsolete
`shorebird_use_interpreter` and `shorebird_enable_aot_patching` arguments
left all 2,408 host and 2,154 iOS Ninja files and the tool hashes unchanged.
The route verifier at `149e1fd` checked nine compile and link inputs and
passed the mixed-mode build. It rejected the older graph without mixed mode.

## Local artifacts

The archive contained 30 ZIP entries. The original and mirrored device
framework binaries matched at 20,415,400 bytes each.

| Artifact | SHA-256 |
| --- | --- |
| Device framework binary | `63787281c0e2f148e74cb887fccff7417f9f6d56b996d75657be42caa5008a40` |
| `artifacts.zip` | `ff65e015b76eee8aa0ffa20d6e70830120c784c146f5c146917cfc3903150d11` |
