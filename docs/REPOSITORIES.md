# Repository Inventory

The current CLI fork includes Shorebird CLI 1.6.162 from
[upstream main](https://github.com/shorebirdtech/shorebird/commit/3689722f37a859b412233331b1cca8b108ad2385).
CI checks that this commit is an ancestor of the pinned CLI fork. The CLI
pins Flutter with macOS SDK selection for Android host tools. The
[P4 handoff](HARDENING_P4_EXTERNAL_PROGRESS.md) records the earlier revisions
used by the isolated producers.

The CLI and Flutter pin the custom engine `abce8153932c84e0322803c3dfd16611150945b2`.
Its ID is the SHA-1 of the following UTF-8 lines, each ending in LF. The three
commits identify the Dart fork, the Flutter source commit before the engine pin,
and the updater, in that order.

```text
open-shorebird-toolchain-v1
e5239acff8f2e3ec3cc2cc90aa072ae44cff5b32
90c9bcb771eb1808a1c70eb01eb1094761a416b2
fd56a276086e729c2e882438af83e2e67c72ee85
```

Flutter commit `9e2ac86bf9cfca097472b3dc1e01c874896dc16b` changes only the
Windows engine unit test resolver, so the engine ID still uses the Flutter
source commit listed above. Updater `c2b549bf` changes only Rust tests.
Updater `12383642` only normalizes line endings in `library/.cargo/config.toml`
to LF as required by `.gitattributes`. Flutter `d3e05edb` pins that updater in
`DEPS`, and CLI `b6da7722` pins that Flutter revision. The engine ID and all
three build inputs above remain unchanged.

Producers use the [official Flutter 3.50.4 engine](https://github.com/flutter/flutter/blob/fd84ba6db81a704a5cc59ea539c3ecc244c930b3/bin/internal/engine.version)
`9cd60c2018612c4602571f959abc20236181c996` for unchanged artifacts. This
Flutter release includes Dart 3.14.4. The `3.50.4` tag stays on the upstream
commit `fd84ba6db81a704a5cc59ea539c3ecc244c930b3`, an ancestor of the fork.
The pinned Flutter commit carries exactly one `Shorebird-Flutter-Version: 3.50.4`
trailer.

The unpublished `flutter/bin/internal/shorebird_dart_sdk.pins` records the
SDK identity only. When bootstrap needs a Dart SDK, it stops before downloading
until the lock includes the published archives and their checksums.

The [self-hosted server](../shorebird-server/docs/UPSTREAM_COMPATIBILITY.md)
has no billing provider or store feed. Percentage rollouts, platform
linking and group delivery actions require protocol 1. Protocol 3 commits
optional release group membership (`patch_groups`) together with signed
update activation. The activation receipt lists the submitted group names.

The [server self-updater](../shorebird-server/docs/SELF_UPDATE.md) uses
a dedicated public key pinned into the executable. Tests with disposable
development keys verified tamper rejection, administrator-authorized rollback
and watchdog rollback. Production signing and release are separate steps.

## Active Top-Level Repositories

| Path | Remote URL | Branch in `.gitmodules` | Pinned commit |
| --- | --- | --- | --- |
| `dart-sdk` | `https://github.com/tony-cloud/dart-sdk.git` | `tonycloud/dev` | `e5239acff8f2e3ec3cc2cc90aa072ae44cff5b32` |
| `depot_tools` | `https://chromium.googlesource.com/chromium/tools/depot_tools.git` | `main` | `e154c8eda5e63cbe85a765ae9d06e2b7af05139e` |
| `flutter` | `https://github.com/tony-cloud/flutter.git` | `tonycloud/dev` | `d3e05edbf6a60122a6d1aa57bd1f34e498c91419` |
| `shorebird` | `https://github.com/tony-cloud/shorebird.git` | `main` | `b6da772289a703bda61f556ebd2a4af7a31b19a8` |
| `shorebird-server` | `https://github.com/tony-cloud/shorebird-server.git` | `main` | `e0c89a04aa1770c963d11cc1f4502ef5153842fc` |
| `updater` | `https://github.com/tony-cloud/shorebird-updater.git` | `main` | `12383642eac4d63a6ca8ee0baa0bd52198c80303` |

## Submodule Policy

Only top-level project repositories are submodules. Third-party repositories and
CIPD packages fetched by `gclient sync` remain owned by their upstream DEPS files
and should not be duplicated in `.gitmodules`.

Root-owned content should be limited to:

- workspace documentation
- bootstrap and test scripts
- small test fixtures that intentionally combine multiple submodules
- meta-repository config such as `.gitignore` and `.gitmodules`

## Public AOT tools

[aot-tools](https://github.com/tony-cloud/aot-tools) publishes the Dart patch
tools and iOS linker. [aot-tools.lock.json](../aot-tools.lock.json) records the
public commit and SHA-256 digests keyed by public paths. The workspace keeps
`packages/open_aot_patch_tools` and the single protocol fixture
`packages/shorebird_code_push_protocol/test/fixtures/selection-v3/content/interpreter-artifact.json`
under `shorebird/`. It keeps `tools/ios_linker` at the workspace root. Python
scripts under `tools/ios_linker/scripts/` belong to the workspace alone.

The public base is pinned to `794c35c8929da0fe3c78bb9d70f336b39e927a2b`.
The lock's `workspace_overrides` section records exact SHA-256 digests for
four edited files and two additions in `packages/open_aot_patch_tools`.
The iOS linker and protocol fixture have no overrides.

Run `python3 scripts/verify_aot_tools.py` from the workspace root to check the
tracked files against the lock offline. CI runs this after submodule checkout.
To check the lock against public Git objects too, use a local clone with origin
`https://github.com/tony-cloud/aot-tools.git` and run
`python3 scripts/verify_aot_tools.py --source ../aot-tools`. The verifier reads
the pinned commit even if the clone has other changes checked out.

To update the pin, sync the mirror files with the reviewed public commit and
stage additions and deletions in their respective repositories. Run
`python3 scripts/verify_aot_tools.py --source ../aot-tools --refresh <full-commit-id>`.
The command writes the lock only when the workspace matches the new public
commit with the recorded overrides applied. Review the lock diff alongside
the linker changes and the updated Shorebird submodule pin.

## Nested Git Checkouts Observed

These repositories currently exist under top-level checkouts. They are managed
by the owning repository's DEPS/gclient workflow, not by the root `.gitmodules`
file.

| Path | Remote URL |
| --- | --- |
| `dart-sdk/buildtools/clang_format/script` | `https://chromium.googlesource.com/chromium/llvm-project/cfe/tools/clang-format.git` |
| `dart-sdk/tests/co19/src` | `https://dart.googlesource.com/co19` |
| `dart-sdk/third_party/binaryen/src` | `https://chromium.googlesource.com/external/github.com/WebAssembly/binaryen.git` |
| `dart-sdk/third_party/boringssl/src` | `https://boringssl.googlesource.com/boringssl.git` |
| `dart-sdk/third_party/cpu_features/src` | `https://chromium.googlesource.com/external/github.com/google/cpu_features.git` |
| `dart-sdk/third_party/crashpad/crashpad` | `https://chromium.googlesource.com/crashpad/crashpad.git` |
| `dart-sdk/third_party/cygwin` | `https://chromium.googlesource.com/chromium/deps/cygwin.git` |
| `dart-sdk/third_party/emsdk` | `https://dart.googlesource.com/external/github.com/emscripten-core/emsdk.git` |
| `dart-sdk/third_party/googletest` | `https://fuchsia.googlesource.com/third_party/googletest` |
| `dart-sdk/third_party/icu` | `https://chromium.googlesource.com/chromium/deps/icu.git` |
| `dart-sdk/third_party/jinja2` | `https://chromium.googlesource.com/chromium/src/third_party/jinja2.git` |
| `dart-sdk/third_party/libc` | `https://llvm.googlesource.com/llvm-project/libc` |
| `dart-sdk/third_party/libcxx` | `https://llvm.googlesource.com/llvm-project/libcxx` |
| `dart-sdk/third_party/libcxxabi` | `https://llvm.googlesource.com/llvm-project/libcxxabi` |
| `dart-sdk/third_party/markupsafe` | `https://chromium.googlesource.com/chromium/src/third_party/markupsafe.git` |
| `dart-sdk/third_party/mini_chromium/mini_chromium` | `https://chromium.googlesource.com/chromium/mini_chromium` |
| `dart-sdk/third_party/perfetto/src` | `https://chromium.googlesource.com/external/github.com/google/perfetto` |
| `dart-sdk/third_party/pkg/core` | `https://dart.googlesource.com/core.git` |
| `dart-sdk/third_party/pkg/dart_style` | `https://dart.googlesource.com/dart_style.git` |
| `dart-sdk/third_party/pkg/dartdoc` | `https://dart.googlesource.com/dartdoc.git` |
| `dart-sdk/third_party/pkg/ecosystem` | `https://dart.googlesource.com/ecosystem.git` |
| `dart-sdk/third_party/pkg/http` | `https://dart.googlesource.com/http.git` |
| `dart-sdk/third_party/pkg/i18n` | `https://dart.googlesource.com/i18n.git` |
| `dart-sdk/third_party/pkg/leak_tracker` | `https://dart.googlesource.com/leak_tracker.git` |
| `dart-sdk/third_party/pkg/native` | `https://dart.googlesource.com/native.git` |
| `dart-sdk/third_party/pkg/protobuf` | `https://dart.googlesource.com/protobuf.git` |
| `dart-sdk/third_party/pkg/pub` | `https://dart.googlesource.com/pub.git` |
| `dart-sdk/third_party/pkg/shelf` | `https://dart.googlesource.com/shelf.git` |
| `dart-sdk/third_party/pkg/sync_http` | `https://dart.googlesource.com/sync_http.git` |
| `dart-sdk/third_party/pkg/tar` | `https://dart.googlesource.com/external/github.com/simolus3/tar.git` |
| `dart-sdk/third_party/pkg/test` | `https://dart.googlesource.com/test.git` |
| `dart-sdk/third_party/pkg/tools` | `https://dart.googlesource.com/tools.git` |
| `dart-sdk/third_party/pkg/vector_math` | `https://dart.googlesource.com/external/github.com/google/vector_math.dart.git` |
| `dart-sdk/third_party/pkg/web` | `https://dart.googlesource.com/web.git` |
| `dart-sdk/third_party/pkg/webdev` | `https://dart.googlesource.com/webdev.git` |
| `dart-sdk/third_party/pkg/webdriver` | `https://dart.googlesource.com/external/github.com/google/webdriver.dart.git` |
| `dart-sdk/third_party/pkg/webkit_inspection_protocol` | `https://dart.googlesource.com/external/github.com/google/webkit_inspection_protocol.dart.git` |
| `dart-sdk/third_party/ply` | `https://chromium.googlesource.com/chromium/src/third_party/ply.git` |
| `dart-sdk/third_party/WebCore` | `https://dart.googlesource.com/webcore.git` |
| `dart-sdk/third_party/zlib` | `https://chromium.googlesource.com/chromium/src/third_party/zlib.git` |

## Historical public interpreter toolchain identity

The November snapshot used engine artifact key `8b48ad134fce16464d35f6ec7bd776f8297d0cd7`.
It is SHA-1 of UTF-8 lines (including the final newline):

```text
open-shorebird-toolchain-v1
ec6287baef0def9b34f66af7fa48931fff7b152f
0d87bc252882513324546b000961a58f6c6303d8
bb4224303d18baaacd1c2316e24336813517142d
```

Inputs are Dart, Flutter immediately before its engine-identity commit, and
updater. This key identifies the build inputs; it is not a security signature.
