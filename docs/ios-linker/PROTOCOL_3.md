# Protocol 3 on iOS ARM64

The signed stock release passed. Independent approval and `release-finalize`
succeeded with the original draft IPA on the local test authority. The hosted
service was outside this run.

The physical iPad ran the signed release at `cee9517` and patches P0, P1
and P2. Harness `375370f` recorded [14,404 frame timings](../PATCH_PERFORMANCE.md#protocol-3-on-a-physical-ipad-2026-12-20-utc)
across twelve cold launches without a debugger on December 20, 2026 UTC.
The [acceptance matrix](../ACCEPTANCE_MATRIX.md) tracks the separate
variant, data retention and CI requirements.

## Physical iPad cycle

The [exported results](../validation/ios-mixed-mode-protocol3-20261220.json)
cover 12 benchmark samples and 17 lifecycle transitions. The app enrolled,
downloaded encrypted patches under signed `PAID` assignments and redeemed
the keys. P0, P1 and P2 were patch numbers 1, 2 and 3. P1 changed the kernel
tag from 1 to 2. P2 restored tag 1 and changed the chip weight from 3 to 4.

P2 restarted with both running and next patch set to 3 while the updater
endpoints were stopped. The reporting proxy stayed up. Rollback took the
app from P2 through BASE to P1, then back to BASE.

For patch 4, the 49,178-byte plaintext delta produced a 49,194-byte encrypted
delivery. The recorder missed the hashes of the first altered stream because
it had no content length. After the recorder fix in `8eaba21`, the harness
repeated the authenticated check with the same assignment and retained the
original benchmark samples. The updater rejected the altered delivery with
status `-1` and `content_unavailable`. A cold launch ran BASE. Retrying the
intact delivery under the same grant activated kernel tag 4. The final rollback
reported BASE for both running and next boot.

This cycle covered recovery from a damaged download. Missing-key recovery,
the full variant and data retention lifecycle, and CI at the integration
revision still need separate evidence.

## Host evidence

At workspace revision `fa504dd`, the host check exercised the AOT helpers
in CLI `8ba1276f` with compiler `adc517ba05e` and public linker `2b1f176`.
For one UI change, the diff was 44,184 bytes and the reconstructed artifact
was 2,442,200 bytes. The linker reported 100% of the 1,244,080 instruction
bytes linked. This measures code reuse for that change. The check did not
exercise production admission, protocol 3 publication, delivery or device
activation, or measure startup and frame times.

### R2 validation on the Mac

The seven-file R2 installation at `d641f98` passed the signed CLI and Flutter
version checks, offline iOS precaching and linker and patch tool resolution.
The mounted installation verified before and after the live tamper checks.
The verifier rejected all 18 damaged variants and a writable copy.

A standalone diagnostic with the corrected provider verified the IPA exported
by Xcode during the six-file retry.

| R2 installation at `d641f98` | SHA-256 |
| --- | --- |
| Bootstrap source archive | `05df6d0d898b1afe224c455781b509af5ca601225a1a2d1a66c9086b033fe519` |
| Corrected Apple provider source | `3b56ca1a9e1ca53e555718f5dc9d3e04815d00e357e4fefc860d94e70fe420e4` |
| Developer ID signed CLI | `e7c69003f11044ee6e6c7cac2b407a92480aee96311993a6908d902945b1d169` |
| Deployment record | `89e29f6f6d772409c4ce1c5d452581e561615c1d936e471309def244718e441b` |
| Installation receipt | `dcd1da224e8dda0ff03d96163131b4062995b1b6f300d7e46e242bdcfc2dc227` |

The R2 producer passed with Xcode 27's Apple linker and iOS link-time
optimization disabled. The build used base `a0753868` and frozen workspace
`81f5e098a44fdd8edc5e9b5ba5604524542e5f78`, with Flutter
`99116b7e076f566d4a40a8639604531b998b736f`, CLI
`6dcd207172a327f6b57ee5f6dc0b126326f6dd77`, Dart SDK `adc517ba05e`,
updater `2746abc8` and Go server `2f259971`.

The first two installations also passed the tamper checks. App signing failed
on the first because Apple's `rsync` preserved read-only framework permissions.
The six-file retry reached IPA export but failed provider verification.

## Release inputs

Use the workspace gitlinks for the Dart SDK, Flutter engine, CLI, updater and
server together. Record the actual revisions and built artifact hashes for
each run. The [public AOT tools lock](../../aot-tools.lock.json) pins
`2b1f176d9ecfc5b3140aa3bc3b5c0db29aa536a9`. Run
`python3 scripts/verify_aot_tools.py` from the workspace root to compare the
mirrored files with the lock offline. Add `--source <aot-tools-checkout>` to
compare them with the pinned Git objects too. The lock excludes local Python
linker drivers and cannot attest to the compiler or the engine binary.

For an upgrade, review the public commit, update both mirrors and the shared
fixture, then run the verifier with `--source <aot-tools-checkout> --refresh <full-commit>`.
Review the lock diff and repeat verification, linking, reconstruction and
device checks with the matching SDK and engine. A changed base requires a
fresh release and patches built against that release.

## Direct signed installation on an external Mac volume

Run the trusted workspace scripts as the non-root build account on an Apple
silicon Mac. The offline `--apple-signed-ios` path supports only the hardened
`darwin-arm64-ios-arm64-aot-link` scope with no development exceptions or
diversification. It needs neither a VM nor a boot-volume toolchain. The
`--apple-build-uid` layout and other scopes retain their boot-volume checks.

Use a private, ownership-enforcing local APFS volume backed by TonyCL6APFS.
If the outer volume ignores ownership, use an ownership-enabled APFS image
there. Give `OUTPUT` and `STATE` separate, existing mode 0700 directories
owned by the build account without ACL grants. Choose an absent or empty
`MOUNT` alongside them. Use canonical absolute paths on the same volume.
Only the state link for locks and stamps points outside the read-only install.
Its target is pinned. Writable state cannot authorize code or artifacts.

Keep the independently authenticated selection, local scope, catalog signer
policy and release trust outside the artifact store and install. Obtain
`SCOPE_SHA256` independently of the transfer. Use the Mac's existing Developer
ID Application certificate fingerprint (40 uppercase hex digits) for
`CERT_SHA1`. Keep the app's distribution identity and profile separate.

For device builds with Xcode 27, use one fresh producer freeze for the CLI,
Flutter tools, Dart SDK, engine, AOT linker and patch tools. Run the installer
from that trusted workspace root. Set `BOOTSTRAP_SOURCES_SHA256` to the
independently approved digest of the producer’s bootstrap archive at
`$STORE/shorebird/toolchains/<toolchain-hex>/tools/bootstrap-sources.zip`.
Both SHA-256 arguments use lowercase hex. The installer checks the pin against
the signed catalog v4 entry and the actual archive bytes. It also verifies
the archive size, extracted members and SDK lock v3.

The installer binds `CERT_SHA1` to one placeholder in each of the two shell
bootstrap scripts, the CLI and Flutter Dart mount checks and the CocoaPods
helper. The standard `identity-only` binding uses schema version 2 and records
the original and resulting hashes of those five files.

Only the pinned R2 bootstrap archive uses the seven-file
`r2-ios-compatibility` binding (schema version 3). The installer checks the
five original sources and prefixes each `codesign -R` requirement with `=`
so macOS reads the policy inline. It pins the original and resulting hashes
for two additional Flutter files under `flutter/packages/flutter_tools/lib/src/`.

- `build_system/targets/ios.dart` gives the owner write permission on the
  build's copy of `Flutter.framework` before thinning and signing. The SDK
  stays read-only.
- `shorebird/shorebird_apple_provider_admission.dart` requests entitlements
  with `--xml --entitlements -` and passes `--extract-certificates=$prefix`
  as one argument to `codesign`. On iOS the build manifest must omit runtime
  signer pins. The provider checks the Apple distribution signature and
  provisioning profile.
  On macOS it checks the signing team against the verified build manifest.

Supply no separate source archive. The SHA-256 of
`.shorebird-install/signed-ios.json` identifies the deployment and binds the
producer selection, toolchain ID, source archive digest, file hashes, signing
identity, account and state path. Retain a new receipt for the corrected R2
installation.

```sh
python3 scripts/install_toolchain.py --host darwin-arm64 --offline \
  --apple-signed-ios --apple-signing-identity "$CERT_SHA1" \
  --managed-root "$OUTPUT" --apple-state "$STATE" --apple-mount "$MOUNT" \
  --apple-bootstrap-sources-sha256 "$BOOTSTRAP_SOURCES_SHA256" \
  --local-scope "$SCOPE" --apple-scope-sha256 "$SCOPE_SHA256" \
  --selection "$SELECTION" --signer-trust "$SIGNER_TRUST" \
  --release-trust "$RELEASE_TRUST" --bundle "$STORE"
```

The installer signs the native CLI with hardened runtime and
`--timestamp=none` for offline use. This provides no trusted timestamp or
notarization evidence. It mounts `$OUTPUT/signed-ios.dmg` read-only and
prints the managed root. Retain `$OUTPUT/signed-ios-receipt.json` independently
at publication. Protect that copy against replacement. A receipt found with
a candidate image cannot authenticate it. Compare the image hash before
remounting and retain the inventory and deployment hashes with run evidence.

## Verify the signed install and run the device cycle

Use the protected receipt's `cli`, `managed_install`, `cli_sha256` and
`cli_requirement` as `CLI`, `ROOT`, `CLI_SHA256` and `CLI_REQUIREMENT`.
Verify the CLI hash and exact Developer ID requirement before executing
anything from the mount. The signed CLI binds the deployment record, inventory
and verifier. The bootstrap scripts, Flutter tools and CocoaPods helper check
the signed entry point before relying on installed tools. Use the verified
CLI for Shorebird, `"$CLI" --flutter` for Flutter and `"$CLI" --dart` for Dart.

```sh
python3 scripts/verify_signed_ios_install.py --managed-install "$ROOT" \
  --cli-sha256 "$CLI_SHA256" --signing-identity "$CERT_SHA1" \
  --tamper --scratch "$SCRATCH"
```

Use a separate private 0700 scratch directory on external APFS. The check
requires rejection of altered copies, including an ad hoc signed CLI, changed
SDK members and manifests, catalog, engine framework, linker, patch tool,
extra dependency and redirected state. It remounts damaged images read-only
and rechecks the original. Omit both scratch options for an intact check only.
A passing check establishes local integrity for the tested install. Publication, device activation and
timings need separate evidence.

Use Python 3.10 or newer with the [selection dependencies](../schemas/selection-v3.md).
The issuer resolves interpreter symlinks and filters the environment, so a
symlinked virtual environment can lose access to its packages. Choose a fresh
`VENV` on external APFS outside Git and use it for both `prepare` and `run`.

```sh
python3 -m venv --copies "$VENV"
. "$VENV/bin/activate"
python3 -m pip install PyYAML 'cryptography>=43' jsonschema
```

Choose a fresh private `WORK` outside Git. Supply the matching production-mode
trust directory outside Git, server binary, Mac LAN address, provisioned
device and installed ad hoc distribution profile. Use the same four publisher
inputs for every resume. The cycle checks the deployment identity across phases.

```sh
python3 scripts/ios_aot_device/cycle.py prepare --work "$WORK" \
  --cli "$CLI" --managed-install "$ROOT" --cli-sha256 "$CLI_SHA256" \
  --cli-requirement "$CLI_REQUIREMENT" --selection "$SELECTION" \
  --signer-trust "$SIGNER_TRUST" --trust-dir "$TRUST_DIR" \
  --transfer-store "$STORE" --local-scope "$SCOPE" --server-bin "$SERVER" \
  --host "$LAN_ADDRESS" --device "$DEVICE" --profile "$PROFILE"
python3 scripts/ios_aot_device/cycle.py run --work "$WORK" \
  --cli "$CLI" --managed-install "$ROOT" --cli-sha256 "$CLI_SHA256" \
  --cli-requirement "$CLI_REQUIREMENT" --through summary
```

If the first launch requires a passcode, unlock the iPad and repeat only
the `run` command with the same `WORK` and publisher inputs. The cycle skips
completed release and install phases.

## Selection and recovery

The [protocol 3 target](../../testdata/selection-v3/package/target-ios-aot-link.json)
uses `ios`, `aarch64` and `ios-aot-link`. Bind the primary and supplement
to the signed manifest and exact base. Both `host_abi_hash` and
`diversification_profile_id` are null. The artifact format is
`ios-aot-link-vmcode-v1` with `transport-aes-256-gcm` and a null
`artifact_key_id`.

`next_boot.reason = ready` reflects authenticated ciphertext and enrollment.
It can persist until the device tries to use the key. Once the device observes
a missing key, expect `key_unavailable`, keep the ciphertext and run BASE.
The next update check should offer key-only recovery. After successful recovery
the patch can run on the following launch.

## Production acceptance checklist

1. Follow the [CLI publication flow](../../shorebird/docs/selection-v3-publication.md)
   with independent trust pins, HTTPS and the same authorized hardened producer
   for release and patch. Start with a new protocol 3 native release when
   upgrading from v1/v2 or changing installed CA trust. Use `"$CLI" release ios`
   with distribution signing and the pinned engine. Exclude obfuscation, engine
   overrides, interpreter settings, structural updates and full replacement.
   Finalize one iOS scope with the signed IPA and original `App.link`. Retain
   the `xcarchive` and `ios_supplement` for publication.
2. For `"$CLI" patch ios`, retain the admitted YAML, authority, artifact
   statement and matching request and signed response. Give the
   [issuer](../schemas/selection-v3.md) `sign-artifact --diff-base` the exact
   `ios_linker diff-base` output (release snapshot data followed by text).
   Verify the signed plaintext bidiff/zstd delta and complete reconstructed
   OSBVMC file, including its geometry, embedded ELF digest and release text
   binding. Require the [native-key challenge and encrypted delivery](../HARDENING_P4_IMPLEMENTATION.md#linked-aot-on-ios).
   Synthetic vectors alone cannot prove live issuance or activation.
3. Run the [device cycle](../../scripts/ios_aot_device/cycle.py) with the
   [performance fixture](../../testapps/patch_perf_bench/) on one physical
   iOS ARM64 installation without JIT or a debugger. Record cold launches,
   observed code changes and nonempty frame samples for V0 (release), P0
   (unchanged), P1 (kernel tag) and P2 (UI weight). Verify offline restart,
   recovery, rollback to a prior patch and BASE, and tamper rejection. Retain
   the signed build identities, raw measurements and logs alongside the
   [full lifecycle and CI evidence](../ACCEPTANCE_MATRIX.md).
