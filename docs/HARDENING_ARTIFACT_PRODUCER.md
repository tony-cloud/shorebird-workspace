# Prepare a hardened artifact distribution

Use a clean workspace checkout with every selected submodule at its committed pin. Run `scripts/hardened_toolchain.py describe` with the selected profile, release root and delegation floor before building. Keep outputs and distribution overlays outside those source checkouts. The build identity uses the same revision and profile inputs as the policy embedded in the engine.

## Record and authenticate outputs

Call [the reusable producer workflow](../.github/workflows/hardened-artifact-producers.yml)
from a protected release workflow in the same repository. The reusable workflow
builds the six host SDK, patch and desktop families, the supported Android and
iOS families, both macOS components and their composition, and the installed tool
source and dependency closure. Supply the frozen Flutter tool lock bytes and its
separately pinned digest. The jobs attest their measured records and retain the
inputs together. [Bootstrap bundle producer](HARDENING_BOOTSTRAP_BUNDLES.md)

Rebuild the policy-bearing engines with the selected GN arguments. Package each output under its final relative path without the `shorebird/toolchains/<hex>/` prefix. Android release producers pass `--toolchain-id sha256:<hex>` to `scripts/package_android_maven.py` and publish only the POM and JAR at each resulting GAV.

Each producer measures the bytes it actually built. Repeat `--artifact` for the routes produced by that job. Pass the real `args.gn` for release engines, the standalone SDK, host kernel tools and platform dills. Use `-` for independently built helpers without GN inputs.

```bash
python3 scripts/artifact_producer.py \
  --profile hardened --upstream-engine-revision "$upstream_revision" \
  --release-pins "$release_pins" record \
  --payload-dir "$inputs/payload" \
  --artifact 'flutter_infra_release/flutter/$engine/linux-x64-release/artifacts.zip' \
    linux-x64 linux-x64 "$engine_out/args.gn" \
  --output "$inputs/records/linux-x64.json"
```

For `hardened-diversified`, supply the selected lineage profile using `--diversification-profile` to both `record` and `stage`. The catalog carries the lineage ID. The build recipe and any seed stay outside the publish directory.

Producer record v3 binds each component to the SHA-256 of its original GN
file, its checked build fields and the selected lineage ID. The producer
checks the actual private file, including the complete encoded profile,
before emitting evidence. Staging accepts that evidence only after
authenticating the record from the allowlisted producer. The SHA-256
identifies the private file for audit. The attested evidence records the
producer's validation of that file.

Keep the original GN files in private build or operator storage. The
workflow masks the encoded profile before invoking the generator. Public
artifact uploads and the macOS composition ZIP contain the checked evidence
and the required binaries. Profile material stays in the private build.

For the composed macOS `framework.zip` and `gen_snapshot.zip`, supply one
`--component ROUTE TARGET ARGS_GN BINARY` for `darwin-arm64` and one for
`darwin-x64` alongside `--artifact ROUTE any darwin-x64 -`. Staging checks
both configurations and compares the embedded bytes to both original
component hashes. An unsuffixed universal analyzer also needs an executable
entry point in both Mach-O slices and recorded version probes on Darwin
for those exact bytes. The workflow produces host-qualified analyzers.

The six SDK and patch host rows are independent of build-target coverage.
The Android release snapshotter jobs cover Linux x64, Windows x64 and Darwin
through the produced Darwin universal snapshotter. Linux arm64 and Windows
arm64 Android release builds fail with a missing custom route. Windows SDK
`create_sdk` includes the Dart bytecode compiler snapshot when the Shorebird
interpreter is enabled. The release jobs require both that snapshot and the
compiled frontend server in the actual SDK archive.

Have the allowlisted reusable producer workflow attest its own canonical record using GitHub's build provenance attestation. Restrict the workflow to building and measuring its assigned routes from the pinned inputs. Place the returned bundle next to `linux-x64.json` as `linux-x64.json.sigstore.jsonl`. The assembly job accepts these bundles alongside immutable payload and GN inputs. [GitHub artifact attestations](https://github.com/actions/attest-build-provenance)

Keep the producer policy under operator control. Set its exact source ref, run ID and attempt, and enumerate the signer workflow commit and allowed routes for each job. Set `allow_self_hosted` only for runners the operator trusts with those routes. A policy received with downloaded producer records grants no authority for staging. The verifier checks the workflow and source against the signed certificate, the selected run invocation, and the SHA-256 subject of the exact record bytes. [GitHub CLI attestation verification](https://cli.github.com/manual/gh_attestation_verify)

```json
{
  "schema": "open-shorebird.artifact-producer-policy",
  "contract_version": 1,
  "source_ref": "refs/heads/main",
  "run_id": 123456789,
  "run_attempt": 1,
  "producers": [
    {
      "workflow": ".github/workflows/hardened-artifact-producers.yml",
      "workflow_revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "allow_self_hosted": false,
      "routes": ["flutter_infra_release/flutter/$engine/linux-x64-release/artifacts.zip"]
    }
  ]
}
```

This example authorizes one route. A complete policy covers all routes in the selected distribution. Keep the working copy of the policy and the GitHub token with the release operator. The existing legacy engine and SDK CI jobs run for development and cannot satisfy hardened staging.

## Stage and package

From the same source pins, prepare the local distribution with the approved catalog signing key and current release delegation. The production catalog public key must already be pinned in the source checkout's `flutter/bin/internal/shorebird_artifact_trust.json`. Independently pin the real `flutter_tools` dependency lock from the trusted tool source/dependency build.

Download the `p2-producer-*` Actions artifacts for the selected run into
one directory with their individual subdirectories intact. `stage` matches
each authenticated record to the `payload/` from that producer.
It also measures the official desktop companion ZIPs that share a Flutter
installation directory, using the upstream engine revision at the selected
official HTTPS origin. A redirect fails the producer check.

```bash
python3 scripts/artifact_producer.py \
  --profile hardened --upstream-engine-revision "$upstream_revision" \
  --release-pins "$release_pins" stage \
  --producer-outputs-dir "$inputs" \
  --producer-policy "$operator_policy" --release-trust "$release_trust" \
  --signing-key "$catalog_signing_key" --custom-base-url "$custom_store_root" \
  --flutter-pubspec-lock "$locked_flutter_tools" --flutter-pubspec-lock-sha256 "$locked_flutter_tools_sha256" \
  --output "$staged_distribution"
```

The command produces an immutable local directory. A retry with identical bytes succeeds. Follow `publish.json` when transferring the contents of `store/` to the selected custom store. Upload all entries in `objects` using create-if-absent writes, verifying existing bytes on retry. Expose the two `catalog_pair` entries only after the objects are available. Packaging an optional immutable flat SDK release also uses `--flat-sdk-base-url` and the staged `flat-sdk/` assets.

An extracted custom archive must use portable ASCII member names. The index is UTF-8 with an LF after each tab-separated `kind`, `size`, `sha256` and `path` record. Paths use printable ASCII components separated by `/`, with no invalid Windows filename characters, trailing dots or spaces, reserved device names or case-insensitive aliases. Links carry the hash of the exact relative target text. A link must resolve to an indexed member or implicit directory without leaving the install tree. Windows SDK archives require regular files.

Provision the expected identity, release root, delegation floor, signer
policy, catalog digest and Flutter version metadata separately from store
access. `scripts/install_toolchain.py` verifies those inputs and installs
the signed source and dependency archives, selected SDK and protected
overlays in the managed installation. The package bundle owns the Flutter
tool lock and both relocatable package configurations. [Installer contract](HARDENING_P2_IMPLEMENTATION.md)

## Generate local fixtures

```bash
python3 scripts/generate_p2_fixtures.py --output "$fixture_root"
```

`fixtures.json` lists the full identities, digest pins, profile and lineage, Maven version and paths of both same-engine distributions. Serve `store/` and `official/` from separate fixture origins. The custom catalog and payload URLs begin with `shorebird/toolchains/<hex>/`. The official paths use the pinned upstream revision. Each directory under `distributions/` holds `expected.json` and the exact source overlay. For fixture-only SDK setup, use the indexed host ZIP or direct the harness to the fixture store. Unix Dart and patch executables print markers and arguments. Windows `.exe` entries provide static byte verification vectors. The fixture Maven POM for `flutter_embedding_release` references all three ABI modules at its full-ID version. The macOS framework ZIP includes confined `Versions/Current` and executable-path links.

The generator controls the fixture outputs in-process and applies the same catalog, archive and release-delegation verification. Its deterministic fixture keys and mock dependency lock belong only to local tests. The production staging command rejects those known fixture keys and requires authenticated producer evidence and the real locked dependencies.

Add `--universal-analyzer` with a separate output directory to generate a signed `tools/analyze-snapshot-macos-arm64` vector. That vector has an arm64 and an x64 macOS Mach-O slice table for route and digest checks. The concrete Darwin host fixtures still supply the runnable x64-target analyzer scripts. The universal vector is for static verification only.

Add `--managed-install` in a separate output directory to include the
workspace's native launcher scripts and generated `installer-selection.json`
for the disposable managed installer harness. Its Dart executable and
package graph are fixture inputs.
