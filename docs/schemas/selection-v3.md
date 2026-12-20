# Selection protocol 3 schemas and corpus

The common schema defines the exact member sets and JSON types in `$defs`.
The update-delegation, patch-artifact and online-selection schema entry points
reference those definitions. A required nullable field must be present with
value `null` when it has no value. Apply the bounded token reader and the
protocol's byte, cryptographic and context checks before acting on any input.
[Implementation contract](../HARDENING_P4_IMPLEMENTATION.md#wire-contract)

## Administrative and device wrappers

The operation names below identify the definitions in the common schema. Route
IDs come from the existing operation's URL and participate in the idempotency
scope. A successful receipt reports the committed generation and digest. An
identical historical retry returns those original values.

| Operation | Request definition | Response definition |
| --- | --- | --- |
| Editor update authority PUT | `authority-put` | `authority-editor-response` |
| Editor update authority GET | No body | `authority-editor-response` |
| Public update authority POST | `authority-request` | `authority-response` |
| Patch check POST | `check-request` | `check-response` |
| Reserve patch number | `reserve-request` | `reserve-response` |
| Create pending patch artifact | `artifact-create-request` | `artifact-create-response` |
| Finalize patch artifact | `artifact-finalize-request` | `artifact-finalize-response` |
| Activate or deactivate release platform | `activation-request` | `activation-response` |
| Promote, roll back or roll forward patch | `patch-eligibility-request` | `patch-eligibility-response` |
| Set channel and variant mapping | `mapping-request` | `mapping-response` |
| Set installation assignment | `assignment-request` | `assignment-response` |
| Set pending installation binding | `binding-request` | `binding-response` |
| Request installation challenge POST | `challenge-request` | `challenge-response` |
| Redeem installation challenge POST | `redemption-request` | `enrollment-response` or `key-response` selected by action |

All tagged requests and receipts use integer `version: 3` except the patch
check request, which uses integer `selection_protocol: 3`. The initial or
subsequent update authority PUT, installation binding PUT and public/editor
authority responses use the member sets without an outer version tag. PUT retries
of the current signed delegation use the signed payload digest. Other
administrative mutations use UUIDv4 `request_id` scoped to the authenticated
principal, route and resource. Compare the SHA-256 of the entire canonical body
for exact retries, including every precondition. Keep authorization and
eligibility checks on the route or in its transaction.

For a protocol 3 release, `shorebird patches rollback` and `rollforward`
verify the release authority against local producer trust before sending the
generation-qualified request. The CLI reports the receipt's generation and
returns the receipt in JSON mode. `--require-change` is unavailable because the
receipt attests the recorded action without a change flag. Protocol 3 tracks
use the authenticated mapping API at
`PUT /api/v1/apps/{appId}/releases/{releaseId}/variants/{variantId}`. Each mapping
names a channel, platform, architecture, and expected mapping revision. The
CLI's `set-track` and `promote` commands operate on legacy channels.

The artifact-create receipt contains a transient `upload_url` for the pending
artifact. Retrying that operation for the same registered statement may refresh
the staging URL under the registration rules. Finalize returns the committed
artifact ID and statement digest after verifying the immutable transport.
Target/artifact associations in the editor authority response appear in signed
target order. The provider's origin, configured service principal, private
subject and credentials come from independently authenticated configuration and
server state.

| Counter field | Zero rule |
| --- | --- |
| `prior.generation` | `"0"` with null delegation digest, zero epoch and null grant digest for fresh device state. |
| `prior.epoch` | `"0"` with null grant digest when that scope has no accepted grant in the named generation. |
| Authority PUT `expected_generation` | `"0"` with null delegation digest for initial registration. All other writes use a positive expected generation and its digest. |
| Assignment `expected_epoch` | `"0"` with null grant digest before a scoped assignment in the expected generation. |
| `expected_mapping_revision`, `expected_binding_revision` | `"0"` for the initial write. A committed revision is positive. |
| Challenge `epoch` | `"0"` only for `enroll`, with null `grant_sha256` and the installation key ID as the requested key ID. |

The above are the zero sentinels for counters. Unix time `"0"` denotes
the actual epoch. Every other counter is positive.

The stable descriptor verifier accepts a correctly signed finite BASE grant.
The service creates explicit BASE assignments with the free policy and an
unbounded lease. Bundled free BASE remains available even when a descriptor
expires.

A v3 envelope verifies canonical, nonidentity prime-order Ed25519 points for
the public key and signature R, and checks that S is strictly less than the
order. Verify the original signed bytes, including Unicode. Keep existing
v2 signature counting on root transitions. Decode a P-256 proof as its exact
64 bytes in big-endian `r32 || s32` format, with `s` at most half the curve
order. The challenge's signed message is the literal proof domain followed
by the exact canonical challenge bytes.

## Offline tools

The reference gate uses Python 3.10 or newer with PyYAML, cryptography 43 or
newer, and jsonschema. Cryptography supplies P-256 verification, AES-GCM and
deterministic ECDSA for the fixture generator.

- `scripts/selection_v3_issue.py issue` takes an independent root payload,
  current trust bundle, unsigned request and exact new-target package evidence.
  The unsigned request has `release`, `issued_at`, `expires_at`, `targets`,
  `roles` and newly declared `revoked_key_ids`. Supply the previous generation
  and digest as command arguments. The registry reserves key fingerprints and
  maintains the observed release and role history under an exclusive lock.
  Keep one private registry per operator root lineage and back it up along with
  the signing material. Registry writes complete before the envelope is
  exported. The tool can recover an identical current issuance.
- Evidence maps each new TID to `{primary,supplement}`, using local paths and
  explicit null for an absent supplement. Configure `--package-verifier` as a
  trusted argv JSON array for the independent final-archive verifier. The tool
  hands it private byte-identical package snapshots through `--primary`,
  optional `--supplement` and `--scope` (a file with the expected
  `{release,target}`). The verifier returns the exact YAML from the package on
  stdout after measuring the original baseline and checking the deployed
  package/host inputs. The issuer independently verifies the package hashes,
  preconditions and exact P3 token and prefix. The archive verifier is part of
  the operator trust boundary.
- `scripts/selection_v3_issue.py sign-artifact` verifies the current authority
  under the independent pin and uses the exact previously admitted YAML to
  check the build signer and native image bound. For [linked AOT on iOS](../HARDENING_P4_IMPLEMENTATION.md#linked-aot-on-ios),
  supply `--diff-base` with the exact `ios_linker diff-base` output. The signer
  checks the whole base hash, OSBVMC v1 header geometry, release text hash,
  embedded ELF hash and both signed blob measurements. The updater rebuilds
  the artifact from the delta before use. `verify` checks a delegation and optionally a
  statement or selection with its separately recorded request. Use `--live`
  to require current authority and online response windows.
- Supply one `--signer 'sha256:<id>=["command","arg"]'` per signing key. The
  command receives `--role --key-id --message` arguments and returns one
  canonical padded base64 signature. The issuer verifies every returned
  signature. PEM inputs require private file permissions. The reference
  `release_trust.py sign` subprocess uses its configured `--signer-role`
  to select the allowlist. Supply this option in the trusted command argv
  for root and v3 role signers. Configure the same restrictions at external
  signers and key services.
- `provision_release_keys.py selection-v3-trust` exports the current public
  trust bundle starting at the configured pin. Forward roots still require
  both the previous and new thresholds. Old roots can be expired when their
  signatures are authenticated as historical evidence.

## Shared corpus

`testdata/selection-v3/manifest.json` names every corpus file with its SHA-256
and byte length, the operation and independent inputs of each case, the
expected decision/error and signing inputs. `documents` records the signing
domain message and authorized test public keys for correctly signed examples,
including signed invalid bytes. Read the exact payload from the envelope.
`known_values` gives TIDs, stable grant and exact canonical bytes, native AAD
and cache handle, and P-256 verification input. The native transport is a zstd
frame around a bipatch v1 delta. The interpreter transport is a literal-only
bipatch v1 frame containing a real AEAD envelope with its original fractional
expiry. The native image and interpreter payload are synthetic content.

The `ios-aot-link` cases use an independent generation 1 under the same test
trust. `package/ios-aot-link/shorebird.yaml` binds the mode and a 32 KiB native
budget. The `content/ios-aot-link-*` files contain a synthetic data-plus-text
base, a complete OSBVMC v1 container with a synthetic ELF, its compressed
delta and its encrypted delivery. The corpus checks wire and reconstruction
bytes. Executing a linked snapshot requires a real compiler output and host.

The generator and the corpus use public **DEVELOPMENT-ONLY** keys and synthetic
package bytes. Their root fingerprints must fail production verification. The
P3 package YAML and manifest exercise certificate, deployment declaration and
byte bindings. OS installation, authoritative account enrollment, durable
state, activation, concurrency and provider claims need their own integration
gates.

Cases under `redemption-model` authenticate a real fixture proof and compare
supplied private entitlement snapshots. The service gate exercises changes
to those snapshots and single-use consumption inside real transactions.

Regenerate with
`python3 scripts/selection_v3_fixtures.py --output-dir <empty-temp-directory>`.
Run `python3 scripts/test_selection_v3.py -v` for the exact comparison,
including the schema output. Every standalone product consumer uses a
read-only corpus copy and verifies its contents against the same manifest.
