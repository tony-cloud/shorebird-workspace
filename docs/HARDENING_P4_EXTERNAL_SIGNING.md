# External Apple signing for the P4 fixture

Use the macOS ARM64 interpreter fixture in the copy of the existing macOS VM on `/Volumes/TonyCL6APFS`. Verify that the copy's backing disk, including guest boot Data, is on TonyCL6APFS before starting it. Keep the guest's protected installation and operator authority inputs on its boot Data volume. Place new sources, build files, caches, snapshots, credentials, temporary files, logs and receipts on TonyCL6APFS-backed storage. Use the dedicated non-admin foreground guest login enrolled in the protected installation by its actual numeric UID. [Managed installation](HARDENING_P4_APPLE_MANAGED.md) · [Storage correction](HARDENING_STORAGE_CORRECTION_20261204.md)

The host signs with the existing Developer ID Application identity in its Keychain. The private key stays there throughout. The host initiates SFTP to the guest on port 22 using a private SSH key held on the host. Supply a `known_hosts` file with one independently verified key entry starting with the guest's literal IP. Use an absolute guest work path with simple path components and an absolute, real host path under this workspace's `build` or `private` directory. Run the direct-local fixture with its usual flags and local signing identity when external signing is unnecessary.

## Check the host Python environment

Before starting the guest session, set `host_python` to the absolute path of the host Python 3 interpreter. Set `host_packages` to the absolute path of a trusted PyYAML wheel or private package directory containing `yaml` on TonyCL6APFS. Run this check from the host workspace root. It loads the signer and exercises the PyYAML parser that `verify_fixture` calls before claiming a slot. Measurement alone skips that parser.

```sh
export PYTHONPATH="$PWD/scripts:${host_packages:?}"
"${host_python:?}" -Bs -c 'import p4_apple_host_sign as signer; signer.apple.wire._compiled_yaml(b"auto_update: false")'
```

Continue only if the command exits successfully. Keep the same interpreter and `PYTHONPATH` for every host command below. The flags disable bytecode writes and user site packages.

## Start the guest fixture

Create a fresh 32-character lowercase hexadecimal session for each lifecycle. Use a clean copy of DaliMaster at `4e515e0e02ec3fbd00beec6cab15c76bbf0682a8` and supply the pinned public Apple-issued profile. The profile pin is SHA-256 of the complete CMS file. The leaf pin is SHA-256 of the Developer ID certificate in DER form. The identity selector is SHA-1 of the same certificate.

```sh
python3 scripts/p4_lifecycle.py \
  --runtime interpreter --database sqlite \
  --apple-isolated-user "$build_login" \
  --work-dir "$guest_work" --output "$guest_receipt" \
  --dalimaster-source "$dalimaster_source" --server-bin "$server_bin" \
  --managed-install "$managed_install" --selection "$selection" \
  --local-scope "$local_scope" --signer-trust "$signer_trust" \
  --transfer-store "$transfer_store" --trust-dir "$trust_dir" \
  --apple-signing-session "$session" --apple-identity "$identity_sha1" \
  --apple-profile "$public_profile" --apple-profile-sha256 "$profile_sha256" \
  --apple-leaf-sha256 "$leaf_sha256"
```

For the separate PostgreSQL run, start a new session and work directory and use `--database postgres --postgres-bin "$postgres_bin"`. Budget the guest's `--build-timeout` for independent approval and signing as well as stock build steps. The host's optional `--timeout` controls its waits for the request and the guest's acknowledgement. Both options default to 1,800 seconds.

## Approve and sign each slot

1. Wait for the guest's request under `<guestwork>/apple-signing/<session>/<slot>/`. The slots are `release`, `paid-first`, `paid-second` and `tampered`, in that order.
2. For each of the first three slots, have the guest root operator freeze a separate private copy of the completed stock output at `<guestwork>/app/build/macos/Build/Products/Release/dalimaster.app`. Take the copy from that fixed build path while the fixture is waiting. Preserve the files, executable bits and framework symlinks. Retrieve the frozen copy to a private host path over the operator's separately authenticated path. Use the build login's spool for transport and the root-frozen copy for bundle approval. Leave the live stock output and spool available to the guest.
3. Create a private `host_measure_dir` under the workspace's `build` or `private` directory, separate from the initially absent `host_work`. Measure the independently retrieved copy. Compare the code inventory with the reviewed fixture. Use the operator-approved installation selection for the toolchain and catalog pins.

   ```sh
   "$host_python" -Bs scripts/p4_apple_host_sign.py measure \
     --app "$frozen_app" --work-dir "$host_measure_dir"
   ```

   Obtain the libusb Mach-O from the reviewed DaliMaster source and the Flutter engine Mach-O from the independently admitted managed payload. Compare their digests with the `measure` results for the frozen app.

   ```sh
   "$host_python" -Bs - \
     "$host_measure_dir" "$source_libusb" "$managed_engine_binary" <<'PY'
   import sys
   from pathlib import Path
   from tempfile import TemporaryDirectory
   from p4_apple_host_sign import NativeTools, host_work_path

   work, libusb, engine = map(Path, sys.argv[1:])
   with TemporaryDirectory(prefix="approval-native-", dir=host_work_path(work)) as scratch:
       native = NativeTools(Path(scratch))
       print("libusb_sha256", native.code_digest(libusb))
       print("engine_sha256", native.code_digest(engine))
   PY
   ```

4. Write one operator approval JSON object per slot, using exactly the fields below. Write the JSON as ASCII with keys sorted, compact separators and one trailing LF. Compute SHA-256 over those exact approved bytes and supply it independently to the host command. The guest request cannot supply the approval or its digest.
5. Invoke the host signer once per slot with the same initially absent `host_work` for all four calls. The host compares the extracted bundle against the approved tree and code layout before it invokes native tools on the bundle. It signs nested code before the outer app, verifies the signatures and publishes the signed ZIP followed by a completion record. Wait for the command to report guest acceptance before moving to the next slot.

Use the prepared fixture's `macos/Runner/Release.entitlements` from a separately trusted snapshot as `reviewed_entitlements`. Review the concrete application identifier from the pinned profile and team `43FN6K7B4C`. Require App Sandbox, network client and USB entitlements. The allowed explicit Keychain group is the concrete application identifier. Apply the fixture's removal of debugging and relaxed code-signing entitlements before calculating the pin. [Fixture entitlement preparation](../scripts/p4_apple_lifecycle.py)

```sh
"$host_python" -Bs scripts/p4_apple_host_sign.py \
  --guest "$build_login@$guest_ip" --known-hosts "$known_hosts" \
  --ssh-key "$guest_ssh_key" --guest-work-dir "$guest_work" \
  --session "$session" --slot "$slot" --work-dir "$host_work" \
  --profile "$public_profile" --identity "$identity_sha1" \
  --entitlements "$reviewed_entitlements" \
  --approval "$approval_json" --approval-sha256 "$approval_sha256"
```

| Approval field | Operator-provided value |
| --- | --- |
| `v`, `session`, `slot` | Integer `1`, the lifecycle session and the current slot |
| `source_revision` | `4e515e0e02ec3fbd00beec6cab15c76bbf0682a8` |
| `toolchain_id`, `catalog_sha256` | The operator-approved managed selection. Use `sha256:<hex>` for the toolchain ID and plain hex for the catalog digest. |
| `tree_sha256` | The frozen app's tree digest from `measure`. For `tampered`, use `signed_tree_sha256` from the host's `release.json` receipt. |
| `code` | The approved map of app-relative signing paths to physical Mach-O paths within the bundle. The outer entry is `".":"Contents/MacOS/dalimaster"`. Nested entries include `App.framework`, `FlutterMacOS.framework` and `libusb-1.0.0.dylib` under `Contents/Frameworks`. |
| `libusb_sha256`, `engine_sha256` | Independent normalized Mach-O digests of the approved fixture libusb and admitted Flutter engine, using the comparison implemented by `measure`. |
| `profile_sha256`, `leaf_sha256`, `entitlements_sha256` | The known Apple-issued CMS profile, public certificate DER and reviewed host entitlement plist digests. Use the same values in every slot. |
| `release_zip_sha256` | JSON `null` for the first three slots. For `tampered`, use `signed_zip_sha256` from the host's `release.json` receipt. |

Use lowercase hexadecimal SHA-256 values. Keep the toolchain, catalog, code inventory, libusb, engine, profile, leaf and entitlement pins fixed across the session. Bundle approval binds the observed output and relies on the trusted fixture builder and guest root.

The guest stages a stock unsigned release and uses the returned app for both `release-finalize` calls, first to prepare package evidence and then to activate with the independent authority envelope. The paid slots sign copies of the stock comparison apps. The fixture launches the admitted release in the guest, where its updater consumes the separately approved patch bytes. For `tampered`, the host uses its own retained signed release, edits only the `auto_update` policy line and re-signs `App.framework` followed by the outer app. The release ZIP is retained until the tamper slot completes.

OpenSSL verifies the CMS content signature and decodes the exact public profile bytes pinned by the operator. This step uses the independently known profile digest for provenance. Stock finalization independently verifies the Apple provisioning trust chain and final signed package. [Apple provider requirements](HARDENING_P4_APPLE_PROVIDER.md)

The host claims the slot atomically before using the signing key. Transport retries within the operation reuse its signed bytes. A completed invocation can check the same request and approval against the guest's acknowledgement while the spool is still available. A timeout or incomplete claimed slot fails the session. Start over with a fresh session and work directories after a fatal failure, and remove any abandoned private operation scratch after a process crash.

## Validation status

All 53 focused tests passed on the ownership-enforcing TonyCL6APFS-backed volume. This includes 18 lifecycle, 20 Apple lifecycle and 15 handoff tests. Local native probes passed for ARM64 and universal Mach-O comparison across ad-hoc re-signing and for SFTP hard-link publication. OpenSSL verified the historical public profile from stdin and reproduced the verified CMS payload digest. [Local check logs](../build/p4-apple-handoff-checks-20261204/)

Live Developer ID signing through this handoff, pinned SFTP to the VM copy, stock guest finalization and the installed Apple P4 lifecycle remain open for both SQLite and PostgreSQL. [P4 exit conditions](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions)
