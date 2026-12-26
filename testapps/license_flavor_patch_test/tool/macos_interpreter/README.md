# Guarded macOS interpreter diagnostic

Run the disposable fixture as the logged-in user on a native Apple silicon Mac. This diagnostic can confirm a fresh Flutter UI and FFI report from the signed app. It does not establish P4 acceptance, test an installed app, or migrate an existing container.

Start in `testapps/license_flavor_patch_test`. Use a fresh private `WORK` directory outside the source workspace. Set `CLI`, `FLUTTER_ROOT`, `ENGINE_SRC` and `SERVER` to the private CLI, SDK, engine source and disposable server. The CLI must support `SHOREBIRD_E2E_CONFIG_DIR`. Set `ENGINE_BINARY` to the **independent** thin arm64 FlutterMacOS binary from the matching local engine build, outside the work tree and any app bundle. Pin `IDENTITY_SHA1` to the expected Developer ID Application certificate fingerprint.

```sh
runner=tool/macos_interpreter_e2e.py
engine_pin=$(python3 "$runner" engine-digest --execute --work-dir "$WORK" \
  --engine-binary "$ENGINE_BINARY" --target-arch arm64) || exit 1
python3 "$runner" prepare --execute --work-dir "$WORK" --cli "$CLI" \
  --flutter-root "$FLUTTER_ROOT" --engine-src "$ENGINE_SRC" --server "$SERVER"
python3 "$runner" serve --execute --work-dir "$WORK"
```

Keep the server in the foreground. In another shell with the same settings, build the release and print the signing commands. The caller controls signing.

```sh
python3 "$runner" base --execute --work-dir "$WORK"
python3 "$runner" inspect --work-dir "$WORK" --signing-identity "$IDENTITY_SHA1"
```

After signing, run the diagnostic with the independent pin. The engine digest removes the signature from a scratch copy and normalizes the Mach-O link-edit reservation. The source engine and bundled binary stay unchanged. Recomputing a pin from the bundled engine would defeat the independent check.

```sh
python3 "$runner" launch --execute --work-dir "$WORK" \
  --identity-sha1 "$IDENTITY_SHA1" --engine-code-sha256 "$engine_pin" \
  --expected-phase base
```

Each launch rechecks the Developer ID, team, hardened runtime, entitlements, architecture, FFI exports and linked engine. Both the signed main plist and the framework must contain `ShorebirdMacOSStorageMode` and `isolated-user-v1`. The app runs directly under `/usr/bin/sandbox-exec -p`. The policy denies file reads, metadata and writes for any path component named `Application Support`, ignoring ASCII case. It applies to descendants. If the guard or a required pin is unavailable, the runner refuses to launch. The guard covers the app process tree. It does not cover unrelated system services, build tools or signing.

The disposable bundle uses `org.tonycloud.shorebird-macos-ffi.` followed by twelve lowercase hex digits. Inside its sandbox, Swift and Dart write markers to `Data/Library/ShorebirdHostTest`. The updater uses the `shorebird` subdirectory there. The diagnostic waits up to 60 seconds for a fresh native receipt with the child PID and a matching FFI report, then stops its own process group. Use `--expected-phase update` for an already installed patch. Explicit `--key-action provision`, `overwrite` or `delete` replaces the phase argument and runs only the disposable native Keychain operation.

Stop the owned server before cleanup. The deletion receipt is required even when the disposable key was absent.

```sh
python3 "$runner" cleanup --execute --begin --work-dir "$WORK"
python3 "$runner" launch --execute --work-dir "$WORK" \
  --identity-sha1 "$IDENTITY_SHA1" --engine-code-sha256 "$engine_pin" \
  --key-action delete
python3 "$runner" cleanup --execute --work-dir "$WORK"
```

Cleanup records the receipt, removes the private released app, bootstrap secrets, config and isolated payload, and leaves the OS container in place. The state records `isolated_storage_removed: true` and `cleanup_complete: false` when that container remains. Private build and diagnostic evidence stays under `WORK`.

The separate protocol-2 lifecycle uses the same guard for every app and key-control launch. For a prepared and signed variant fixture on its matching native host, use the corresponding thin engine pin and target (`arm64` or `x64`).

```sh
python3 tool/macos_variant_lifecycle.py --execute --verify-presigned \
  --work-dir "$WORK" --target-arch arm64 --signing-identity "$IDENTITY_SHA1" \
  --engine-code-sha256 "$engine_pin"
```

To test the file policy alone, run `(cd tool && python3 -m unittest test_macos_host_guard.SandboxProbeTest)` on macOS. The probe uses only synthetic files in a temporary tree and two guarded Python processes.
