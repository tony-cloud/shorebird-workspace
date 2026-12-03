# Hardening resumption on December 4, 2026

The P4 wire gate passed on December 3. The overall P4 gate remains incomplete, and P5 and P6 have yet to begin. The earlier P0 through P3 local results and P4 component checks retain their original inputs and evidence. [December 3 checkpoint](HARDENING_RESUME_20261203.md)

## Apple integration evidence

Xcode exported a genuinely signed DaliMaster macOS Developer ID Application build. The Apple signing checkpoint records the signature, embedded profile and application identity verified on that export. The privately re-signed iOS Ad Hoc IPA and unchanged DriverKit extension retain their separate checks. Both exports establish signing and provisioning inputs for a future hardened host run. [DaliMaster signing checkpoint](HARDENING_P4_DALIMASTER_SIGNING.md)

The macOS ARM64 managed interpreter path passed its focused producer-scope, installer, Flutter and CLI tests. The real Parallels guest passed pinned SSH, SFTP-based SCP and loopback TLS checks against a disposable host fixture. The harness failed on whitespace in a process-ownership assertion. An independent check confirmed the fixture daemon's owner and configuration before cleanup. [Managed Apple validation receipt](validation/hardening-p4-apple-managed-20261204.json)

## Production build attempt

The native macOS ARM64 producer used frozen, isolated source with a disposable catalog delegate. The Dart `gen_snapshot` link failed at step 1231 of 5209 because the pinned `ld64.lld` could not parse the `arm64e.x1-macos` target in the Xcode 27 SDK. The attempt produced no signed transfer. Explicit macOS SDK 14 selection is under diagnosis. [Producer input pins and log](validation/hardening-p4-apple-managed-20261204.json)

The stock server built for darwin arm64 with Go 1.26.10 from clean source at `aec02fc28772413a1e2fef355ca8f2641ee3fd9f`, with modernc SQLite 1.33.1. The binary was stamped from the server checkout and has yet to be launched. [Server build receipt](validation/hardening-p4-apple-managed-20261204.json)

The DaliMaster fixture now uses the spelling of the UUID in the signed profile and removes only the active Runner Crashlytics upload phase in the private copy. All 17 fixture tests and the structural check against the pinned Xcode project passed. Source review accepted the changes. A signed P4 fixture build and launch still require the producer and protected installer. [Fixture checks](validation/hardening-p4-apple-managed-20261204.json)

## Resume P4

1. Resolve SDK selection on the frozen producer source and build the native macOS ARM64 PRODUCT interpreter toolchain and its signed transfer. Install it offline with a root installer and a distinct, enrolled build UID on a volume with ownership enabled, then verify access as that account. The workspace volume has ownership disabled. `/private/tmp` enforces ownership, and sudo requires authentication on the host. Root guest commands work through `prlctl exec`; the required protected Python is unavailable in the guest. The privileged probe and distinct-UID permission check are pending. [Managed macOS producer and installer](HARDENING_P4_APPLE_MANAGED.md)
2. Use the installed toolchain to build the hardened DaliMaster test app, export it under the matching Developer ID provisioning profile, and independently verify the actual final signed package. Run the signed P4 app in the Parallels guest with authenticated Keychain enrollment and reopen. The signing export predates the hardened producer, and the guest run used a transport fixture. There is no signed P4 app launch or Keychain runtime result yet. [Apple provider requirements](HARDENING_P4_APPLE_PROVIDER.md)
3. Run the stock release and independently approved patch lifecycle with the actual updater against disposable SQLite and PostgreSQL backends. Record cold and offline activation, expiry, revocation and recovery, the public policy and artifact digests, and the redacted logs. Complete the remaining supported-target checks from the December 3 checkpoint. [P4 live exit conditions](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions)
