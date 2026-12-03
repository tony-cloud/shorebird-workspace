# DaliMaster P4 macOS fixture

The fixture uses the real DaliMaster checkout at
`4e515e0e02ec3fbd00beec6cab15c76bbf0682a8` and its recorded gitlinks. The
lifecycle script archives the tracked sources into the run directory and resolves
the locked dependencies there. It builds the normal `lib/main.dart` entry point,
including `runDaliMasterApp`, DaliMaster's plugins and its bundled libusb.

The copied app marks its window with BASE, PAID-FIRST or PAID-SECOND, according
to the running Dart payload. Each launch reports a fresh nonce, the running and
next patch, the signed selection state, and a digest of the data marker stored
through the app's preferences plugin. Two in-memory automation database queries
exercise Drift's SQLite REGEXP callback with matching and nonmatching values.
The libusb probe uses DaliMaster's production scanner loader and enumeration.
It reports a successful empty result as zero devices and opens no USB devices.

The base and each variant use the same platform, plugin and local package
sources. Only the Dart content define changes between versions. The disposable
Shorebird app UUID and HTTPS update origin stay bound to the published release.
Enrollment sends the public context from the updater's v3 ABI to the fixture's
account endpoint with a disposable account session. The endpoint verifies the
account session before it uses the separate editor credential to bind the
installation. A publisher service with its own TLS CA accepts only the Go
service's credential and the complete tuple from an independently authorized
artifact statement and the current installation grant.
The Apple race case changes the entitlement while that HTTPS service holds an
authorized key response. It records the completed service write and requires
Go to reject the stale redemption after revalidating the entitlement.

## Publisher inputs

Use an ARM64 macOS host with Xcode, a local Developer ID Application signing
identity for team `43FN6K7B4C`, and its installed distribution provisioning
profile for `org.tonycloud.dalimaster.dalimaster`. The stock release verifier
authenticates the signed host, supplement, manifest and Apple provisioning
evidence before activation. The fixture separately checks the exact certificate
and profile, Hardened Runtime, the App ID group and the same-team bundled
libusb. The Apple row uses the canonical hardened managed closure under
`darwin-arm64-macos-arm64-interpreter-full` and an explicit ARM64 release and
patch architecture.

Run the publisher harness as the nonroot build account enrolled by the
installer. It verifies the root-owned cache authority and the protected
inventory before and after stock publisher and Flutter commands. The installer
provides all managed artifacts. Preflight verifies them offline, including the
interpreter engine and snapshot tool. The only writable path inside the
installation is the enrolled account's `flutter/bin/cache/shorebird/state`.
Use a canonical install location where the build account cannot replace an
ancestor of the protected slot.

## Parallels runtime

Use an existing ARM64 macOS guest with an active foreground graphical login, a
local guest disk-backed account home and an absent DaliMaster app container.
Supply an authenticated SSH target and an independently verified host key.
The harness can use an existing SSH identity specified by
`--apple-vm-ssh-key`. It enables strict checking and batch mode. The guest
requires reverse loopback forwarding and the standard macOS command-line tools.
Use `--apple-vm-ssh-port` for an existing SSH listener on a port other than 22.

Builds and signing run on the publisher host. The fixture transfers a sealed
app archive to a private guest directory and checks the archive digest and
signature before LaunchServices starts it. The single reverse tunnel forwards
the guest's loopback update endpoint to the publisher's TLS recorder at the
same port. The TLS recorder starts serving after the guest confirms that the
forwarded socket listens exclusively on loopback. The Go service and publisher
key service listen only on the host's loopback. For each offline probe the
script stops the app, closes the tunnel, stops the owned HTTPS services and
checks that their endpoints are unreachable before starting a fresh app process.

The adapter also accepts `--apple-isolated-user` for a dedicated foreground
account on a physical Mac. Run the harness as that account. A temporary home,
a different checkout or an account that already contains the registered
DaliMaster app's data does not meet the isolation requirement.

## Run one database row

```sh
scripts/p4_lifecycle.py \
  --work-dir "$fixture_work" --output "$fixture_receipt" \
  --runtime interpreter --database sqlite \
  --trust-dir "$p4_trust" --managed-install "$managed_install" \
  --selection "$independent_selection" --signer-trust "$producer_signer_policy" \
  --local-scope "$independent_apple_scope" --transfer-store "$signed_transfer_store" \
  --server-bin "$p4_server" \
  --dalimaster-source "$pinned_dalimaster_checkout" \
  --apple-identity "$developer_id_certificate_sha1" \
  --apple-profile "$installed_macos_distribution_profile" \
  --apple-vm-ssh "$parallels_guest_user_at_host" \
  --apple-vm-known-hosts "$verified_guest_known_hosts"
```

Use a different work directory and receipt for `--database postgres`, adding
`--postgres-bin` for the PostgreSQL binaries. `--preflight-only` checks the
supplied inputs and verifies the stock build cache offline. It does not publish, launch
the guest app or create guest fixture state.

The normal and tampered bundles use the same distribution identity. The
tampered bundle changes one authenticated YAML setting, which the full
interpreter refuses before Dart starts. The normal bundle then cold-boots the
previously authorized patch. The receipt records this refusal separately from
Dart-side selection refusal, expiry, revocation and rollback.

Cleanup rechecks the isolated UID, signed group, app UUID, exact container
identity and per-run ownership marker before deleting app state. It removes
only the installation's exact Keychain key and associated grant entries. A
verified cleanup permits another row under the same guest account. If the OS
refuses cleanup or ownership cannot be established, the harness keeps the
unverified state and requires a pristine runtime for another attempt.
