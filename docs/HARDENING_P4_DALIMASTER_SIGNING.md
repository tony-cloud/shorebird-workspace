# P4 DaliMaster signing checkpoint

On December 4, 2026, the signing check verified a DaliMaster macOS Developer ID export with its Apple-issued provisioning profile. Strict signature verification also passed for the outer iOS app and its bundled DriverKit extension in a privately re-signed copy of an existing Ad Hoc IPA. The Flutter tools provisioning helper accepted the iOS app's embedded profile as `ios-device-limited-distribution`. The P4 producer and runtime gates remain open. [Machine-readable receipt](validation/hardening-p4-dalimaster-signing-20261204.json)

## iOS signing and profile verification

The signing check used an existing export and a clean DaliMaster checkout at `4e515e0e02ec3fbd00beec6cab15c76bbf0682a8`. The main app has bundle ID `org.tonycloud.dalimaster.dalimaster` and team `43FN6K7B4C`. The test added `ShorebirdInstallationKeyAccessGroup` to the main Info.plist of a private copy and set it to the complete `application-identifier` from the existing signature. It re-signed the outer app with the existing Apple Distribution identity. The signed entitlements and embedded provisioning profile matched the original outer app. Every file in the DriverKit extension matched the original, including its embedded profile. Its signed entitlements and CDHash also matched.

The helper verified the Apple-issued profile with production Apple trust anchors and the extracted outer signing certificate. The original run rejected a repeated `ProvisionedDevices` value. The signed XML and DER lists had the same six entries in the same order, covering five distinct devices. The corrected helper accepts repeats in matching authenticated device lists. The regression tests cover empty lists and changes to the entries, count and order.

The outer signature sealed the added Info.plist value. Both signatures again passed `codesign --verify --strict` after extraction from the repacked IPA, SHA-256 `b142b7b1e55652bdeaa4340d6a0f9ee8e683bff61dc7db7dda7025472655cba2`. The export's engine predates P4. A P4 producer build, final hardened archive admission, device launch and installation-key or grant storage each require separate evidence. [Local artifact and verification log paths](validation/hardening-p4-dalimaster-signing-20261204.json)

## Source and focused tests

The workspace baseline was `594505efc12ef89a2b5102acf938d74bc16e2c66`, with Flutter at `8066167016071373923e0b0ccc23f08c1f49dfc9`. Flutter commit `a87e68743879fba6b1b6e0d7cf3d68573f1c7ba2` records the helper correction and regression tests. The tested helper's SHA-256 was `36678eb5be0f2d532c1f994546841a5e659284cdec7cf13bbf3a0655913b747d`. CLI commit `fe4ec652e4fd5183b34be8a76e9a137dc9de66ff` updates its Flutter pin to that revision. All seven focused helper tests passed, including two native macOS Security CMS tests with synthetic certificates. The provisioning source review accepted the correction.

## macOS Developer ID distribution

The historical DaliMaster macOS app has an Apple Development signature, no embedded provisioning profile and the `com.apple.security.cs.allow-unsigned-executable-memory` entitlement. The later signing run used a private snapshot of DaliMaster `4e515e0e02ec3fbd00beec6cab15c76bbf0682a8` and left the original checkout intact. Xcode 27.0 (27A266a) archived the Release app for arm64. The source archive carried an Apple Development signature and a device-limited Mac development profile.

Xcode's `developer-id` export produced a 155,105,502-byte `dalimaster.app` signed by Developer ID Application for team `43FN6K7B4C`, with bundle ID `org.tonycloud.dalimaster.dalimaster` and Hardened Runtime enabled. `codesign --verify --strict --deep` passed. All 11 nested frameworks and dylibs individually passed strict verification and had the same team signer. The signed app entitlements matched the prefixed application identifier and team and enabled App Sandbox. The signature carried zero explicit Keychain groups and omitted `get-task-allow` and unsigned executable memory.

The embedded Apple-issued `OSX` profile authorized all devices and matched the signed team and application identifier. The production provisioning helper accepted it as `developer-id-application` using the actual export's leaf certificate and signed host facts. The profile SHA-256 is `d61faba96599f9ae6111bb7ae09680c56174ef9175678d5398b506385d7db296`. The archive and exported app remain in private temporary storage. [Artifact, profile and log details](validation/hardening-p4-dalimaster-signing-20261204.json)

## Guest transport and P4 runtime

In the initial transport probe, the selected Parallels guest reached its Aqua desktop. Guest Tools were absent and `prlctl exec` exited 255. A later probe exercised pinned SSH and SCP and verified loopback TLS with the real guest and a disposable host fixture. [Managed Apple validation receipt](validation/hardening-p4-apple-managed-20261204.json)

The Developer ID export used the existing DaliMaster build path. A producer-built app still needs independent final-package verification and a signed launch with the P4 provider. The runtime gate also requires a release and independently approved patch, authenticated Keychain enrollment and reopen, cold and offline activation, expiry, revocation and recovery. [P4 live exit conditions](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions)
