# P4 DaliMaster signing checkpoint

On December 4, 2026, strict signature verification passed for the outer DaliMaster iOS app and its bundled DriverKit extension in a privately re-signed copy of an existing Ad Hoc IPA. The Flutter tools provisioning helper accepted that app's embedded Apple profile as `ios-device-limited-distribution`. The macOS distribution and P4 runtime gates remain open. [Machine-readable receipt](validation/hardening-p4-dalimaster-signing-20261204.json)

## iOS signing and profile verification

The signing check used an existing export and a clean DaliMaster checkout at `4e515e0e02ec3fbd00beec6cab15c76bbf0682a8`. The main app has bundle ID `org.tonycloud.dalimaster.dalimaster` and team `43FN6K7B4C`. The test added `ShorebirdInstallationKeyAccessGroup` to the main Info.plist of a private copy and set it to the complete `application-identifier` from the existing signature. It re-signed the outer app with the existing Apple Distribution identity. The signed entitlements and embedded provisioning profile matched the original outer app. Every file in the DriverKit extension matched the original, including its embedded profile. Its signed entitlements and CDHash also matched.

The helper verified the Apple-issued profile with production Apple trust anchors and the extracted outer signing certificate. The original run rejected a repeated `ProvisionedDevices` value. The signed XML and DER lists had the same six entries in the same order, covering five distinct devices. The corrected helper accepts repeats in matching authenticated device lists. The regression tests cover empty lists and changes to the entries, count and order.

The outer signature sealed the added Info.plist value. Both signatures again passed `codesign --verify --strict` after extraction from the repacked IPA, SHA-256 `b142b7b1e55652bdeaa4340d6a0f9ee8e683bff61dc7db7dda7025472655cba2`. The export's engine predates P4. A P4 producer build, final hardened archive admission, device launch and installation-key or grant storage each require separate evidence. [Local artifact and verification log paths](validation/hardening-p4-dalimaster-signing-20261204.json)

## Source and focused tests

The workspace baseline was `594505efc12ef89a2b5102acf938d74bc16e2c66`, with Flutter at `8066167016071373923e0b0ccc23f08c1f49dfc9`. Flutter commit `a87e68743879fba6b1b6e0d7cf3d68573f1c7ba2` records the helper correction and regression tests. The tested helper's SHA-256 was `36678eb5be0f2d532c1f994546841a5e659284cdec7cf13bbf3a0655913b747d`. CLI commit `fe4ec652e4fd5183b34be8a76e9a137dc9de66ff` updates its Flutter pin to that revision. All seven focused helper tests passed, including two native macOS Security CMS tests with synthetic certificates. The provisioning source review accepted the correction.

## macOS distribution and runtime requirements

The historical DaliMaster macOS app has an Apple Development signature, no embedded provisioning profile and the `com.apple.security.cs.allow-unsigned-executable-memory` entitlement. It establishes development signing only. The host has a Developer ID Application identity. The next macOS signing check needs a matching all-device Developer ID provisioning profile and a producer-built app, followed by independent verification of the actual final package and its signed entitlements. [Apple provider requirements](HARDENING_P4_APPLE_PROVIDER.md)

The selected existing Parallels macOS guest reached its Aqua desktop. Guest Tools were absent and `prlctl exec` exited 255 during the transport probe. The next runtime run needs an operational guest file-transfer and command path or a controlled interactive equivalent. Once the signed producer-built app is available, run the release, independently approved patch, authenticated Keychain enrollment and reopen, and the cold and offline activation, expiry and revocation recovery checks in the P4 gate. [P4 live exit conditions](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions)
