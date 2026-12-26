# Managed hardened installations

Run the authenticated installer with a selection provisioned independently of the artifact store. Its JSON names the full `toolchain_id`, `security_profile`, nullable `diversification_profile_id`, `catalog_sha256`, `release_root`, `min_delegations_version`, `engine_revision`, `upstream_engine_revision`, `dart_sdk_revision`, `flutter_revision`, `cli_revision` and `flutter_version_metadata`. Provision the catalog signer policy separately as well. The Flutter version metadata contains `frameworkRevision`, `engineRevision`, `frameworkVersion`, `flutterVersion`, `frameworkCommitDate`, `channel`, `repositoryUrl`, `dartSdkVersion` and `devToolsVersion`.

For the hardened offline iOS ARM64 AOT linker scope on Apple silicon, follow the [direct signed installation and device checks](ios-linker/PROTOCOL_3.md#direct-signed-installation-on-an-external-mac-volume). That layout uses a signed native CLI and a read-only external APFS image. Omit the cache-writer and Gradle options below.

On POSIX, assign an existing non-root account and group to the artifact cache writer. The installer needs permission to assign that group. Reserve a separate Gradle state root and arrange ownership of its `<toolchain-hex>/<host>` directory for the trusted Gradle caller. The Gradle caller and artifact writer use distinct accounts and both belong to the cache group. Both accounts need traversal access to the managed install root and its ancestors. The installer checks the ancestors and the caller's ownership before publishing the link. One managed installation selects one Gradle caller and state directory.

```sh
python3 scripts/install_toolchain.py \
  --managed-root /path/to/protected/installs \
  --selection /path/to/independent/selection.json \
  --signer-trust /path/to/independent/shorebird_artifact_trust.json \
  --release-trust /path/to/signed/shorebird_release_trust.json \
  --host darwin-arm64 \
  --cache-writer 201 --cache-writer-uid 501 \
  --gradle-state-root /path/to/protected/gradle-state --gradle-user 502 \
  --bundle /path/to/transfer-store --offline
```

The transfer store uses `shorebird/toolchains/<toolchain-hex>/`. For network installation, use `--base-url` with the HTTPS store root. The installer publishes under `<managed-root>/<toolchain-hex>/<host>` and prints that installation root. Select its `bin/shorebird` and set the project's Flutter SDK to its `flutter` directory. The same selection supplies Flutter's direct Dart and Gradle entry paths. The Gradle include build directs its SDK-local `.gradle` state through the installer-owned mapping to the caller's directory.

The POSIX installer applies separate ownership and mode policies to protected paths and the named writable cache destinations. On macOS it rejects ancestor ACL grants that allow replacement and strips inherited ACLs from staging. On Linux it checks for extended ACLs on supported local POSIX filesystems. The Windows installer accepts existing account SIDs in `--cache-writer` and `--gradle-user` and needs permission to create directory symbolic links. Give both accounts traversal access to the preprovisioned install root. The installer applies a private staging DACL before writing any files. At publication, both accounts get read and execute access to installed tools plus writes to the named caches. The external Gradle directory retains the Gradle caller's separate access policy. The installer checks the permissions as well as the bytes of an existing installation before reusing it. The host OS and caller's Gradle/JDK environment remain trusted.

To repair an existing installation, stop its readers and rerun with the same inputs, accounts and cache group, using `--repair` and `--quiesced`. This exchanges the installed directory atomically on supported macOS and Linux filesystems. The selected Gradle state stays in its external directory. When atomic exchange is unavailable, publish to another protected managed root and switch to that installation.

`--fixture` permits a disposable same-owner installation and may omit external Gradle state. That fixture covers the installer and launcher integrity checks. Production release inputs, native Windows execution and access by distinct deployed accounts require their own validation.
