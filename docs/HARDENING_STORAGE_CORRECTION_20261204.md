# P4 storage correction on 2026-12-04

Keep P4 source copies, build output, producer staging, logs, and receipts on
`/Volumes/TonyCL6APFS`. Set build, cache, and temporary directories to
TonyCL6APFS-backed paths before starting another run. The relocation records
map historical scratch paths for the evidence moved in this pass.

## Relocated evidence

The retained files are in
`/private/tmp/p4-apple-mount.QFPCE9/storage-relocation-20261204`.
The mount is backed by
[`build/p4-apple-producer-20261204-f0bf9bb.sparseimage`](../build/p4-apple-producer-20261204-f0bf9bb.sparseimage)
on TonyCL6APFS. The image mount enforces file ownership. Its unencrypted
backing file has mode `0644` on the outer volume, which is mounted with
`noowners`. Any account that can read the backing file can read the image
contents independently of the mounted file permissions.

- The [relocation records](../build/storage-relocation-20261204/records)
  list the original and retained paths for 52 user-owned P4 and signing
  sources and six relocation logs. All 58 originals were removed after a
  second verification of entry sets, file types, modes, symlink targets,
  and file SHA-256. The full manifests are in `.manifests` on the image.
  Other historical scratch with uncertain ownership stayed in place.
- Two root-owned probe receipts were compared byte for byte before the
  originals were removed. The copies are in `root-receipts` under the
  relocation directory, with a root-owned mode `0700` directory and
  root-owned mode `0600` files. `receipt-relocation-map.txt` records
  their original and retained paths and SHA-256 digests.
- The published SHA-256 digests matched the retained iOS IPA, macOS
  embedded provisioning profile, server binary, and installer source
  archive. Strict codesign verification passed for the exported macOS app,
  both iOS app copies, and their DriverKit extensions. The five disposable
  validation signing keys retained mode `0600` through the image mount.
  Apple signing private keys stayed in the existing Keychain.

The macOS signing worktree and build cache were kept as evidence. Some
absolute symlinks still point to the old scratch path. Regenerate the
worktree and cache before another build.

The 60 removed sources contained 9,877,871,963 apparent file bytes
(9.20 GiB). The 58 user-owned sources accounted for 9,872,662,528 bytes
of estimated allocation. Internal APFS available space rose from
31,194,264 to 60,215,020 KiB during the main cleanup. The later pass
covered 36 small paths and the filesystem reported 64,624 KiB less
available afterward. These measurements include concurrent filesystem
activity.
The [relocation logs](../build/storage-relocation-20261204/logs) retain
the measurements.

## Producer and host state

The latest producer run stopped during SDK archive creation after completing
all 5,209 Dart build steps. Cargo and engine work for that run and signed
transfer remain pending. The checkpoint is in
`producer/run-data-20261204/p4-producer-metaltoolchain-cargo-path-retry.log`
on the image.

The protected installer requires boot Data staging and a boot Data
destination. The current host's boot Data volume is internal, so managed
installation remains pending under the new storage requirement. Resuming that
validation requires a macOS environment with boot Data backed by TonyCL6APFS
and the required installer tools.

The existing DaliMaster checkout, Xcode data, and MetalToolchain asset
remain in place. The macOS Parallels VM and its backing disk remain on
the separate external volume at
`/Volumes/TonySD2TAPFS/Parallels/macOS.macvm`.
