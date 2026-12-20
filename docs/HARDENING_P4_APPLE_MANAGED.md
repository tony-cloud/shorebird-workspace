# Managed macOS ARM64 interpreter producer

Use this scope to build a hardened macOS ARM64 release with the full-replacement Dart bytecode interpreter. Build it on native Apple Silicon. The protected toolchain serves `shorebird release macos` and the matching patch workflow for an explicit `--target-platform=darwin-arm64` PRODUCT build.

## Produce the transfer

Freeze the workspace and fork commits after updating the Flutter `DEPS` and CLI Flutter pins. Prepare the synced build dependencies, including Xcode, Ninja, Cargo, OpenSSL and PyYAML. Leave Dart's `xcodebuild/ReleaseARM64` absent so the producer can create it. The engine's Dart and updater links must resolve to the frozen workspace checkouts. The producer fetches the frozen Git objects into fresh bare repositories, verifies the object graph, and checks the tracked bytes and modes before and after compilation.

Select the operator's release pins, signed release delegations and delegated production catalog signer. Pin the signer's public key in the frozen Flutter source. Supply the locked Flutter tools dependencies and version metadata described in the managed installer guide. [Managed installer guide](HARDENING_MANAGED_INSTALL.md)

Read `upstream_engine_revision` from the official Flutter commit on which the fork is based. For the fork with engine `44a553c3b3c7797c7f0f20961d46a8b17e06444c`, the verified common ancestor with `flutter-official/stable` is Flutter 3.47.8. Run the following from the workspace with that history available. The result must be `cf636b1dfb818dd6a3ff16e390e93b1a036969c8`. Recheck the base when updating Flutter.

```sh
upstream_engine_revision=$(git -C flutter show 737ba8f885dc774b53b442759999a312c9461e4e:bin/internal/engine.version)
```

For this validation, keep the frozen sources, build outputs, transfer staging, caches and logs on TonyCL6APFS. Set `external_tmp` to an existing writable absolute directory on that storage before running the producer. Confirm the image file's host location if the directory is inside a mounted image. The private transfer parent must be outside the frozen workspace and backed by the same external storage. [Storage correction](HARDENING_STORAGE_CORRECTION_20261204.md)

```sh
export TMPDIR="$external_tmp"
test -d "$TMPDIR" && test -w "$TMPDIR" &&
python3 scripts/p4_local_producer.py \
  --scope darwin-arm64-macos-arm64-interpreter-full \
  --release-pins "$release_pins" --release-trust "$release_trust" \
  --signing-key "$catalog_signing_key" \
  --upstream-engine-revision "$upstream_engine_revision" \
  --artifact-origin "$custom_https_origin" \
  --flutter-pubspec-lock "$flutter_tools_lock" \
  --flutter-pubspec-lock-sha256 "$flutter_tools_lock_sha256" \
  --flutter-version-metadata "$flutter_version_metadata" \
  --output "$private_parent/transfer"
```

The scope and producer record use contract v2. They bind the native `darwin-arm64` producer, `macos-arm64` target, hardened profile, null diversification, selection, catalog and release trust. The signed catalog uses v4 and the SDK lock uses v3.

The required custom route is `flutter_infra_release/flutter/$engine/darwin-arm64-release/shorebird-interpreter-full.zip`, with host and platform `darwin-arm64`. It contains the single-slice `FlutterMacOS.xcframework`, the regular versioned engine library, and runnable `gen_snapshot_arm64` and `analyze_snapshot_arm64` programs. The producer measures the actual release `args.gn`, validates the Mach-O architecture and framework links, and hashes the archive and member index. The PRODUCT platform dill comes from the same release output. The signed SDK archive supplies `dartaotruntime`, `dart2bytecode` and the frontend server snapshot.

The producer transfers `sky_engine.zip` and `flutter_gpu.zip` from the selected upstream revision and pins them in the signed catalog. It also transfers the official Material Fonts archive using the route from the frozen Flutter commit's `bin/internal/material_fonts.version`. The independent scope binds the producer record, which pins the fonts route, digest and size.

Before compiling Dart, the producer downloads and measures those three archives, verifies the hosted and Git packages in both tool locks, and fetches the locked Cargo dependencies for Apple Silicon. The freshly built Dart SDK resolves both locks offline before the producer compiles the patch tool or either engine. The producer rechecks the private copies of the official and tool inputs when assembling the transfer.

If an official GET fails, check the reported origin, upstream revision and archive path against the matching Flutter release. A failed run discards its private staging directory. Keep any previous native output separate and start the next run with fresh build paths.

### Select a macOS build SDK

Add `--mac-sdk-path /Library/Developer/CommandLineTools/SDKs/MacOSX14.0.sdk` to the producer command to use that installed Apple SDK for Dart and both engine builds. The resolved SDK path must be safe to embed in Ninja command lines. The producer checks the SDK identifier, build, library stubs and Dart's existing minimum SDK version of 14.0.

Keep full Xcode active and the synced engine platform and toolchain paths pointed at that installation. The engine uses that Xcode toolchain for Swift. The producer verifies the generated GN configuration and records the resolved SDK path, version, build, metadata digests and active Xcode in `operator-receipt.json`.

### Select an external Metal toolchain

Supply `--metal-toolchain-path "$metal_toolchain"` and `--metal-toolchain-sha256 "$metal_manifest_sha256"` together. Use the absolute path to an operator-approved Apple `Metal.xctoolchain` and obtain the manifest digest from an independently verified source. Keep the toolchain and Xcode selection fixed during the build. The producer checks the full manifest and Apple code signatures and records the toolchain and shader SDK identities in `operator-receipt.json`.

The manifest is UTF-8. Sort the rows by the UTF-8 bytes of their relative POSIX paths. Separate fields with tabs and terminate each row with LF. Use the following fields in order.

| Entry | Fields |
| --- | --- |
| Regular file | Path, `F`, decimal `stat.S_IMODE`, byte size, SHA-256 of the file |
| Symbolic link | Path, `L`, decimal `stat.S_IMODE`, raw relative link target |

Omit directory rows and traverse only real directories. The producer rejects links that escape the toolchain. The SHA-256 of the manifest's complete byte stream is the value for `--metal-toolchain-sha256`.

The Darwin engine shader action uses the active Xcode macOS SDK, which the producer resolves and pins in GN. In the focused Ninja checks, Xcode 27.0 supplied the macOS 27.0 shader SDK. Use `--mac-sdk-path` to select macOS 14.0 for Dart and the engine C and C++ builds. The action keeps its module cache under the engine GN output. With both Metal options omitted, Impeller uses its default `xcrun` compiler command.

Focused Ninja builds passed for both debug and release Metal shaders with these inputs, including the release `.metallibsym`. The full producer and signed transfer are still pending.

## Install and resolve the signed artifacts

For this validation, run the root installation commands inside the duplicated macOS guest once its virtual disk is backed by TonyCL6APFS. The guest's boot Data volume then resides on the required external storage. The physical Mac's boot Data volume is on its internal disk. [Storage correction](HARDENING_STORAGE_CORRECTION_20261204.md) · [External signing guide](HARDENING_P4_EXTERNAL_SIGNING.md)

Provision `installer-selection.json`, `local-scope.json`, `signer-trust.json` and `release-trust.json` on the running macOS boot Data volume through the operator's root-controlled path, outside the transfer and installation trees. The installation also belongs on boot Data. Use a root installer and enroll an existing non-root build account by numeric UID. The build account needs search access through the ancestors of the managed root. Use real paths such as `/Library/...`, with no symlink aliases. The transfer store, producer build directory, and producer SDK input can use other supported storage.

Prepare a source archive from the reviewed workspace revision as your ordinary account. The installer needs both its local Python modules in `scripts/` and its schemas in `docs/schemas/`.

```sh
git archive --format=tar "$reviewed_revision" scripts docs/schemas > "$installer_source_tar"
```

Use a fresh absolute `$installer_code` path under a root-controlled boot Data directory. Set `$reviewed_archive_sha256` to the digest of the source archive from the review. Run the following from a trusted operator shell. It checks the code parent before creating the directory, verifies the root-owned archive copy before extraction, and checks the staged scripts and the versioned Apple Command Line Tools Python before the first installer import.

```sh
/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C \
  /bin/sh -eu -s -- "$installer_code" "$installer_source_tar" "$reviewed_archive_sha256" \
  "$protected_installs" "$operator" "$private_parent/transfer/store" "$build_uid" <<'INSTALL'
umask 022
test "$(/usr/bin/uname -m)" = arm64

boot_mount() {
  /usr/bin/env -i LC_ALL=C /usr/bin/perl -T -e '
$ENV{"PATH"} = "/usr/bin:/bin";

sub read_boot_mount {
    my ($path) = @_;
    my $buffer = "\0" x 2168;
    CORE::syscall(345, $path, $buffer) == 0 or die "Cannot inspect Apple mount\n";
    my ($owner, $flags, $extended) = map { unpack("L", substr($buffer, $_, 4)) } (56, 64, 2136);
    substr($buffer, 72, 5) eq "apfs\0" && $owner == 0 &&
        ($flags & 0x1000) && !($flags & 0x200000) or die "Invalid Apple mount\n";
    return [substr($buffer, 48, 8), $flags, $extended];
}

sub boot_mounts {
    $^O eq "darwin" && length(pack("J", 0)) == 8 or die "Unsupported Apple mount layout\n";
    my $system = read_boot_mount("/");
    my $data = read_boot_mount("/System/Volumes/Data");
    ($system->[1] & 0x4001) == 0x4001 && ($data->[2] & 1) && $system->[0] ne $data->[0]
        or die "Cannot identify the Apple boot mounts\n";
    return ($system->[0], $data->[0]);
}

sub require_boot_mount {
    my ($role, $path, $system, $data) = @_;
    ($role eq "D" || $role eq "A") && $path =~ m{\A(/[^\x00]*)\z}
        or die "Invalid Apple mount path\n";
    $path = $1;
    $path eq "/" || ($path !~ m{//|/\.\.?(?:/|\z)|/\z}) or die "Invalid Apple mount path\n";
    my @info = lstat($path);
    @info && (-d _ || ($role eq "D" && -f _)) or die "Invalid Apple mount object: $path\n";
    my $mount = read_boot_mount($path);
    ($mount->[0] eq $data && ($mount->[2] & 1)) ||
        ($role eq "A" && $mount->[0] eq $system && ($mount->[1] & 0x4001) == 0x4001)
        or die "Apple path is outside the boot Data volume: $path\n";
}

sub check_tree_acls {
    return unless @_;
    open(my $acl, "-|", "/bin/ls", "-lde", @_) or die "Cannot inspect Python tree permissions\n";
    while (<$acl>) {
        /^\s+\d+: .*\ballow\b.*\b(?:write\w*|append|delete\w*|add_file|add_subdirectory|chown)\b/
            and die "Python tree grants write or replacement access\n";
    }
    close($acl) or die "Cannot inspect Python tree permissions\n";
}

sub check_python_tree {
    my ($root, @mounts) = @_;
    require_boot_mount("D", $root, @mounts);
    my (@pending, @acl, %real, %links);
    push @pending, $root;
    while (@pending) {
        my $path = pop @pending;
        $path =~ m{\A(/[^\x00]*)\z} or die "Invalid Python tree path\n";
        $path = $1;
        my @info = lstat($path);
        @info && $info[4] == 0 or die "Python tree path must be root-owned: $path\n";
        push @acl, $path;
        if (@acl == 128) {
            check_tree_acls(@acl);
            @acl = ();
        }
        my $kind = $info[2] & 0170000;
        if ($kind == 0120000) {
            my $target = readlink($path);
            defined($target) && $target !~ m{\A/} or die "Expected a relative Python tree link: $path\n";
            $links{$path} = $target;
            next;
        }
        my $directory = $kind == 0040000;
        ($directory || $kind == 0100000) && !($info[2] & 0022)
            or die "Unprotected Python tree path: $path\n";
        $real{$path} = $directory ? "D" : "F";
        require_boot_mount("D", $path, @mounts);
        next unless $directory;
        opendir(my $dir, $path) or die "Cannot inspect Python tree directory: $path\n";
        push @pending, map { "$path/$_" } grep { $_ ne "." && $_ ne ".." } readdir($dir);
        closedir($dir) or die "Cannot inspect Python tree directory: $path\n";
    }
    check_tree_acls(@acl);
    for my $path (keys %links) {
        my @parts = split(m{/}, substr($path, length($root) + 1));
        pop @parts;
        my @target = split(m{/}, $links{$path});
        my $limit = 40;
        while (@target) {
            my $part = shift @target;
            next if $part eq ".";
            if ($part eq "..") {
                @parts or die "Python link leaves its protected tree: $path\n";
                pop @parts;
                next;
            }
            my $next = join("/", $root, @parts, $part);
            if (exists $links{$next}) {
                --$limit or die "Python tree link cycle: $path\n";
                unshift @target, split(m{/}, $links{$next});
            } else {
                $real{$next} && (!@target || $real{$next} eq "D")
                    or die "Python tree link target is missing: $path\n";
                push @parts, $part;
            }
        }
    }
}

@ARGV && @ARGV % 2 == 0 or die "Missing Apple mount paths\n";
my @mounts = boot_mounts();
while (@ARGV) {
    my ($role, $path) = (shift @ARGV, shift @ARGV);
    if ($role eq "T") {
        check_python_tree($path, @mounts);
    } else {
        require_boot_mount($role, $path, @mounts);
    }
}
' -- "$@"
}

require_node() (
  path=$1 role=$2 kind=$3
  test ! -L "$path"
  if [ "$kind" = directory ]; then test -d "$path"; else test -f "$path"; fi
  boot_mount "$role" "$path"
  owner_mode=$(/usr/bin/stat -f '%u %p' "$path")
  set -- $owner_mode
  test "$#" = 2
  test "$1" = 0
  case "$2" in ''|*[!0-7]*) exit 1 ;; esac
  if [ "$((0$2 & 022))" != 0 ]; then
    test "$role" = A
    test "$((0$2 & 01000))" != 0
  fi
  acl=$(/bin/ls -lde "$path")
  printf '%s\n' "$acl" | /usr/bin/awk '
    /^[[:space:]]+[0-9]+: / && / allow / &&
    /[ ,](write[[:alnum:]_]*|append|delete[[:alnum:]_]*|add_file|add_subdirectory|chown)([ ,]|$)/ { reject = 1 }
    END { exit reject }
  '
)

require_path() (
  path=$1 kind=$2
  case "$path" in /*) ;; *) exit 1 ;; esac
  case "$path/" in *'//'*|*'/./'*|*'/../'*) exit 1 ;; esac
  require_node / A directory
  prefix= rest=${path#/}
  while [ "${rest#*/}" != "$rest" ]; do
    prefix=$prefix/${rest%%/*}
    require_node "$prefix" A directory
    rest=${rest#*/}
  done
  require_node "$path" D "$kind"
)

code=$1 archive=$2 expected_sha=$3 managed=$4 operator=$5 transfer=$6 uid=$7
case "$archive" in /*) ;; *) exit 1 ;; esac
case "$code/" in *'//'*|*'/./'*|*'/../'*) exit 1 ;; esac
test "${#expected_sha}" = 64
case "$expected_sha" in *[!0-9a-f]*) exit 1 ;; esac
require_path "${code%/*}" directory
/bin/mkdir -m 0755 "$code"
/usr/sbin/chown root:wheel "$code"
require_path "$code" directory
/usr/bin/install -o root -g wheel -m 0444 "$archive" "$code/source.tar"
require_path "$code/source.tar" file
actual_sha=$(cd "$code" && /usr/bin/shasum -a 256 source.tar)
test "${actual_sha%% *}" = "$expected_sha"
/usr/bin/tar --no-same-owner --no-same-permissions -xf "$code/source.tar" -C "$code"
require_path "$code/scripts/install_toolchain.py" file
require_path "$code/docs/schemas" directory
boot_mount T "$code/scripts" T "$code/docs/schemas"

developer=/Library/Developer/CommandLineTools
versions=$developer/Library/Frameworks/Python3.framework/Versions
require_path "$versions" directory
version=$(/usr/bin/readlink "$versions/Current")
case "$version" in ''|*[!0-9.]*|.*|*.|*.*.*) exit 1 ;; esac
python_home=$versions/$version
python=$python_home/bin/python$version
require_path "$python_home" directory
boot_mount T "$python_home"
require_path "$python" file
require_path "$python_home/Python3" file
require_path "$python_home/lib/python$version" directory
require_path "$python_home/lib/python$version/lib-dynload" directory

DEVELOPER_DIR=$developer "$python" -I -S -B -c '
import pathlib
import runpy
import sys

script = pathlib.Path(sys.argv.pop(1))
sys.path.insert(0, str(script.parent))
runpy.run_path(str(script), run_name="__main__")
' "$code/scripts/install_toolchain.py" \
  --host darwin-arm64 --offline \
  --managed-root "$managed" \
  --selection "$operator/installer-selection.json" \
  --signer-trust "$operator/signer-trust.json" \
  --release-trust "$operator/release-trust.json" \
  --local-scope "$operator/local-scope.json" \
  --bundle "$transfer" --apple-build-uid "$uid"
INSTALL
```

The installer verifies private copies of the transfer archives and publishes the complete payload atomically. The root-owned installation contains the Dart SDK, common platform dills, host tools, ARM64 release framework and tools, Flutter packages, Material Fonts and patch tool. The ARM64 release archive is projected into `flutter/bin/cache/artifacts/engine/darwin-x64-release` for CocoaPods. Managed directories and executables have mode `0755`, and other files have mode `0644`.

For the interpreter lifecycle, use the same protected selection, signer policy and local scope. The lifecycle authenticates the disposable signing store's release root and trust bundle against those protected inputs before using either. The build account keeps its private signing store under the existing caller-owned policy.

Run Flutter and Shorebird as the enrolled build account. Its writable directory is `flutter/bin/cache/shorebird/state`, owned by that UID with mode `0700`. The installer inventory skips the contents of `state` and includes the protected payload, cache authority and root-owned `flutter/bin/cache/shorebird/layout` file (mode `0644`). The launcher uses that file’s inventory entry to recognize the protected parent directory. The commands below verify the installed payload and resolve the canonical tool files offline.

```sh
"$install/flutter/bin/flutter" --no-version-check precache --macos --offline
"$install/flutter/bin/flutter" --no-version-check shorebird-resolve-artifacts \
  --offline --tool macos-full-engine --host darwin-arm64 --target arm64
"$install/flutter/bin/flutter" --no-version-check shorebird-resolve-artifacts \
  --offline --tool macos-full-gen-snapshot --host darwin-arm64 --target arm64
"$install/flutter/bin/flutter" --no-version-check shorebird-resolve-artifacts \
  --offline --tool patch --host darwin-arm64
```

Run `flutter pub get --offline` with the installed Flutter in the application project before staging a release. The enrolled account needs the application's locked packages and CocoaPods dependencies available locally. Flutter build-time Pub resolution uses its offline mode.

Use the installed `shorebird` executable and the application's full-replacement interpreter policy for release staging. The CLI and Flutter verify the selected regular engine, snapshot compiler and PRODUCT dill against signed members, confirm the Dart compiler and runtime, and compute the host ABI from the actual bytes. The managed scope requires an explicit ARM64 release and rejects alternate modes, architectures and local-engine overrides before baseline compilation. The Flutter compiler invocation reserves the pinned frontend, SDK root and PRODUCT dill. Follow the Apple provider guide for the Developer ID distribution profile, strict Hardened Runtime signing and app-scoped installation enrollment. [Apple provider guide](HARDENING_P4_APPLE_PROVIDER.md)

For repair, stop all users of the installation and rerun the installer with the same producer scope and build UID, adding `--repair --quiesced`. The installer replaces damaged payloads atomically and initializes a fresh state directory. Python installer fixtures check archive and inventory validation. A distinct root installer and enrolled build account still need a live permission and application lifecycle run.
