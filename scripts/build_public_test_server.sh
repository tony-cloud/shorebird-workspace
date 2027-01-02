#!/usr/bin/env bash
# Bundle the working-tree installer with binaries built from the recorded server.
set -euo pipefail
export LC_ALL=C TZ=UTC COPYFILE_DISABLE=1
export GIT_NO_LAZY_FETCH=1 GIT_OPTIONAL_LOCKS=0
umask 022

die() { printf 'build_public_test_server: %s\n' "$*" >&2; exit 1; }
git_read() { git --no-replace-objects -C "$@"; }
sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum < "$1"
  else
    shasum -a 256 < "$1"
  fi | awk '{print $1}'
}

[[ $# == 2 && $1 == --output && -n $2 ]] || die "usage: $0 --output <new-path>"
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
server=$root/shorebird-server
template=$root/scripts/public_test_server.sh
output=$2
[[ $output == /* ]] || output=$PWD/$output
name=${output##*/}
[[ -n $name && $name != *[$'\r\n\\']* ]] || die "invalid output name"
for path in "$output" "$output.sha256"; do
  [[ ! -e $path && ! -L $path ]] || die "output already exists: $path"
done
work=$(mktemp -d "${output%/*}/.server-build.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
source_dir=$work/source
payload=$work/payload
mkdir -p "$source_dir" "$payload/bin"

entry=$(git_read "$root" ls-tree HEAD -- shorebird-server)
[[ $entry =~ ^160000\ commit\ ([0-9a-f]+)$'\t'shorebird-server$ ]] ||
  die "workspace HEAD must record a shorebird-server gitlink"
revision=${BASH_REMATCH[1]}
[[ ! -L $server && -e $server/.git ]] || die "initialize the shorebird-server submodule first"
[[ $(git_read "$server" cat-file -t "$revision") == commit ]] || die "missing server commit"

# Read blobs directly. Checkout filters, export attributes and local edits must
# never change the source or the public pins used by this build.
pins=signing/server-update.trusted-keys
files=(Dockerfile go.mod go.sum LICENSE-MIT LICENSE-APACHE VERSION "$pins")
dirs=(cmd/server internal web)
git_read "$server" ls-tree -rz "$revision" -- "${files[@]}" "${dirs[@]}" > "$work/tree"
while IFS= read -r -d '' record; do
  meta=${record%%$'\t'*}
  path=${record#*$'\t'}
  [[ $meta == '100644 blob '* && $path =~ ^[A-Za-z0-9_./-]+$ && /$path != */.* ]] ||
    die "unexpected source entry: $path"
  target=$source_dir/$path
  mkdir -p "${target%/*}"
  git_read "$server" cat-file blob "${meta##* }" > "$target"
done < "$work/tree"
for path in "${files[@]}"; do
  [[ -f $source_dir/$path ]] || die "missing server file: $path"
done
for path in "${dirs[@]}"; do
  [[ -d $source_dir/$path ]] || die "missing server directory: $path"
done

decode=-d
if ! base64 -d </dev/null >/dev/null 2>&1; then decode=-D; fi
trusted=
key_ids=
# Bash read silently drops NUL bytes, which could normalize a malformed pin.
tr -d '\000' < "$source_dir/$pins" > "$work/pins"
cmp -s "$source_dir/$pins" "$work/pins" || die "invalid production pin file"
sed 's/^[[:space:]]*//;s/[[:space:]]*$//' "$work/pins" > "$work/entries"
while IFS= read -r key || [[ -n $key ]]; do
  [[ -n $key && $key != '#'* ]] || continue
  [[ $key =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "invalid production public key"
  printf '%s' "$key" | base64 "$decode" > "$work/key"
  [[ $(base64 < "$work/key") == "$key" ]] || die "noncanonical production public key"
  [[ $key != 'a0ZEK+btwcAvqSxqsi4jT7YFIVj9AecHhANwfESYE4w=' ]] ||
    die "refusing DEVELOPMENT-ONLY key"
  id=sha256:$(sha256 "$work/key")
  [[ ,$key_ids, != *",$id,"* ]] || die "duplicate production public key"
  trusted=${trusted:+$trusted,}$key
  key_ids=${key_ids:+$key_ids,}$id
done < "$work/entries"
[[ -n $trusted ]] || die "no production update signing keys configured"

# Match build_update_zip.py's prerelease and timestamp for this commit.
base=$(cat "$source_dir/VERSION")
[[ $base =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "expected stable VERSION"
git_read "$server" tag --list 'v*' > "$work/tags"
printf '%s\n' "$base" >> "$work/tags"
next=$(sed -nE 's/^v([0-9]+\.[0-9]+\.[0-9]+)$/\1/p' "$work/tags" |
  sort -t. -k1,1n -k2,2n -k3,3n | awk -F. 'END {printf "v%d.%d.%d", $1,$2,$3+1}')
epoch=$(git_read "$server" show -s --format=%ct "$revision")
format=+%Y-%m-%dT%H:%M:%SZ
built=$(date -u -d "@$epoch" "$format" 2>/dev/null || date -u -r "$epoch" "$format")
stamp=$(printf '%s' "$built" | tr -cd '0-9')
version=$next-dev.$stamp.g${revision:0:12}
printf '%s\n' "$version" > "$payload/VERSION"

module=github.com/shorebird-server/internal
flags="-s -w -X $module/version.Version=$version -X $module/version.BuildTime=$built -X $module/updater.TrustedKeys=$trusted"
(
  cd "$source_dir"
  export CGO_ENABLED=0 GOOS=linux GOTOOLCHAIN=go1.26.10 GOWORK=off GOFLAGS= GOENV=off
  unset GOAMD64 GOARM64 GOEXPERIMENT
  [[ $(go env GOVERSION) == go1.26.10 ]] || die "Go 1.26.10 required"
  for arch in amd64 arm64; do
    binary=$payload/bin/shorebird-server-linux-$arch
    GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=false -ldflags="$flags" -o "$binary" ./cmd/server
    [[ -s $binary ]] || die "missing linux/$arch binary"
    chmod 755 "$binary"
  done
  mv web LICENSE-MIT LICENSE-APACHE "$payload/"
)

(
  cd "$payload"
  # Normalize mtimes and ownership for the archive on both BSD and GNU tar.
  find bin web VERSION LICENSE-MIT LICENSE-APACHE -exec touch -t "${stamp:0:12}.${stamp:12}" {} +
  if tar --version | grep -q 'GNU tar'; then
    owner=(--owner=0 --group=0 --numeric-owner --sort=name)
  else
    owner=(--uid 0 --gid 0 --uname root --gname root)
  fi
  tar --format=ustar "${owner[@]}" -cf - bin web VERSION LICENSE-MIT LICENSE-APACHE |
    gzip -n > "$work/payload.tar.gz"
)
digest=$(sha256 "$work/payload.tar.gz")
{
  found=0
  while IFS= read -r line || [[ -n $line ]]; do
    case $line in
      '#@PAYLOAD_METADATA@')
        (( found == 0 )) || die "duplicate metadata marker"
        found=1
        printf "SB_VERSION='%s'\nSB_REVISION='%s'\nSB_SHA256='%s'\nSB_KEY_IDS='%s'\n" \
          "$version" "$revision" "$digest" "$key_ids"
        ;;
      '#@PAYLOAD@') die "unexpected payload marker" ;;
      *) printf '%s\n' "$line" ;;
    esac
  done < "$template"
  (( found == 1 )) || die "missing metadata marker"
  printf '#@PAYLOAD@\n'
  base64 < "$work/payload.tar.gz" | fold -w 76
  printf '\n'
} > "$work/installer"
chmod 755 "$work/installer"
sum=$(sha256 "$work/installer")
printf '%s  %s\n' "$sum" "$name" > "$work/checksum"
# Hard links publish complete files without overwriting an existing artifact.
ln "$work/installer" "$output"
ln "$work/checksum" "$output.sha256"
printf 'Wrote %s (%s, shorebird-server %s)\n' "$output" "$version" "$revision"
