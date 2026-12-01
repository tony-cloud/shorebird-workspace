#!/usr/bin/env bash
# Sign the engine-keyed catalog for the legacy development mirror.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 3 ]]; then
  echo "usage: $0 MIRROR_ROOT ENGINE_REVISION CUSTOM_BASE_URL" >&2
  exit 64
fi
if [[ "${OPEN_SHOREBIRD_ARTIFACT_CATALOG_PROFILE:-legacy}" != legacy ||
      -n "${OPEN_SHOREBIRD_ARTIFACT_CATALOG_SIGNING_KEY:-}" ]]; then
  echo "error: legacy mirror inputs lack authenticated producer records; use artifact_producer.py stage for hardened catalogs" >&2
  exit 64
fi

mirror_root="$1"
engine_revision="$2"
catalog="$mirror_root/shorebird/$engine_revision/artifact-catalog.v1.json"
python3 "$ROOT/scripts/artifact_catalog.py" generate \
  --mirror-root "$mirror_root" --engine-revision "$engine_revision" \
  --custom-base-url "$3" --workspace-root "$ROOT" --output "$catalog"

message="The legacy mirror is signed with the DEVELOPMENT-ONLY key. Hardened releases require catalog v4 and authenticated producer records."
if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
  echo "::warning title=Development-signed artifact catalog::$message"
fi
echo "warning: $message" >&2
python3 "$ROOT/scripts/artifact_catalog.py" sign \
  --catalog "$catalog" --key "$ROOT/scripts/testdata/artifact-catalog-signing-key.DEVELOPMENT-ONLY.pem"
python3 "$ROOT/scripts/artifact_catalog.py" verify \
  --catalog "$catalog" --signature "$catalog.sig" --engine-revision "$engine_revision"
"$ROOT/scripts/write_sha256.sh" "$catalog"
"$ROOT/scripts/write_sha256.sh" "$catalog.sig"
