#!/usr/bin/env bash
# Exercise the independently pinned installer and native Unix launchers.
set -euo pipefail
scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
fixtures="${1:?Pass the managed P2 fixture output directory.}"
shift
exec python3 "$scripts/test_install_toolchain.py" "$fixtures" "$@"
