#!/bin/bash
# Only the legacy benchmark uses a disposable test key.
set -eu
F=$(cd "$(dirname "$0")/.." && pwd)/ios/Runner/AppDelegate.swift
KEY=$1; shift
[[ "$KEY" =~ ^[0-9a-fA-F]{64}$ ]] || exit 1
cp "$F" "$F.orig"
trap 'mv "$F.orig" "$F"' EXIT
sed -i '' -e "s/__PERF_KEY_HEX__/$KEY/" -e 's/#if LEGACY_BENCH_KEYS/#if true/g' "$F"
"$@"
