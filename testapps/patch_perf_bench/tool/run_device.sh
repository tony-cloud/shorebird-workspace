#!/bin/bash
# usage: run_device.sh LABEL OUTDIR [timeout_s]
# Give each launch a unique run ID so stale container files cannot pass.
set -u
L=$1; OUT=$2; T=${3:-240}
D=${BENCH_DEVICE:-00008132-000C396801D9001C}
B=${BENCH_BUNDLE:-org.tonycloud.patchPerfBench}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT" || exit 1
RUN=$(uuidgen) || exit 1
export DEVICECTL_CHILD_BENCH_RUN="$RUN"
TMP="$OUT/.$L.$RUN.tmp"
trap 'rm -f "$TMP"' EXIT
if [ -f "$OUT/$L.json" ]; then
  mv "$OUT/$L.json" "$OUT/$L.json.previous" || exit 1
fi
# Device launches sometimes omit child environment variables. Stage the same
# UUID in Documents and keep BENCH_RUN as a fallback if the file is absent.
printf '%s\n' "$RUN" >"$TMP" || exit 1
xcrun devicectl device copy to --timeout 15 --device "$D" --domain-type appDataContainer --domain-identifier "$B" --source "$TMP" --destination Documents/bench_launch_id.txt >"$OUT/launch_$L.log" 2>&1 || { echo "Cannot stage launch ID, see $OUT/launch_$L.log"; exit 1; }
rm -f "$TMP" || exit 1
xcrun devicectl device process launch --timeout 30 --device "$D" --terminate-existing "$B" >>"$OUT/launch_$L.log" 2>&1 || { echo "Launch failed, see $OUT/launch_$L.log"; exit 1; }
end=$((SECONDS+T))
while [ $SECONDS -lt $end ]; do
  sleep 5
  NEW=$(xcrun devicectl device info files --timeout 10 --device "$D" --domain-type appDataContainer --domain-identifier "$B" --subdirectory Documents 2>/dev/null |
    grep -Eo "bench_[A-Za-z0-9_-]+_${RUN}\\.json" | head -1)
  if [ -n "$NEW" ]; then
    xcrun devicectl device copy from --timeout 15 --device "$D" --domain-type appDataContainer --domain-identifier "$B" --source "Documents/$NEW" --destination "$TMP" >/dev/null || exit 1
    python3 "$HERE/validate_frames.py" "$TMP" "$RUN" || { mv "$TMP" "$OUT/$L.json.invalid"; exit 1; }
    mv "$TMP" "$OUT/$L.json" || exit 1
    echo "OK $OUT/$L.json"
    exit 0
  fi
done
echo "Timeout waiting for $RUN. Unlock the device, dismiss dialogs and keep the benchmark visible. See $OUT/launch_$L.log."
exit 2
