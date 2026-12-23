WORKSPACE_ROOT="${WORKSPACE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
PERF_BENCH_ROOT="${PERF_BENCH_ROOT:-$WORKSPACE_ROOT/.agents/perf-bench}"
export E="${E:-/Volumes/TonySD2TAPFS/shorebird-validation-20261102-native-variants/ios-final-replay-clock-20261102}"
export FLUTTER_ROOT="${FLUTTER_ROOT:-$E/flutter}"
export PUB_CACHE="${PUB_CACHE:-$PERF_BENCH_ROOT/pub-cache}"
export PATH="$FLUTTER_ROOT/bin:$PATH"
export FLUTTER_SUPPRESS_ANALYTICS=true DART_SUPPRESS_ANALYTICS=true CI=true BOT=true
export SHOREBIRD_ENABLE_LEGACY_AOT_TOOLS=0
export SHOREBIRD_FLUTTER_STORAGE_BASE_URL=https://storage.googleapis.com
export TMPDIR="${TMPDIR:-$PERF_BENCH_ROOT/tmp/}"
