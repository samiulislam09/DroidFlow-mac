#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Override these paths for managed environments that restrict SwiftPM cache writes.
DF_BUILD_ROOT=${DF_BUILD_ROOT:-"$PWD/.build"}
export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-$DF_BUILD_ROOT/clang-cache}"
export SWIFTPM_MODULECACHE_OVERRIDE="${SWIFTPM_MODULECACHE_OVERRIDE:-$DF_BUILD_ROOT/module-cache}"
command_name=${1:-build}
if [ "$#" -gt 0 ]; then shift; fi
exec swift "$command_name" --disable-sandbox --scratch-path "$DF_BUILD_ROOT/scratch" --cache-path "$DF_BUILD_ROOT/cache" "$@"
