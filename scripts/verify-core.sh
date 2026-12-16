#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
DF_BUILD_ROOT=${DF_BUILD_ROOT:-"$PWD/.build"}
export DF_BUILD_ROOT
export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-$DF_BUILD_ROOT/clang-cache}"
export SWIFTPM_MODULECACHE_OVERRIDE="${SWIFTPM_MODULECACHE_OVERRIDE:-$DF_BUILD_ROOT/module-cache}"
scripts/swift.sh build --target DroidFlowCore
bin_path=$(scripts/swift.sh build --show-bin-path)
if [ "${1:-}" = "--build-interop" ]; then
    swiftc -module-cache-path "$SWIFTPM_MODULECACHE_OVERRIDE" -I "$bin_path/Modules" \
        scripts/interop-peer.swift "$bin_path"/DroidFlowCore.build/*.swift.o -o "$DF_BUILD_ROOT/interop-peer"
    echo "$DF_BUILD_ROOT/interop-peer"
    exit 0
fi
swiftc -module-cache-path "$SWIFTPM_MODULECACHE_OVERRIDE" -I "$bin_path/Modules" \
    scripts/verify-core.swift "$bin_path"/DroidFlowCore.build/*.swift.o -o "$DF_BUILD_ROOT/verify-core"
"$DF_BUILD_ROOT/verify-core" "$PWD" "$@"
