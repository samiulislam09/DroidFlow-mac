#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
DF_BUILD_ROOT=${DF_BUILD_ROOT:-"$PWD/.build"}
export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-$DF_BUILD_ROOT/clang-cache}"
export SWIFTPM_MODULECACHE_OVERRIDE="${SWIFTPM_MODULECACHE_OVERRIDE:-$DF_BUILD_ROOT/module-cache}"
for arch in x86_64 arm64; do
    swift build --disable-sandbox --scratch-path "$DF_BUILD_ROOT/release-$arch" --cache-path "$DF_BUILD_ROOT/cache" --arch "$arch" -c release
done
mkdir -p dist
for product in DroidFlow CallAudioProbe; do
    bundle="dist/$product.app"
    mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources"
    xcrun lipo -create "$DF_BUILD_ROOT/release-x86_64/x86_64-apple-macosx/release/$product" "$DF_BUILD_ROOT/release-arm64/arm64-apple-macosx/release/$product" -output "$bundle/Contents/MacOS/$product"
    xcrun lipo "$bundle/Contents/MacOS/$product" -verify_arch x86_64 arm64
    cp "packaging/$product-Info.plist" "$bundle/Contents/Info.plist"
    cp LICENSE "$bundle/Contents/Resources/LICENSE"
    cp -R docs "$bundle/Contents/Resources/"
done
if [ "${1:-}" = "--dmg" ]; then
    hdiutil create -volname DroidFlow -srcfolder dist/DroidFlow.app -ov -format UDZO dist/DroidFlow-0.1.0-dev-universal.dmg
fi
printf '%s\n' 'Unsigned development bundles created in dist/. No public signing or notarization performed.'
