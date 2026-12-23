#!/usr/bin/env bash
# Build JSBench for iOS.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$HERE/build}"
if [ -d "$HOME/libs/root/usr/lib/x86_64-linux-gnu" ]; then
    export LD_LIBRARY_PATH="$HOME/libs/root/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
fi
MIN_IOS="${MIN_IOS:-26.0}"
TARGET="arm64-apple-ios${MIN_IOS}"
APP="$OUT/JSBench.app"

if command -v xcrun >/dev/null 2>&1; then
    SDK="${SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
    SWIFTC="${SWIFTC:-$(xcrun -f swiftc)}"
    CLANG="${CLANG:-$(xcrun -f clang)}"
else
    : "${SDK:?set SDK to an iPhoneOS SDK path}"
    SWIFTC="${SWIFTC:-swiftc}"
    CLANG="${CLANG:-clang}"
fi

if [ ! -d "$SDK" ]; then
    echo "SDK not found: $SDK" >&2
    exit 1
fi

rm -rf "$APP" "$OUT/obj"
mkdir -p "$APP" "$OUT/obj"

echo "sdk:    $SDK"
echo "target: $TARGET"

# ─── C / Objective-C flags ───
# Suppress noisy warnings (mach_port_destroy deprecated, C23 extensions, format args)
# Link frameworks needed by ExploitHarness.c (IOSurface, CoreVideo, Metal, etc.)
COMMON=(
    -target "$TARGET"
    -isysroot "$SDK"
    -O2
    -Wno-deprecated-declarations
    -Wno-c23-extensions
    -Wno-format-insufficient-args
    -framework IOSurface
    -framework CoreVideo
    -framework CoreMedia
    -framework Metal
    -framework QuartzCore
    -framework CoreGraphics
    -framework Accelerate
    -framework CommonCrypto
    -F "$SDK/System/Library/Frameworks"
)

echo "--- C / Objective-C"
"$CLANG" "${COMMON[@]}" -fPIC -c "$HERE/Sources/guard.c" -o "$OUT/obj/guard.o"
"$CLANG" "${COMMON[@]}" -fPIC -c "$HERE/Sources/IOKitBridge.c" -o "$OUT/obj/IOKitBridge.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -c "$HERE/Sources/Escape.m" -o "$OUT/obj/Escape.o"
"$CLANG" "${COMMON[@]}" -fblocks -c "$HERE/Sources/FigXPC.c" -o "$OUT/obj/FigXPC.o"
"$CLANG" "${COMMON[@]}" -fblocks -c "$HERE/Sources/XPCStream.c" -o "$OUT/obj/XPCStream.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/HIDBridge.c" -o "$OUT/obj/HIDBridge.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/IPCUAF.c" -o "$OUT/obj/IPCUAF.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/cgtrigger.c" -o "$OUT/obj/cgtrigger.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/HDRParseBridge.c" -o "$OUT/obj/HDRParseBridge.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/MallocTrace.c" -o "$OUT/obj/MallocTrace.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/DmStack.c" -o "$OUT/obj/DmStack.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/H264Probe.c" -o "$OUT/obj/H264Probe.o"
"$CLANG" "${COMMON[@]}" -x objective-c -fobjc-arc -fPIC -c "$HERE/Sources/ExploitHarness.m" -o "$OUT/obj/ExploitHarness.o"

SPTM=(-I "$HERE/Sources/SPTM")
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/kaslr_timing_oracle.m" -o "$OUT/obj/kaslr_timing_oracle.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/crash_guard.m" -o "$OUT/obj/crash_guard.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc "${SPTM[@]}" -c "$HERE/Sources/SPTM/SPTMKASLRBridge.m" -o "$OUT/obj/SPTMKASLRBridge.o"
"$CLANG" "${COMMON[@]}" -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/kaslr_decmpfs.c" -o "$OUT/obj/kaslr_decmpfs.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/kqueue_leak.m" -o "$OUT/obj/kqueue_leak.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/mach_exception_leak.m" -o "$OUT/obj/mach_exception_leak.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/procinfo_leak.m" -o "$OUT/obj/procinfo_leak.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/iosurface_race.m" -o "$OUT/obj/iosurface_race.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/SPTMLeaksBridge.m" -o "$OUT/obj/SPTMLeaksBridge.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/iosurface_uaf.m" -o "$OUT/obj/iosurface_uaf.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/iosurface_notify_uaf.m" -o "$OUT/obj/iosurface_notify_uaf.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/SPTMUAFBridge.m" -o "$OUT/obj/SPTMUAFBridge.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/handle_krw.m" -o "$OUT/obj/handle_krw.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/isurf_registry.m" -o "$OUT/obj/isurf_registry.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/entry_isurf_uaf.m" -o "$OUT/obj/entry_isurf_uaf.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/SPTM/isurf_uaf_bridge.c" -o "$OUT/obj/isurf_uaf_bridge.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/SPTM/scaler_raw.c" -o "$OUT/obj/scaler_raw.o"
"$CLANG" "${COMMON[@]}" -c "$HERE/Sources/SPTM/decmpfs.c" -o "$OUT/obj/decmpfs.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/h9_probe.c" -o "$OUT/obj/h9_probe.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/pgfree.m" -o "$OUT/obj/pgfree.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/scaler_pgf.m" -o "$OUT/obj/scaler_pgf.o"
"$CLANG" "${COMMON[@]}" "${SPTM[@]}" -c "$HERE/Sources/SPTM/primitives.c" -o "$OUT/obj/primitives.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc "${SPTM[@]}" -c "$HERE/Sources/SPTM/SPTMHandleBridge.m" -o "$OUT/obj/SPTMHandleBridge.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/creative_probes.m" -o "$OUT/obj/creative_probes.o"
"$CLANG" "${COMMON[@]}" -fobjc-arc -fblocks "${SPTM[@]}" -c "$HERE/Sources/SPTM/uaf_type_confusion.m" -o "$OUT/obj/uaf_type_confusion.o"
"$CLANG" "${COMMON[@]}" "${SPTM[@]}" -c "$HERE/Sources/SPTM/SPTMDecmpfsBridge.c" -o "$OUT/obj/SPTMDecmpfsBridge.o"

echo "--- Swift"
SWIFT_ARGS=(
    -parse-as-library -swift-version 5 -O -suppress-warnings
    -target "$TARGET" -sdk "$SDK"
    -I "$SDK/usr/lib/swift"
    -import-objc-header "$HERE/Sources/Bridging-Header.h"
    -framework UIKit -framework Foundation -framework Network
    -framework CoreGraphics -framework JavaScriptCore -framework Metal
    -framework IOKit -framework VideoToolbox -framework CoreMedia
    -framework CoreVideo -framework IOSurface -framework AVFoundation
    -framework QuartzCore -lz
)
if [ "$(uname -s)" != "Darwin" ]; then
    SWIFT_ARGS+=(-use-ld=lld)
fi
if [ -n "${TOOLCHAIN_RESOURCES:-}" ]; then
    SWIFT_ARGS+=(-resource-dir "$TOOLCHAIN_RESOURCES")
fi

"$SWIFTC" "${SWIFT_ARGS[@]}" -o "$APP/JSBench" \
    "$OUT/obj/guard.o" "$OUT/obj/IOKitBridge.o" "$OUT/obj/Escape.o" \
    "$OUT/obj/FigXPC.o" "$OUT/obj/XPCStream.o" "$OUT/obj/HIDBridge.o" \
    "$OUT/obj/HDRParseBridge.o" "$OUT/obj/MallocTrace.o" "$OUT/obj/DmStack.o" \
    "$OUT/obj/IPCUAF.o" "$OUT/obj/cgtrigger.o" "$OUT/obj/H264Probe.o" \
    "$OUT/obj/ExploitHarness.o" \
    "$OUT/obj/kaslr_timing_oracle.o" "$OUT/obj/crash_guard.o" \
    "$OUT/obj/SPTMKASLRBridge.o" "$OUT/obj/kaslr_decmpfs.o" \
    "$OUT/obj/SPTMDecmpfsBridge.o" "$OUT/obj/kqueue_leak.o" \
    "$OUT/obj/mach_exception_leak.o" "$OUT/obj/procinfo_leak.o" \
    "$OUT/obj/iosurface_race.o" "$OUT/obj/SPTMLeaksBridge.o" \
    "$OUT/obj/iosurface_uaf.o" "$OUT/obj/iosurface_notify_uaf.o" \
    "$OUT/obj/SPTMUAFBridge.o" "$OUT/obj/handle_krw.o" "$OUT/obj/isurf_registry.o" \
    "$OUT/obj/pgfree.o" "$OUT/obj/entry_isurf_uaf.o" "$OUT/obj/isurf_uaf_bridge.o" \
    "$OUT/obj/scaler_raw.o" "$OUT/obj/decmpfs.o" "$OUT/obj/h9_probe.o" \
    "$OUT/obj/scaler_pgf.o" "$OUT/obj/primitives.o" "$OUT/obj/SPTMHandleBridge.o" \
    "$OUT/obj/creative_probes.o" "$OUT/obj/uaf_type_confusion.o" \
    "$OUT/obj/BenchCore.o" \
    "$HERE/Sources/AppDelegate.swift" "$HERE/Sources/SceneDelegate.swift" \
    "$HERE/Sources/BenchCore.swift" "$HERE/Sources/BenchMode.swift" \
    "$HERE/Sources/ConsoleViewController.swift" "$HERE/Sources/CrashGuard.swift" \
    "$HERE/Sources/Surface.swift" "$HERE/Sources/JSBench.swift" \
    "$HERE/Sources/DoviProbe.swift" "$HERE/Sources/MediaProbe.swift" \
    "$HERE/Sources/Exec.swift" "$HERE/Sources/RemoteControl.swift"

echo "--- bundle"
cp "$HERE"/Sources/Icons/*.png "$APP/"
cp "$HERE/Sources/Info.plist" "$APP/Info.plist"
printf 'APPL????' > "$APP/PkgInfo"
chmod 755 "$APP/JSBench"

if [ -n "${CODESIGN_IDENTITY:-}" ]; then
    echo "--- sign"
    ENTITLEMENTS="${ENTITLEMENTS:-$HERE/JSBench.entitlements}"
    if [ -f "$ENTITLEMENTS" ]; then
        codesign --force --sign "$CODESIGN_IDENTITY" --timestamp=none \
            --entitlements "$ENTITLEMENTS" "$APP"
    else
        codesign --force --sign "$CODESIGN_IDENTITY" --timestamp=none "$APP"
    fi
fi

echo "--- result"
ls -lh "$APP"
