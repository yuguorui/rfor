#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="${1:-$REPO_ROOT/target/macos-ne}"
APP_NAME="${RFOR_APP_NAME:-rfor}"
APP_BUNDLE="$OUT_DIR/${APP_NAME}.app"

APP_ID="${RFOR_APP_ID:-yuguorui.RforApp}"
EXT_ID="${RFOR_EXT_ID:-${APP_ID}.RforExtension}"
TEAM_ID="${RFOR_TEAM_ID:-A5N6H2WBUU}"
VERSION="${RFOR_VERSION:-0.7.1}"
BUILD_NUMBER="${RFOR_BUILD_NUMBER:-23}"
UNIVERSAL="${RFOR_UNIVERSAL:-0}"
HOST_ARCH="$(uname -m)"

EXT_BUNDLE="$APP_BUNDLE/Contents/Library/SystemExtensions/$EXT_ID.systemextension"

export MACOSX_DEPLOYMENT_TARGET=13.0
HEADER="$REPO_ROOT/macos/rfor-ne-ffi/include/rfor_ne.h"

build_rust_ffi() {
  local target_triple="$1"
  echo "=== Building librfor_ne_ffi.a ($target_triple, release) ==="
  cargo build \
    --manifest-path "$REPO_ROOT/macos/rfor-ne-ffi/Cargo.toml" \
    --release \
    --target "$target_triple"
}

if [ "$UNIVERSAL" = "1" ]; then
  if ! rustup target list --installed | grep -q '^x86_64-apple-darwin$'; then
    echo "ERROR: RFOR_UNIVERSAL=1 requires Rust target x86_64-apple-darwin." >&2
    echo "Run: rustup target add x86_64-apple-darwin" >&2
    exit 1
  fi
  if ! rustup target list --installed | grep -q '^aarch64-apple-darwin$'; then
    echo "ERROR: RFOR_UNIVERSAL=1 requires Rust target aarch64-apple-darwin." >&2
    echo "Run: rustup target add aarch64-apple-darwin" >&2
    exit 1
  fi
  build_rust_ffi "aarch64-apple-darwin"
  build_rust_ffi "x86_64-apple-darwin"
  STATICLIB_ARM64="$REPO_ROOT/macos/rfor-ne-ffi/target/aarch64-apple-darwin/release/librfor_ne_ffi.a"
  STATICLIB_X64="$REPO_ROOT/macos/rfor-ne-ffi/target/x86_64-apple-darwin/release/librfor_ne_ffi.a"
else
  echo "=== Building librfor_ne_ffi.a (release, $HOST_ARCH) ==="
  cargo build --manifest-path "$REPO_ROOT/macos/rfor-ne-ffi/Cargo.toml" --release
  STATICLIB_HOST="$REPO_ROOT/macos/rfor-ne-ffi/target/release/librfor_ne_ffi.a"
fi

rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources" "$EXT_BUNDLE/Contents/MacOS" "$EXT_BUNDLE/Contents/Resources"

# Bundle default geosite.dat and geoip.dat into the extension Resources so
# sysextd stages them alongside the extension for out-of-the-box Geo routing.
GEO_CACHE_DIR="${RFOR_GEO_DIR:-$REPO_ROOT/target/geo-cache}"
mkdir -p "$GEO_CACHE_DIR"
for geo_file in geosite.dat geoip.dat; do
  if [ ! -f "$GEO_CACHE_DIR/$geo_file" ]; then
    echo "=== Fetching default $geo_file (Loyalsoldier/v2ray-rules-dat) ==="
    tmp_geo="$GEO_CACHE_DIR/${geo_file}.tmp.$$"
    tmp_sha="$GEO_CACHE_DIR/${geo_file}.sha256sum.tmp.$$"
    trap 'rm -f "$tmp_geo" "$tmp_sha"' EXIT
    curl -fsSL -L -o "$tmp_geo" \
      "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/$geo_file"
    curl -fsSL -L -o "$tmp_sha" \
      "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/${geo_file}.sha256sum"
    expected_sha="$(awk '{print $1}' "$tmp_sha" | tr 'A-F' 'a-f')"
    actual_sha="$(shasum -a 256 "$tmp_geo" | awk '{print $1}' | tr 'A-F' 'a-f')"
    if [ -z "$expected_sha" ] || [ "$expected_sha" != "$actual_sha" ]; then
      echo "ERROR: SHA-256 mismatch for $geo_file (expected=$expected_sha actual=$actual_sha)" >&2
      rm -f "$tmp_geo" "$tmp_sha"
      exit 1
    fi
    rm -f "$tmp_sha"
    mv -f "$tmp_geo" "$GEO_CACHE_DIR/$geo_file"
    trap - EXIT
  fi
  cp "$GEO_CACHE_DIR/$geo_file" "$EXT_BUNDLE/Contents/Resources/$geo_file"
done

ICON_SRC="$SCRIPT_DIR/Resources/AppIcon.png"
if [ -f "$ICON_SRC" ]; then
  echo "=== Generating Apple HIG squircle AppIcon.icns ==="
  ICON_WORK="$OUT_DIR/icon-build"
  ICONSET="$ICON_WORK/AppIcon.iconset"
  rm -rf "$ICON_WORK"
  mkdir -p "$ICONSET"
  SQUIRCLE_PNG="$ICON_WORK/squircle-1024.png"
  swift - "$ICON_SRC" "$SQUIRCLE_PNG" <<'SWIFT'
import AppKit
import Foundation

let srcPath = CommandLine.arguments[1]
let dstPath = CommandLine.arguments[2]
guard let srcImg = NSImage(contentsOfFile: srcPath) else {
    fputs("Failed to load \(srcPath)\n", stderr)
    exit(1)
}

let canvasSize: CGFloat = 1024
let inset: CGFloat = 100
let iconRect = NSRect(x: inset, y: inset, width: canvasSize - inset * 2, height: canvasSize - inset * 2)
let radius: CGFloat = 185

let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil,
    pixelsWide: Int(canvasSize),
    pixelsHigh: Int(canvasSize),
    bitsPerSample: 8,
    samplesPerPixel: 4,
    hasAlpha: true,
    isPlanar: false,
    colorSpaceName: .deviceRGB,
    bytesPerRow: 0,
    bitsPerPixel: 0
)!
NSGraphicsContext.saveGraphicsState()
let ctx = NSGraphicsContext(bitmapImageRep: rep)!
NSGraphicsContext.current = ctx
ctx.imageInterpolation = .high

let shadow = NSShadow()
shadow.shadowOffset = NSSize(width: 0, height: -14)
shadow.shadowBlurRadius = 28
shadow.shadowColor = NSColor(calibratedWhite: 0, alpha: 0.32)
shadow.set()

let squircle = NSBezierPath(roundedRect: iconRect, xRadius: radius, yRadius: radius)
NSColor.black.setFill()
squircle.fill()

NSGraphicsContext.saveGraphicsState()
squircle.addClip()
srcImg.draw(in: iconRect, from: .zero, operation: .sourceOver, fraction: 1.0)
NSGraphicsContext.restoreGraphicsState()

NSColor(calibratedWhite: 1.0, alpha: 0.16).setStroke()
squircle.lineWidth = 3.0
squircle.stroke()

NSGraphicsContext.restoreGraphicsState()
guard let pngData = rep.representation(using: .png, properties: [:]) else {
    exit(1)
}
try pngData.write(to: URL(fileURLWithPath: dstPath))
SWIFT
  for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" "$SQUIRCLE_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    dbl=$((sz * 2))
    sips -z "$dbl" "$dbl" "$SQUIRCLE_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>$APP_ID</string>
  <key>CFBundleName</key><string>$APP_NAME</string>
  <key>CFBundleDisplayName</key><string>$APP_NAME</string>
  <key>CFBundleExecutable</key><string>$APP_NAME</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$BUILD_NUMBER</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

cat > "$EXT_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>$EXT_ID</string>
  <key>CFBundleName</key><string>RforExtension</string>
  <key>CFBundleExecutable</key><string>RforExtension</string>
  <key>CFBundlePackageType</key><string>SYSX</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$BUILD_NUMBER</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSSystemExtensionUsageDescription</key><string>rfor routes and filters per-application network traffic using a macOS transparent proxy system extension.</string>
  <key>NetworkExtension</key>
  <dict>
    <key>NEMachServiceName</key><string>$TEAM_ID.$EXT_ID</string>
    <key>NEProviderClasses</key>
    <dict>
      <key>com.apple.networkextension.app-proxy</key><string>RforExtension.TransparentProxyProvider</string>
    </dict>
  </dict>
</dict>
</plist>
EOF

cat > "$OUT_DIR/App.entitlements" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.application-identifier</key><string>$TEAM_ID.$APP_ID</string>
  <key>com.apple.developer.team-identifier</key><string>$TEAM_ID</string>
  <key>com.apple.developer.system-extension.install</key><true/>
  <key>com.apple.developer.networking.networkextension</key>
  <array><string>app-proxy-provider-systemextension</string></array>
  <key>com.apple.security.application-groups</key>
  <array><string>$TEAM_ID.$APP_ID</string></array>
</dict>
</plist>
EOF

cat > "$OUT_DIR/Ext.entitlements" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.application-identifier</key><string>$TEAM_ID.$EXT_ID</string>
  <key>com.apple.developer.team-identifier</key><string>$TEAM_ID</string>
  <key>com.apple.developer.networking.networkextension</key>
  <array><string>app-proxy-provider-systemextension</string></array>
  <key>com.apple.security.application-groups</key>
  <array><string>$TEAM_ID.$APP_ID</string></array>
</dict>
</plist>
EOF

compile_swift_app() {
  local arch="$1"
  local out_bin="$2"
  swiftc -O -target "${arch}-apple-macos13.0" \
    -module-name RforApp \
    "$SCRIPT_DIR/App/main.swift" \
    "$SCRIPT_DIR/App/RforGui.swift" \
    -framework AppKit \
    -framework SwiftUI \
    -framework NetworkExtension \
    -framework SystemExtensions \
    -o "$out_bin"
}

compile_swift_ext() {
  local arch="$1"
  local staticlib="$2"
  local out_bin="$3"
  swiftc -O -target "${arch}-apple-macos13.0" \
    -module-name RforExtension \
    -import-objc-header "$HEADER" \
    "$SCRIPT_DIR/Extension/TransparentProxyProvider.swift" \
    "$staticlib" \
    -framework NetworkExtension \
    -framework SystemExtensions \
    -framework Security \
    -framework CoreFoundation \
    -framework SystemConfiguration \
    -liconv \
    -o "$out_bin"
}

if [ "$UNIVERSAL" = "1" ]; then
  echo "=== Compiling ${APP_NAME} (Universal: arm64 + x86_64) ==="
  compile_swift_app "arm64" "$OUT_DIR/${APP_NAME}.arm64"
  compile_swift_app "x86_64" "$OUT_DIR/${APP_NAME}.x86_64"
  lipo -create "$OUT_DIR/${APP_NAME}.arm64" "$OUT_DIR/${APP_NAME}.x86_64" -output "$APP_BUNDLE/Contents/MacOS/${APP_NAME}"
  rm -f "$OUT_DIR/${APP_NAME}.arm64" "$OUT_DIR/${APP_NAME}.x86_64"

  echo "=== Compiling RforExtension (Universal: arm64 + x86_64) ==="
  compile_swift_ext "arm64" "$STATICLIB_ARM64" "$OUT_DIR/RforExtension.arm64"
  compile_swift_ext "x86_64" "$STATICLIB_X64" "$OUT_DIR/RforExtension.x86_64"
  lipo -create "$OUT_DIR/RforExtension.arm64" "$OUT_DIR/RforExtension.x86_64" -output "$EXT_BUNDLE/Contents/MacOS/RforExtension"
  rm -f "$OUT_DIR/RforExtension.arm64" "$OUT_DIR/RforExtension.x86_64"
else
  echo "=== Compiling ${APP_NAME} ($HOST_ARCH) ==="
  compile_swift_app "$HOST_ARCH" "$APP_BUNDLE/Contents/MacOS/${APP_NAME}"

  echo "=== Compiling RforExtension ($HOST_ARCH, linking librfor_ne_ffi.a) ==="
  compile_swift_ext "$HOST_ARCH" "$STATICLIB_HOST" "$EXT_BUNDLE/Contents/MacOS/RforExtension"
fi

if [ -n "${RFOR_APP_PROFILE:-}" ]; then
  echo "=== Embedding App provisioning profile ==="
  cp "$RFOR_APP_PROFILE" "$APP_BUNDLE/Contents/embedded.provisionprofile"
fi

if [ -n "${RFOR_EXT_PROFILE:-}" ]; then
  echo "=== Embedding Extension provisioning profile ==="
  cp "$RFOR_EXT_PROFILE" "$EXT_BUNDLE/Contents/embedded.provisionprofile"
fi

if [ -n "${RFOR_SIGN_IDENTITY:-}" ]; then
  SIGN_FLAGS=(--force --sign "$RFOR_SIGN_IDENTITY")
  if [ -n "${RFOR_SIGN_KEYCHAIN:-}" ]; then
    SIGN_FLAGS+=(--keychain "$RFOR_SIGN_KEYCHAIN")
  fi
  if [ "${RFOR_LOCAL_DEV_SIGN:-0}" = "1" ]; then
    SIGN_FLAGS+=(--timestamp=none)
  else
    SIGN_FLAGS+=(--options runtime --timestamp)
  fi

  echo "=== Signing RforExtension with $RFOR_SIGN_IDENTITY ==="
  codesign "${SIGN_FLAGS[@]}" --entitlements "$OUT_DIR/Ext.entitlements" "$EXT_BUNDLE"

  echo "=== Signing ${APP_NAME}.app with $RFOR_SIGN_IDENTITY ==="
  codesign "${SIGN_FLAGS[@]}" --entitlements "$OUT_DIR/App.entitlements" "$APP_BUNDLE"

  echo "=== Verifying codesign ==="
  codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"
fi

echo "Built $APP_BUNDLE successfully (version=$VERSION build=$BUILD_NUMBER universal=$UNIVERSAL)"
