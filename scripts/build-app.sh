#!/bin/bash
# Compila macscan e crea MacScan.app (app nella barra dei menu con il comando incluso).
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${VERSION:-1.1.0}"
# Binario universale: Apple silicon e Intel
swift build -c release --arch arm64 --arch x86_64
BIN="$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)"
APP=build/MacScan.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/MacScanBar" "$APP/Contents/MacOS/MacScan"
cp "$BIN/macscan" "$APP/Contents/Resources/macscan"
cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>MacScan</string>
  <key>CFBundleDisplayName</key><string>MacScan</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleIdentifier</key><string>local.macscan.app</string>
  <key>CFBundleExecutable</key><string>MacScan</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
# Firma ad-hoc (per distribuirla serve una firma Developer ID e la notarizzazione).
codesign --force --sign - "$APP/Contents/Resources/macscan"
codesign --force --sign - "$APP"
ditto -c -k --keepParent "$APP" "build/MacScan-${VERSION}.zip"
shasum -a 256 "build/MacScan-${VERSION}.zip"
echo "Creato $APP e build/MacScan-${VERSION}.zip"
