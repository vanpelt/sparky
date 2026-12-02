#!/bin/zsh
# Build Nod.app (release) from the Swift package and open it.
#   ./bundle.sh          build + open
#   ./bundle.sh --no-open
set -euo pipefail
cd "$(dirname "$0")"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"

swift build -c release --product Nod
app=.build/Nod.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp .build/release/Nod "$app/Contents/MacOS/Nod"

# App icon: Resources/AppIcon.png (regenerate with Scripts/make-icon.swift) -> .icns
iconset=.build/AppIcon.iconset
rm -rf "$iconset"; mkdir -p "$iconset"
for sz in 16 32 128 256 512; do
  sips -z $sz $sz Resources/AppIcon.png --out "$iconset/icon_${sz}x${sz}.png" >/dev/null
  sips -z $((sz * 2)) $((sz * 2)) Resources/AppIcon.png --out "$iconset/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/AppIcon.icns"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Nod</string>
  <key>CFBundleDisplayName</key><string>Nod</string>
  <key>CFBundleIdentifier</key><string>dev.sparky.nod</string>
  <key>CFBundleExecutable</key><string>Nod</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>26.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.photography</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
  <key>NSBluetoothAlwaysUsageDescription</key><string>Nod uses Bluetooth to wake your camera and switch on its Wi-Fi.</string>
  <key>NSLocationUsageDescription</key><string>macOS only shows Wi-Fi network names to apps with Location access. Nod uses it to find your camera's network — never your location.</string>
  <key>NSLocationWhenInUseUsageDescription</key><string>macOS only shows Wi-Fi network names to apps with Location access. Nod uses it to find your camera's network — never your location.</string>
  <key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>
  <key>NSCameraUsageDescription</key><string>With your Pocket plugged in and in Webcam mode, Nod shows its picture over USB at up to 4K.</string>
  <key>NSLocalNetworkUsageDescription</key><string>Nod talks to your camera over its Wi-Fi network to show the live view and move the gimbal.</string>
</dict>
</plist>
PLIST
codesign --force --sign - "$app" >/dev/null 2>&1 || true
echo "built $app"
[[ "${1:-}" == "--no-open" ]] || open "$app"
