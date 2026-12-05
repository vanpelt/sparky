#!/bin/zsh
# Build Dailies.app (release) from the Swift package and open it.
#   ./bundle.sh          build + open
#   ./bundle.sh --no-open
set -euo pipefail
cd "$(dirname "$0")"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"

swift build -c release --product Dailies
swift build -c release --product dailies-cli
app=.build/Dailies.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp .build/release/Dailies "$app/Contents/MacOS/Dailies"
# "Mount at login": the helper the launch agent runs, and the agent for SMAppService.
cp .build/release/dailies-cli "$app/Contents/MacOS/dailies-cli"
mkdir -p "$app/Contents/Library/LaunchAgents"
cp Resources/dev.sparky.dailies.r2mount.plist "$app/Contents/Library/LaunchAgents/"

# App icon: Resources/AppIcon.png (artwork on the 824/1024 macOS icon grid) -> .icns
iconset=.build/AppIcon.iconset
rm -rf "$iconset"; mkdir -p "$iconset"
for sz in 16 32 128 256 512; do
  sips -z $sz $sz Resources/AppIcon.png --out "$iconset/icon_${sz}x${sz}.png" >/dev/null
  sips -z $((sz * 2)) $((sz * 2)) Resources/AppIcon.png --out "$iconset/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/AppIcon.icns"

# The app runs tools/resolve/resolve.py with uv: remember where both are.
tools=$(cd .. && pwd)
uv=$(command -v uv || true)
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Dailies</string>
  <key>CFBundleDisplayName</key><string>Dailies</string>
  <key>CFBundleIdentifier</key><string>dev.sparky.dailies</string>
  <key>CFBundleExecutable</key><string>Dailies</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>27.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
  <key>DailiesTools</key><string>$tools</string>
  <key>DailiesUV</key><string>$uv</string>
</dict>
</plist>
PLIST
codesign --force --sign - "$app/Contents/MacOS/dailies-cli" >/dev/null 2>&1 || true
codesign --force --sign - "$app" >/dev/null 2>&1 || true
echo "built $app"
[[ "${1:-}" == "--no-open" ]] || open "$app"
