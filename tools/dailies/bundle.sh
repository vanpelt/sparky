#!/bin/zsh
# Build Dailies.app (release) from the Swift package and open it.
#   ./bundle.sh          build + open
#   ./bundle.sh --no-open
#   ./bundle.sh --notarize   Developer ID signed, notarized and stapled (see "Signing" below)
set -euo pipefail
open_app=1 notarize=0
for a in "$@"; do
  case "$a" in
    --no-open) open_app=0 ;;
    --notarize) notarize=1 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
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

# The app runs tools/resolve/resolve.py with uv: remember where both are. Not in CI, whose paths mean
# nothing on another Mac: a release build uses the checkout the last local build recorded (ToolPaths).
paths=""
if [[ -z "${CI:-}" ]]; then
  paths="  <key>DailiesTools</key><string>$(cd .. && pwd)</string>
  <key>DailiesUV</key><string>$(command -v uv || true)</string>"
fi
version="${DAILIES_VERSION:-0.1}"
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
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>${DAILIES_BUILD:-1}</string>
  <key>LSMinimumSystemVersion</key><string>27.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
$paths
</dict>
</plist>
PLIST
plutil -lint "$app/Contents/Info.plist" "$app/Contents/Library/LaunchAgents/"*.plist >/dev/null

# Signing, as prfect's macos/build.sh does it:
#   default                         an "Apple Development" certificate from your keychain (by hash: two can
#                                   share a name), else ad hoc. A certificate keeps the app's identity the
#                                   same across rebuilds, so "Mount at login" and macOS's privacy OKs survive.
#   DAILIES_SIGN_ID="Developer ID Application: …"   signed for distribution (hardened runtime, timestamp)
#   DAILIES_NOTARY_PROFILE=dailies  …and notarized + stapled (xcrun notarytool store-credentials dailies)
#   NOTARY_KEY, NOTARY_KEY_ID, NOTARY_ISSUER        notarize with an App Store Connect API key instead
#   --notarize                      both at once: the keychain's "Developer ID Application" certificate and the
#                                   notary profile "sparky" (the repo's shared App Store Connect key), unless set
if (( notarize )); then
  if [[ -z "${DAILIES_SIGN_ID:-}" ]]; then
    DAILIES_SIGN_ID="$(security find-identity -v -p codesigning 2>/dev/null | awk '/"Developer ID Application:/ {print $2; exit}')"
    [[ -n "$DAILIES_SIGN_ID" ]] || { echo "--notarize: no Developer ID Application certificate in the keychain" >&2; exit 1; }
  fi
  [[ -n "${NOTARY_KEY:-}" ]] || DAILIES_NOTARY_PROFILE="${DAILIES_NOTARY_PROFILE:-sparky}"
fi
dev_id="$(security find-identity -v -p codesigning 2>/dev/null | awk '/"Apple Development:/ {print $2; exit}')"
sign_id="${DAILIES_SIGN_ID:-${dev_id:--}}"
kind=release
[[ "$sign_id" == - ]] && kind=adhoc
[[ -n "${DAILIES_SIGN_ID:-}" ]] && security find-identity -v -p codesigning | grep -q "$sign_id.*Developer ID Application" && kind=release
[[ -n "$dev_id" && "$sign_id" == "$dev_id" || "$sign_id" == "Apple Development"* ]] && kind=dev
opts=(--force --sign "$sign_id")
if [[ "$sign_id" != - ]]; then
  opts+=(--options runtime)              # hardened runtime for any real identity
  [[ $kind == release ]] && opts+=(--timestamp)
fi
[[ -n "${DAILIES_SIGN_KEYCHAIN:-}" ]] && opts+=(--keychain "$DAILIES_SIGN_KEYCHAIN")
echo "signing ($kind)"
codesign "${opts[@]}" --identifier dev.sparky.dailies.cli "$app/Contents/MacOS/dailies-cli"
codesign "${opts[@]}" "$app"
codesign --verify --strict --deep "$app"

if [[ -n "${DAILIES_NOTARY_PROFILE:-}" || -n "${NOTARY_KEY:-}" ]]; then
  if [[ $kind != release ]]; then
    echo "notarizing needs a Developer ID Application certificate (DAILIES_SIGN_ID); this build is $kind" >&2
    exit 1
  fi
  echo "notarizing"
  zip=.build/Dailies-notarize.zip
  rm -f "$zip"
  ditto -c -k --keepParent "$app" "$zip"
  if [[ -n "${NOTARY_KEY:-}" ]]; then
    ../prfect/release/notarize.sh "$zip"
  else
    out=$(xcrun notarytool submit "$zip" --keychain-profile "$DAILIES_NOTARY_PROFILE" --wait --timeout 30m --output-format json)
    echo "$out"
    if [[ "$(echo "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')" != Accepted ]]; then
      xcrun notarytool log "$(echo "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')" \
        --keychain-profile "$DAILIES_NOTARY_PROFILE"
      exit 1
    fi
  fi
  xcrun stapler staple "$app"          # opens offline, no first-launch lookup
  rm -f "$zip"
  spctl -a -vv -t exec "$app"
fi
echo "built $app"
(( open_app )) && open "$app"
true
