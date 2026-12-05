#!/bin/bash
# Builds prfect.app: the menu-bar app, with the prfect binary (which runs
# prfectd) and its Secure Enclave helper inside.
#
#   ./build.sh                     ad-hoc signed, for this Mac: build/prfect.app
#   PRFECT_SIGN_ID="Developer ID Application: …" ./build.sh
#                                  signed for distribution (hardened runtime)
#   PRFECT_NOTARY_PROFILE=prfect ./build.sh
#                                  …and notarized (xcrun notarytool store-credentials prfect)
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-$(git describe --tags --match 'prfect-v*' --always --dirty 2>/dev/null | sed 's/^prfect-v//' || echo dev)}"
SIGN_ID="${PRFECT_SIGN_ID:--}"
APP=build/prfect.app
C="$APP/Contents"

rm -rf "$APP"
mkdir -p "$C/MacOS" "$C/Resources" "$C/Library/LaunchAgents"

echo "· prfect (Go)"
(cd .. && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "macos/$C/Resources/prfect" .)
echo "· prfect-se (the Secure Enclave helper)"
xcrun swiftc -O -o "$C/Resources/prfect-se" ../se.swift
echo "· the app"
swift build -c release --arch arm64 --arch x86_64 >/dev/null 2>&1 || swift build -c release
BIN="$(swift build -c release --show-bin-path 2>/dev/null)/PrfectApp"
[ -x "$BIN" ] || BIN="$(ls -d .build/apple/Products/Release/PrfectApp .build/release/PrfectApp 2>/dev/null | head -1)"
cp "$BIN" "$C/MacOS/PrfectApp"
echo "· the icon"
rm -rf build/AppIcon.iconset
swift icon.swift build/AppIcon.iconset
iconutil -c icns -o "$C/Resources/AppIcon.icns" build/AppIcon.iconset
sed "s/VERSION/$VERSION/g" Resources/Info.plist > "$C/Info.plist"
cp Resources/sh.cvp.prfect.app.daemon.plist "$C/Library/LaunchAgents/"
plutil -lint "$C/Info.plist" "$C/Library/LaunchAgents/"*.plist >/dev/null

echo "· signing ($([ "$SIGN_ID" = - ] && echo ad-hoc || echo "$SIGN_ID"))"
opts=(--force --sign "$SIGN_ID")
[ "$SIGN_ID" != - ] && opts+=(--options runtime --timestamp)
codesign "${opts[@]}" "$C/Resources/prfect-se"
codesign "${opts[@]}" "$C/Resources/prfect"
codesign "${opts[@]}" --entitlements Resources/prfect.entitlements "$APP"
codesign --verify --strict "$APP"

if [ -n "${PRFECT_NOTARY_PROFILE:-}" ]; then
  echo "· notarizing"
  ditto -c -k --keepParent "$APP" build/prfect.zip
  xcrun notarytool submit build/prfect.zip --keychain-profile "$PRFECT_NOTARY_PROFILE" --wait
  xcrun stapler staple "$APP"
  rm build/prfect.zip
fi
echo "✓ $APP ($VERSION)"
