#!/bin/bash
# Builds prfect.app: the menu-bar app, with the prfect binary (which runs
# prfectd) and its Secure Enclave helper inside.
#
#   ./build.sh                     ad-hoc signed, for this Mac: build/prfect.app
#   PRFECT_SIGN_ID="Developer ID Application: …" ./build.sh
#                                  signed for distribution (hardened runtime)
#   PRFECT_NOTARY_PROFILE=prfect ./build.sh
#                                  …and notarized (xcrun notarytool store-credentials prfect)
#
# CI (.github/workflows/prfect-release.yml) signs from a temporary keychain
# and notarizes with an App Store Connect API key instead:
#   PRFECT_SIGN_KEYCHAIN           the keychain holding PRFECT_SIGN_ID
#   NOTARY_KEY, NOTARY_KEY_ID, NOTARY_ISSUER   as release/notarize.sh takes them
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-$(git describe --tags --match 'prfect-v*' --always --dirty 2>/dev/null | sed 's/^prfect-v//' || echo dev)}"
# With no PRFECT_SIGN_ID, an "Apple Development" certificate in your keychain
# signs it if there is one (else ad hoc). A certificate keeps the signature's
# identity the same across rebuilds, so the login item, and macOS's OK to
# script your browser, survive a rebuild; an ad-hoc one changes every time.
DEV_ID="$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Apple Development:/ {print $2; exit}')"
SIGN_ID="${PRFECT_SIGN_ID:-${DEV_ID:--}}"
APP=build/prfect.app
C="$APP/Contents"

rm -rf "$APP"
mkdir -p "$C/MacOS" "$C/Resources" "$C/Library/LaunchAgents"

T=build/tmp && rm -rf "$T" && mkdir -p "$T"
echo "· prfect (Go, universal)"
for arch in arm64 amd64; do
  (cd .. && CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "macos/$T/prfect-$arch" .)
done
lipo -create -output "$C/Resources/prfect" "$T/prfect-arm64" "$T/prfect-amd64"
echo "· prfect-se (the Secure Enclave helper, universal)"
for arch in arm64 x86_64; do
  xcrun swiftc -O -target "$arch-apple-macos13" -o "$T/prfect-se-$arch" ../se.swift
done
lipo -create -output "$C/Resources/prfect-se" "$T/prfect-se-arm64" "$T/prfect-se-x86_64"
echo "· the app (universal)"
swift build -c release --arch arm64 --arch x86_64 >/dev/null
cp "$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)/PrfectApp" "$C/MacOS/PrfectApp"
rm -rf "$T"
echo "· the icon"
rm -rf build/AppIcon.iconset
swift icon.swift build/AppIcon.iconset
iconutil -c icns -o "$C/Resources/AppIcon.icns" build/AppIcon.iconset
sed "s/VERSION/$VERSION/g" Resources/Info.plist > "$C/Info.plist"
cp Resources/sh.cvp.prfect.app.daemon.plist "$C/Library/LaunchAgents/"
plutil -lint "$C/Info.plist" "$C/Library/LaunchAgents/"*.plist >/dev/null

echo "· signing ($([ "$SIGN_ID" = - ] && echo ad-hoc || echo "$SIGN_ID"))"
opts=(--force --sign "$SIGN_ID")
# Hardened runtime and a timestamp: what notarizing needs (Developer ID).
[[ "$SIGN_ID" == "Developer ID"* || "$SIGN_ID" =~ ^[0-9A-F]{40}$ ]] && opts+=(--options runtime --timestamp)
[ -n "${PRFECT_SIGN_KEYCHAIN:-}" ] && opts+=(--keychain "$PRFECT_SIGN_KEYCHAIN")
codesign "${opts[@]}" --identifier sh.cvp.prfect.se "$C/Resources/prfect-se"
codesign "${opts[@]}" --identifier sh.cvp.prfect "$C/Resources/prfect"
codesign "${opts[@]}" --entitlements Resources/prfect.entitlements "$APP"
codesign --verify --strict "$APP"

if [ -n "${PRFECT_NOTARY_PROFILE:-}" ] || [ -n "${NOTARY_KEY:-}" ]; then
  echo "· notarizing"
  ditto -c -k --keepParent "$APP" build/prfect.zip
  if [ -n "${NOTARY_KEY:-}" ]; then
    ../release/notarize.sh build/prfect.zip
  else
    xcrun notarytool submit build/prfect.zip --keychain-profile "$PRFECT_NOTARY_PROFILE" --wait
  fi
  # Unlike the bare CLI, an app takes a stapled ticket: it opens offline.
  xcrun stapler staple "$APP"
  rm build/prfect.zip
fi
echo "✓ $APP ($VERSION)"
