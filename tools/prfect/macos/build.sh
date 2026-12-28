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
# By hash: two certificates can share a name (a second Mac, a renewal).
DEV_ID="$(security find-identity -v -p codesigning 2>/dev/null | awk '/"Apple Development:/ {print $2; exit}')"
SIGN_ID="${PRFECT_SIGN_ID:-${DEV_ID:--}}"
# What kind of identity it is: ad hoc, Apple Development, or Developer ID.
KIND=release
[ "$SIGN_ID" = - ] && KIND=adhoc
[[ -n "$DEV_ID" && "$SIGN_ID" = "$DEV_ID" || "$SIGN_ID" == "Apple Development"* ]] && KIND=dev
APP=build/prfect.app
C="$APP/Contents"

rm -rf "$APP"
mkdir -p "$C/MacOS" "$C/Resources" "$C/Library/LaunchAgents"
cp -R Resources/Logos "$C/Resources/"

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

# The provisioning profile, which grants the vault's entitlements (keychain
# group, associated domain): Developer ID builds embed the one in Resources;
# Apple Development builds the gitignored prfect-dev.provisionprofile, if
# it's here. PRFECT_PROFILE names another. Without one the app still works,
# without the vault.
PROFILE="${PRFECT_PROFILE:-}"
if [ -z "$PROFILE" ]; then
  case "$KIND" in
    dev) [ -f prfect-dev.provisionprofile ] && PROFILE=prfect-dev.provisionprofile ;;
    release) PROFILE=Resources/prfect-release.provisionprofile ;;
  esac
fi
ENT=build/entitlements.plist
cp Resources/prfect.entitlements "$ENT"
if [ -n "$PROFILE" ]; then
  cp "$PROFILE" "$C/embedded.provisionprofile"
  # Merge the vault's entitlements in.
  /usr/libexec/PlistBuddy -c "Merge Resources/prfect-vault.entitlements" "$ENT" >/dev/null
fi

echo "· signing ($KIND${PROFILE:+, with $PROFILE})"
opts=(--force --sign "$SIGN_ID")
# The hardened runtime for any real identity, dev builds too: a build that
# can hold vault keys should be as hard to read as a release. A timestamp
# is what notarizing needs (Developer ID).
if [ "$SIGN_ID" != - ]; then
  opts+=(--options runtime)
  [ "$KIND" = release ] && opts+=(--timestamp)
fi
[ -n "${PRFECT_SIGN_KEYCHAIN:-}" ] && opts+=(--keychain "$PRFECT_SIGN_KEYCHAIN")
codesign "${opts[@]}" --identifier sh.cvp.prfect.se "$C/Resources/prfect-se"
codesign "${opts[@]}" --identifier sh.cvp.prfect "$C/Resources/prfect"
codesign "${opts[@]}" --entitlements "$ENT" "$APP"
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
