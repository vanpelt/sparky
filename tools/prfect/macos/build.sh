#!/bin/bash
# Builds prfect.app: the menu-bar app, with the prfect binary (which runs
# prfectd) and its Secure Enclave helper inside.
#
#   ./build.sh                     ad-hoc signed, for this Mac: build/prfect.app
#   PRFECT_SIGN_ID="Developer ID Application: …" ./build.sh
#                                  signed for distribution (hardened runtime)
#   ./build.sh --notarize --check  verify signing and notary credentials only
#   ./build.sh --notarize
#                                  …and notarized (xcrun notarytool store-credentials prfect)
#
# CI (.github/workflows/prfect-release.yml) signs from a temporary keychain
# and notarizes with an App Store Connect API key instead:
#   PRFECT_SIGN_KEYCHAIN           the keychain holding PRFECT_SIGN_ID
#   NOTARY_KEY, NOTARY_KEY_ID, NOTARY_ISSUER   as release/notarize.sh takes them
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-$(git describe --tags --match 'prfect-v*' --always --dirty 2>/dev/null | sed 's/^prfect-v//' || echo dev)}"
check=no
for arg in "$@"; do
  case "$arg" in
    --check) check=yes ;;
    --notarize) export PRFECT_NOTARY_PROFILE="${PRFECT_NOTARY_PROFILE:-prfect}" ;;
    *) echo "usage: build.sh [--check] [--notarize]" >&2; exit 2 ;;
  esac
done
notarize=no
if [ -n "${PRFECT_NOTARY_PROFILE:-}${NOTARY_KEY:-}" ]; then notarize=yes; fi
selection=$(swift signing.swift "$notarize")
IFS=$'\t' read -r KIND SIGN_ID PROFILE <<< "$selection"
echo "· signing ($KIND, $SIGN_ID, ${PROFILE:-without vault})"
if [ "$notarize" = yes ]; then
  if [ -n "${NOTARY_KEY:-}" ]; then
    xcrun notarytool history --key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER" >/dev/null
  else
    xcrun notarytool history --keychain-profile "$PRFECT_NOTARY_PROFILE" >/dev/null
  fi
  echo "· notary credentials verified"
fi
if [ "$check" = yes ]; then exit 0; fi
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

ENT=build/entitlements.plist
cp Resources/prfect.entitlements "$ENT"
if [ -n "$PROFILE" ]; then
  cp "$PROFILE" "$C/embedded.provisionprofile"
  # Merge the vault's entitlements in.
  /usr/libexec/PlistBuddy -c "Merge Resources/prfect-vault.entitlements" "$ENT" >/dev/null
fi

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

if [ "$notarize" = yes ]; then
  echo "· notarizing"
  rm -f build/prfect.zip build/prfect-notarized.zip
  ditto -c -k --keepParent "$APP" build/prfect.zip
  if [ -n "${NOTARY_KEY:-}" ]; then
    ../release/notarize.sh build/prfect.zip
  else
    xcrun notarytool submit build/prfect.zip --keychain-profile "$PRFECT_NOTARY_PROFILE" --wait
  fi
  # Unlike the bare CLI, an app takes a stapled ticket: it opens offline.
  xcrun stapler staple "$APP"
  xcrun stapler validate "$APP"
  spctl --assess --type execute --verbose "$APP"
  rm build/prfect.zip
  ditto -c -k --keepParent "$APP" build/prfect-notarized.zip
fi
echo "✓ $APP ($VERSION)"
