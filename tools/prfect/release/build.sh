#!/bin/bash
# Builds release archives into dist/:
#   prfect-<version>-macos-universal.zip   prfect + prfect-se (Secure Enclave helper), universal
#   prfect-<version>-linux-{amd64,arm64}.tar.gz
#
# Signing (macOS only, done when a Developer ID identity is available):
#   SIGN_IDENTITY   "Developer ID Application: Name (TEAMID)" or its SHA-1;
#                   unset = ad-hoc signature (runs locally, Gatekeeper blocks it elsewhere)
#   SIGN_KEYCHAIN   keychain holding it (CI uses a temporary one)
# Notarizing is a separate step (notarize.sh), since it needs Apple's servers.
#
# Usage: release/build.sh [version]     (run from tools/prfect)
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${1:-dev}
DIST=dist
rm -rf "$DIST" && mkdir -p "$DIST/macos"
LDFLAGS="-s -w -X main.version=$VERSION"

echo "== go: darwin arm64 + amd64 -> universal"
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags "$LDFLAGS" -o "$DIST/prfect-darwin-$arch" .
done
lipo -create -output "$DIST/macos/prfect" "$DIST/prfect-darwin-arm64" "$DIST/prfect-darwin-amd64"

echo "== swift: Secure Enclave helper, arm64 + x86_64 -> universal"
for arch in arm64 x86_64; do
  xcrun swiftc -O -target "$arch-apple-macos13" -o "$DIST/prfect-se-$arch" se.swift
done
lipo -create -output "$DIST/macos/prfect-se" "$DIST/prfect-se-arm64" "$DIST/prfect-se-x86_64"
rm -f "$DIST"/prfect-darwin-* "$DIST"/prfect-se-*

echo "== codesign (${SIGN_IDENTITY:+Developer ID}${SIGN_IDENTITY:-ad-hoc})"
# Hardened runtime + secure timestamp are what notarization requires. Neither
# binary needs entitlements: CryptoKit's Secure Enclave keys here are stored as
# opaque blobs on disk, not in a keychain access group.
sign=(codesign --force --options runtime --timestamp --sign "${SIGN_IDENTITY:--}")
[ -n "${SIGN_KEYCHAIN:-}" ] && sign+=(--keychain "$SIGN_KEYCHAIN")
[ -z "${SIGN_IDENTITY:-}" ] && sign=(codesign --force --options runtime --sign -)
"${sign[@]}" --identifier sh.cvp.prfect.se "$DIST/macos/prfect-se"
"${sign[@]}" --identifier sh.cvp.prfect "$DIST/macos/prfect"
codesign --verify --strict --verbose=2 "$DIST/macos/prfect" "$DIST/macos/prfect-se"

MAC="prfect-$VERSION-macos-universal.zip"
ditto -c -k "$DIST/macos" "$DIST/$MAC"

echo "== go: linux"
for arch in amd64 arm64; do
  d="$DIST/linux-$arch" && mkdir -p "$d"
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "$LDFLAGS" -o "$d/prfect" .
  tar -C "$d" -czf "$DIST/prfect-$VERSION-linux-$arch.tar.gz" prfect
  rm -rf "$d"
done

(cd "$DIST" && shasum -a 256 *.zip *.tar.gz > SHA256SUMS)
cat "$DIST/SHA256SUMS"
