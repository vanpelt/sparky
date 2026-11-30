#!/bin/bash
# Sends the macOS zip to Apple's notary service and waits for the verdict.
#   NOTARY_KEY (path to the App Store Connect API .p8), NOTARY_KEY_ID, NOTARY_ISSUER
# A bare command-line binary can't have the ticket stapled to it, so Gatekeeper
# looks the ticket up online on first run; that's normal for CLI tools.
#
# Usage: release/notarize.sh dist/prfect-<version>-macos-universal.zip
set -euo pipefail
ZIP=$1
out=$(xcrun notarytool submit "$ZIP" --key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER" \
  --wait --timeout 30m --output-format json)
echo "$out"
id=$(echo "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
status=$(echo "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')
if [ "$status" != "Accepted" ]; then
  xcrun notarytool log "$id" --key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER"
  exit 1
fi
echo "notarized: $id"
