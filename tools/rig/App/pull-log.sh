#!/bin/bash
# Copies Rig's log (Documents/rig.log) off the connected iPhone into ./rig.log.
#   BUNDLE_ID=<your.bundle.id> ./pull-log.sh
set -e
cd "$(dirname "$0")"
: "${BUNDLE_ID:?set BUNDLE_ID}"
if ! xcodebuild -version >/dev/null 2>&1 && [ -d /Applications/Xcode.app ]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
DEVICE=${DEVICE:-$(xcrun devicectl list devices 2>/dev/null | grep physical | grep -v unavailable | grep -oE '[0-9A-Fa-f]{8}-[0-9A-Fa-f-]{16,27}' | head -1)}
xcrun devicectl device copy from --device "$DEVICE" --domain-type appDataContainer \
    --domain-identifier "$BUNDLE_ID" --source Documents/rig.log --destination rig.log
echo "Saved rig.log"
