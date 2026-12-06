#!/bin/bash
# Builds and signs Rig, and installs it on a connected iPhone if there is one:
#   DEVELOPMENT_TEAM=<team id> BUNDLE_ID=<your.bundle.id> ./build-iphone.sh
# The first build may need the phone unlocked and Developer Mode on (Settings › Privacy & Security).
set -e
cd "$(dirname "$0")"
: "${DEVELOPMENT_TEAM:?set DEVELOPMENT_TEAM to your Apple team ID}"
: "${BUNDLE_ID:?set BUNDLE_ID, e.g. com.yourname.rig}"
export DEVELOPMENT_TEAM BUNDLE_ID
# xcode-select may point at the Command Line Tools, which can't build for iPhone.
if ! xcodebuild -version >/dev/null 2>&1 && [ -d /Applications/Xcode.app ]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
[ -d deps/ios/lib ] || ./build-deps.sh
xcodegen generate
xcodebuild -project Rig.xcodeproj -scheme Rig -destination "generic/platform=iOS" \
    -allowProvisioningUpdates -derivedDataPath build build "$@"
APP=build/Build/Products/Debug-iphoneos/Rig.app
echo "Built $APP"
DEVICE=${DEVICE:-$(xcrun devicectl list devices 2>/dev/null | grep physical | grep -v unavailable | grep -oE '[0-9A-Fa-f]{8}-[0-9A-Fa-f-]{16,27}' | head -1)}
if [ -n "$DEVICE" ]; then
    xcrun devicectl device install app --device "$DEVICE" "$APP"
    xcrun devicectl device process launch --device "$DEVICE" --terminate-existing "$BUNDLE_ID" ${LAUNCH_ARGS:+-- $LAUNCH_ARGS} || true
fi
