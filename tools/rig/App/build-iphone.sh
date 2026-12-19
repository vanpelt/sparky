#!/bin/bash
# Builds and signs Rig, and installs it on every connected iPhone:
#   ./build-iphone.sh                 # the repo's team (Dolores Labs) and bundle ID
#   DEVICE=Duo ./build-iphone.sh      # only the phone whose name or UDID contains "Duo"
#   DEVELOPMENT_TEAM=<team id> BUNDLE_ID=<your.bundle.id> ./build-iphone.sh   # your own
# Signs with the team's Apple Development certificate (Developer ID and notarizing are for Macs;
# an iPhone app installs with a development profile). Xcode registers a new phone with the team on
# its first build: have it plugged in, unlocked, and Developer Mode on (Settings › Privacy & Security).
set -e
cd "$(dirname "$0")"
DEVELOPMENT_TEAM=${DEVELOPMENT_TEAM:-QCUUU7QVF7}
BUNDLE_ID=${BUNDLE_ID:-com.vanpelt.rig}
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
# Connected physical devices, "UDID name" per line, narrowed by DEVICE when it's set.
DEVICES=$(xcrun devicectl list devices 2>/dev/null | grep physical | grep -v unavailable |
    sed -E 's/^(.*[^ ]) +[^ ]* +([0-9A-Fa-f]{8}-[0-9A-Fa-f-]{16,27}) .*/\2 \1/' |
    { if [ -n "$DEVICE" ]; then grep -i -- "$DEVICE"; else cat; fi; } || true)
[ -n "$DEVICES" ] || { echo "No iPhone connected${DEVICE:+ matching \"$DEVICE\"}: built only."; exit 0; }
while read -r UDID NAME; do
    echo "Installing on $NAME ($UDID)"
    xcrun devicectl device install app --device "$UDID" "$APP"
    xcrun devicectl device process launch --device "$UDID" --terminate-existing "$BUNDLE_ID" ${LAUNCH_ARGS:+-- $LAUNCH_ARGS} || true
done <<< "$DEVICES"
