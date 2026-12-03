#!/bin/bash
# Builds and signs Rig. Run in Terminal on the Mac, so signing can reach your Keychain:
#   DEVELOPMENT_TEAM=<team id> BUNDLE_ID=<your.bundle.id> ./build-iphone.sh
set -e
cd "$(dirname "$0")"
: "${DEVELOPMENT_TEAM:?set DEVELOPMENT_TEAM to your Apple team ID}"
: "${BUNDLE_ID:?set BUNDLE_ID, e.g. com.yourname.rig}"
[ -d deps/ios/lib ] || ./build-deps.sh
xcodegen generate
xcodebuild -project Rig.xcodeproj -scheme Rig -destination "generic/platform=iOS" \
    -allowProvisioningUpdates -derivedDataPath build build "$@"
echo "Built build/Build/Products/Debug-iphoneos/Rig.app"
