#!/bin/bash
# Sends the running Rig app a command from the Mac, through Documents/rig-command:
#   BUNDLE_ID=<id> ./rig-command.sh scan            read the Pocket's 0x8E keys into the log
#   BUNDLE_ID=<id> ./rig-command.sh probe [step]     run the record-command probe (from a step)
#   BUNDLE_ID=<id> ./rig-command.sh record start|stop [target hex, e.g. 0102]
#   BUNDLE_ID=<id> ./rig-command.sh keepalive [off]  Mimo-style registration and heartbeats
#   BUNDLE_ID=<id> ./rig-command.sh test | find-sony
# Then ./pull-log.sh.
set -e
cd "$(dirname "$0")"
: "${BUNDLE_ID:?set BUNDLE_ID}"
if ! xcodebuild -version >/dev/null 2>&1 && [ -d /Applications/Xcode.app ]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
DEVICE=${DEVICE:-$(xcrun devicectl list devices 2>/dev/null | grep physical | grep -v unavailable | grep -oE '[0-9A-Fa-f]{8}-[0-9A-Fa-f-]{16,27}' | head -1)}
file=$(mktemp)
echo "$*" > "$file"
xcrun devicectl device copy to --device "$DEVICE" --domain-type appDataContainer \
    --domain-identifier "$BUNDLE_ID" --source "$file" --destination Documents/rig-command >/dev/null
rm -f "$file"
echo "Sent: $*"
