#!/bin/sh
set -eu
work=$(mktemp -d)
swiftc -module-cache-path "$work/cache" App/Performance.swift App/Guide.swift App/DepthFilter.swift App/Ring.swift App/Reading.swift App/Zip.swift Tests/main.swift -o "$work/test"
"$work/test" "$work/scan"
unzip -t "$work/scan.zip"
unzip -p "$work/scan.zip" frames/000001.depth.f32 | cmp - "$work/scan/frames/000001.depth.f32"
unzip -t "$work/scan.wide.zip"
for suffix in zip wide.zip; do
  unzip -t "$work/scan.photos.$suffix"
  unzip -p "$work/scan.photos.$suffix" frames/000001.depth.f32 | cmp - "$work/scan/frames/000001.depth.f32"
  test "$(unzip -p "$work/scan.photos.$suffix" rear/001.jpg)" = photo
done
