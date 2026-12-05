# M0 spikes

Throwaway code behind the "M0 results" section of `../DESIGN.md`. Kept as reference for M1.

- `proxy.swift`: Apple Log ProRes → 1080p HEVC Main10 proxy that stays tagged Apple Log, keeps rotation and the stereo track.
  `swiftc -O -swift-version 5 proxy.swift -o proxy && ./proxy <in.MOV> <out.mov> [bitrate]`
- `fetch.swift`: evict a Drive for desktop file, then time a whole-file download (`startDownloadingUbiquitousItem`).
- `evict.swift`: evict one file from Drive for desktop's local cache.
- `resolve_proxy_reads.py`: build linked and proxy-first clips in a scratch Resolve project and print how much of each original is materialised. Paths are hard-coded to the 2026-11-29 shoot; edit `<account>` first.

Build with `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer` (xcode-select points at the CLT).
