# Dailies

Edit multi-camera footage in DaVinci Resolve while the originals stay in Google Drive.

The DJI Pocket 4, iPhone (Apple Log ProRes) and Sony a7 V upload to Drive. Dailies reads the
Drive for desktop mount, lines up a day's clips by when they were shot, makes small proxies that
stay in log, and builds a Resolve project whose timeline plays from the proxies. Resolve only
reads an original when it renders. See [DESIGN.md](DESIGN.md) for the design and the M0
measurements behind it.

## Use

Needs macOS 27, Xcode, Google Drive for desktop (streaming) and DaVinci Resolve Studio with
external scripting set to Local.

```bash
cd tools/dailies
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift build
.build/debug/dailies-cli shoot 2026-11-29        # clips by scene, proxy and cache state
.build/debug/dailies-cli proxy 2026-11-29        # DJI: re-timed LRFs; iPhone: download, transcode, evict
.build/debug/dailies-cli manifest 2026-11-29     # ~/Movies/Dailies/2026-11-29/manifest.json
.build/debug/dailies-cli selects 2026-11-29      # best moments -> ~/Movies/Dailies/2026-11-29/selects.json
cd ../resolve
uv run resolve.py import-shoot ~/Movies/Dailies/2026-11-29/manifest.json --switch
uv run resolve.py selects ~/Movies/Dailies/2026-11-29/selects.json
```

`import-shoot` opens (or creates) the project `Dailies <day>`, sets Playback › Proxy Handling to
Prefer Proxies, imports the originals from the Drive mount into `Dailies/<day>/<camera>` bins,
links the proxies, sets each clip's input colour space, and creates a timeline with the clips
in shooting order and a marker per scene. It never changes an existing timeline. `--switch` lets
it save and leave the project Resolve has open.

`selects` analyses each clip's proxy (audio events, faces, camera shake and pans, focus, and
MobileCLIP's sense of what's worth keeping), suggests 2.5–10 s moments per clip and keeps the
best across the shoot until the target length, skipping near-duplicates and keeping a moment
two cameras caught only once. `resolve.py selects` adds them as a new timeline `Selects <day>`
(numbered if one exists) with a marker per pick saying why, and leaves Resolve showing the
timeline it had. MobileCLIP comes from Reframe's models (`reframe-cli models install`).

| Command | Does |
|---|---|
| `dailies-cli scan [--day D]` | Probe new files in the camera folders (headers only, a few MB each) into `~/Library/Application Support/Dailies/catalog.json`. |
| `dailies-cli shoot D [--gap MIN]` | The day's clips grouped into scenes (a gap of more than `MIN`, default 5, starts a new one). |
| `dailies-cli proxy D [--camera dji\|iphone] [--force]` | Make missing proxies into `~/Movies/Dailies/D/<camera>/`. |
| `dailies-cli manifest D [--fps R]` | Write the manifest `import-shoot` reads. The timeline rate defaults to the main camera's (59.94 halves to 29.97). |
| `dailies-cli selects D [--length SEC] [--preset blend\|people\|action\|scenery] [--query TEXT]` | Pick the shoot's best moments into `selects.json` (default length 15% of the footage). `--query` searches ("sunset over the river"); `--verbose` lists every clip's candidates; `--reanalyze` ignores the cache. |
| `dailies-cli evict D` | Remove the day's originals and LRFs from Drive's local cache. Fails for files Resolve has open. |

Camera folders (relative to My Drive) are `DJI Device/OsmoPocket4JP` and `IPhone ProRes`; the
Drive mount is found under `~/Library/CloudStorage`, or set `DAILIES_DRIVE`.

## Keep originals in Drive

- Leave Resolve on **Prefer Proxies**. New Resolve projects default to camera originals, and in
  that mode Resolve downloads every original in full as soon as it is on a timeline.
- Smart Cache, transcription and AI analysis probably read originals too; leave them for after
  the edit.
- `du -h <file>` on the Drive mount shows how much of an original is on disk.
