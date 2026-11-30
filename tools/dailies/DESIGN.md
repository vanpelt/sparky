# Dailies — design

*Working name. Status: design, nothing built. 2026-11-29.*

A native macOS app that takes the footage my cameras upload to Google Drive, lines it up by
when it was shot, and hands DaVinci Resolve a timeline I can start editing **without
downloading the originals**. Originals stay in Drive; I edit on small proxies; only the
frames a render needs ever come down.

## Goals

1. **Edit before downloading.** A shoot is editable in Resolve after pulling well under 5 % of
   its bytes.
2. **One timeline across cameras.** Clips from the DJI Pocket 4, iPhone 17 Pro and Sony a7 V
   sit on one timeline in the order they were shot, with overlapping coverage stacked.
3. **Log stays log.** Proxies keep the camera's log encoding; grading happens once, in
   Resolve, and the same grade applies to the originals at render.
4. **Resolve is driven by script**, so Claude (the `resolve-edit` skill) can take over from
   the timeline Dailies builds.

Not goals (for now): deleting or re-encoding originals in Drive, a Resolve replacement,
AI shot selection (reframe's interest-map work could plug in later), Windows.

## What the cameras put in Drive

Drive for desktop mounts My Drive at
`~/Library/CloudStorage/GoogleDrive-<account>/My Drive` in streaming mode.

| Camera | Folder | Original | Proxy | Clock |
|---|---|---|---|---|
| DJI Pocket 4 | `DJI Device/OsmoPocket4JP/<yyyymmdd>/` | `DJI_<local yyyymmddhhmmss>_<nnnn>_D.MP4`, D-Log M | `…_D.LRF`: 1280×720 HEVC + AAC, ~8 % of the original; present for every clip in all 9 day folders | Filename = local start time; `creation_time` = same instant in UTC. Embedded timecode free-runs (was ~2 min off) — **don't sync on it**. |
| iPhone 17 Pro | `IPhone ProRes/` | `IMG_####.MOV`: ProRes 422 HQ (`apch`) 3840×2160 29.97, **Apple Log**, BT.2020; two LPCM tracks (s32, f32); ~4.7 GB/min | **None** | `com.apple.quicktime.creationdate` with UTC offset, e.g. `2026-11-29T16:34:40-0500`. |
| Sony a7 V | `a7v/` (flat; stills mixed in) | `a7V_####.MP4` | `a7V_####S03.MP4` | `creation_time`; XML sidecar if present (not seen in Drive yet). |

Also in Drive and to be ignored: `UniFi/` security-camera clips (also `video/mp4`).

### The finding that shapes everything: the mount reads ranges

`ffprobe` on a 431 MB iPhone ProRes clip through the Drive mount took **4 s and materialised
8.6 MB** (`du`); probing all eight of the day's iPhone clips (16.8 GB) left 57 MB on disk.
Drive for desktop fetches only the byte ranges a reader asks for. So:

- **Cataloguing needs no Drive API and no sign-in**: read headers/`moov` through the mount
  with AVFoundation, the same way reframe reads Insta360 trailers from the cloud.
- **Resolve can point at originals on the mount**; whether it stays cheap depends on what
  Resolve reads while editing (see Risk 1).
- Anything that decodes every frame (making an iPhone proxy) still pulls the whole file.

## The test shoot: 2026-11-29

DJI and iPhone, used one after the other, never at the same time. Local times (EST):

```
15:59:10  DJI 0061   20 s
16:01:41  DJI 0062   36 s
16:02:41  DJI 0063   51 s
16:04:43  iPh 1048   53 s ┐
16:05:50  iPh 1049   19 s │ iPhone burst 1
16:06:58  iPh 1050   11 s ┘
16:10:24  DJI 0064   92 s
          ── 15.5 min gap ──
16:27:30  DJI 0065   82 s
16:29:49  DJI 0066   32 s
16:31:09  DJI 0067   43 s
16:33:21  iPh 1051   37 s ┐
16:34:05  iPh 1052   27 s │
16:34:40  iPh 1053    6 s │ iPhone burst 2
16:34:49  iPh 1054   15 s │
16:35:11  iPh 1055   32 s ┘
16:37:50  DJI 0068  142 s
16:43:39  DJI 0069  124 s
```

| | Clips | Running time | Originals | What editing needs locally |
|---|---|---|---|---|
| DJI | 9 | 10.4 min | 4.65 GB | 0.38 GB of LRFs (already exist) |
| iPhone | 8 | 3.3 min | 16.8 GB | ~0.4 GB of proxies (must be made) |
| **Total** | 17 | 13.7 min | **21.4 GB** | **~0.8 GB (≈ 4 %)** |

With a 5-minute gap rule this splits into two scenes (15:59–16:12 and 16:27–16:46), which
matches how the day went. Milestone 1 is done when Dailies reproduces this table and those
two scenes on its own.

## Architecture

Same shape as `tools/reframe`: a SwiftPM package with a library, a SwiftUI app and a CLI, plus
a small Python piece for Resolve, because Resolve scripting is Python and `tools/resolve`
already exists.

```
tools/dailies/
  Package.swift
  Sources/DailiesKit/     catalog, probing, scenes, proxies, manifest
  Sources/Dailies/        SwiftUI app
  Sources/dailies-cli/    scan | scenes | proxy | manifest | (later) drive …
tools/resolve/resolve.py  + `import-shoot <manifest.json>`
```

### 1. Sources and scanning

A **Source** is a folder on the Drive mount plus a camera adapter (DJI, iPhone, Sony). Scanning
lists the folder (metadata only, no reads), pairs originals with proxies by name
(`X_D.MP4`↔`X_D.LRF`, `a7V_n.MP4`↔`a7V_nS03.MP4`), skips stills and non-camera video, and
probes new files through the mount with AVFoundation for: capture start (UTC + offset),
duration, frame rate, resolution, codec, colour (log profile), audio tracks, camera
model/serial. Probe cost is recorded per file so a bad read pattern shows up immediately.

Stored in SQLite at `~/Library/Application Support/Dailies/catalog.sqlite`, keyed by Drive
item id (the `com.google.drivefs.item-id` xattr on every mounted file), so renames and moves
in Drive don't break anything.

### 2. Time

Every clip gets `start = capture time + camera offset`. Offsets are per camera body and default
to 0; they exist because camera clocks drift and the Pocket's timecode is unreliable. They can
be set by hand ("the iPhone is right, the DJI is 3 s fast") and, once there is overlapping
coverage, estimated from audio (Milestone 4).

### 3. Shoots and scenes

- **Shoot** = a local calendar day by default (editable: merge or split days).
- **Scene** = a run of clips, across all cameras, with no gap longer than *N* minutes
  (default 5). Scenes become Resolve bins and timeline markers.
- **Overlap**: clips from different cameras whose time ranges intersect form a coverage
  group; these become stacked tracks now and multicam clips later.

### 4. Proxies

| Camera | Proxy | Work |
|---|---|---|
| DJI | `.LRF` from Drive | Copy to the local proxy folder as `.mp4` (Resolve won't take `.LRF` by extension; same trick reframe uses for `.insv`). |
| Sony | `S03.MP4` from Drive | Copy. |
| iPhone | **made by Dailies** | Read the ProRes through the mount, VideoToolbox → 1920×1080 HEVC Main10, ~15 Mbit/s, **still Apple Log** (no LUT, colour tags carried over), same frame count, frame rate and start timecode, audio kept. Then evict the original from Drive's local cache. |

Proxies live in `~/Movies/Dailies/Proxies/<shoot>/<camera>/`. Making an iPhone proxy means
downloading the original once (16.8 GB for 3.3 minutes today), but nothing big stays on disk:
transcode one clip at a time, then evict it (`FileManager.evictUbiquitousItem`, to be verified
against Drive's File Provider). Proxies are made in the background, oldest shoot first, and the
app shows per-clip status: *proxy ready / making / original only*.

Later, the same transcode can run in the cloud so the laptop never downloads ProRes at all
(see Cloudflare).

### 5. Into Resolve

Dailies writes a **shoot manifest** (JSON: clips, original paths on the mount, proxy paths,
start times, scenes, coverage groups, camera colour profiles) and
`resolve.py import-shoot manifest.json` builds it:

1. Bins `Dailies/<shoot>/<camera>`. Import the clips and attach proxies (the order depends on
   Risk 1).
2. Set each clip's input colour space: Apple Log for iPhone, D-Log M for DJI (or the D-Log M
   → Rec.709 LUT already in use on the Moab project), S-Log3 for Sony. Exact property names to
   be checked against Resolve 21.
3. A new timeline, `Dailies <shoot>`, with clips in capture order on V1/A1, gaps between scenes
   collapsed to a marker, overlapping coverage on V2+/A2+ at its true offset, and one marker
   per scene.
4. Never touch an existing timeline. Creating one switches Resolve's view to it, so the script
   says so (see the "Resolve: user edits live" rule).

From there the `resolve-edit` skill works as it does today.

### 6. The app

One window:

- **Sidebar**: shoots by date with clip count, running time, original size and proxy progress.
- **Main view**: the shoot laid out in time, one lane per camera, clips as thumbnails at
  their real start, scene bands behind them. Gaps are compressed so a 15-minute pause doesn't
  take up the screen.
- **Inspector**: the selected clip's metadata, proxy and original state, camera offset.
- **Actions**: *Make proxies*, *Send to Resolve*, *Open in Drive*.

Playback in the app uses the proxies only (AVPlayer).

## Risks and things to measure first

1. **What Resolve reads from originals.** With *proxy linked to an original on the mount*,
   Resolve may still read the original for audio, waveforms, thumbnails or Smart Cache, and
   ProRes interleaves audio with 4.7 GB/min of video. The alternative is **proxy-first**:
   import the proxies as the media and call `LinkFullResolutionMedia(original)` only when
   finishing. Measure both by watching how much of an original materialises (`du`) while
   scrubbing and playing a timeline, then pick one.
2. **Apple Log proxies in Resolve.** Confirm Resolve applies the original clip's input colour
   space to its proxy, and that a grade made on the proxy matches the original at render.
3. **Eviction.** Confirm evicting a file from Drive for desktop's cache through the File
   Provider API works and doesn't need a Drive sign-in.
4. **Proxy matching.** `LinkProxyMedia` needs matching duration and frame rate; check that
   VideoToolbox output from 29.97 ProRes links cleanly, including the 5.6 s clip.
5. **Sony colour and audio.** No a7 V clip probed yet; S-Log3 and the S03 proxy's audio are
   assumptions.

## Google Drive API (later)

v1 needs only the mount. The Drive API is for what the mount can't do:

- **Change feed** (`changes.list` / `changes.watch`) to start proxies as soon as an upload
  lands, instead of rescanning folders.
- Server-side facts without touching files: `md5Checksum` (duplicates), `thumbnailLink`,
  `videoMediaMetadata`.
- Trash or archive, if cleanup ever becomes a goal. The Claude Drive connector can't trash
  these files (`canTrash: false`), so this needs Dailies' own sign-in.

Sign-in: a Google "Desktop app" OAuth client with PKCE and a loopback redirect. Publish the
consent screen as *In production* (unverified is fine for one user): in *Testing*, refresh
tokens expire after 7 days. Store the token as an owner-only file under Application Support,
like reframe's cloud session: ad-hoc-signed builds lose Keychain access on every rebuild.

## Cloudflare (later)

Two uses, neither needed for v1:

- **Webhook for Drive changes.** `changes.watch` only posts to a public HTTPS endpoint. A
  Worker receives it and records "new footage" for the app to pick up.
- **Cloud proxies.** A Cloudflare Container (as in `tools/prfect`) fetches an iPhone original
  from Drive with byte ranges, transcodes it with ffmpeg (software ProRes decode, HEVC 10-bit
  encode), and writes the proxy back to a `Dailies Proxies/` folder in Drive. The laptop then
  downloads ~0.1 GB per minute of footage instead of ~4.7 GB. Worth it once the local version
  works and the download is the bottleneck.

## Milestones

**M0 — spikes (CLI only).** Measure Risk 1 with one iPhone clip and one DJI clip in a scratch
Resolve project. Make one iPhone proxy and measure the download, time and eviction. Decide
between linking proxies and proxy-first.

**M1 — catalog + manifest.** `dailies-cli scan` and `scenes` reproduce the 2026-11-29 table and
its two scenes. `dailies-cli proxy` makes all eight iPhone proxies.
`resolve.py import-shoot` builds `Dailies 2026-11-29` in a new project, and the user can play
and cut it without the originals downloading.

**M2 — the app.** Sidebar, camera lanes, proxy queue, *Send to Resolve*.

**M3 — Sony.** Add the a7 V adapter, using one of the existing `a7v/` shoots as the test case.

**M4 — overlapping coverage.** Audio cross-correlation on proxies to estimate camera offsets
and align overlaps; Resolve multicam (`CreateMulticamClip` with audio sync) for long overlaps.
Needs a shoot where two cameras actually rolled together.

**M5 — Drive API + Cloudflare.** Change feed, cloud iPhone proxies.

## Open questions

- Which iPhone audio track matters (s32 vs f32 LPCM), and should the proxy carry both?
- Gap rule: is 5 minutes right, or should scenes also break on location (the iPhone records
  GPS; the DJI may not)?
- Should proxies also go back up to Drive, so a second Mac can edit the same shoot?
