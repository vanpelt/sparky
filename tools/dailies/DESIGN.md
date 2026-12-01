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
| DJI Pocket 4 | `DJI Device/OsmoPocket4JP/<yyyymmdd>/` | `DJI_<local yyyymmddhhmmss>_<nnnn>_D.MP4`, 3840×2160 **59.94p** H.265 10-bit, tagged `ColorGammaSxS=D-Log` | `…_D.LRF`: 1280×720 HEVC + AAC at **29.97p** (half the frames), ~8 % of the original; present for every clip in all 9 day folders | Filename = local start time; `creation_time` = same instant in UTC. Embedded timecode free-runs (was ~2 min off) — **don't sync on it**. |
| iPhone 17 Pro | `IPhone ProRes/` | `IMG_####.MOV`: ProRes 422 HQ (`apch`) 3840×2160 **30 fps** (Resolve reads 30.0; ffprobe sometimes guesses 29.97), **Apple Log**, BT.2020; two LPCM tracks (s32, f32); ~4.7 GB/min | **None** | `com.apple.quicktime.creationdate` with UTC offset, e.g. `2026-11-29T16:34:40-0500`. |
| Sony a7 V | `a7v/` (flat; stills mixed in) | `a7V_####.MP4` | `a7V_####S03.MP4` | `creation_time`; XML sidecar if present (not seen in Drive yet). |

Also in Drive and to be ignored: `UniFi/` security-camera clips (also `video/mp4`).

### The finding that shapes everything: the mount reads ranges

`ffprobe` on a 431 MB iPhone ProRes clip through the Drive mount took **4 s and materialised
8.6 MB** (`du`); probing all eight of the day's iPhone clips (16.8 GB) left 57 MB on disk.
Drive for desktop fetches only the byte ranges a reader asks for. So:

- **Cataloguing needs no Drive API and no sign-in**: read headers/`moov` through the mount
  with AVFoundation, the same way reframe reads Insta360 trailers from the cloud.
- **Resolve can point at originals on the mount**; whether it stays cheap depends on what
  Resolve reads while editing (see M0 results).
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
  bundle.sh               builds Dailies.app
  Sources/DailiesKit/     catalog, probing, scenes, proxies, manifest, preview grade,
                          Workflow (the steps the app and CLI share)
  Sources/DailiesKit/Selects/  best-moment analysis, ported from tools/reframe
  Sources/DailiesApp/     the SwiftUI app (M2)
  Sources/DailiesCLI/     dailies-cli: scan | shoot | proxy | manifest | selects | still | evict
tools/resolve/resolve.py  + `import-shoot <manifest.json>`, `selects <selects.json>`
```

### 1. Sources and scanning

A **Source** is a folder on the Drive mount plus a camera adapter (DJI, iPhone, Sony). Scanning
lists the folder (metadata only, no reads), pairs originals with proxies by name
(`X_D.MP4`↔`X_D.LRF`, `a7V_n.MP4`↔`a7V_nS03.MP4`), skips stills and non-camera video, and
probes new files through the mount with AVFoundation for: capture start (UTC + offset),
duration, frame rate, resolution, codec, colour (log profile), audio tracks, camera
model/serial. Probe cost is recorded per file so a bad read pattern shows up immediately.

Stored as JSON at `~/Library/Application Support/Dailies/catalog.json` (SQLite once the app needs
queries), keyed by Drive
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
| DJI | `.LRF` from Drive, **frame-doubled** | The LRF has half the original's frames (29.97 vs 59.94), so Resolve refuses it as a proxy. Re-time it to the original's rate with duplicated frames (VideoToolbox HEVC, ~6 s and ~50 MB per minute of footage). Resolve links it only if it carries the original's timecode **and** is written at the frame rate's own timescale (1/60000, not AVAssetWriter's default 600). AVFoundation doesn't expose the `tmcd` track in DJI's MP4s, so Dailies reads it from the MP4 boxes (M1). Duplicated frames are fine for cutting; renders use the original. No DJI original is downloaded. |
| Sony | `S03.MP4` from Drive | Copy (frame rate to be checked as for DJI). |
| iPhone | **made by Dailies** | VideoToolbox → 1920×1080 HEVC Main10, ~15 Mbit/s, **still Apple Log**: `AVVideoLogTransferFunctionKey = AppleLog` (macOS 27) with BT.2020 primaries and matrix, the `LogTransferFunction` attachment on every buffer, the track's rotation (`preferredTransform`) carried over, same frame count and timing, first (stereo) audio track kept. |

Proxies live in `~/Movies/Dailies/<day>/<camera>/`, next to the shoot's `manifest.json`. Making an iPhone proxy means
downloading the original once (16.8 GB for 3.3 minutes today), but nothing big stays on disk.
Per clip: ask Drive for the whole file (`startDownloadingUbiquitousItem`), transcode the local
copy, then evict it (`evictUbiquitousItem`). Do **not** decode straight through the mount: Drive
serves AVFoundation's reads at ~29 Mbit/s against ~340–590 Mbit/s for a whole-file download
(M0). Eviction fails with `EBUSY` while any app holds the file open, so proxies are made before
the shoot goes to Resolve. Proxies are made in the background, oldest shoot first, and the app
shows per-clip status: *proxy ready / making / original only*.

Later, the same transcode can run in the cloud so the laptop never downloads ProRes at all
(see Cloudflare).

### 5. Into Resolve

Dailies writes a **shoot manifest** (JSON: clips, original paths on the mount, proxy paths,
start times, scenes, coverage groups, camera colour profiles) and
`resolve.py import-shoot manifest.json` builds it:

1. Set the project's `perfProxyMediaMode` to **1** (use proxies when available). New projects
   default to **2** (camera originals), and in that mode Resolve downloaded every iPhone
   original in full as soon as it was on a timeline (M0). Check it again before every write.
2. Bins `Dailies/<shoot>/<camera>`. Import the **originals from the mount** and
   `LinkProxyMedia` each one. Import plus link reads ~8 MB of an original; scrubbing and real
   playback with audio then read nothing more (M0). Renders read the originals, which is what we
   want. (Proxy-first, i.e. importing the proxy and calling `LinkFullResolutionMedia`, measured
   the same, so it's the fallback.)
3. Input colour space: Resolve sets Apple Log on its own, from the original's tag and from
   Dailies' proxy tag alike. It labels DJI clips "Rec.709 (Scene)", so set D-Log M explicitly (or
   the D-Log M → Rec.709 LUT used on the Moab project). Sony: S-Log3, to be checked.
4. A new timeline, `Dailies <shoot>`, with clips in capture order on V1/A1, gaps between scenes
   collapsed to a marker, overlapping coverage on V2+/A2+ at its true offset, and one marker
   per scene.
5. Never touch an existing timeline. Creating one switches Resolve's view to it, so the script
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

## M0 results (2026-11-29)

Measured on today's clips in a scratch Resolve project ("Dailies M0 spike"), watching how much of
each original Drive for desktop materialised (`du`, i.e. allocated blocks; Drive reports
partly cached files as "not downloaded", so `du` is the honest measure).

| Question | Result |
|---|---|
| Does Resolve pull originals when editing on proxies? | **Only if proxy mode is off.** New projects default to `perfProxyMediaMode = 2` (camera originals): two iPhone originals were downloaded in full (861 MB, 1034 MB) just from building a timeline. With mode **1**, a fresh import + `LinkProxyMedia` read **8.4 MB**, proxy-first read **4.2 MB**, and 60 s idle, 161 scrub positions and real playback with audio read **0 more bytes**. |
| Linked proxy or proxy-first? | Both read the same. Use **linked** (original imported, proxy attached): Resolve's normal workflow, the original's metadata (4K, 6 audio channels, Apple Log) is there from the start, and render needs no relink. |
| Apple Log proxy | 1080p HEVC Main10 tagged with `AVVideoLogTransferFunctionKey` round-trips as `LogTransferFunction = com.apple.rec2020.apple-log`. Resolve set Input Color Space to **Apple Log** from the proxy alone. A pixel comparison of a grade on proxy vs original was not done. |
| Proxy size and speed | 861 MB original → 20 MB proxy (10.5 s); 15 s of 4K ProRes HQ transcodes in 4.3 s from a local copy. |
| Reading through the mount | Range reads are cheap for metadata (ffprobe: 4 s, 8.6 MB of a 431 MB file), but decoding through it ran at **~29 Mbit/s** (227 s for 821 MB), and `dd` sequential at 89 Mbit/s, on a 2.3 Gbit/s line. `startDownloadingUbiquitousItem` fetched 1034 MB in ~14 s and 431 MB in ~10 s (both including a few seconds' start-up). |
| Eviction | `FileManager.evictUbiquitousItem` works with no Drive sign-in, but fails with `EBUSY` while another app (Resolve) holds the file open. |
| DJI LRF as proxy | Every 2026-11-29 DJI clip is 59.94p, every LRF 29.97p, so `LinkProxyMedia` refuses them. A frame-doubled LRF (ffmpeg `fps=60000/1001`, VideoToolbox HEVC, original start timecode, 1219 = 1219 frames) linked fine, took ~2 s, and scrubbing then read 0 bytes of the original. |
| DJI colour | Resolve labels DJI clips "Rec.709 (Scene)"; the file says `ColorGammaSxS=D-Log`. Must be set by Dailies. |
| Rotation | IMG_1050 is portrait (−90°). The first proxy dropped the track transform and played sideways; fixed by copying `preferredTransform`. |
| iPhone audio | Two LPCM tracks: stereo (s32) and 4-channel spatial (f32, `ngst`/`cina`). Proxies carry the stereo track; Resolve shows 6 channels on the original. |

What this means for today's shoot: ~16.8 GB of iPhone downloads (roughly 4–7 minutes at the
measured rates) plus ~1 minute of transcoding, leaving ~0.4 GB of iPhone proxies; DJI proxies
from the LRFs in ~20 s with no DJI original downloaded. After that, editing needs nothing more
from Drive until render.

Still open: a grade-match check (proxy vs original at render), Sony (S03 frame rate, S-Log3),
and whether Resolve features such as Smart Cache, transcription or AI analysis read originals
(assume they do; keep them off during offline editing).

## M1 results (2026-11-30)

`dailies-cli` and `resolve.py import-shoot` built the 2026-11-29 shoot end to end:

- **Catalogue:** the first full scan probed 57 clips (every DJI day folder plus the iPhone folder) and read 127 MB from
  Drive. `shoot 2026-11-29` gives 17 clips, 13.7 min, 21.41 GB of originals, and the two scenes
  (15:59:10–16:11:55, 7 clips; 16:27:30–16:45:42, 10 clips).
- **iPhone proxies:** 8 in **166 s** including a 16.70 GB download (~800 Mbit/s with the next
  clip prefetched while the current one transcodes); 425 MB of proxies; every original evicted.
- **DJI proxies:** 9 in ~50 s from the LRFs (487 MB); no DJI original downloaded.
- **Resolve:** project "Dailies 2026-11-29" (29.97 fps UHD, DaVinci YRGB Color Managed v2), bins
  per camera, all 17 proxies linked, input colour **Apple Log** (automatic) and **DJI
  D-Gamut/D-Log** (set by script; "DJI D-Log" and "DJI D-Log M" are not names Resolve accepts),
  timeline in shooting order with camera clip colours and one marker per scene. Scrubbing all
  1642 positions read **0 bytes** more from Drive.

Learned on the way:

- iPhone ProRes is **30 fps** in Resolve (not 29.97); `nominalFrameRate` is right,
  `minFrameDuration` is not.
- A 59.94 proxy needs the frame rate's own timescale **and** the original's timecode before
  `LinkProxyMedia` accepts it. Neither alone was enough.
- `SaveProject` on Resolve's empty "Untitled Project" opens a modal naming dialog that blocks
  the script; `import-shoot` now leaves that project unsaved.
- Import before proxies exist and Resolve reads the originals (373 MB of DJI originals while
  their proxies were broken). Make proxies first; `import-shoot` warns about any clip without one.
- Originals Resolve has open can't be evicted (`EBUSY`); evict before importing.

## Selects (2026-11-30)

`dailies-cli selects D` cuts a shoot down to its best moments; `resolve.py selects` lays them
out as a timeline `Selects <day>` next to the Dailies one. The analysis is ported from
`tools/reframe`'s interest map (INTEREST_MAP.md there), which was built for 360° footage. The
parts that don't depend on 360° came across nearly unchanged; the 360° parts were dropped or
replaced:

| Reframe | Dailies |
|---|---|
| Audio: loudness, onsets, Apple's sound classifier (laughter, cheering, speech, wind) | Same code |
| Heading grid (time × 72 directions), camera path, lens | Dropped: a flat clip has one view |
| Gyro: shake, jumps, turns | Picture: Vision translational registration at 10 Hz gives the camera's velocity; its 0.5 s smoothing is a *pan*, the jitter around it *shake*, a very fast move a whip (counts as shake) |
| World-locked frame differencing (motion) | Luma difference left after undoing the camera move |
| Faces and people on six rendered views | Vision on the frame itself (portrait clips detected the right way up) |
| Junk: dark, lens covered | Dark; *soft* (texture well below the clip's own sharpest 20%, so focus hunts and motion blur) |
| MobileCLIP appeal/dull, relative to the other directions at that moment | One centre square a second; good-minus-junk prompt margin centred on the **shoot's** median, so clips compete on one scale. Prompts tuned for everyday footage (skylines, sunsets, people) |
| Text search | Same: `--query "skyline at sunset"` leads, other signals keep a quarter of their weight |
| Shot suggester (peaks, hysteresis, snap cuts to calm) | Same, time-only, 2.5–10 s, cuts snap to the steadiest cell |
| — | **Shoot-wide pick**: every clip's suggestions pooled, best first until the target length (default 15% of the footage); each later pick from the same clip ×0.8, MobileCLIP near-duplicates (similarity > 0.88) discounted, and a moment another camera already covers kept once, the loser listed as an alternate angle |

Everything runs on the local proxies, never the originals: audio and picture decode in
parallel, signals are cached raw (`~/Library/Application Support/Dailies/analysis/`), so weights
and thresholds can change without decoding again. MobileCLIP's models are shared with Reframe
(`~/Library/Application Support/Reframe/models`); without them, selects runs without appeal
and search.

On 2026-11-29 (17 clips, 13.7 min): analysis **26 s** in all, 18 picks, 2.0 min, both scenes
covered: the sun on the water, the selfie, the river and the smokestacks, the skyline in
landscape and portrait, people on the waterfront, then the walk. The DJI vlog footage
dominates (14 picks to the iPhone's 4) because voices and faces score; the iPhone skyline
clips win on appeal. One weak pick (0065 at 72.8 s, a head filling half the frame). Building
the timeline read 0 bytes from Drive.

Learned on the way:

- `CreateTimelineFromClips` drops a media item's second appearance (11 of 18 picks placed);
  `resolve.py selects` appends picks one at a time instead.
- `startFrame`/`endFrame` in a clip info are frame indexes at the clip's own rate, not
  timecode; `endFrame` is inclusive. On a 29.97 timeline a 59.94 source snaps to two-frame
  steps (1–2 source frames early).

Not done yet: scoring against what the user keeps (Reframe's Evaluation; here the ground truth
would be what survives in the Selects timeline), and better shot-to-shot variety than the
near-duplicate discount.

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

**M0 — spikes (CLI only). Done 2026-11-29**, see M0 results: linked proxies with proxy mode 1;
iPhone proxies via whole-file download → VideoToolbox → evict; DJI proxies by frame-doubling the
LRF.

**M1 — catalog + manifest. Done 2026-11-30**, see M1 results.

**M1 as planned:** `dailies-cli scan` and `scenes` reproduce the 2026-11-29 table and
its two scenes. `dailies-cli proxy` makes all eight iPhone proxies.
`resolve.py import-shoot` builds `Dailies 2026-11-29` in a new project, and the user can play
and cut it without the originals downloading.

**Selects. Done 2026-11-30**, see Selects: `dailies-cli selects` and `resolve.py selects`.

**M2 — the app. Done 2026-11-30**, see App: sidebar, camera lanes, graded proxy playback,
selects review, *Send to Resolve*.

**M3 — Sony.** Add the a7 V adapter, using one of the existing `a7v/` shoots as the test case.

**M4 — overlapping coverage.** Audio cross-correlation on proxies to estimate camera offsets
and align overlaps; Resolve multicam (`CreateMulticamClip` with audio sync) for long overlaps.
Needs a shoot where two cameras actually rolled together.

**M5 — Drive API + Cloudflare.** Change feed, cloud iPhone proxies.

## App (2026-11-30)

`Dailies.app` (built by `bundle.sh`) is SwiftUI on DailiesKit. The steps that used to live in
the CLI (`makeProxies`, `analyse`, `makeSelects`, `evict`) moved into `Workflow`, so the app
and the CLI run the same code. `Workflow` reports through a `Reporter` (log lines and
progress). The app talks to Resolve by running `uv run resolve.py`. That code stays in Python
because Resolve's scripting is Python.

- **Playback:** AVPlayer runs the local proxy (time and sound). Frames come out raw through
  `AVPlayerItemVideoOutput` (BGRA, no colour conversion) into an MTKView. There, Core Image
  applies a 33³ cube with colour management off. `Grade` builds the cube from the published
  curves: Apple Log (β·log2(R+γ)+δ) in Rec.2020, and DJI D-Log in D-Gamut. It converts the
  gamut to Rec.709, applies a filmic shoulder (Narkowicz's ACES fit, per channel) and encodes
  for an sRGB display. Compared with Resolve's exported frames under the new tone-mapped
  project settings, it matches closely and is a touch punchier. `FrameGrab` uses the same
  grade for thumbnails and `dailies-cli still`.
- **Scenes:** each scene's clips by wall-clock time, one lane per camera. Runs of clips
  separated by more than 6 s are laid out linearly; the pauses between them are squeezed to a
  fixed width and labelled with their length.
- **Selects:** picks gain an optional `dropped` flag and can be trimmed (`Pick.trim` keeps
  the frames in step); `resolve.py selects` skips dropped picks.
- **Search fix, found while testing the app:** a search used to pad out to the target length
  with weak matches (18 picks for "smokestacks", several with no stacks in them). Now a
  search keeps only candidates scoring at least 40% of the best match, up to 5 min unless a
  length is given. That gave 12 picks on 2026-11-29, and the stacks were in shot in every one
  checked except one IMG_1050 moment.
- **Checked by driving the app:**
  - scan on launch;
  - the sidebar's 10 days;
  - the lanes for both scenes;
  - click-to-play;
  - a pick looping;
  - drop and trim landing in `selects.json`;
  - Find Selects (cached: 4 s);
  - search;
  - the "Resolve isn't open" prompt.
- **Not checked:** *Send* against a running Resolve (it was closed), or *Make Proxies* from
  the app. Both run the same code as the CLI.

## Colour output (2026-11-30)

The first Dailies project used Resolve's default managed setup: timeline and output Rec.709
(Scene), no tone mapping. Input colour spaces were right (Apple Log v1 in Rec.2020, checked from
the files' `LogTransferFunction`; DJI D-Gamut/D-Log), but with no DRT the log highlights clipped on
output: blown skies and sun, hot faces in the DJI selfies. Now: timeline **DaVinci WG/Intermediate**,
output **Rec.709 Gamma 2.4**, input and output DRT **DaVinci**, working luminance **SDR 100**.
Highlights roll off and skies keep their detail on both cameras; the look is a little flatter,
which is the neutral base a creative grade starts from. `import-shoot` sets this on new projects.
Apple's Apple Log → Rec.709 LUT was the alternative; it fixes only the iPhone and works per clip.

## Open questions

- Is the Pocket 4 shooting D-Log or D-Log M? The files say `D-Log`; the Moab footage was D-Log M.

- Which iPhone audio track matters (s32 vs f32 LPCM), and should the proxy carry both?
- Gap rule: is 5 minutes right, or should scenes also break on location (the iPhone records
  GPS; the DJI may not)?
- Should proxies also go back up to Drive, so a second Mac can edit the same shoot?
