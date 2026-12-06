# Dailies

Edit multi-camera footage in DaVinci Resolve while the originals stay in Google Drive.

The DJI Pocket 4, iPhone (Apple Log ProRes) and Sony a7 V upload to Drive. Dailies reads the
Drive for desktop mount, lines up a day's clips by when they were shot, makes small proxies that
stay in log, and builds a Resolve project whose timeline plays from the proxies. Resolve only
reads an original when it renders. See [DESIGN.md](DESIGN.md) for the design and the M0
measurements behind it.

## Use

Needs macOS 27, Xcode, Google Drive for desktop (streaming), uv, and DaVinci Resolve Studio with
external scripting set to Local.

### The app

```bash
cd tools/dailies
./bundle.sh          # builds .build/Dailies.app (and dailies-cli) and opens it
```

**Signing.** `bundle.sh` signs with an "Apple Development" certificate from your keychain when there is
one (hardened runtime), else ad hoc. A certificate keeps the app's identity the same across rebuilds,
so "Mount at login" and macOS's privacy OKs survive a rebuild; after switching from an ad-hoc build,
toggle Mount at login once.

`./bundle.sh --notarize` makes a **notarized** build (opens on any Mac, ticket stapled, works offline):
it signs with the keychain's "Developer ID Application" certificate and notarizes with the `notarytool`
profile `sparky`, the repo's shared App Store Connect API key (Team Key "sparky", Developer role; the
`.p8` is in `~/.appstoreconnect/private_keys/`, where `altool` and `xcodebuild` uploads find it too). To
set up another Mac: import a Developer ID Application certificate with its key, then

```bash
xcrun notarytool store-credentials sparky --key ~/.appstoreconnect/private_keys/AuthKey_<KEYID>.p8 \
  --key-id <KEYID> --issuer <issuer-id>
```

`DAILIES_SIGN_ID` and `DAILIES_NOTARY_PROFILE` pick others; `NOTARY_KEY` / `NOTARY_KEY_ID` /
`NOTARY_ISSUER` (as prfect's `release/notarize.sh` takes them) work instead of a profile, and
`DAILIES_SIGN_KEYCHAIN` names another keychain, as in CI. Rebuilding with a different kind of signature
(ad hoc, Apple Development, Developer ID) changes the app's identity: toggle Mount at login once after.

**Releases from CI.** Pushing a tag `dailies-v<version>` runs `.github/workflows/dailies-release.yml` on GitHub's
`xcode-27` runner. Each run waits for your approval of the `apple` environment, which holds the repo's
Apple secrets (`APPLE_DEVELOPER_ID_P12`, `APPLE_DEVELOPER_ID_P12_PASSWORD`, `APPLE_NOTARY_KEY_P8`) and IDs (variables
`APPLE_TEAM_ID`, `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_ISSUER_ID`); only `main` and `*-v*` tags may use it.
The workflow builds with `./bundle.sh --notarize` and attaches the notarized, stapled `Dailies-<version>.zip` to a GitHub
Release. Run it by hand from Actions for an artifact without a release. A CI build doesn't know where your
checkout is: the app uses the `tools/` folder it last found (a local `bundle.sh` build records it), or
`defaults write dev.sparky.dailies DailiesTools <checkout>/tools`. It still needs uv and the checkout.

- **Sidebar:** every shoot day in the catalogue. Dailies scans Drive on launch (headers only;
  ⌘R scans again).
- **Player:** plays a clip's local proxy, never the original. It shows a preview grade: log →
  Rec.709 with tone mapping, close to the Resolve project's look. ⌘G toggles it, Space plays
  and pauses, ←/→ step a frame and ⇧←/→ a second.
- **Scenes:** each scene's clips laid out in time, one lane per camera, with graded
  filmstrips. Long pauses are squeezed and labelled. Green bars are picks. Click a clip to
  play it from there.
- **Selects:** finds the best moments, or searches for something ("smokestacks"), with a
  preset and a length. Click a pick to watch it loop, trim its ends by ½ s, or drop it.
  Edits are saved to `selects.json` straight away.
- **Send Shoot to Resolve** writes the manifest and runs `resolve.py import-shoot`.
- **Send Selects** also runs `resolve.py selects --show`. That adds a new `Selects <day>`
  timeline of the kept picks and shows it in Resolve.
- **Make Proxies** and **Free Local Copies** run the same steps as the CLI.
- **R2 Drive** (top of the sidebar, ⌘3; `open .build/Dailies.app --args --storage` opens
  straight to it) fronts the `dailies-cloud` rclone mount: mount state, Mount / Unmount /
  Remount (all run `dailies-cloud`; an unmount refused because Resolve has files open says so),
  the cache's use against its cap and the disk's free space, the fetch rate over the last two
  minutes and the files rclone is fetching, polled from rclone's rc API once a second while the
  pane is open. Its settings (profile, cache cap, space to keep free, cache folder) are saved
  and apply on the next mount. **Warm** runs `dailies-cloud warm` on a list; **Open Benchmark
  Report** runs `dailies-cloud report` over a results folder and opens it.
  **Mount at login** (off by default) registers a launch agent (SMAppService, from
  `Contents/Library/LaunchAgents`; a plist in `~/Library/LaunchAgents` if that's refused) that
  runs `dailies-cli mount-r2` at login: the same mount with the saved settings, `--if-needed`
  (a live mount is left alone, one left dead by a logout is cleared first) and `--wait 180`
  for the network. Log: `~/Library/Logs/Dailies/login-mount.log`. The agent points into
  this `Dailies.app`, so rebuild or move the app and toggle it again. `dailies-cli login-item
  on|off|status` (the copy inside the app) is the same switch.

Only one step runs at a time. Its progress and log are in the bar at the bottom. If Resolve
has another project open, the bar asks before saving it and switching.
`bundle.sh` records the `tools/` folder and the path to `uv` in the app's Info.plist so the
app can run `resolve.py`.

### The CLI

```bash
cd tools/dailies
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift build
.build/debug/dailies-cli shoot 2026-11-29        # clips by scene, proxy and cache state
.build/debug/dailies-cli proxy 2026-11-29        # DJI: re-timed LRFs; iPhone: download, transcode, evict
.build/debug/dailies-cli manifest 2026-11-29     # ~/Movies/Dailies/2026-11-29/manifest.json
.build/debug/dailies-cli selects 2026-11-29      # best moments -> ~/Movies/Dailies/2026-11-29/selects.json
.build/debug/dailies-cli still 2026-11-29 IMG_1048 21 out.jpg   # a proxy frame with the app's preview grade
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
timeline it had (`--show` switches to the new one). Picks dropped in the app are left out.
A search (`--query`) keeps every moment that scores at least 40% of the best match, up to
5 min, instead of padding out to a length. MobileCLIP comes from Reframe's models (`reframe-cli models install`).

| Command | Does |
|---|---|
| `dailies-cli scan [--day D]` | Probe new files in the camera folders (headers only, a few MB each) into `~/Library/Application Support/Dailies/catalog.json`. |
| `dailies-cli shoot D [--gap MIN]` | The day's clips grouped into scenes (a gap of more than `MIN`, default 5, starts a new one). |
| `dailies-cli proxy D [--camera dji\|iphone] [--force]` | Make missing proxies into `~/Movies/Dailies/D/<camera>/`. |
| `dailies-cli manifest D [--fps R]` | Write the manifest `import-shoot` reads. The timeline rate defaults to the main camera's (59.94 halves to 29.97). |
| `dailies-cli selects D [--length SEC] [--preset blend\|people\|action\|scenery] [--query TEXT]` | Pick the shoot's best moments into `selects.json` (default length 15% of the footage). `--query` searches ("sunset over the river"); `--verbose` lists every clip's candidates; `--reanalyze` ignores the cache. |
| `dailies-cli still D NAME SEC OUT.jpg` | A frame of a clip's proxy with the app's preview grade. |
| `dailies-cli evict D` | Remove the day's originals and LRFs from Drive's local cache. Fails for files Resolve has open. |

Camera folders (relative to My Drive) are `DJI Device/OsmoPocket4JP` and `IPhone ProRes`; the
Drive mount is found under `~/Library/CloudStorage`, or set `DAILIES_DRIVE`.

## Where footage lives: the R2 drive, shoots hot or cold

Dailies reads footage through the **R2 drive** (`~/r2`, mounted from the app's R2 Drive pane or
`dailies-cloud mount`), which shows the Drive inbox folders, the Drive cold folder (`Dailies Cold`) and
Cloudflare R2 merged at one set of paths. A clip's path there never changes when it moves between hot
(R2) and cold (Drive), so the catalog, manifests and new Resolve projects link to it. Scanning needs the
drive mounted. Clips catalogued through Drive for desktop are moved to `~/r2/<same path>` the first time
the app loads the catalog (their ids, and so selects, stay the same); probing and proxy-making still
read a file through Drive for desktop when Drive has it, which is faster than the R2 drive's read-ahead.

**A shoot is what goes hot or cold.** The shoot header shows 🔥 hot, ❄️ cold or ◐ partly hot (orange ⚠
if some of it is only in R2, not backed up), and its menu runs Make Hot (copy to R2), Archive to Drive
(copy what is only in R2, keep R2) and Make Cold (archive, prove every file by MD5, delete the R2
copies) on exactly that shoot's originals and camera proxies, whatever folders they sit in. Nothing
deletes from Drive. The sidebar shows the same mark per day. The R2 Drive pane's **Projects and shoots**
tile lists every Resolve project and shoot with its state, what it keeps in R2, and the same buttons
(wholly cold shoots are folded away); its **By folder** tile works per folder, for files outside any
shoot or project.

**Bring footage in** (R2 Drive pane): drop a card, a folder or clips; each file goes to the path its
camera's own uploads use, to R2 + Drive (default), R2 or Drive, and the receipt says "safe to format"
only when every copy is proven against the card's MD5. See `dailies-cloud ingest` in
[cloud/README.md](cloud/README.md).

**Resolve projects.** Open a project in Resolve and switch back to Dailies (it reads the open project on
its own, at most every two minutes, skipping empty ones), or click **+** next to "Resolve projects": Dailies reads (never switches or changes) which files the project's timelines use and which spans of
each (`resolve.py media --json`), and keeps a snapshot. The project's page shows where those files live
and runs Make Hot / Archive / Make Cold over exactly them (optionally the media pool's other files too),
and **Prefetch** per timeline reads just the spans each cut uses (±3 s, plus each file's header and
trailer) through the R2 drive into its cache, so the first jump to any cut plays at once
(`dailies-cloud prefetch`). Measured: 2 s of a 4.15 GB ProRes clip with padding fetched 639 MB in 11 s.

`DAILIES_SUPPORT_DIR` points the app at another catalog folder, to try a build without touching the
real one.

## Keep originals in Drive

- Leave Resolve on **Prefer Proxies**. New Resolve projects default to camera originals, and in
  that mode Resolve downloads every original in full as soon as it is on a timeline.
- Smart Cache, transcription and AI analysis probably read originals too; leave them for after
  the edit.
- `du -h <file>` on the Drive mount shows how much of an original is on disk.
