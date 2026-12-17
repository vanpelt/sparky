# dailies-cloud

A prototype that measures whether **Cloudflare R2** (S3-compatible, no egress fees), mounted with
**rclone**, can stand in for the Google Drive for desktop mount as the home of Dailies' camera
originals. It runs the same clips through the same access patterns on any path, so an R2 mount, the
Drive mount and a local disk can be compared directly.

Why: Dailies' M0 spike ([DESIGN.md, "M0 results"](../DESIGN.md#m0-results-2026-11-29)) found the
Drive mount reads metadata cheaply (ffprobe 4 s, 8.6 MB of a 431 MB clip), but decodes through the
mount at only **~29 Mbit/s** and reads sequentially at 89 Mbit/s, while a whole-file download runs at
340–800 Mbit/s. iPhone ProRes HQ needs ~630 Mbit/s just to play. This tool asks whether R2 behind
an rclone VFS cache does better, and at what cost in bytes fetched.

## What it measures

| command | what |
|---|---|
| `bench api` | The object store itself, no mount: HEAD latency; ranged GET time-to-first-byte and total for 64K/1M/4M/16M at random offsets; one-stream sequential throughput; a parallel sweep (1–32 concurrent 8 MiB GETs) to find where it saturates. Each series gets a fresh connection pool and reports whether connections were reused. |
| `bench fs FILES` | Editing patterns, through **any** path. **probe** (ffprobe wall time), **first-frame** (open + decode one frame), **scrub** (N seeded random seeks, decode one frame at each: p50/p95/max), **play** (decode T s as fast as possible: realtime factor, ≥1 keeps up), **demux** (the same span read without decoding: the I/O-only realtime factor, since this machine's software decode is slower than a Mac's hardware decode), **read** (dd-style sequential read). Every test runs **cold** then **warm**, and records the bytes the backend actually fetched. |
| `warm LIST` | Reads a shoot's files through the mount so the VFS cache holds them: `originals`, `proxies`, or `headers` (first and last few MB of each original, where the container metadata lives). Takes a Dailies `manifest.json` or a plain list of paths. |
| `report` | Markdown tables from `results/*.json`: backend × test × cold/warm. |

**Bytes fetched** come from rclone's rc stats (`core/stats`) for a mount made by `dailies-cloud
mount`; on other paths from the change in the file's allocated blocks (how M0 measured Drive: a
partly downloaded file has fewer blocks than its size), else "unknown" (local disk). rclone keeps a
closed file's handle for `--vfs-handle-caching` (5 s) and only then accounts the data in its read
buffers, so after every test the tool waits until the count has been still for longer than that
(about 7 s per test). Checked against loopback wire bytes here: within 1–3 MiB for the default and
tuned profiles. Bytes rclone discards (a downloader cancelled by a far seek) are not in its count;
with `--bwlimit` the wire carried about twice what rclone reported. Each sample records whether the
counter had settled; `†` in the report marks one that started while earlier read-ahead was still
arriving. `play`/`demux` report the fetch rate during playback only (bytes after open+seek, over
the playback time) and, separately, the realtime factor including start-up.

**Cold / warm.** Cold: for a managed rclone mount, unmount, wipe the VFS cache, remount; on any
path, then drop the OS page cache (Linux root: `sync; echo 3 > /proc/sys/vm/drop_caches`; macOS:
`sudo -n purge`, so run `sudo -v` first: `bench fs` refuses cold runs it can't make cold, unless
you pass `--no-drop-cache`). After the drop, ffprobe and PyAV are run on tiny local clips so the
cold test times the media file, not reloading the tools' libraries. Warm: the same test again,
immediately. For a Drive for desktop file, cold also needs the file evicted from Drive's cache, or
its data is still local: pass `--evict-cmd` (below). The tool checks the file's allocated blocks
afterwards (the evict command's exit code can't be trusted: `evict.swift` exits 0 on error) and
marks a sample that wasn't really cold with `*` in the report. Scrub reports the **first seek**
apart from later ones: on a clip shorter than the profile's read-ahead, the first cold seek can
pull the whole file and later "cold" seeks are cache hits (the tool warns when a clip is that
small).

Results go to `results/` (git-ignored): tool version, time, host (hostname hashed), backend label,
endpoint host (never credentials), rclone version and exact flags, file sizes/codecs/filesystem,
raw samples and summaries.

## Setup

```sh
cd tools/dailies/cloud
uv sync                       # boto3, PyAV; dev: pytest, moto
uv run dailies-cloud --help
```

Needs `ffmpeg`/`ffprobe` and `rclone` on PATH (or `RCLONE_BIN`).

- **Linux**: install rclone from rclone.org and `fuse3`.
- **macOS**, pick one way to mount:
  - **nfsmount** (no kernel extension, nothing else to install): `brew install rclone`, then
    `mount --mode nfsmount`. Homebrew's rclone has no FUSE `mount` on macOS, but nfsmount works.
  - **FUSE-T** (no kext, user space): `brew install macos-fuse-t/homebrew-cask/fuse-t`, plus the
    rclone.org binary (not Homebrew's), then `--mode mount`.
  - **macFUSE** (kernel extension, needs Reduced Security on Apple silicon): the most mature FUSE,
    also with the rclone.org binary.

Credentials: create the bucket first (Cloudflare dashboard → R2 → Create bucket; `upload` and
`mount` don't create it), then make an R2 API token (Cloudflare dashboard → R2 → Manage API tokens,
Object Read & Write, scoped to the bucket). Save it in the **Keychain** as JSON with keys `endpoint` or
`account_id`, `bucket`, `access_key_id`, `secret_access_key` and, for temporary credentials, `session_token`.
Write the JSON to a 0600 file, hand it over, and let the tool delete the file:

```sh
(umask 077 && ${EDITOR:-nano} /tmp/r2.json)
uv run dailies-cloud creds set --file /tmp/r2.json --remove-file
uv run dailies-cloud creds show          # bucket, endpoint, last 4 of the key id
```

The secret goes to `security` on stdin, never on a command line. `--creds FILE` (mode 0600) still works for
one run.

Where things live (`dailies-cloud paths`):

| What | Where |
|---|---|
| Mount registry, per-mount rclone configs, Drive sign-in | `~/Library/Application Support/Dailies/cloud` |
| Read cache | `~/Library/Caches/dev.sparky.dailies/rclone/<mount id>`: Time Machine skips it, and macOS may clear it when the disk is low; everything in it can be fetched again. A `--read-write` mount keeps its cache in Application Support instead, since files waiting to upload live there. |
| R2 credentials | Keychain, service `dev.sparky.dailies.r2` |
| Logs | `~/Library/Logs/Dailies` |

Everything used to be in `~/.config/dailies-cloud`. The first run after updating moves it: registry, Drive
sign-in, `r2.json` into the Keychain (the file is deleted once the Keychain returns it), and the caches and
logs of mounts that are down. A mount that is up keeps its files until it is next unmounted; the next `mount`
picks its cache up from the old place.

Or use env vars `R2_ENDPOINT`, `R2_BUCKET`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`,
`R2_SESSION_TOKEN`, but don't type secrets on the command line (shell history): `read -s
R2_SECRET_ACCESS_KEY && export R2_SECRET_ACCESS_KEY`, or load them from a password manager. Plain
`http://` endpoints are refused unless they are on this machine (`--insecure-endpoint` to override).
Each mount gets its own private rclone config (`~/Library/Application Support/Dailies/cloud/rclone-<id>.conf`, 0600,
deleted by `unmount`) and rc password file; your own rclone.conf and `RCLONE_*` env vars are never
used. Secrets are never printed or written to results.

No R2 account yet? Every step below also runs against moto's S3 server on this machine (numbers are
moto's, not R2's: its ranged GETs cost time in proportion to the object size, so `bench api` is not
meaningful there; the mount path is exercised end to end):

```sh
uv run moto_server -p 5917 &                     # in-memory S3 on 127.0.0.1:5917
curl -X PUT http://127.0.0.1:5917/dailies-test   # create the bucket (NO_PROXY=127.0.0.1 behind a proxy)
export R2_ENDPOINT=http://127.0.0.1:5917 R2_BUCKET=dailies-test R2_ACCESS_KEY_ID=x R2_SECRET_ACCESS_KEY=x
```

## Run

```sh
DRIVE="$HOME/Library/CloudStorage/GoogleDrive-<account>/My Drive"

# 1. media: real clips, or synthetic ones shaped like the cameras (ProRes 422 HQ 4K30 ~670 Mbit/s with
#    two LPCM tracks; DJI-like HEVC 10-bit 4K59.94 ~125 Mbit/s with moov at the end; 1080p proxies in
#    <camera>/ like Dailies' ~/Movies/Dailies/<day>/). 60 s is ~5 GB of ProRes: longer than any read-ahead.
uv run dailies-cloud gen --out ~/scratch/dc-media --seconds 60

# 2. upload (multipart; re-runs skip objects whose size and source mtime, or etag, match)
uv run dailies-cloud upload ~/scratch/dc-media --prefix synth

# 3. the object store, no mount
uv run dailies-cloud bench api --prefix synth --label r2-api

# 4. mount (profiles: `dailies-cloud profiles`; extra rclone flags go after --)
uv run dailies-cloud mount ~/r2 --profile tuned --mode nfsmount     # macOS without FUSE; Linux: drop --mode
#    the VFS cache is capped at min(50G, 25% of free disk) and keeps 10G of the disk free;
#    change with --cache-max-size 30G (or off) and --cache-min-free 20G (or off)
#    --if-needed: no-op if already mounted, clear a dead mount first; --wait 180: retry until the
#    network is up (both for Dailies' "Mount at login")

# 5a. R2, through the mount (label defaults to r2-rclone-<profile>)
uv run dailies-cloud bench fs ~/r2/synth/{IMG_0001.MOV,DJI_20261129120500_0001_D.MP4}

# 5b. Drive for desktop: put the same clips in My Drive and let Drive finish uploading them (the
#     menu bar icon goes idle). Cold runs evict each file first; quit Resolve so eviction can work.
mkdir -p "$DRIVE/dc-media" && cp ~/scratch/dc-media/{IMG_0001.MOV,DJI_20261129120500_0001_D.MP4} "$DRIVE/dc-media/"
uv run dailies-cloud bench fs "$DRIVE/dc-media/"{IMG_0001.MOV,DJI_20261129120500_0001_D.MP4} \
    --label drive-desktop --evict-cmd "swift $PWD/../spikes/evict.swift {}"

# 5c. local disk
uv run dailies-cloud bench fs ~/scratch/dc-media/{IMG_0001.MOV,DJI_20261129120500_0001_D.MP4} --label local

# 6. cache warming: the synthetic shoot (paths in its manifest are relative to it) ...
uv run dailies-cloud warm ~/r2/synth/manifest.json --what headers --cold
#    ... or a real Dailies shoot. Its manifest has absolute Drive paths, so upload with the same layout
#    (keep the top folder name with --prefix) and rewrite paths with --map. Proxies live on local disk
#    (~/Movies/Dailies/<day>/<camera>/): upload them too and add a second --map, or warm reads local files.
uv run dailies-cloud upload "$DRIVE/DJI Device" --prefix "DJI Device"
uv run dailies-cloud upload ~/Movies/Dailies/2026-11-29 --prefix proxies/2026-11-29
uv run dailies-cloud warm ~/Movies/Dailies/2026-11-29/manifest.json --what headers --cold --map "$DRIVE=$HOME/r2"
uv run dailies-cloud warm ~/Movies/Dailies/2026-11-29/manifest.json --what proxies \
    --map "$HOME/Movies/Dailies=$HOME/r2/proxies"

# 7. compare, then unmount
uv run dailies-cloud report --out results.md
uv run dailies-cloud unmount ~/r2
```

Try more than one profile (`default`, `tuned`, `scrub`, `stream`): remount with `--profile`, then
run `bench fs` again. The label defaults to `r2-rclone-<profile>`. `report` keeps every clip run
under a label (newest run per clip), so clips can be benchmarked one at a time.

Things to keep in mind:

- **Clip length vs read-ahead.** rclone reads ahead (`--vfs-read-ahead`, `--buffer-size`, chunk
  streams). On a clip smaller than that, even a probe pulls the whole file. Use real clips, or
  `gen --seconds 60` or more (~5 GB of ProRes), before drawing conclusions about bytes fetched.
- **Decode is CPU-bound here** (software PyAV/ffmpeg). `play` shows what this machine can decode;
  `demux` shows whether the backend delivers bytes fast enough, which is the question for a Mac
  that decodes in hardware. Compare both against the `local` run.
- **Drive cold runs**: `evict.swift` fails with `EBUSY` while another app (Resolve) has the file open.
  Quit Resolve first. Failed evictions are detected and marked `*`, not counted as cold.
- **Uploading from Drive**: a source file that is only partly local is first made local (read through
  the mount, or `--materialize-cmd "... {}"`) and that time is reported apart, so the upload Mbit/s
  is R2's, not Drive's read path. Re-runs compare size and source mtime instead of re-hashing.
- **Cache size**: the VFS cache lives on the boot disk. Profiles carry no size; each mount gets
  `--vfs-cache-max-size` from `--cache-max-size` (default `auto`: min(50G, 25% of free disk plus
  what the cache already holds)) and `--vfs-cache-min-free-space` from `--cache-min-free`
  (default 10G), so a nearly full disk isn't filled. Flags after `--` still win.
- **Busy mounts**: `unmount` (and each cold remount) refuses while a file on the mount is open
  (Resolve, Finder, a shell inside it) instead of killing rclone under it. A mount whose rclone died
  is cleaned up by `unmount`.
- **Client limits**: `bench api` records its own CPU per sweep level; a level near one core is marked
  client-bound (Python's GIL), so a plateau there is not the link. Each level runs `--repeats` times
  on a pre-warmed pool and the median decides saturation.
- An HTTPS proxy (`HTTPS_PROXY`) in the path changes every number. Results record when one was in use.

## Where footage lives: Drive is home, R2 is hot

Cameras and phones upload to Google Drive. **Drive is footage's home**, on space the Google plan already pays
for; **R2 is a fast copy** for editing ($0.015/GB-month, ≈ $15/TB). Every bucket path has one Drive home:

- under a **Drive inbox folder** (a top-level My Drive folder a camera uploads to, `--drive-inbox`): that folder
  itself, so `IPhone ProRes/IMG_1048.MOV` is My Drive's `IPhone ProRes/IMG_1048.MOV`;
- anything else (renders, drop-zone uploads, shoots made cold): the **cold folder** (`--cold-tier`, default
  `Dailies Cold`), so `moab/x.MP4` is `Dailies Cold/moab/x.MP4`.

The mount shows R2 and both Drive homes merged, so a file keeps its path (`~/r2/moab/x.MP4`) wherever it is, and
Resolve links survive every move.

```sh
# once: make your own Google client (GOOGLE_CLIENT.md), save its JSON as
# ~/Library/Application Support/Dailies/cloud/google-client.json (chmod 600), then sign in:
uv run dailies-cloud drive-signin

T="--drive-inbox 'DJI Device' --drive-inbox 'IPhone ProRes' --drive-inbox a7v --cold-tier 'Dailies Cold'"
uv run dailies-cloud mount ~/r2 --profile tuned --mode nfsmount $T
uv run dailies-cloud tiers $T                  # per folder: only in R2 / both / only in Drive, and R2's cost
uv run dailies-cloud hot  "IPhone ProRes" $T   # Drive -> R2; Drive keeps its copy
uv run dailies-cloud archive moab $T           # files only in R2 -> Drive; R2 keeps its copy
uv run dailies-cloud cold moab $T              # archive, prove, then delete the R2 copies
```

- **Nothing deletes from Drive.** `cold` is the only verb that deletes anything, and only R2 copies that are
  proven to be in Drive: Drive's MD5 (computed by Drive over the bytes it received) must equal the MD5 of the R2
  object read back in full (R2 has no egress fees; the md5 on a multipart R2 object is just the one rclone
  carried over, so it proves nothing on its own). Anything unproven stays in R2 and the command exits non-zero.
- A file whose R2 and Drive copies differ in size is reported and left alone: Drive is never overwritten.
- `hot` skips Drive files changed in the last 15 minutes (`--min-age`), in case a camera is still uploading.
- Drive accepts 750 GB of uploads a day; a bigger `archive`/`cold` stops there and finishes on a later run.
- Results go to `results/*-tier-*.json`.
- Mount with the same `--drive-inbox`/`--cold-tier` before making anything cold, or it vanishes from the mount
  (the app won't make a folder cold until the mount shows its Drive folders).
- rclone remotes in the mount: `gdrive` (Drive), `inbox` (a `combine` of only the inbox folders, so the rest of My
  Drive stays out of view), `cold` (an `alias` of the cold folder) and `footage` (a `union` of the bucket,
  `inbox::nc` and `cold::nc`, so a new file is only ever created in R2).
- rclone's shared Google Drive client ID is being retired and is heavily rate-limited; `drive-signin` uses your
  own ([GOOGLE_CLIENT.md](GOOGLE_CLIENT.md)). An unpublished ("Testing") client's sign-in lasts 7 days; publish
  it (no verification needed) for one that lasts.
- R2's Infrequent Access class ($0.010/GB-month, $0.01/GB to read, 30-day minimum) is not used: Drive is free up
  to the plan's size.

## Ingest and prefetch

```sh
# a card, a folder or files: routed to where each camera's own uploads go, to R2 then Drive (default)
uv run dailies-cloud ingest /Volumes/Untitled/DCIM $T --dry-run      # see where each file goes
uv run dailies-cloud ingest /Volumes/Untitled/DCIM $T                # --to r2 | drive, --dest FOLDER
# what a Resolve timeline uses, read into the mount's cache (the spans its cuts use, ±3 s)
uv run --directory ../../resolve resolve.py media --json > /tmp/media.json
uv run dailies-cloud prefetch /tmp/media.json [--timeline NAME | --all] [--pad 3] [--dry-run]
```

- `ingest` hashes every source file, uploads to R2 (multipart, ~1 Gbit/s), reads R2 back, archives to the
  file's Drive home, and writes a receipt (`<state>/receipts/`). "SAFE TO FORMAT" only when every file is
  proven against the source's MD5 in every target. A different file already at a path is a conflict, never
  overwritten. Routing: `DJI_<yyyymmdd>…_D.MP4/.LRF` → `DJI Device/OsmoPocket4JP/<yyyymmdd>/`, `IMG_*.MOV` →
  `IPhone ProRes/`, `a7V_*` → `a7v/`, card-numbered `C####` → `a7v/<day>/`, anything else → `Uploads/<day>/`.
- Tier verbs and `tiers` take `--files-from LIST` (bucket paths): a shoot's or a project's files, grouped by
  Drive home.
- `prefetch` maps a time to bytes by its share of the clip's duration (close for the cameras'
  near-constant-bitrate codecs) and maps Drive for desktop paths onto the R2 drive by key.

## Receive: cameras upload over FTP

`dailies-cloud receive` is an FTP server for a camera's FTP Transfer. The camera uploads on its own schedule (the
a7 V does it on Wi-Fi, often while charging), and each finished file goes to its Drive home with
`ingest --to drive`: `a7V_0126.MP4` to `a7v/`, a card-numbered `C0001.MP4` to `a7v/<day>/`, and so on. No R2 needed.

```sh
uv run dailies-cloud receive-login --user a7v        # the camera's user and password (asks twice)
uv run dailies-cloud receive --install               # run at login under launchd; --uninstall removes it
tail -f ~/Library/Logs/Dailies/receive.log
```

- A file leaves this machine only once Drive's MD5 matches it. A failed copy is retried every 10 minutes; a file
  Drive already has with different contents goes to `receive/conflicts/` and is never overwritten.
- A restart picks up every finished upload still waiting; a half-written one is dropped (the camera resends it).
- Uploads are refused while the disk has less than 20 GB free (`--min-free`).
- Each proven file gets a line in `receive/received.jsonl` (name, Drive path, size, MD5): what enrichment reads.
- Ports: 21 for control, 50000–50049 for data (`--port`, `--passive-ports`). Plain FTP: keep it on the home
  network or Tailscale. The login is a 0600 file, not the Keychain, so the launch agent can read it.
- Needs this machine signed in to Drive (`drive-signin`).

On the camera (Sony: MENU › Network › FTP Transfer; names vary by model): FTP Transfer Func. On; a server with
the receiver's address, port 21, Secure Protocol Off, Passive Mode On, directory hierarchy standard, and the
user and password above; then Auto FTP Transfer On. Turn the camera's own cloud upload off, or every clip arrives
twice.

## Enrich: what's in each clip

`dailies-cloud enrich` (in `enrich.py`) works out what each camera clip shows and says, and writes it where
Drive search and Dailies find it. Everything runs on the machine it's on, except the day log (Codex):

1. Downloads the camera's proxy (a7 V `S03`, DJI `LRF`) from Drive, or the original if there is none.
2. Transcribes speech with Whisper large-v3-turbo on MLX (its own Python 3.12 via `uv run --with mlx-whisper`;
   MLX wheels lag the newest Python). Segments that are silence, wind or Whisper's stock phrases are dropped.
3. Sends 3–8 auto-levelled frames (log footage reads flat) and the transcript to a local vision model through
   ollama (`qwen3-vl:8b`, `DAILIES_VISION_MODEL` to change; thinking off) for a title, summary, tags, setting,
   shot, moments and real defects.
4. Writes the result into the Drive file's **description** (Drive search reads it; whatever else the
   description said is kept), into `Dailies Index/<drive path>.json` in Drive, and into a local record.
5. Once a shoot day has had no new clips for 45 minutes, `codex exec` (the ChatGPT subscription, read-only,
   no API bill) writes the day's log from the records to `Dailies Index/days/<day>.md`.

```sh
ollama pull qwen3-vl:8b
uv run dailies-cloud enrich clip a7v/a7V_0245.MP4 --dry-run     # print the record, write nothing
uv run dailies-cloud enrich backfill a7v --since 2026-12-01 --days
uv run dailies-cloud enrich day 2026-12-16
uv run dailies-cloud enrich watch --install     # follow the receiver at login; log ~/Library/Logs/Dailies/enrich.log
```

`watch` reads the receiver's `received.jsonl`, waits 90 s after each original so its proxy has landed, and
skips files already done with the same MD5 (`--force` redoes them). About a minute or two per clip on an M6.

## Tests

```sh
uv run pytest -q
```

An end-to-end run against [moto](https://github.com/getmoto/moto)'s S3 server on localhost, a
stand-in for R2: gen, upload, bench api, rclone mount (skipped without FUSE or rclone), bench fs,
warm from a manifest, report, unmount. With an HTTPS proxy set, localhost must be in `NO_PROXY`
(the tool and the tests add it for loopback endpoints).
