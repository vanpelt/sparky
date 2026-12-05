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

## Google Drive inbox

Cameras and phones upload to Google Drive. Instead of keeping two homes for the footage, Drive is treated as
an **inbox**: the mount shows chosen top-level My Drive folders merged with R2, and `migrate` moves their
originals to R2 **at the same path** (`a7v/a7V_0126.MP4` in Drive becomes the R2 key `a7v/a7V_0126.MP4`).
A clip linked in Resolve through the mount (`~/r2/a7v/a7V_0126.MP4`) keeps working before, during and
after its move.

```sh
# once: make your own Google client (GOOGLE_CLIENT.md), save its JSON as
# ~/Library/Application Support/Dailies/cloud/google-client.json (chmod 600), then sign in (opens Google's consent page):
uv run dailies-cloud drive-signin

uv run dailies-cloud mount ~/r2 --profile tuned --mode nfsmount --drive-inbox "DJI Device" --drive-inbox a7v
uv run dailies-cloud inbox "DJI Device" a7v              # only in Drive / in both / in R2, per folder
uv run dailies-cloud migrate "DJI Device" a7v            # copy + verify; Drive untouched
uv run dailies-cloud migrate "DJI Device" a7v --delete   # ... then move verified Drive copies to Drive's trash
```

- The mount is rclone remotes `gdrive` (Drive), `inbox` (a `combine` of only the inbox folders, so the rest
  of My Drive stays out of view) and `footage` (a `union` of the whole bucket and `inbox`). New files are only
  ever created in R2 (`inbox::nc`).
- `migrate` copies with `rclone copy` (skipping files changed within `--min-age`, default 1h, in case a
  camera is still uploading), then compares every file's Drive MD5 with R2's. With `--delete` it reads the
  R2 copies back and hashes the stored bytes (the md5 on a multipart R2 object is the one rclone carried
  over from Drive, not one R2 computed), and only files that match go to Drive's trash, recoverable for
  30 days. Results go to `results/*-migrate-*.json`.
- A path in both Drive and R2 is served by whichever answers first; that only happens between the copy and
  the cleanup, when both hold the same verified bytes.
- rclone's shared Google Drive client ID is being retired, and Google rate-limits it heavily (we saw 35 s
  for one folder listing). `drive-signin` signs in with your own client instead ([GOOGLE_CLIENT.md](GOOGLE_CLIENT.md));
  the secret goes from the JSON into the 0600 config, never onto a command line. An unpublished ("Testing")
  client's sign-in lasts 7 days; publish it (no verification needed) for one that lasts.

## Hot and cold tiers

R2 Standard is the **hot** tier: fast to scrub, $0.015/GB-month (≈ $15/TB). A My Drive folder (default
`Dailies Cold`) is the **cold** tier: space the Google plan already pays for, slower to open (a few seconds
per clip, and Drive limits uploads to 750 GB a day). A folder of the bucket keeps its path in the mount in
either tier: `moab/x.MP4` in R2 moves to `Dailies Cold/moab/x.MP4` in Drive and is still `~/r2/moab/x.MP4`.

```sh
uv run dailies-cloud mount ~/r2 --profile tuned --mode nfsmount --cold-tier "Dailies Cold" [--drive-inbox a7v ...]
uv run dailies-cloud tiers                     # per top-level folder: files and bytes hot / cold, R2 cost
uv run dailies-cloud to-cold moab              # copy to Drive, verify, delete from R2
uv run dailies-cloud to-hot moab               # copy to R2, verify, Drive copies to Drive's trash
uv run dailies-cloud to-cold moab --keep       # copy and verify only
```

- Proof before removal, both ways: Drive's MD5 (computed by Drive over the bytes it received) must equal the
  MD5 of the R2 object read back in full (no egress fees). Anything missing, a different size, without a
  Drive hash or not matching keeps its original, and the command exits non-zero. Results go to
  `results/*-tier-*.json`.
- `to-cold` deletes from R2 for good (R2 has no trash), but only after that proof. `to-hot` puts the Drive
  copies in Drive's trash (30 days).
- The cold folder is `cold`, an rclone `alias` of `gdrive:Dailies Cold`, added to the union as `cold::nc`.
  Mount with `--cold-tier` before moving anything to cold, or the moved folders vanish from the mount (the
  Dailies app won't move to cold until the mount shows the cold folder).
- R2's own Infrequent Access class ($0.010/GB-month, $0.01/GB to read, 30-day minimum) is not used: Drive is
  free up to the plan's size, and IA objects can't go back to Standard by lifecycle rule.

## Tests

```sh
uv run pytest -q
```

An end-to-end run against [moto](https://github.com/getmoto/moto)'s S3 server on localhost, a
stand-in for R2: gen, upload, bench api, rclone mount (skipped without FUSE or rclone), bench fs,
warm from a manifest, report, unmount. With an HTTPS proxy set, localhost must be in `NO_PROXY`
(the tool and the tests add it for loopback endpoints).
