"""Enrich: what's in each clip, written where Drive search and Dailies can find it.

For every new camera original in Drive (the receiver's `received.jsonl`, or a backfill of a folder):

1. the camera's small proxy (a7 V `S03`, DJI `LRF`) is downloaded, or the original if there is none;
2. speech is transcribed with Whisper (large-v3-turbo on MLX, on this Mac);
3. a few frames, auto-levelled so log footage reads, go to a local vision model (ollama) with the transcript,
   for a title, a summary, tags, the setting, the shot and the moments worth finding;
4. the result goes into the Drive file's description (Drive search reads it: search "pizza" and the clip comes
   up), into `Dailies Index/<drive path>.json` in Drive (for the Dailies app), and into a local record.

Once a shoot day has been quiet for a while, `codex exec` (the ChatGPT subscription, no API bill) writes the
day's log from the clips' records, to `Dailies Index/days/<day>.md`. Everything else runs on this machine.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import dailies_cloud as dc

VERSION = 1
MARK = f"[Dailies enrich v{VERSION}]"
INDEX_FOLDER = "Dailies Index"
WHISPER_MODEL = "mlx-community/whisper-large-v3-turbo"
VISION_MODEL = os.environ.get("DAILIES_VISION_MODEL", "qwen3-vl:8b")
OLLAMA = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
VIDEO = re.compile(r"\.(mp4|mov)$", re.I)
PROXY = re.compile(r"(S03\.MP4|M01\.XML|\.LRF|\.XML)$", re.I)
ENRICH_AGENT = dc.APP_ID + ".enrich"


def log(*parts) -> None:
    dc.say(dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), *parts)


def enrich_dir() -> Path:
    return dc._private_dir(dc.state_dir() / "enrich")


# --------------------------------------------------------------------------------------------
# Google Drive, through its API: the same sign-in as the mount (gdrive.conf), refreshed in memory.


class Drive:
    API = "https://www.googleapis.com/drive/v3"
    UPLOAD = "https://www.googleapis.com/upload/drive/v3"
    FOLDER = "application/vnd.google-apps.folder"

    def __init__(self):
        sec = dc.read_drive_remote()
        self.client_id = sec.get("client_id") or ""
        self.client_secret = sec.get("client_secret") or ""
        tok = json.loads(sec.get("token") or "{}")
        self.refresh_token = tok.get("refresh_token")
        if not (self.client_id and self.client_secret and self.refresh_token):
            raise dc.Fail("the Drive sign-in has no client of its own; run `dailies-cloud drive-signin`")
        self.access, self.expires = None, 0.0
        self.folders: dict[str, str] = {"": "root"}
        self.lock = threading.Lock()

    def token(self) -> str:
        with self.lock:
            if not self.access or time.time() > self.expires - 120:
                body = urllib.parse.urlencode({"client_id": self.client_id, "client_secret": self.client_secret,
                                               "refresh_token": self.refresh_token,
                                               "grant_type": "refresh_token"}).encode()
                with urllib.request.urlopen("https://oauth2.googleapis.com/token", body, timeout=30) as r:
                    got = json.load(r)
                self.access = got["access_token"]
                dc.add_secret(self.access)
                self.expires = time.time() + float(got.get("expires_in", 3600))
            return self.access

    def call(self, method: str, url: str, body: bytes | None = None, ctype: str = "application/json",
             raw: bool = False, tries: int = 4):
        for n in range(tries):
            req = urllib.request.Request(url, data=body, method=method,
                                         headers={"Authorization": f"Bearer {self.token()}", "Content-Type": ctype})
            try:
                r = urllib.request.urlopen(req, timeout=120)
                if raw:
                    return r  # the caller reads and closes it
                with r:
                    return json.load(r)
            except urllib.error.HTTPError as e:
                if e.code in (429, 500, 502, 503, 504) or (e.code == 403 and b"rateLimit" in e.read()):
                    time.sleep(2 ** n)
                    continue
                raise dc.Fail(f"Drive {method} {url.split('?')[0]}: HTTP {e.code}")
        raise dc.Fail(f"Drive {method}: gave up after {tries} tries")

    def query(self, q: str, fields: str = "id,name,mimeType") -> list[dict]:
        out, page = [], None
        while True:
            params = {"q": q, "fields": f"nextPageToken,files({fields})", "pageSize": 1000, "spaces": "drive"}
            if page:
                params["pageToken"] = page
            got = self.call("GET", f"{self.API}/files?{urllib.parse.urlencode(params)}")
            out += got.get("files", [])
            page = got.get("nextPageToken")
            if not page:
                return out

    @staticmethod
    def quote(s: str) -> str:
        return s.replace("\\", "\\\\").replace("'", "\\'")

    def folder(self, path: str, create: bool = False) -> str | None:
        path = path.strip("/")
        if path in self.folders:
            return self.folders[path]
        parent_path, _, name = path.rpartition("/")
        parent = self.folder(parent_path, create)
        if parent is None:
            return None
        hits = self.query(f"name = '{self.quote(name)}' and '{parent}' in parents and mimeType = '{self.FOLDER}' "
                          "and trashed = false")
        if hits:
            fid = hits[0]["id"]
        elif create:
            fid = self.call("POST", f"{self.API}/files?fields=id",
                            json.dumps({"name": name, "mimeType": self.FOLDER, "parents": [parent]}).encode())["id"]
        else:
            return None
        self.folders[path] = fid
        return fid

    FILE_FIELDS = "id,name,md5Checksum,size,createdTime,modifiedTime,description,appProperties,videoMediaMetadata"

    def file(self, path: str) -> dict | None:
        parent_path, _, name = path.strip("/").rpartition("/")
        parent = self.folder(parent_path)
        if parent is None:
            return None
        hits = self.query(f"name = '{self.quote(name)}' and '{parent}' in parents and trashed = false",
                          self.FILE_FIELDS)
        return hits[0] if hits else None

    def listing(self, folder_path: str) -> list[dict]:
        fid = self.folder(folder_path)
        return [] if fid is None else self.query(f"'{fid}' in parents and trashed = false", self.FILE_FIELDS)

    def download(self, fid: str, dest: Path) -> None:
        r = self.call("GET", f"{self.API}/files/{fid}?alt=media", raw=True)
        with r, open(dest, "wb") as f:
            shutil.copyfileobj(r, f, 8 * dc.MiB)
        want = int(r.headers.get("Content-Length") or 0)
        if want and dest.stat().st_size != want:
            raise dc.Fail(f"download cut short: {dest.stat().st_size} of {want} bytes")

    def patch(self, fid: str, meta: dict) -> None:
        self.call("PATCH", f"{self.API}/files/{fid}?fields=id", json.dumps(meta).encode())

    def put_text(self, path: str, text: str, mime: str = "application/json") -> None:
        """Create or replace a small file at `path` (folders made as needed)."""
        parent_path, _, name = path.strip("/").rpartition("/")
        parent = self.folder(parent_path, create=True)
        have = self.query(f"name = '{self.quote(name)}' and '{parent}' in parents and trashed = false")
        boundary = "dailies" + os.urandom(8).hex()
        meta = {"name": name} if have else {"name": name, "parents": [parent], "mimeType": mime}
        body = (f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{json.dumps(meta)}\r\n"
                f"--{boundary}\r\nContent-Type: {mime}; charset=UTF-8\r\n\r\n{text}\r\n--{boundary}--\r\n").encode()
        ctype = f"multipart/related; boundary={boundary}"
        if have:
            self.call("PATCH", f"{self.UPLOAD}/files/{have[0]['id']}?uploadType=multipart&fields=id", body, ctype)
        else:
            self.call("POST", f"{self.UPLOAD}/files?uploadType=multipart&fields=id", body, ctype)


# --------------------------------------------------------------------------------------------
# The media: proxy, probe, frames, audio


def proxy_names(name: str) -> list[str]:
    stem, ext = os.path.splitext(name)
    if name.upper().startswith("DJI_"):
        return [stem + ".LRF"]
    return [f"{stem}S03{ext}", f"{stem}S03.MP4"]


def is_original(name: str) -> bool:
    return bool(VIDEO.search(name)) and not PROXY.search(name)


def probe(path: Path) -> dict:
    p = dc.ffprobe(path)
    fmt = p.get("format", {})
    v = next((s for s in p.get("streams", []) if s.get("codec_type") == "video"), {})
    a = next((s for s in p.get("streams", []) if s.get("codec_type") == "audio"), None)
    rate = v.get("avg_frame_rate") or "0/1"
    num, _, den = rate.partition("/")
    tags = {**fmt.get("tags", {}), **v.get("tags", {})}
    return {"duration": float(fmt.get("duration") or v.get("duration") or 0),
            "fps": round(float(num) / float(den or 1), 3) if float(den or 1) else None,
            "width": v.get("width"), "height": v.get("height"), "codec": v.get("codec_name"),
            "transfer": v.get("color_transfer"), "has_audio": a is not None,
            "recorded": tags.get("creation_time")}


def frames(src: Path, duration: float, out: Path) -> list[tuple[float, Path]]:
    """3 to 8 frames spread over the clip, auto-levelled (log footage is flat and grey to a vision model)."""
    n = max(3, min(8, round(duration / 4) or 3))
    got = []
    for i in range(n):
        t = (i + 0.5) * duration / n
        dest = out / f"f{i}.jpg"
        p = subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-ss", f"{t:.2f}", "-i", str(src),
                            "-frames:v", "1", "-vf",
                            "scale=768:-2,normalize=smoothing=0:independence=0.5,eq=saturation=1.25",
                            "-q:v", "4", "-y", str(dest)], capture_output=True)
        if p.returncode == 0 and dest.exists():
            got.append((round(t, 1), dest))
    return got


WHISPER_SCRIPT = r'''
import json, sys, mlx_whisper
r = mlx_whisper.transcribe(sys.argv[1], path_or_hf_repo=sys.argv[2], condition_on_previous_text=False,
                           no_speech_threshold=0.5, hallucination_silence_threshold=2.0, word_timestamps=True)
json.dump({"language": r.get("language"), "segments": [
    {"start": round(s["start"], 2), "end": round(s["end"], 2), "text": s["text"].strip(),
     "no_speech": round(s.get("no_speech_prob", 0), 2), "logprob": round(s.get("avg_logprob", 0), 2),
     "compression": round(s.get("compression_ratio", 0), 2)} for s in r["segments"]]}, open(sys.argv[3], "w"))
'''

# What Whisper says over silence and wind; a segment that is only one of these is dropped.
NOT_SPEECH = {"thank you.", "thanks for watching!", "thank you for watching.", "you", "bye.", "so", "okay.",
              "subtitles by the amara.org community"}


def transcribe(src: Path, work: Path) -> dict:
    """Whisper in its own Python (MLX wheels lag behind the newest Python): `uv run --with mlx-whisper`."""
    wav = work / "audio.wav"
    p = subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-i", str(src), "-vn", "-ac", "1", "-ar",
                        "16000", "-y", str(wav)], capture_output=True)
    if p.returncode != 0:
        return {"language": None, "text": "", "segments": [], "note": "no audio"}
    script, out = work / "whisper_one.py", work / "whisper.json"
    script.write_text(WHISPER_SCRIPT)
    p = subprocess.run(["uv", "run", "--no-project", "--python", "3.12", "--with", "mlx-whisper", "python",
                        str(script), str(wav), WHISPER_MODEL, str(out)], capture_output=True, text=True)
    if p.returncode != 0 or not out.exists():
        raise dc.Fail(f"whisper failed: {p.stderr.strip()[-300:]}")
    r = json.loads(out.read_text())
    keep = [s for s in r["segments"] if s["text"]
            and not (s["no_speech"] > 0.6 and s["logprob"] < -0.7)
            and s["compression"] < 2.4 and s["text"].lower() not in NOT_SPEECH]
    return {"language": r["language"] if keep else None, "text": " ".join(s["text"] for s in keep),
            "segments": [{k: s[k] for k in ("start", "end", "text")} for s in keep]}


VISION_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string", "description": "3-8 words naming what happens or what is shown, e.g. "
                                                  "'Shelf with mannequin and vases' (never 'Scene description')"},
        "summary": {"type": "string", "description": "1-3 plain sentences: who, what, where, what happens"},
        "tags": {"type": "array", "items": {"type": "string"}, "description": "5-15 lowercase search words"},
        "setting": {"type": "string", "description": "e.g. 'indoor kitchen', 'outdoor city street at night'"},
        "people": {"type": "integer", "description": "how many people are visible at most"},
        "shot": {"type": "string", "description": "framing and movement, e.g. 'wide, handheld pan'"},
        "moments": {"type": "array", "items": {"type": "object", "properties": {
            "t": {"type": "number"}, "what": {"type": "string"}}, "required": ["t", "what"]},
            "description": "notable moments, at the frame times given"},
        "issues": {"type": "array", "items": {"type": "string"},
                   "description": "visible problems: out of focus, underexposed, lens covered, shaky"},
    },
    "required": ["title", "summary", "tags", "setting", "people", "shot", "moments", "issues"],
}


def describe(shots: list[tuple[float, Path]], ctx: dict, transcript: str) -> dict:
    times = ", ".join(f"{t:.1f}s" for t, _ in shots)
    prompt = (f"These are {len(shots)} frames from one video clip, in order, taken at {times}. "
              f"Camera: {ctx['camera']}. Recorded {ctx.get('recorded') or 'at an unknown time'}. "
              f"Length {ctx['duration']:.0f}s. The frames were contrast-boosted, so ignore flat or odd colour.\n"
              + (f"What was said (automatic transcript, may contain errors):\n{transcript[:2000]}\n" if transcript
                 else "Nobody speaks.\n")
              + "Describe the clip for someone searching their footage later. Be concrete about what is visible; "
                "don't guess names or invent what isn't shown. Write about the scene, not the recording: never "
                "mention frames, the camera, the date or time, the length, or the contrast boost. Moments: at most 5, each "
                "under 15 words. Issues: only real defects (focus missed, badly under- or overexposed, lens "
                "covered, very shaky); an empty list if there are none.")
    images = [base64.b64encode(p.read_bytes()).decode() for _, p in shots]
    out = None
    for attempt in range(2):
        # Qwen3-VL reasons before answering even with think off (~2,000 characters), so the cap leaves room for
        # that and the JSON; it only stops a runaway answer (one clip once ran 5 minutes).
        body = {"model": VISION_MODEL, "stream": False, "format": VISION_SCHEMA, "keep_alive": "15m",
                "think": False, "options": {"temperature": 0.2 + 0.3 * attempt, "num_predict": 3000},
                "messages": [{"role": "user", "content": prompt, "images": images}]}
        req = urllib.request.Request(f"{OLLAMA}/api/chat", json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=900) as r:
            got = json.load(r)
        try:
            out = json.loads(got["message"].get("content") or "")
            break
        except ValueError:
            log(f"  the vision model's answer wasn't usable ({got.get('done_reason')}, "
                f"{got.get('eval_count')} tokens){'; asking again' if attempt == 0 else ''}")
    if out is None:
        raise dc.Fail("the vision model gave no usable answer twice")
    out["tags"] = sorted({t.strip().lower() for t in out.get("tags", []) if t.strip()})
    out["title"] = tidy_title(out.get("title", ""), out.get("summary", ""))
    return out


GENERIC_TITLES = re.compile(r"^(scene|clip|video|footage)( description| of .*)?$|^untitled", re.I)
FRAME_TALK = re.compile(r"^(the |these |\w+ )?(frames?|images?|shots?) (show(ing|s)?|of|depict(ing|s)?)\s+", re.I)


def tidy_title(title: str, summary: str) -> str:
    """At most 8 words, and something to search by: a generic title gives way to the summary's start."""
    title = FRAME_TALK.sub("", title.strip().strip(".").strip())
    title = title[:1].upper() + title[1:]
    if not title or GENERIC_TITLES.match(title):
        title = re.split(r"(?<=[.!?])\s", summary.strip(), maxsplit=1)[0].rstrip(".")
    words = title.split()
    return " ".join(words[:8]) + ("…" if len(words) > 8 else "")


# --------------------------------------------------------------------------------------------
# One clip


def description_text(rec: dict, old: str | None) -> str:
    v, tr = rec["vision"], rec["transcript"]["text"]
    lines = [v["title"], v["summary"],
             f"Setting: {v['setting'].strip().rstrip('.')}. Shot: {v['shot'].strip().rstrip('.')}.",
             "Tags: " + ", ".join(v["tags"])]
    if tr:
        lines.append(f"Said: “{tr[:1500]}{'…' if len(tr) > 1500 else ''}”")
    lines.append(MARK)
    mine = "\n".join(lines)
    # Keep whatever someone else wrote; replace only our own block.
    rest = (old or "").split(MARK, 1)[-1].strip() if old and MARK in old else (old or "").strip()
    return (mine + ("\n\n" + rest if rest else ""))[:8000]


def camera_of(path: str) -> str:
    top = path.split("/", 1)[0]
    return {"a7v": "Sony a7 V", "DJI Device": "DJI Osmo Pocket 4", "IPhone ProRes": "iPhone"}.get(top, top)


def record_path(drive_path: str) -> Path:
    return enrich_dir() / "records" / (drive_path + ".json")


def enrich_clip(drive: Drive, drive_path: str, force: bool = False, dry_run: bool = False) -> dict | None:
    meta = drive.file(drive_path)
    if meta is None:
        log(f"not in Drive: {drive_path}")
        return None
    rp = record_path(drive_path)
    if not force and rp.exists() and json.loads(rp.read_text()).get("md5") == meta.get("md5Checksum"):
        log(f"already done: {drive_path}")
        return None
    folder = drive_path.rpartition("/")[0]
    src_meta, source = meta, "original"
    for name in proxy_names(meta["name"]):
        if p := drive.file(f"{folder}/{name}" if folder else name):
            src_meta, source = p, "proxy"
            break
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="dailies-enrich-") as tmp:
        work = Path(tmp)
        src = work / src_meta["name"]
        drive.download(src_meta["id"], src)
        info = probe(src)
        orig = probe_from_drive(meta) or {}
        ctx = {"camera": camera_of(drive_path), "duration": info["duration"],
               "recorded": info.get("recorded") or meta.get("createdTime")}
        transcript = transcribe(src, work) if info["has_audio"] else {"language": None, "text": "", "segments": []}
        shots = frames(src, info["duration"], work)
        if not shots:
            raise dc.Fail(f"no frames from {src_meta['name']}")
        vision = describe(shots, ctx, transcript["text"])
    rec = {"version": VERSION, "drive_path": drive_path, "drive_id": meta["id"], "md5": meta.get("md5Checksum"),
           "size": int(meta.get("size") or 0), "camera": ctx["camera"], "recorded": ctx["recorded"],
           "duration": round(info["duration"], 2), "fps": info["fps"],
           "resolution": orig.get("resolution") or f"{info['width']}x{info['height']}", "analysed": source,
           "transcript": transcript, "vision": vision,
           "models": {"speech": WHISPER_MODEL, "vision": VISION_MODEL},
           "enriched": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
           "seconds": round(time.monotonic() - t0, 1)}
    if dry_run:
        print(json.dumps(rec, indent=2))
        return rec
    drive.patch(meta["id"], {"description": description_text(rec, meta.get("description")),
                             "appProperties": {"dailies_enrich": str(VERSION)}})
    drive.put_text(f"{INDEX_FOLDER}/{drive_path}.json", json.dumps(rec, indent=2))
    rp.parent.mkdir(parents=True, exist_ok=True)
    dc.write_private(rp, json.dumps(rec, indent=2) + "\n")
    log(f"enriched {drive_path} in {rec['seconds']:.0f} s from the {source}: {vision['title']!r}"
        f"{' · ' + str(len(transcript['segments'])) + ' lines said' if transcript['text'] else ''}")
    return rec


def probe_from_drive(meta: dict) -> dict | None:
    v = meta.get("videoMediaMetadata") or {}
    if v.get("width"):
        return {"resolution": f"{v['width']}x{v['height']}"}
    return None


# --------------------------------------------------------------------------------------------
# A day's log, by Codex on the subscription


DAY_PROMPT = """You are writing the shot log for one day of personal video footage, for the person who shot it.
Below is one JSON record per clip, in recording order: the camera, time, length, an automatic description
(from a few frames) and an automatic transcript. Write Markdown:

# <date>: <a short title for the day>
A paragraph: what happened that day, in order, as the footage shows it.
## Highlights
Up to 8 bullets, each naming the clip file and the moment (seconds) worth using, and why.
## Clips
A table: time, file, length, what it is (a few words).
## Problems
Bullets only if records note focus, exposure or shake problems; otherwise leave this section out.

Use only what the records say. Don't invent names or events. Answer with the Markdown only.

"""


def local_day(rec: dict) -> str | None:
    try:
        t = dt.datetime.fromisoformat((rec.get("recorded") or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.astimezone().strftime("%Y-%m-%d")


def day_records(day: str) -> list[dict]:
    recs = [json.loads(p.read_text()) for p in (enrich_dir() / "records").rglob("*.json")]
    return sorted((r for r in recs if local_day(r) == day), key=lambda r: r.get("recorded") or "")


def write_day(drive: Drive, day: str) -> Path | None:
    recs = day_records(day)
    if not recs:
        log(f"no enriched clips on {day}")
        return None
    slim = [{"file": r["drive_path"], "camera": r["camera"], "recorded": r["recorded"], "seconds": r["duration"],
             **{k: r["vision"].get(k) for k in ("title", "summary", "setting", "shot", "moments", "issues")},
             "said": r["transcript"]["text"][:1200]} for r in recs]
    prompt = DAY_PROMPT + f"Date: {day}\n\n" + "\n".join(json.dumps(s, ensure_ascii=False) for s in slim)
    out = enrich_dir() / "days" / f"{day}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dailies-day-") as tmp:
        last = Path(tmp) / "last.md"
        p = subprocess.run(["codex", "exec", "--skip-git-repo-check", "--ephemeral", "-s", "read-only",
                            "-C", tmp, "-o", str(last), "-"], input=prompt, capture_output=True, text=True,
                           timeout=900)
        if p.returncode != 0 or not last.exists() or not last.read_text().strip():
            raise dc.Fail(f"codex exec failed: {dc.redact(p.stderr.strip()[-400:])}")
        text = last.read_text().strip() + "\n"
    out.write_text(text)
    drive.put_text(f"{INDEX_FOLDER}/days/{day}.md", text, "text/markdown")
    log(f"wrote the log for {day} ({len(recs)} clips): {INDEX_FOLDER}/days/{day}.md")
    return out


# --------------------------------------------------------------------------------------------
# Watching the receiver


def pending_from_received(cursor: int, settle_s: float) -> tuple[list[str], int]:
    """Originals the receiver proved in Drive since `cursor` (a byte offset), once `settle_s` old: the camera
    sends a clip's proxy right after it, and the proxy is what gets analysed."""
    p = dc.receive_dir() / "received.jsonl"
    if not p.exists():
        return [], cursor
    out, now = [], dt.datetime.now(dt.timezone.utc)
    with open(p, "rb") as f:
        f.seek(cursor)
        while line := f.readline():
            if not line.endswith(b"\n"):
                break
            e = json.loads(line)
            if (now - dt.datetime.fromisoformat(e["received"])).total_seconds() < settle_s:
                break  # this one and everything after it can wait
            cursor = f.tell()
            if e.get("drive_path") and is_original(e["name"]):
                out.append(e["drive_path"])
    return out, cursor


def watch(args) -> None:
    drive = Drive()
    state = enrich_dir() / "watch.json"
    st = json.loads(state.read_text()) if state.exists() else {"cursor": 0, "days": {}}
    log(f"watching the receiver; vision {VISION_MODEL}, speech {WHISPER_MODEL}, day logs after "
        f"{args.day_quiet_min} quiet minutes")
    while True:
        todo, cursor = pending_from_received(st["cursor"], args.settle)
        for path in todo:
            try:
                rec = enrich_clip(drive, path)
                if rec and (day := local_day(rec)):
                    st["days"][day] = time.time()  # a day with new clips: its log is due once it goes quiet
            except Exception as e:  # one bad clip must not stop the rest
                log(f"couldn't enrich {path}: {type(e).__name__}: {dc.redact(str(e))}")
        st["cursor"] = cursor
        for day, changed in list(st["days"].items()):
            if time.time() - changed > args.day_quiet_min * 60 and not args.no_days:
                try:
                    write_day(drive, day)
                    del st["days"][day]
                except Exception as e:
                    log(f"couldn't write the log for {day}: {type(e).__name__}: {dc.redact(str(e))}")
                    st["days"][day] = time.time()  # try again after another quiet spell
        dc.write_private(state, json.dumps(st) + "\n")
        time.sleep(args.poll)


def install_agent(args) -> None:
    import plistlib

    uv = shutil.which("uv")
    if not uv:
        raise dc.Fail("uv not found on PATH")
    cmd = [uv, "run", "--directory", str(dc.TOOL_DIR), "dailies-cloud", "enrich", "watch",
           "--day-quiet-min", str(args.day_quiet_min)]
    logf = dc.logs_dir() / "enrich.log"
    plist = {"Label": ENRICH_AGENT, "ProgramArguments": cmd, "RunAtLoad": True, "KeepAlive": True,
             "ThrottleInterval": 60, "StandardOutPath": str(logf), "StandardErrorPath": str(logf),
             "ProcessType": "Background",
             "EnvironmentVariables": {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"}}
    path = Path.home() / "Library/LaunchAgents" / f"{ENRICH_AGENT}.plist"
    domain = f"gui/{os.getuid()}"
    subprocess.run(["launchctl", "bootout", f"{domain}/{ENRICH_AGENT}"], capture_output=True)
    path.write_bytes(plistlib.dumps(plist))
    p = subprocess.run(["launchctl", "bootstrap", domain, str(path)], capture_output=True, text=True)
    if p.returncode != 0:
        raise dc.Fail(f"launchctl bootstrap: {p.stderr.strip()}")
    dc.say(f"enrichment runs at login and follows the receiver ({path}); log: {logf}")


# --------------------------------------------------------------------------------------------
# Commands


def cmd_enrich(args) -> None:
    if args.action == "watch":
        if args.install:
            return install_agent(args)
        if args.uninstall:
            subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{ENRICH_AGENT}"], capture_output=True)
            (Path.home() / "Library/LaunchAgents" / f"{ENRICH_AGENT}.plist").unlink(missing_ok=True)
            return dc.say("enrichment stopped and removed from login")
        return watch(args)
    drive = Drive()
    if args.action == "day":
        for day in args.targets:
            write_day(drive, day)
        return
    if args.action == "clip":
        for path in args.targets:
            enrich_clip(drive, path.strip("/"), force=args.force, dry_run=args.dry_run)
        return
    if args.action == "backfill":
        since = args.since or "0000"
        days: set[str] = set()
        for folder in args.targets:
            files = [f for f in drive.listing(folder) if is_original(f["name"])
                     and (f.get("createdTime") or "") >= since]
            files.sort(key=lambda f: f.get("createdTime") or "")
            if args.limit:
                files = files[-args.limit:]
            log(f"{folder}: {len(files)} clips to look at")
            for f in files:
                try:
                    rec = enrich_clip(drive, f"{folder}/{f['name']}", force=args.force, dry_run=args.dry_run)
                    if rec and (d := local_day(rec)):
                        days.add(d)
                except Exception as e:
                    log(f"couldn't enrich {f['name']}: {type(e).__name__}: {dc.redact(str(e))}")
        if args.days and not args.dry_run:
            for d in sorted(days):
                write_day(drive, d)


def add_parser(sub) -> None:
    p = sub.add_parser("enrich", help="transcribe and describe camera clips (local Whisper and vision model); "
                                      "write it into Drive's descriptions and Dailies Index/")
    p.add_argument("action", choices=["clip", "backfill", "day", "watch"],
                   help="clip PATH...: these Drive files; backfill FOLDER...: a camera folder; day DAY...: write "
                        "a day's log; watch: follow the receiver")
    p.add_argument("targets", nargs="*")
    p.add_argument("--force", action="store_true", help="again, even if this file was done")
    p.add_argument("--dry-run", action="store_true", help="print the record; write nothing")
    p.add_argument("--since", help="backfill: clips created on or after this date (YYYY-MM-DD)")
    p.add_argument("--limit", type=int, help="backfill: only the newest N clips")
    p.add_argument("--days", action="store_true", help="backfill: then write each day's log")
    p.add_argument("--settle", type=float, default=90, help="watch: seconds to wait for a clip's proxy")
    p.add_argument("--poll", type=float, default=15)
    p.add_argument("--day-quiet-min", type=float, default=45, help="watch: write a day's log after this long "
                                                                     "without new clips (default 45)")
    p.add_argument("--no-days", action="store_true", help="watch: no day logs")
    p.add_argument("--install", action="store_true", help="watch: run at login under launchd")
    p.add_argument("--uninstall", action="store_true")
    p.set_defaults(func=cmd_enrich)
