"""dailies-cloud: measure cloud-backed footage access for Dailies.

Compares Cloudflare R2 (S3 API and an rclone VFS mount) with the Google Drive for desktop
mount and local disk, using the same clips and the same access patterns an editor makes:
probe, first frame, scrubbing, playback, sequential read. See README.md.
"""

from __future__ import annotations

import argparse
import base64
from collections import Counter
import datetime as dt
import functools
import errno
import hashlib
import json
import math
import os
import platform
import random
import re
import resource
import secrets as pysecrets
import shlex
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

VERSION = "0.1.0"
TOOL_DIR = Path(__file__).resolve().parent
KiB = 1024
MiB = 1024 * 1024
GiB = 1024 * MiB
REMOTE = "r2"
APP_ID = "dev.sparky.dailies"
# Where everything lived before it moved to the macOS locations (see "Paths, state"). Read once, then emptied.
LEGACY_HOME = Path("~/.config/dailies-cloud").expanduser()
# A credentials file is still read if present (`--creds`, or this one from before the Keychain), but new
# credentials go to the Keychain: `dailies-cloud creds set`.
DEFAULT_CREDS = LEGACY_HOME / "r2.json"
KEYCHAIN_SERVICE = APP_ID + ".r2"
KEYCHAIN_ACCOUNT = "default"

# --------------------------------------------------------------------------------------------
# Secrets and redaction


_SECRETS: set[str] = set()


def add_secret(value: str | None) -> None:
    if value and len(value) >= 4:
        _SECRETS.add(value)


def redact(text: str) -> str:
    for s in sorted(_SECRETS, key=len, reverse=True):
        text = text.replace(s, "***")
    return text


class Fail(Exception):
    """A user-facing error: printed (redacted) without a traceback."""


def say(*parts) -> None:
    print(redact(" ".join(str(p) for p in parts)), flush=True)


def warn(*parts) -> None:
    print(redact("warning: " + " ".join(str(p) for p in parts)), file=sys.stderr, flush=True)


# --------------------------------------------------------------------------------------------
# Paths, state


def _override_home() -> Path | None:
    """$DAILIES_CLOUD_HOME puts state, cache and logs in one folder and turns the Keychain off (tests)."""
    h = os.environ.get("DAILIES_CLOUD_HOME")
    return Path(h).expanduser() if h else None


def _private_dir(d: Path) -> Path:
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def state_dir() -> Path:
    """Settings and secrets-adjacent files: the mount registry, per-mount rclone configs, the Drive sign-in.
    macOS: ~/Library/Application Support/Dailies/cloud, next to the app's catalog (backed up, never purged)."""
    if (h := _override_home()) is not None:
        return _private_dir(h)
    if sys.platform == "darwin":
        return _private_dir(Path.home() / "Library/Application Support/Dailies/cloud")
    return _private_dir(Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "dailies-cloud")


def cache_root() -> Path:
    """rclone's VFS caches, one folder per mount. macOS: ~/Library/Caches/dev.sparky.dailies/rclone, which Time
    Machine skips and macOS may clear when the disk runs low. Fine for a read-only mount: everything in it can be
    fetched again. A read-write mount's cache holds uploads not yet sent, so `mount --read-write` keeps its
    cache in state_dir() instead (see default_cache_dir)."""
    if (h := _override_home()) is not None:
        return _private_dir(h / "cache")
    if sys.platform == "darwin":
        return _private_dir(Path.home() / "Library/Caches" / APP_ID / "rclone")
    return _private_dir(Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "dailies-cloud")


def logs_dir() -> Path:
    if (h := _override_home()) is not None:
        return _private_dir(h / "logs")
    if sys.platform == "darwin":
        return _private_dir(Path.home() / "Library/Logs/Dailies")
    return _private_dir(state_dir() / "logs")


def default_cache_dir(hid: str, read_write: bool) -> Path:
    return (state_dir() / "write-cache" / hid) if read_write else cache_root() / hid


# --------------------------------------------------------------------------------------------
# R2 credentials in the Keychain
#
# Stored as one generic password (service dev.sparky.dailies.r2) whose value is the credentials JSON, base64'd so
# it is one shell-safe word. Written through `security -i` on stdin and read with `security find-generic-password`,
# so the secret is never on a command line, and the item's creator (/usr/bin/security) is also its reader: no
# Keychain prompt, even from the login item. Off on other platforms and under $DAILIES_CLOUD_HOME.


def keychain_enabled() -> bool:
    return sys.platform == "darwin" and _override_home() is None and Path("/usr/bin/security").exists()


_KEYCHAIN_CACHE: list = []  # [value] once read in this process; cleared on write/delete


def keychain_read() -> dict | None:
    if not keychain_enabled():
        return None
    if _KEYCHAIN_CACHE:
        return _KEYCHAIN_CACHE[0]
    p = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT,
                        "-w"], capture_output=True, text=True, timeout=20)
    if p.returncode != 0:
        return None
    try:
        data = json.loads(base64.b64decode(p.stdout.strip()))
    except (ValueError, json.JSONDecodeError):
        raise Fail(f"the Keychain item {KEYCHAIN_SERVICE} is not Dailies credentials; replace it with: "
                   "dailies-cloud creds set") from None
    if not isinstance(data, dict):
        return None
    for k in ("secret_access_key", "session_token", "access_key_id"):
        add_secret(data.get(k))
    _KEYCHAIN_CACHE[:] = [data]
    return data


def keychain_write(data: dict) -> None:
    if not keychain_enabled():
        raise Fail("the Keychain is only used on macOS (and not under $DAILIES_CLOUD_HOME)")
    blob = base64.b64encode(json.dumps(data, separators=(",", ":")).encode()).decode()
    cmd = (f"add-generic-password -U -s {KEYCHAIN_SERVICE} -a {KEYCHAIN_ACCOUNT} -l \"Dailies R2\" "
           f"-D \"R2 credentials\" -w {blob}\n")
    p = subprocess.run(["/usr/bin/security", "-i"], input=cmd, capture_output=True, text=True, timeout=20)
    _KEYCHAIN_CACHE.clear()
    if p.returncode != 0 or keychain_read() != data:
        raise Fail(f"couldn't save the R2 credentials to the Keychain: {redact(p.stderr.strip())[-300:]}")


def keychain_delete() -> bool:
    if not keychain_enabled():
        return False
    _KEYCHAIN_CACHE.clear()
    return subprocess.run(["/usr/bin/security", "delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a",
                           KEYCHAIN_ACCOUNT], capture_output=True, timeout=20).returncode == 0


CRED_KEYS = ("endpoint", "account_id", "bucket", "access_key_id", "secret_access_key", "session_token", "provider")


def cmd_creds(args) -> None:
    if args.action == "set":
        # From a file (0600, as before) or stdin: never argv.
        src = Path(args.file).expanduser() if args.file else None
        data = read_creds_file(src) if src else json.loads(sys.stdin.read() or "{}")
        data = {k: v for k, v in data.items() if k in CRED_KEYS and v}
        for k in ("secret_access_key", "session_token", "access_key_id"):
            add_secret(data.get(k))
        missing = [k for k in ("access_key_id", "secret_access_key", "bucket") if not data.get(k)]
        if not (data.get("endpoint") or data.get("account_id")):
            missing.append("endpoint or account_id")
        if missing:
            raise Fail("credentials need: " + ", ".join(missing))
        keychain_write(data)
        say(f"saved to the Keychain ({KEYCHAIN_SERVICE}), bucket {data['bucket']}")
        if src and args.remove_file:
            src.unlink()
            say(f"removed {src}")
    elif args.action == "show":
        data, where = keychain_read(), "Keychain"
        if data is None and DEFAULT_CREDS.exists():
            data, where = read_creds_file(DEFAULT_CREDS), str(DEFAULT_CREDS)
        if data is None:
            raise Fail("no R2 credentials (dailies-cloud creds set < r2.json)")
        kid = data.get("access_key_id") or ""
        out = {"source": where, "bucket": data.get("bucket"), "endpoint": data.get("endpoint") or data.get("account_id"),
               "access_key_id": ("…" + kid[-4:]) if kid else None}
        print(json.dumps(out, indent=2) if args.json else "\n".join(f"{k}: {v}" for k, v in out.items()))
    elif args.action == "delete":
        say("deleted from the Keychain" if keychain_delete() else "nothing in the Keychain")


def cmd_paths(args) -> None:
    out = {"state": str(state_dir()), "cache": str(cache_root()), "logs": str(logs_dir()),
           "credentials": f"Keychain:{KEYCHAIN_SERVICE}" if keychain_enabled() else "env / --creds"}
    print(json.dumps(out, indent=2) if args.json else "\n".join(f"{k}: {v}" for k, v in out.items()))


# --------------------------------------------------------------------------------------------
# Moving out of ~/.config/dailies-cloud
#
# Everything used to live in ~/.config/dailies-cloud, which Time Machine backs up (10-50 GB of cache every hour).
# On the first run after the move: the registry merges into the new one (entries carry absolute paths, so a mount
# that is up keeps its config, cache and log where they are until it is unmounted), the Drive sign-in and Google
# client move, r2.json goes into the Keychain and is deleted once read back, and the caches and logs of mounts
# that are down move to their new places. A cache that is in use moves at that mount's next `mount`.


def _prune_legacy() -> None:
    for d in (LEGACY_HOME / "cache", LEGACY_HOME / "logs", LEGACY_HOME):
        try:
            d.rmdir()  # only if empty
        except OSError:
            pass


def migrate_legacy_home() -> list[str]:
    """Move what the tool kept in ~/.config/dailies-cloud to the macOS places. Idempotent; returns what moved."""
    if sys.platform != "darwin" or _override_home() is not None or not LEGACY_HOME.is_dir():
        return []
    import fcntl

    moved: list[str] = []
    new = state_dir()
    with open(new / ".migrate.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not LEGACY_HOME.is_dir():
            return []
        # 1. registry: merge, keeping entries already in the new one
        old_reg = LEGACY_HOME / "mounts.json"
        if old_reg.exists():
            try:
                legacy = json.loads(old_reg.read_text())
            except json.JSONDecodeError:
                legacy = {}
            reg = load_registry()
            for k, e in legacy.items():
                reg.setdefault(k, e)
            save_registry(reg)
            old_reg.unlink()
            moved.append("mount registry")
        # 2. Drive sign-in and the Google client: plain files, not held open by anything
        for name in ("gdrive.conf", GOOGLE_CLIENT_JSON):
            src = LEGACY_HOME / name
            if src.exists():
                if not (new / name).exists():
                    src.rename(new / name)
                    os.chmod(new / name, 0o600)
                    moved.append(name)
                else:
                    src.unlink()
        # 3. R2 credentials into the Keychain, the file deleted only once the Keychain gives them back
        if DEFAULT_CREDS.exists() and keychain_enabled() and keychain_read() is None:
            try:
                data = {k: v for k, v in read_creds_file(DEFAULT_CREDS).items() if k in CRED_KEYS and v}
                keychain_write(data)
                DEFAULT_CREDS.unlink()
                moved.append("R2 credentials -> Keychain")
            except Fail as e:
                warn(f"left {DEFAULT_CREDS} in place: {e}")
        # 4. caches and logs of mounts that are down (a live mount's paths are in its registry entry)
        live = {Path(e.get("cache_dir", "")).name for e in load_registry().values()
                if e.get("mountpoint") and is_mounted(Path(e["mountpoint"]))}
        live_logs = {e.get("log") for e in load_registry().values()
                     if e.get("mountpoint") and is_mounted(Path(e["mountpoint"]))}
        if (LEGACY_HOME / "cache").is_dir():
            for d in sorted((LEGACY_HOME / "cache").iterdir()):
                if d.is_dir() and d.name not in live and not (cache_root() / d.name).exists():
                    d.rename(cache_root() / d.name)
                    moved.append(f"cache {d.name}")
        if (LEGACY_HOME / "logs").is_dir():
            for f in sorted((LEGACY_HOME / "logs").iterdir()):
                if str(f) not in live_logs and not (logs_dir() / f.name).exists():
                    f.rename(logs_dir() / f.name)
        # 5. leftovers of mounts that are gone (run configs, htpasswd, temp lists): rebuilt on the next mount
        keep = {Path(e[k]).name for e in load_registry().values() for k in ("conf", "htpasswd") if e.get(k)}
        for f in LEGACY_HOME.glob("*"):
            if f.is_file() and f.name not in keep and f != DEFAULT_CREDS:
                f.unlink()
        _prune_legacy()
    return moved


def write_private(path: Path, text: str) -> None:
    """Write a file only the owner can read (0600), creating it that way from the start."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


def parse_size(s: str) -> int:
    m = re.fullmatch(r"\s*([\d.]+)\s*([kKmMgGtT]?)(i?[bB]?)\s*", str(s))
    if not m:
        raise Fail(f"bad size: {s!r}")
    mult = {"": 1, "k": KiB, "m": MiB, "g": 1024 * MiB, "t": 1024 * 1024 * MiB}[m.group(2).lower()]
    return int(float(m.group(1)) * mult)


def fmt_gb(n: int) -> str:
    """Decimal, as Finder and the R2 bill count: 0, 412 MB, 16.0 GB, 1.24 TB."""
    if n <= 0:
        return "0"
    for unit, div in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6)):
        if n >= div:
            return f"{n / div:.3g} {unit}" if n < 100 * div else f"{n / div:.0f} {unit}"
    return f"{n / 1e3:.0f} KB"


def fmt_size(n: int) -> str:
    for unit, div in (("GiB", 1024 * MiB), ("MiB", MiB), ("KiB", KiB)):
        if n >= div and n % div == 0:
            return f"{n // div}{unit[0]}"
    return f"{n / MiB:.1f}M" if n >= MiB else str(n)


def mbit(nbytes: float, seconds: float) -> float | None:
    return nbytes * 8 / seconds / 1e6 if seconds > 0 else None


def stats(samples: list[float]) -> dict:
    """p50/p95/min/max/mean of a list of numbers (seconds or rates)."""
    xs = sorted(x for x in samples if x is not None)
    if not xs:
        return {"n": 0}

    def pct(p):
        k = (len(xs) - 1) * p
        lo, hi = math.floor(k), math.ceil(k)
        return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)

    return {"n": len(xs), "p50": pct(0.5), "p95": pct(0.95), "min": xs[0], "max": xs[-1],
            "mean": statistics.fmean(xs)}


# --------------------------------------------------------------------------------------------
# Backend (credentials)


@dataclass
class Backend:
    endpoint: str
    bucket: str
    access_key_id: str
    secret_access_key: str
    session_token: str | None
    provider: str

    @property
    def host(self) -> str:
        return urlparse(self.endpoint).hostname or "?"

    def public(self) -> dict:
        """What may go into results: never credentials."""
        return {"endpoint_host": self.host, "bucket": self.bucket, "provider": self.provider,
                "proxy_in_use": proxy_in_use(self.endpoint)}


def read_creds_file(path: Path) -> dict:
    st = path.stat()
    if st.st_mode & 0o077:
        raise Fail(f"refusing to read {path}: mode {oct(st.st_mode & 0o777)} lets group/others read it; "
                   f"run: chmod 600 {shlex.quote(str(path))}")
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise Fail(f"{path} is not valid JSON (line {e.lineno})") from None
    if not isinstance(data, dict):
        raise Fail(f"{path} must hold a JSON object")
    return data


def load_backend(args, need_bucket: bool = True) -> Backend:
    # env vars > --creds FILE > the Keychain > ~/.config/dailies-cloud/r2.json (until it is migrated)
    creds_path = Path(args.creds).expanduser() if getattr(args, "creds", None) else DEFAULT_CREDS
    data: dict = {}
    if getattr(args, "creds", None):
        if not creds_path.exists():
            raise Fail(f"credentials file not found: {creds_path}")
        data = read_creds_file(creds_path)
    elif (kc := keychain_read()) is not None:
        data, creds_path = kc, Path(f"Keychain:{KEYCHAIN_SERVICE}")
    elif creds_path.exists():
        data = read_creds_file(creds_path)
    keys = {"endpoint": "R2_ENDPOINT", "account_id": "R2_ACCOUNT_ID", "bucket": "R2_BUCKET",
            "access_key_id": "R2_ACCESS_KEY_ID", "secret_access_key": "R2_SECRET_ACCESS_KEY",
            "session_token": "R2_SESSION_TOKEN", "provider": "R2_PROVIDER"}
    v = {k: os.environ.get(env) or data.get(k) for k, env in keys.items()}
    if not v["endpoint"] and v["account_id"]:
        v["endpoint"] = f"https://{v['account_id']}.r2.cloudflarestorage.com"
    if getattr(args, "bucket", None):
        v["bucket"] = args.bucket
    for k in ("secret_access_key", "session_token", "access_key_id"):
        add_secret(v[k])
    missing = [keys[k] for k in ("endpoint", "access_key_id", "secret_access_key") if not v[k]]
    if need_bucket and not v["bucket"]:
        missing.append("R2_BUCKET")
    if missing:
        raise Fail("missing backend settings: " + ", ".join(missing) +
                   " (save them with `dailies-cloud creds set < r2.json`, or set them as env vars)")
    be = Backend(endpoint=v["endpoint"].rstrip("/"), bucket=v["bucket"] or "", access_key_id=v["access_key_id"],
                 secret_access_key=v["secret_access_key"], session_token=v["session_token"] or None,
                 provider=v["provider"] or "Cloudflare")
    scheme = urlparse(be.endpoint).scheme
    if scheme not in ("https", "http"):
        raise Fail(f"endpoint must be an https:// URL, got scheme {scheme!r}")
    if scheme == "http" and not is_loopback(be.host) and not (getattr(args, "insecure_endpoint", False)
                                                               or os.environ.get("R2_ALLOW_HTTP") == "1"):
        raise Fail(f"refusing plain http:// to {be.host}: credentials and session tokens would travel in clear. "
                   "Use https://, or pass --insecure-endpoint (or R2_ALLOW_HTTP=1) if you really mean it")
    bypass_proxy_for_loopback(be.host)
    return be


def register_known_secrets() -> None:
    """Best effort: learn secret values from env/creds file so errors can be redacted."""
    for env in ("R2_SECRET_ACCESS_KEY", "R2_SESSION_TOKEN", "R2_ACCESS_KEY_ID"):
        add_secret(os.environ.get(env))
    try:
        keychain_read()  # registers its secrets
    except Fail:
        pass
    try:
        if DEFAULT_CREDS.exists() and not DEFAULT_CREDS.stat().st_mode & 0o077:
            d = json.loads(DEFAULT_CREDS.read_text())
            for k in ("secret_access_key", "session_token", "access_key_id"):
                add_secret(d.get(k))
    except Exception:
        pass


def is_loopback(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1") or host.endswith(".localhost") or host.startswith("127.")


def bypass_proxy_for_loopback(host: str) -> None:
    if is_loopback(host):
        for var in ("NO_PROXY", "no_proxy"):
            cur = [x for x in os.environ.get(var, "").split(",") if x]
            for h in ("127.0.0.1", "localhost", host):
                if h not in cur:
                    cur.append(h)
            os.environ[var] = ",".join(cur)


def proxy_in_use(url: str) -> bool:
    host = urlparse(url).hostname or ""
    scheme = urlparse(url).scheme or "https"
    proxies = urllib.request.getproxies()
    return bool(proxies.get(scheme)) and not urllib.request.proxy_bypass(host)


def s3_client(be: Backend, max_pool: int = 10):
    """A client with its own session, hence its own connection pool."""
    import boto3
    from botocore.config import Config

    cfg = Config(s3={"addressing_style": "path"}, max_pool_connections=max_pool,
                 retries={"max_attempts": 3, "mode": "standard"}, tcp_keepalive=True,
                 request_checksum_calculation="when_required", response_checksum_validation="when_required")
    return boto3.session.Session().client(
        "s3", endpoint_url=be.endpoint, region_name="auto", config=cfg,
        aws_access_key_id=be.access_key_id, aws_secret_access_key=be.secret_access_key,
        aws_session_token=be.session_token)


def pool_stats(client) -> dict | None:
    """New TCP/TLS connections vs requests in a client's urllib3 pools (reused = requests - new)."""
    try:
        hs = client._endpoint.http_session
        managers = [hs._manager] + list(getattr(hs, "_proxy_managers", {}).values())
        new = req = 0
        for m in managers:
            for key in list(m.pools.keys()):
                p = m.pools.get(key)
                if p is not None:
                    new += p.num_connections
                    req += p.num_requests
        return {"new_connections": new, "requests": req, "reused_requests": max(req - new, 0),
                "connections_reused": req > new}
    except Exception:
        return None


# --------------------------------------------------------------------------------------------
# Host info and results


def tool_version(cmd: list[str]) -> str | None:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
        return out.splitlines()[0].strip() if out else None
    except Exception:
        return None


def host_info() -> dict:
    try:
        import av
        av_version = av.__version__
    except Exception:
        av_version = None
    return {"os": platform.system(), "os_release": platform.release(), "machine": platform.machine(),
            "cpu_count": os.cpu_count(), "python": platform.python_version(),
            "hostname_sha256": hashlib.sha256(socket.gethostname().encode()).hexdigest()[:12],
            "ffmpeg": tool_version(["ffmpeg", "-version"]), "pyav": av_version}


def results_dir(args) -> Path:
    d = Path(args.results_dir).expanduser() if getattr(args, "results_dir", None) else TOOL_DIR / "results"
    d.mkdir(parents=True, exist_ok=True)
    return d


def write_results(args, kind: str, label: str, body: dict) -> Path:
    now = dt.datetime.now(dt.timezone.utc)
    doc = {"tool": "dailies-cloud", "version": VERSION, "kind": kind, "label": label,
           "timestamp": now.isoformat(timespec="seconds"), "host": host_info(), **body}
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", label)
    path = results_dir(args) / f"{now:%Y%m%dT%H%M%S}-{now.microsecond // 1000:03d}-{kind}-{slug}.json"
    path.write_text(redact(json.dumps(doc, indent=2, default=str)) + "\n")
    say(f"results: {path}")
    return path


# --------------------------------------------------------------------------------------------
# ffmpeg helpers


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode != 0:
        raise Fail(f"{Path(cmd[0]).name} failed ({p.returncode}): {p.stderr.strip()[-2000:]}")
    return p


def ffprobe(path: Path) -> dict:
    p = run(["ffprobe", "-v", "error", "-show_format", "-show_streams", "-of", "json", str(path)])
    return json.loads(p.stdout)


def top_level_atoms(path: Path, limit: int = 64) -> list[str]:
    """Top-level MP4/MOV boxes in file order (reads a few bytes at each box start)."""
    out = []
    size_total = path.stat().st_size
    with open(path, "rb") as f:
        off = 0
        while off < size_total and len(out) < limit:
            f.seek(off)
            h = f.read(16)
            if len(h) < 8:
                break
            size = int.from_bytes(h[:4], "big")
            typ = h[4:8].decode("latin-1")
            if size == 1:
                size = int.from_bytes(h[8:16], "big")
            elif size == 0:
                size = size_total - off
            if size < 8:
                break
            out.append(typ)
            off += size
    return out


def fs_type(path: Path) -> str | None:
    """Filesystem type holding a path (ext4, apfs, fuse.rclone, nfs, ...), from the mount table."""
    rp = str(Path(path).resolve())
    rows = mount_table()
    if not rows:
        return None
    best = None
    for mp, typ in rows:
        if (rp == mp or rp.startswith(mp.rstrip("/") + "/")) and (best is None or len(mp) > len(best[0])):
            best = (mp, typ)
    return best[1] if best else None


def media_summary(path: Path, probe: dict) -> dict:
    fmt = probe.get("format", {})
    streams = []
    for s in probe.get("streams", []):
        e = {k: s.get(k) for k in ("index", "codec_type", "codec_name", "codec_tag_string", "profile", "pix_fmt",
                                    "width", "height", "avg_frame_rate", "sample_fmt", "channels", "bit_rate")
             if s.get(k) is not None}
        streams.append(e)
    try:
        atoms = top_level_atoms(path)
    except Exception:
        atoms = []
    moov_end = None
    if "moov" in atoms and "mdat" in atoms:
        moov_end = atoms.index("moov") > atoms.index("mdat")
    return {"name": path.name, "size": path.stat().st_size, "format": fmt.get("format_name"),
            "duration": float(fmt.get("duration") or 0), "bit_rate": int(fmt.get("bit_rate") or 0),
            "streams": streams, "atoms": atoms, "moov_at_end": moov_end, "fs_type": fs_type(path)}


# --------------------------------------------------------------------------------------------
# gen: synthetic camera-shaped media


def lavfi_video(w: int, h: int, rate: str, pix: str, noise: int) -> list[str]:
    return ["-f", "lavfi", "-i", f"testsrc2=s={w}x{h}:r={rate},format={pix},noise=alls={noise}:allf=t"]


def tone(channels: int) -> list[str]:
    expr = "|".join(f"0.2*sin({330 + 110 * i}*2*PI*t)" for i in range(channels))
    return ["-f", "lavfi", "-i", f"aevalsrc={expr}:s=48000"]


def ff(*args: str) -> None:
    run(["ffmpeg", "-hide_banner", "-v", "error", "-y", *args])


def loop_copy(tile: Path, out: Path, seconds: float, tile_s: float, extra: list[str]) -> None:
    """Repeat an encoded tile (intra / closed GOPs) to the wanted length without re-encoding.
    The concat demuxer keeps timestamps continuous (-stream_loop leaves a gap at each seam)."""
    lst = tile.with_suffix(".txt")
    n = math.ceil(seconds / tile_s) + 1
    lst.write_text("".join(f"file '{tile.resolve()}'\n" for _ in range(n)))
    ff("-f", "concat", "-safe", "0", "-i", str(lst), "-t", f"{seconds}", "-map", "0", "-c", "copy", *extra, str(out))


def cmd_gen(args) -> None:
    kinds = split_list(args.kind)
    bad = [k for k in kinds if k not in ("iphone", "dji")]
    if bad or not kinds:
        raise Fail(f"--kind takes iphone and/or dji, got {args.kind!r}")
    if args.seconds <= 0:
        raise Fail("--seconds must be > 0")
    out = Path(args.out).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    tmp = out / ".tiles"
    tmp.mkdir(exist_ok=True)
    secs = float(args.seconds)
    tile = min(secs, float(args.tile))
    made = []
    day = "2026-11-29"
    if "iphone" in kinds:
        t0 = time.perf_counter()
        name = "IMG_0001.MOV"
        tile_path = tmp / "iphone_tile.mov"
        # ProRes 422 HQ 4K30 10-bit with two LPCM tracks (stereo s32 + 4ch f32), like an iPhone 17 Pro.
        ff(*lavfi_video(3840, 2160, "30", "yuv422p10le", args.noise), *tone(2), *tone(4), "-t", f"{tile}",
           "-map", "0:v", "-map", "1:a", "-map", "2:a",
           "-c:v", "prores_ks", "-profile:v", "3", "-qscale:v", str(args.prores_q), "-vendor", "apl0",
           "-pix_fmt", "yuv422p10le", "-color_primaries", "bt2020", "-colorspace", "bt2020nc",
           "-c:a:0", "pcm_s32le", "-c:a:1", "pcm_f32le", str(tile_path))
        loop_copy(tile_path, out / name, secs, tile, ["-metadata", "creation_time=2026-11-29T17:00:00Z"])
        ptile = tmp / "iphone_proxy_tile.mov"
        ff("-i", str(tile_path), "-map", "0:v", "-map", "0:a:0", "-vf", "scale=1920:1080",
           *x265_args(args.proxy_bitrate, 30), "-c:a", "copy", str(ptile))
        (out / "iphone").mkdir(parents=True, exist_ok=True)
        loop_copy(ptile, out / "iphone/IMG_0001.mov", secs, tile, [])
        made.append(("iphone", name, "iphone/IMG_0001.mov", 30.0, "Apple Log", time.perf_counter() - t0))
    if "dji" in kinds:
        t0 = time.perf_counter()
        name = "DJI_20261129120500_0001_D.MP4"
        tile_path = tmp / "dji_tile.mp4"
        # HEVC Main10 4K59.94, closed 1 s GOPs, moov at the END (no faststart), AAC stereo.
        ff(*lavfi_video(3840, 2160, "60000/1001", "yuv420p10le", args.noise), *tone(2), "-t", f"{tile}",
           "-map", "0:v", "-map", "1:a", *x265_args(args.dji_bitrate, 60), "-c:a", "aac", "-b:a", "128k",
           str(tile_path))
        loop_copy(tile_path, out / name, secs, tile, ["-metadata", "creation_time=2026-11-29T17:05:00Z"])
        ptile = tmp / "dji_proxy_tile.mov"
        ff("-i", str(tile_path), "-map", "0:v", "-map", "0:a:0", "-vf", "scale=1920:1080",
           *x265_args(args.proxy_bitrate, 60), "-c:a", "copy", str(ptile))
        (out / "dji").mkdir(parents=True, exist_ok=True)
        loop_copy(ptile, out / "dji/DJI_20261129120500_0001_D.mov", secs, tile, [])
        made.append(("dji", name, "dji/DJI_20261129120500_0001_D.mov", 59.94, "D-Log",
                     time.perf_counter() - t0))
    shutil.rmtree(tmp, ignore_errors=True)

    clips = []
    for i, (cam, name, proxy, fps, log, took) in enumerate(made):
        for rel in (name, proxy):
            m = media_summary(out / rel, ffprobe(out / rel))
            v = next(s for s in m["streams"] if s["codec_type"] == "video")
            say(f"{rel}: {v['codec_name']} {v.get('profile', '')} {v['width']}x{v['height']} {v['avg_frame_rate']} "
                f"{v.get('pix_fmt')}, {m['size'] / MiB:.1f} MiB, {m['duration']:.2f} s, "
                f"{m['bit_rate'] / 1e6:.0f} Mbit/s, moov {'at end' if m['moov_at_end'] else 'first'}"
                + (f"  ({took:.0f} s to make)" if rel == name else ""))
        start = dt.datetime(2026, 11, 29, 17, i * 5, tzinfo=dt.timezone.utc)
        clips.append({"id": f"{cam}-{i + 1:04d}", "camera": cam, "name": name, "original": name, "proxy": proxy,
                      "start": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "localTime": f"12:0{i * 5}:00",
                      "duration": secs, "frameRate": fps, "frames": round(secs * fps), "log": log, "scene": 1})
    manifest = {"version": 1, "shoot": day, "project": f"Dailies {day} (synthetic)",
                "timeline": f"Dailies {day}", "frameRate": "29.97", "width": 3840, "height": 2160,
                "scenes": [{"index": 1, "start": "12:00:00", "end": "12:10:00", "clips": [c["id"] for c in clips]}],
                "clips": clips,
                "_note": "synthetic: laid out like ~/Movies/Dailies/<day>/ (proxies in <camera>/), but with the "
                         "originals beside them and paths relative to this file; Dailies writes absolute paths"}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    say(f"manifest: {out / 'manifest.json'}")


def x265_args(bitrate: str, keyint: int) -> list[str]:
    m = re.fullmatch(r"([\d.]+)([kKmM]?)", bitrate.strip())
    if not m:
        raise Fail(f"bad bitrate {bitrate!r} (e.g. 120M)")
    b = int(float(m.group(1)) * {"": 1, "k": 1e3, "m": 1e6}[m.group(2).lower()])
    return ["-c:v", "libx265", "-preset", "ultrafast", "-pix_fmt", "yuv420p10le", "-tag:v", "hvc1",
            "-b:v", str(b), "-maxrate", str(int(b * 1.25)), "-bufsize", str(int(b * 1.25)),
            "-x265-params", f"keyint={keyint}:min-keyint={keyint}:open-gop=0:log-level=error"]


# --------------------------------------------------------------------------------------------
# upload


def multipart_etag(path: Path, part: int) -> str:
    digests = []
    with open(path, "rb") as f:
        while chunk := f.read(part):
            digests.append(hashlib.md5(chunk).digest())
    if len(digests) <= 1:
        return (digests[0] if digests else hashlib.md5(b"").digest()).hex()
    return hashlib.md5(b"".join(digests)).hexdigest() + f"-{len(digests)}"


def etag_matches(path: Path, etag: str, part: int) -> bool:
    etag = etag.strip('"')
    size = path.stat().st_size
    if "-" not in etag:
        return multipart_etag(path, max(size, 1) + 1) == etag
    n = int(etag.rsplit("-", 1)[1])
    candidates = [part] + [k * MiB for k in (5, 8, 10, 16, 32, 50, 64, 100, 128, 256, 512)]
    for p in dict.fromkeys(candidates):
        if math.ceil(size / p) == n and multipart_etag(path, p) == etag:
            return True
    return False


def expand_paths(paths: list[str]) -> list[tuple[Path, str]]:
    """(file, relative key) pairs: files keep their name, directories their inner layout."""
    out = []
    for p in map(lambda s: Path(s).expanduser(), paths):
        if p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and not any(part.startswith(".") for part in f.relative_to(p).parts):
                    out.append((f, f.relative_to(p).as_posix()))
        elif p.is_file():
            out.append((p, p.name))
        else:
            raise Fail(f"not found: {p}")
    return out


def materialize(f: Path, cmd: str | None) -> dict:
    """Make a cloud-only source file (Drive for desktop: fewer allocated blocks than its size) fully local
    before uploading it, and time that on its own, so the upload number is R2's and not Drive's read path."""
    t0 = time.perf_counter()
    if cmd:
        p = subprocess.run(cmd.replace("{}", shlex.quote(str(f))), shell=True, capture_output=True, text=True)
        how = "materialize-cmd"
        if p.returncode != 0:
            warn(f"materialize-cmd failed for {f.name}: {(p.stdout + p.stderr).strip()[-300:]}")
    else:
        how = "sequential read through the mount"
        with open(f, "rb", buffering=0) as fh:
            while fh.read(8 * MiB):
                pass
    s = time.perf_counter() - t0
    st = f.stat()
    return {"method": how, "seconds": s, "mbps": mbit(st.st_size, s), "allocated_after": st.st_blocks * 512}


def cmd_upload(args) -> None:
    from boto3.s3.transfer import TransferConfig

    be = load_backend(args)
    check_bucket(be, args.prefix)
    part = parse_size(args.part_size)
    client = s3_client(be, max_pool=args.concurrency + 2)
    cfg = TransferConfig(multipart_threshold=part, multipart_chunksize=part, max_concurrency=args.concurrency,
                         use_threads=True)
    prefix = args.prefix.strip("/")
    files, total_bytes, total_s = [], 0, 0.0
    for f, rel in expand_paths(args.paths):
        key = f"{prefix}/{rel}" if prefix else rel
        st = f.stat()
        size, mtime = st.st_size, str(int(st.st_mtime))
        cloud_only = bool(size) and st.st_blocks * 512 < 0.98 * size
        src = {"source_fs_type": fs_type(f), "source_partly_local": cloud_only}
        if not args.force:
            try:
                head = client.head_object(Bucket=be.bucket, Key=key)
                meta = head.get("Metadata") or {}
                why = None
                if head["ContentLength"] == size:
                    if meta.get("src-size") == str(size) and meta.get("src-mtime") == mtime:
                        why = "same size and source mtime"
                    elif cloud_only:
                        # hashing would download a cloud-only file through the mount just to decide to skip
                        why = "same size (not hashing a cloud-only file; --force to re-upload)"
                    elif etag_matches(f, head["ETag"], part):
                        why = "same size and etag"
                if why:
                    say(f"skip {key}: {why}")
                    files.append({"key": key, "size": size, "skipped": True, "skip_reason": why, **src})
                    continue
            except client.exceptions.ClientError as e:
                if e.response.get("Error", {}).get("Code") not in ("404", "NoSuchKey", "NotFound"):
                    raise
        mat = None
        if cloud_only:
            mat = materialize(f, args.materialize_cmd)
            say(f"get  {rel}: cloud-only source made local in {mat['seconds']:.2f} s "
                f"({mat['mbps'] or 0:.0f} Mbit/s, {mat['method']}); not counted in the upload time")
        t0 = time.perf_counter()
        client.upload_file(str(f), be.bucket, key, Config=cfg,
                           ExtraArgs={"Metadata": {"src-size": str(size), "src-mtime": mtime}})
        s = time.perf_counter() - t0
        total_bytes += size
        total_s += s
        say(f"up   {key}: {size / MiB:.1f} MiB in {s:.2f} s = {size / MiB / s:.1f} MB/s, {mbit(size, s):.0f} Mbit/s")
        files.append({"key": key, "size": size, "seconds": s, "mbps": mbit(size, s), "skipped": False,
                      "materialize": mat, **src})
    if total_s:
        say(f"total: {total_bytes / MiB:.1f} MiB in {total_s:.2f} s = {total_bytes / MiB / total_s:.1f} MB/s, "
            f"{mbit(total_bytes, total_s):.0f} Mbit/s (part {fmt_size(part)}, concurrency {args.concurrency})")
    write_results(args, "upload", args.label or f"{be.provider.lower()}-upload", {
        "backend": be.public(), "part_size": part, "concurrency": args.concurrency, "files": files,
        "summary": {"bytes": total_bytes, "seconds": total_s, "mbps": mbit(total_bytes, total_s) if total_s else None,
                    "uploaded": sum(not f["skipped"] for f in files), "skipped": sum(f["skipped"] for f in files),
                    "materialize_s": sum((f.get("materialize") or {}).get("seconds", 0) for f in files)}})


# --------------------------------------------------------------------------------------------
# rclone: config, profiles, managed mounts


PROFILES: dict[str, dict] = {
    "default": {
        "doc": "rclone defaults (128M chunks doubling, 16M buffer, no read-ahead, 1 stream) + full VFS cache",
        "flags": [],
    },
    "tuned": {
        "doc": "parallel 16M chunk streams, 512M disk read-ahead: high-latency object store, mixed use",
        "flags": ["--vfs-read-chunk-size", "16M", "--vfs-read-chunk-streams", "8", "--buffer-size", "32M",
                  "--vfs-read-ahead", "512M", "--vfs-cache-max-age", "720h",
                  "--dir-cache-time", "1h", "--attr-timeout", "10s", "--no-modtime", "--vfs-fast-fingerprint"],
    },
    "scrub": {
        "doc": "small chunks, little read-ahead: cheapest random access (scrubbing, probing)",
        "flags": ["--vfs-read-chunk-size", "4M", "--vfs-read-chunk-streams", "4", "--buffer-size", "8M",
                  "--vfs-read-ahead", "16M", "--vfs-cache-max-age", "720h",
                  "--dir-cache-time", "1h", "--attr-timeout", "10s", "--no-modtime", "--vfs-fast-fingerprint"],
    },
    "stream": {
        "doc": "wide parallel 32M chunks, 2G read-ahead: sustained playback of high-bitrate originals",
        "flags": ["--vfs-read-chunk-size", "32M", "--vfs-read-chunk-streams", "16", "--buffer-size", "64M",
                  "--vfs-read-ahead", "2G", "--vfs-cache-max-age", "720h",
                  "--dir-cache-time", "1h", "--attr-timeout", "10s", "--no-modtime", "--vfs-fast-fingerprint"],
    },
}


# The VFS cache lives on the boot disk with everything else, so its cap follows the free space instead
# of a fixed number: a fixed 200G fills a nearly full disk.
CACHE_CAP_MAX = 50 * GiB
CACHE_CAP_SHARE = 0.25
CACHE_MIN_FREE = "10G"


def dir_bytes(root: Path) -> int:
    """Allocated bytes under root (VFS cache files are sparse)."""
    n = 0
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            try:
                n += os.lstat(os.path.join(dirpath, name)).st_blocks * 512
            except OSError:
                pass
    return n


def auto_cache_max_size(cache: Path) -> int:
    """min(50G, 25% of what the cache could use: free space on its disk plus what it already holds),
    rounded down to a whole GiB, at least 1 GiB."""
    probe = cache
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    room = shutil.disk_usage(probe).free + (dir_bytes(cache) if cache.exists() else 0)
    return max(GiB, min(CACHE_CAP_MAX, int(room * CACHE_CAP_SHARE)) // GiB * GiB)


def fmt_rclone_size(n: int) -> str:
    for unit, mult in (("G", GiB), ("M", MiB), ("K", KiB)):
        if n >= mult and n % mult == 0:
            return f"{n // mult}{unit}"
    return str(n)


def cache_limit_flags(cache: Path, max_size: str, min_free: str) -> list[str]:
    """--vfs-cache-max-size and --vfs-cache-min-free-space for a mount. 'auto' sizes the cap from free
    space; 'off' leaves rclone's default (no limit)."""
    flags: list[str] = []
    if max_size != "off":
        n = auto_cache_max_size(cache) if max_size == "auto" else parse_size(max_size)
        flags += ["--vfs-cache-max-size", fmt_rclone_size(n)]
    if min_free != "off":
        flags += ["--vfs-cache-min-free-space", fmt_rclone_size(parse_size(min_free))]
    return flags


def rclone_bin() -> str:
    b = os.environ.get("RCLONE_BIN") or shutil.which("rclone")
    if not b and Path("~/.local/bin/rclone").expanduser().exists():
        b = str(Path("~/.local/bin/rclone").expanduser())
    if not b:
        raise Fail("rclone not found (brew install rclone, or set RCLONE_BIN)")
    return b


def write_rclone_conf(be: Backend, path: Path, inboxes: list[str] | None = None, cold: str | None = None) -> Path:
    """A private rclone config for one mount (0600); the user's rclone.conf is never touched.
    One file per mount, so a cold remount of one mount can't pick up another mount's endpoint or keys.
    Deleted again by `unmount`. With Drive inbox folders or a Drive cold tier it also defines the Drive
    remote and the merged view (see drive_inbox_sections)."""
    lines = r2_conf_lines(be)
    if inboxes or cold:
        lines += drive_inbox_sections(be, inboxes or [], cold)
    write_private(path, "\n".join(lines) + "\n")
    return path


def r2_conf_lines(be: Backend) -> list[str]:
    lines = [f"[{REMOTE}]", "type = s3", f"provider = {be.provider}", "env_auth = false",
             f"access_key_id = {be.access_key_id}", f"secret_access_key = {be.secret_access_key}",
             f"endpoint = {be.endpoint}", "region = auto", "no_check_bucket = true"]
    if be.session_token:
        lines.append(f"session_token = {be.session_token}")
    if be.provider.lower() == "cloudflare":
        lines.append("acl = private")
    else:
        lines.append("force_path_style = true")
    return lines


# --------------------------------------------------------------------------------------------
# Google Drive inbox: cameras and phones keep uploading to Drive folders; the mount shows those folders
# merged with R2 at the same paths, and `migrate` moves originals from Drive to R2. A file keeps its path
# when it moves (Drive "a7v/x.MP4" becomes R2 key "a7v/x.MP4"), so Resolve links made through the mount
# survive the move.

DRIVE_REMOTE = "gdrive"
INBOX_REMOTE = "inbox"
COLD_REMOTE = "cold"
MERGED_REMOTE = "footage"
DEFAULT_COLD_FOLDER = "Dailies Cold"
GOOGLE_CLIENT_JSON = "google-client.json"


def drive_conf_path() -> Path:
    return Path(os.environ.get("DAILIES_DRIVE_CONF") or state_dir() / "gdrive.conf").expanduser()


def read_drive_remote() -> dict[str, str]:
    """The [gdrive] section rclone wrote at sign-in (`rclone config create gdrive drive scope=drive
    --config <state>/gdrive.conf`); mode 0600 like the R2 credentials."""
    import configparser

    p = drive_conf_path()
    if not p.exists():
        raise Fail(f"Google Drive is not connected ({p} missing). Sign in with:\n"
                   f"  dailies-cloud drive-signin   (your own Google OAuth client, see README)\n"
                   f"or, with rclone's shared client:\n"
                   f"  rclone config create {DRIVE_REMOTE} drive scope=drive --config {shlex.quote(str(p))}")
    if p.stat().st_mode & 0o077:
        raise Fail(f"refusing to read {p}: mode {oct(p.stat().st_mode & 0o777)}; run: chmod 600 {shlex.quote(str(p))}")
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(p)
    if DRIVE_REMOTE not in cp or cp[DRIVE_REMOTE].get("type") != "drive":
        raise Fail(f"{p} has no [{DRIVE_REMOTE}] drive remote")
    sec = dict(cp[DRIVE_REMOTE])
    for k in ("token", "client_secret"):
        add_secret(sec.get(k))
        try:  # the refresh token inside the token JSON is the long-lived secret
            add_secret(json.loads(sec.get(k) or "{}").get("refresh_token"))
        except (ValueError, AttributeError):
            pass
    return sec


def save_drive_token_from(conf: Path) -> None:
    """rclone refreshes the Drive OAuth token and writes it into the config it was given. Copy a newer
    token back into gdrive.conf before a per-run config is deleted."""
    import configparser

    try:
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(conf)
        tok = cp[DRIVE_REMOTE].get("token") if DRIVE_REMOTE in cp else None
        if not tok:
            return
        main = configparser.ConfigParser(interpolation=None)
        main.read(drive_conf_path())
        # Only a refresh of the same sign-in: if gdrive.conf was signed in again (another client) while this
        # run was going, its token is newer than ours and must win.
        if DRIVE_REMOTE in main and (main[DRIVE_REMOTE].get("client_id") or "") != (cp[DRIVE_REMOTE].get("client_id") or ""):
            return
        if DRIVE_REMOTE in main and main[DRIVE_REMOTE].get("token") != tok:
            main[DRIVE_REMOTE]["token"] = tok
            from io import StringIO

            buf = StringIO()
            main.write(buf)
            write_private(drive_conf_path(), buf.getvalue())
    except Exception as e:  # never lose the mount/unmount over this
        warn(f"could not save the refreshed Drive token: {type(e).__name__}")


def check_inbox_names(inboxes: list[str]) -> list[str]:
    out = []
    for name in inboxes:
        n = name.strip().strip("/")
        if not n or n in (".", "..") or "/" in n or "=" in n or '"' in n:
            raise Fail(f"Drive inbox must be one top-level My Drive folder name, got {name!r}")
        out.append(n)
    if len(set(out)) != len(out):
        raise Fail("Drive inbox folders repeat")
    return out


def check_cold_folder(name: str | None, inboxes: list[str] | None = None) -> str | None:
    if name is None:
        return None
    (n,) = check_inbox_names([name])
    if n in (inboxes or []):
        raise Fail(f"the cold tier folder {n!r} is also a Drive inbox folder; pick another name")
    return n


def check_tier_path(p: str) -> str:
    """A folder of the bucket, as it appears in the mount: 'moab', 'a7v/2026-11-29'."""
    n = p.strip().strip("/")
    parts = n.split("/")
    if not n or any(x in ("", ".", "..") for x in parts) or "\n" in n:
        raise Fail(f"tier paths are folders of the bucket like moab or a7v/2026-11-29, got {p!r}")
    return n


def drive_inbox_sections(be: Backend, inboxes: list[str], cold: str | None = None) -> list[str]:
    """rclone remotes for the merged view:
    gdrive  = Google Drive (from the sign-in config),
    inbox   = only the camera folders of My Drive (combine), so the rest of the Drive stays out of view,
    cold    = the cold tier: one My Drive folder holding shoots moved out of R2, at their bucket paths,
    footage = union of R2 (whole bucket, the hot tier), the inbox and the cold tier. A file lives in one of
              them except between a move's copy and its cleanup, when both hold the same verified bytes, so
              any upstream that answers first is right. New files are only ever created in R2 (:nc)."""
    drive = read_drive_remote()
    lines = ["", f"[{DRIVE_REMOTE}]"]
    lines += [f"{k} = {v}" for k, v in drive.items()]
    lines += ["skip_gdocs = true", "skip_shortcuts = true", ""]
    ups = [f"{REMOTE}:{be.bucket}"]
    if inboxes:
        combine = " ".join(f'"{n}={DRIVE_REMOTE}:{n}"' for n in check_inbox_names(inboxes))
        lines += [f"[{INBOX_REMOTE}]", "type = combine", f"upstreams = {combine}", ""]
        ups.append(f"{INBOX_REMOTE}::nc")
    if cold:
        lines += [f"[{COLD_REMOTE}]", "type = alias", f"remote = {DRIVE_REMOTE}:{check_cold_folder(cold, inboxes)}", ""]
        ups.append(f"{COLD_REMOTE}::nc")
    lines += [f"[{MERGED_REMOTE}]", "type = union", f"upstreams = {' '.join(ups)}",
              "search_policy = ff", "action_policy = epff", "create_policy = epmfs"]
    return lines


def rclone_json(conf: Path, *args: str, timeout: float = 600, missing_ok: bool = False) -> list[dict]:
    cp = subprocess.run([rclone_bin(), *args, "--config", str(conf)], capture_output=True, text=True,
                        env=rclone_env(), timeout=timeout)
    if cp.returncode == 3 and missing_ok:  # directory not found
        return []
    if cp.returncode != 0:
        raise Fail(f"rclone {args[0]} failed ({cp.returncode}): {redact(cp.stderr.strip()[-800:])}")
    return json.loads(cp.stdout or "[]")


def list_files(conf: Path, remote: str, hashes: bool = False, missing_ok: bool = False) -> dict[str, dict]:
    """path -> {size, md5?, mtime} for every file under remote (no Google Docs)."""
    args = ["lsjson", "-R", "--files-only", "--no-mimetype", "--drive-skip-gdocs", "--fast-list", remote]
    if hashes:
        args += ["--hash", "--hash-type", "MD5"]
    elif remote.startswith(f"{REMOTE}:"):
        # S3 keeps rclone's modtime in object metadata: one HEAD per object. Sizes don't need it.
        args.append("--use-server-modtime")
    out = {}
    for e in rclone_json(conf, *args, missing_ok=missing_ok):
        out[e["Path"]] = {"size": e.get("Size", -1), "mtime": e.get("ModTime"),
                          "md5": (e.get("Hashes") or {}).get("md5") or (e.get("Hashes") or {}).get("MD5")}
    return out


def parse_age(s: str) -> float:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([smhd]?)", s.strip().lower())
    if not m:
        raise Fail(f"bad age {s!r}; use e.g. 30m, 1h, 2d")
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def older_than(mtime: str | None, age_s: float) -> bool:
    if not age_s:
        return True
    if not mtime:
        return False
    t = dt.datetime.fromisoformat(mtime.replace("Z", "+00:00"))
    return (dt.datetime.now(dt.timezone.utc) - t).total_seconds() >= age_s


def r2_md5_by_download(conf: Path, remote: str, paths: list[str]) -> dict[str, str]:
    """MD5 of each object as actually stored, by reading it back (R2 has no egress fees)."""
    lst = state_dir() / f"readback-{os.getpid()}.txt"
    write_private(lst, "\n".join(paths) + "\n")
    try:
        cp = subprocess.run([rclone_bin(), "md5sum", remote, "--download", "--files-from-raw", str(lst),
                             "--checkers", "8", "--config", str(conf)],
                            capture_output=True, text=True, env=rclone_env())
    finally:
        lst.unlink(missing_ok=True)
    if cp.returncode != 0:
        raise Fail(f"reading R2 copies back failed: {redact(cp.stderr.strip()[-400:])}")
    out = {}
    for line in cp.stdout.splitlines():
        h, _, p = line.partition("  ")
        if p:
            out[p] = h.strip()
    return out


def run_conf(be: Backend, inboxes: list[str], hid: str, cold: str | None = None) -> Path:
    return write_rclone_conf(be, state_dir() / f"rclone-run-{hid}.conf", inboxes, cold)


# --------------------------------------------------------------------------------------------
# Hot and cold. Google Drive is footage's home: cameras upload into Drive inbox folders, and the cold folder
# ("Dailies Cold") holds the rest, on space the Google plan already pays for. R2 Standard is the hot tier: a fast
# copy of what is being edited ($0.015/GB-month), plus anything made there (renders, drop-zone uploads).
#
# Every bucket path has one Drive home: My Drive/<path> when its top folder is an inbox folder ("IPhone ProRes/
# IMG_1.MOV"), else <cold folder>/<path> ("Dailies Cold/moab/x.MP4"). The mount shows either at the same path.
# Three verbs; none ever deletes from Drive:
#   hot      Drive -> R2. Drive keeps its copy.
#   archive  R2 -> Drive, for files only in R2. R2 keeps its copy.
#   cold     archive, then delete the R2 copies proven to be in Drive.
# The proof, before any R2 copy is deleted and for every new copy: Drive's MD5 (computed by Drive over the bytes
# it received) against the MD5 of the R2 object read back in full (R2 has no egress fees). The md5 on a
# multipart R2 object is the one rclone carried over from the source, so it is no proof on its own.

TIER_VERBS = {
    "hot": "copy to R2 (fast to edit); Drive keeps its copy",
    "archive": "copy what is only in R2 to Drive; R2 keeps its copy",
    "cold": "make sure Drive has every file, prove it, then delete the R2 copies",
}


def drive_homes(path: str, inboxes: list[str], cold: str | None) -> list[str]:
    """The Drive remotes that can hold this bucket path; new copies go to the first."""
    homes = []
    if path.split("/")[0] in inboxes:
        homes.append(f"{DRIVE_REMOTE}:{path}")
    if cold:
        homes.append(f"{COLD_REMOTE}:{path}")
    return homes


def drive_listing(conf: Path, homes: list[str], hashes: bool = False) -> tuple[dict[str, dict], dict[str, str]]:
    """Files under any of the homes (the first home wins a path in two) and which home each came from."""
    files: dict[str, dict] = {}
    where: dict[str, str] = {}
    for h in reversed(homes):
        for p, e in list_files(conf, h, hashes=hashes, missing_ok=True).items():
            files[p], where[p] = e, h
    return files, where


def tier_state(hot: dict[str, dict], drive: dict[str, dict]) -> dict[str, list[str]]:
    """Per file, by size only (quick): hot_only, both, cold_only, differs (same path, different sizes)."""
    res = {"hot_only": [], "both": [], "cold_only": [], "differs": []}
    for p in sorted(set(hot) | set(drive)):
        h, d = hot.get(p), drive.get(p)
        if d is None:
            res["hot_only"].append(p)
        elif h is None:
            res["cold_only"].append(p)
        elif h["size"] == d["size"]:
            res["both"].append(p)
        else:
            res["differs"].append(p)
    return res


def tier_rows(hot: dict[str, dict], drive: dict[str, dict], depth: int = 1,
              inboxes: list[str] | None = None) -> list[dict]:
    """Per folder: files and bytes in each state, plus totals in R2 (what costs money) and in Drive."""
    st = tier_state(hot, drive)
    rows: dict[str, dict] = {}
    for state, paths in st.items():
        for p in paths:
            k = "/".join(p.split("/")[:-1][:depth])
            r = rows.setdefault(k, {"path": k, "inbox": k.split("/")[0] in (inboxes or []),
                                    **{f"{s}_{u}": 0 for s in st for u in ("files", "bytes")}})
            size = (hot.get(p) or drive.get(p))["size"]
            r[f"{state}_files"] += 1
            r[f"{state}_bytes"] += max(size, 0)
    for r in rows.values():
        r["hot_bytes"] = r["hot_only_bytes"] + r["both_bytes"] + r["differs_bytes"]
        r["drive_bytes"] = r["cold_only_bytes"] + r["both_bytes"] + r["differs_bytes"]
        r["state"] = ("hot" if r["hot_only_files"] + r["both_files"] and not r["cold_only_files"] else
                      "cold" if r["cold_only_files"] and not r["hot_only_files"] + r["both_files"] else "mixed")
    return sorted(rows.values(), key=lambda r: r["path"].lower())


HOT_USD_PER_GB_MONTH = 0.015  # R2 Standard; first 10 GB free


def tier_args(args) -> tuple[list[str], str | None]:
    inboxes = check_inbox_names(getattr(args, "drive_inbox", None) or [])
    return inboxes, check_cold_folder(args.cold_tier, inboxes)


def cmd_tiers(args) -> None:
    """Where each bucket folder lives: only in R2, in both, only in Drive. Sizes only, no hashing."""
    be = load_backend(args)
    inboxes, cold = tier_args(args)
    conf = run_conf(be, inboxes, "tiers", cold)
    try:
        hot = list_files(conf, f"{REMOTE}:{be.bucket}", missing_ok=True)
        drive: dict[str, dict] = {}
        if cold:
            drive.update(list_files(conf, f"{COLD_REMOTE}:", missing_ok=True))
        for name in inboxes:  # an inbox folder is the home of its own paths (drive_homes: first wins)
            drive.update({f"{name}/{p}": e for p, e in list_files(conf, f"{DRIVE_REMOTE}:{name}", missing_ok=True).items()})
    finally:
        save_drive_token_from(conf)
        conf.unlink(missing_ok=True)
    if args.files_from:
        want = read_file_list(args.files_from)
        st = {p: s for s, ps in tier_state({p: hot[p] for p in want if p in hot},
                                           {p: drive[p] for p in want if p in drive}).items() for p in ps}
        out = {p: {"state": st.get(p, "missing"), "size": (hot.get(p) or drive.get(p) or {"size": 0})["size"]}
               for p in want}
        print(json.dumps({"bucket": be.bucket, "files": out}, indent=2))
        return
    rows = tier_rows(hot, drive, args.depth, inboxes)
    hot_b = sum(e["size"] for e in hot.values())
    usd = max(hot_b / 1e9 - 10, 0) * HOT_USD_PER_GB_MONTH
    at_risk = sum(r["hot_only_bytes"] for r in rows)
    if args.json:
        print(json.dumps({"bucket": be.bucket, "cold_folder": cold, "drive_inboxes": inboxes, "hot_bytes": hot_b,
                          "drive_bytes": sum(r["drive_bytes"] for r in rows), "hot_only_bytes": at_risk,
                          "hot_usd_month": round(usd, 2), "folders": rows}, indent=2))
        return
    say(f"{'folder':32} {'only R2':>10} {'both':>10} {'only Drive':>11}")
    for r in rows:
        say(f"{(r['path'] or '(top level)')[:32]:32} {fmt_gb(r['hot_only_bytes']):>10} {fmt_gb(r['both_bytes']):>10} "
            f"{fmt_gb(r['cold_only_bytes']):>11}" + ("   inbox" if r["inbox"] else "")
            + (f"   {r['differs_files']} differ" if r["differs_files"] else ""))
    say(f"R2 {fmt_gb(hot_b)} ≈ ${usd:.2f}/month" + (f"; {fmt_gb(at_risk)} only in R2 (archive it)" if at_risk else ""))


def delete_listed(conf: Path, remote: str, paths: list[str], *extra: str) -> str | None:
    """Delete exactly these files under remote; returns an error message or None."""
    lst = state_dir() / f"delete-{os.getpid()}.txt"
    write_private(lst, "\n".join(paths) + "\n")
    try:
        dp = subprocess.run([rclone_bin(), "delete", remote, "--config", str(conf), "--files-from-raw", str(lst),
                             "--log-level", "NOTICE", *extra], env=rclone_env(), capture_output=True, text=True)
    finally:
        lst.unlink(missing_ok=True)
    return redact(dp.stderr.strip()[-400:]) if dp.returncode != 0 else None


def copy_listed(conf: Path, src: str, dst: str, paths: list[str], transfers: int, dry_run: bool) -> int:
    """rclone copy of exactly these files (relative to src), progress to stdout; returns rclone's exit code."""
    lst = state_dir() / f"copy-{os.getpid()}.txt"
    write_private(lst, "\n".join(paths) + "\n")
    cp = [rclone_bin(), "copy", src, dst, "--config", str(conf), "--files-from-raw", str(lst), "--drive-skip-gdocs",
          "--transfers", str(transfers), "--checkers", "16", "--s3-chunk-size", "64M", "--s3-upload-concurrency", "8",
          "--drive-chunk-size", "64M", "--drive-stop-on-upload-limit",
          "--stats", "10s", "--stats-one-line", "--stats-log-level", "NOTICE", "--log-level", "NOTICE"]
    if dry_run:
        cp.append("--dry-run")
    try:
        proc = subprocess.run(cp, env=rclone_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    finally:
        lst.unlink(missing_ok=True)
    for line in proc.stdout.splitlines():
        say("  " + line)
    if proc.returncode != 0 and "upload limit" in proc.stdout.lower():
        warn("Drive allows 750 GB of uploads a day; run again tomorrow")
    return proc.returncode


def plan_tier(verb: str, hot: dict[str, dict], drive: dict[str, dict], min_age: float) -> dict[str, list[str]]:
    """What a verb copies, and which files must then be proven in both places.
    Drive is home: a file whose two copies differ in size is never overwritten, only reported."""
    st = tier_state(hot, drive)
    if verb == "hot":
        settled = [p for p in st["cold_only"] if older_than(drive[p].get("mtime"), min_age)]
        return {"copy": settled, "prove": settled, "skipped": sorted(set(st["cold_only"]) - set(settled)),
                "differs": st["differs"]}
    # archive and cold copy what is only in R2; cold must then prove every file it is about to delete from R2
    return {"copy": st["hot_only"], "prove": st["hot_only"] + (st["both"] if verb == "cold" else []), "skipped": [],
            "differs": st["differs"]}


def tier_units(paths: list[str], files: list[str], inboxes: list[str], cold: str | None, bucket: str) -> list[dict]:
    """What a tier verb works on. A folder path is one unit (its R2 folder against its Drive homes). Single files
    (a shoot's clips, an ingest) are grouped by Drive home: one unit per inbox folder, with paths relative to it,
    and one for the cold folder, with paths relative to the bucket. `only` limits a unit to those files."""
    units: list[dict] = []
    for p in paths:
        homes = drive_homes(p, inboxes, cold)
        if not homes:
            raise Fail(f"{p} has no Drive home: it isn't under a Drive inbox folder and no cold folder is set")
        units.append({"name": p, "hot": f"{REMOTE}:{bucket}/{p}", "homes": homes, "only": None})
    groups: dict[str, dict] = {}
    for f in files:
        top, _, rest = f.partition("/")
        if top in inboxes and rest:
            g = groups.setdefault(top, {"name": top, "hot": f"{REMOTE}:{bucket}/{top}", "homes": drive_homes(top, inboxes, cold),
                                        "only": []})
            g["only"].append(rest)
        else:
            if not cold:
                raise Fail(f"{f} has no Drive home: it isn't under a Drive inbox folder and no cold folder is set")
            g = groups.setdefault("", {"name": "(cold folder)", "hot": f"{REMOTE}:{bucket}", "homes": [f"{COLD_REMOTE}:"],
                                       "only": []})
            g["only"].append(f)
    return units + list(groups.values())


def read_file_list(path: str) -> list[str]:
    """Bucket paths, one per line ("-" = stdin): the same paths the mount shows under its root."""
    text = sys.stdin.read() if path == "-" else Path(path).expanduser().read_text()
    out = []
    for line in text.splitlines():
        n = line.strip().strip("/")
        if not n:
            continue
        if any(x in ("", ".", "..") for x in n.split("/")):
            raise Fail(f"bad path in file list: {line!r}")
        out.append(n)
    return list(dict.fromkeys(out))


def run_tier_unit(conf: Path, verb: str, unit: dict, *, min_age: float = 0, transfers: int = 4, dry_run: bool = False,
                  known_r2_md5: dict[str, str] | None = None, min_age_label: str = "") -> dict:
    """One verb over one unit; returns its record. known_r2_md5: hashes of R2 objects already read back (ingest), so
    they aren't downloaded twice."""
    hot_r, homes, only = unit["hot"], unit["homes"], unit["only"]
    rec: dict = {"path": unit["name"], "drive": homes[0]}
    hot = list_files(conf, hot_r, missing_ok=True)
    drive, where = drive_listing(conf, homes)
    if only is not None:
        keep = set(only)
        hot = {k: v for k, v in hot.items() if k in keep}
        drive = {k: v for k, v in drive.items() if k in keep}
        rec["requested"] = len(keep)
        rec["not_found"] = sorted(keep - set(hot) - set(drive))
        if rec["not_found"]:
            warn(f"{unit['name']}: {len(rec['not_found'])} files are in neither R2 nor Drive: "
                 + ", ".join(rec["not_found"][:5]))
    plan = plan_tier(verb, hot, drive, min_age)
    rec.update({"copy_files": len(plan["copy"]), "differs": plan["differs"], "too_new": plan["skipped"]})
    src_sizes = drive if verb == "hot" else hot
    rec["copy_bytes"] = sum(src_sizes[f]["size"] for f in plan["copy"])
    say(f"== {unit['name']}: {len(plan['copy'])} files ({fmt_size(rec['copy_bytes'])}) to copy "
        f"{'to R2' if verb == 'hot' else 'to Drive'}"
        + (f", {len(plan['prove'])} to prove" if plan["prove"] else "")
        + (f", {len(plan['skipped'])} changed in the last {min_age_label} (next run)" if plan["skipped"] else ""))
    if plan["differs"]:
        warn(f"{unit['name']}: {len(plan['differs'])} files differ in size between R2 and Drive; left alone: "
             + ", ".join(plan["differs"][:5]))
    t0 = time.monotonic()
    if plan["copy"]:
        if verb == "hot":  # from whichever Drive home holds each file
            by_home: dict[str, list[str]] = {}
            for f in plan["copy"]:
                by_home.setdefault(where[f], []).append(f)
            rc = max(copy_listed(conf, h, hot_r, fs, transfers, dry_run) for h, fs in by_home.items())
        else:
            rc = copy_listed(conf, hot_r, homes[0], plan["copy"], transfers, dry_run)
        rec["copy_s"] = round(time.monotonic() - t0, 2)
        rec["copy_mbit_s"] = mbit(rec["copy_bytes"], rec["copy_s"])
        if rc != 0:
            rec["copy_error"] = rc
            warn(f"{unit['name']}: rclone copy exited {rc}; nothing deleted")
            return rec
    if dry_run or not plan["prove"]:
        return rec
    t1 = time.monotonic()
    drive_h, _ = drive_listing(conf, homes, hashes=True)
    r2 = list_files(conf, hot_r, missing_ok=True)
    todo = [f for f in plan["prove"] if f in drive_h and f in r2 and drive_h[f]["size"] == r2[f]["size"]
            and drive_h[f].get("md5")]
    known = known_r2_md5 or {}
    readback = {f: known[f] for f in todo if f in known}
    rest = [f for f in todo if f not in readback]
    if rest:
        readback.update(r2_md5_by_download(conf, hot_r, rest))
    c = classify_copies(plan["prove"], drive_h, r2, readback)
    rec["verify_s"] = round(time.monotonic() - t1, 2)
    rec["drive_md5"] = {f: drive_h[f]["md5"] for f in c["verified"]}
    rec.update({k: (len(v) if k == "verified" else v) for k, v in c.items()})
    say(f"  proved {len(c['verified'])}/{len(plan['prove'])}: R2 bytes read back hash to Drive's MD5 "
        f"({rec['verify_s']:.0f} s)")
    for k in ("missing", "size_differs", "no_md5", "mismatch"):
        if c[k]:
            warn(f"{unit['name']}: {len(c[k])} {k.replace('_', ' ')}" + (", kept in R2" if verb == "cold" else "") + ": "
                 + ", ".join(c[k][:5]) + (" ..." if len(c[k]) > 5 else ""))
    if verb == "cold" and c["verified"]:
        gone = sum(r2[f]["size"] for f in c["verified"])
        if err := delete_listed(conf, hot_r, c["verified"]):
            rec["remove_error"] = err
            warn(f"{unit['name']}: deleting from R2 failed: {err}")
        else:
            rec["removed"], rec["removed_bytes"] = len(c["verified"]), gone
            say(f"  deleted {len(c['verified'])} R2 copies ({fmt_size(gone)}); Drive has them")
    return rec


def unit_failed(rec: dict) -> bool:
    return bool(rec.get("copy_error") or rec.get("remove_error") or rec.get("mismatch") or rec.get("missing")
                or rec.get("size_differs") or rec.get("no_md5"))


def ensure_cold_folder(conf: Path, cold: str | None) -> None:
    if cold:
        subprocess.run([rclone_bin(), "mkdir", f"{COLD_REMOTE}:", "--config", str(conf)], env=rclone_env(),
                       capture_output=True, check=False)


def cmd_tier(args) -> None:
    verb = args.verb
    be = load_backend(args)
    inboxes, cold = tier_args(args)
    paths = [check_tier_path(p) for p in args.paths]
    files = read_file_list(args.files_from) if args.files_from else []
    if not paths and not files:
        raise Fail("give bucket folders, or --files-from LIST")
    units = tier_units(paths, files, inboxes, cold, be.bucket)
    min_age = parse_age(args.min_age)
    conf = run_conf(be, inboxes, f"tier-{verb}", cold)
    report = {"verb": verb, "cold_folder": cold, "drive_inboxes": inboxes, "dry_run": bool(args.dry_run), "paths": []}
    t_all = time.monotonic()
    try:
        if not args.dry_run and verb != "hot":
            ensure_cold_folder(conf, cold)
        for u in units:
            rec = run_tier_unit(conf, verb, u, min_age=min_age, transfers=args.transfers, dry_run=args.dry_run,
                                min_age_label=args.min_age)
            rec.pop("drive_md5", None)
            report["paths"].append(rec)
    finally:
        save_drive_token_from(conf)
        conf.unlink(missing_ok=True)
    report["total_s"] = round(time.monotonic() - t_all, 2)
    if not args.dry_run:
        write_results(args, "tier", args.label or verb, report)
    if any(unit_failed(r) for r in report["paths"]):
        raise Fail("some files did not move; see warnings above (nothing unproven was deleted)")


def classify_copies(paths: list[str], drive: dict[str, dict], r2: dict[str, dict],
                    readback: dict[str, str]) -> dict[str, list[str]]:
    """For files that should now be in both tiers: verified only if R2's bytes hash to Drive's MD5."""
    res = {"verified": [], "missing": [], "size_differs": [], "no_md5": [], "mismatch": []}
    for p in paths:
        d, r = drive.get(p), r2.get(p)
        if d is None or r is None:
            res["missing"].append(p)
        elif d["size"] != r["size"]:
            res["size_differs"].append(p)
        elif not d.get("md5"):
            res["no_md5"].append(p)
        elif (readback.get(p) or "").lower() == d["md5"].lower():
            res["verified"].append(p)
        else:
            res["mismatch"].append(p)
    return res


# --------------------------------------------------------------------------------------------
# Ingest: files from a card or a folder into the cloud, each at the path its camera's uploads use, so a card and the
# camera's own Drive uploads land in the same place and the same shoot. Targets: r2 (hot), drive (its Drive home),
# both (R2 first, so it is editable at once, then archived to Drive). Nothing existing is overwritten: a different
# file already at a path is a conflict. The receipt says, per file, where a copy is proven to hold the card's bytes;
# safe_to_format only when every file is proven in every target.

INGEST_JUNK = {"Thumbs.db", "desktop.ini"}
DJI_NAME = re.compile(r"DJI_(\d{8})\d{6}_\d+_D\.(MP4|LRF)$", re.I)
IPHONE_NAME = re.compile(r"IMG_\d+\.MOV$", re.I)
SONY_PREFIXED = re.compile(r"a7V_\d+(S03|M01)?\.(MP4|XML)$", re.I)
SONY_CARD = re.compile(r"C\d{4}(S03|M01)?\.(MP4|XML)$", re.I)


def ingest_route(name: str, rel: str, mtime: float, dest: str | None = None) -> str:
    """Bucket path for a dropped file. `dest` puts everything under that folder, keeping the dropped layout."""
    if dest:
        return f"{dest.strip('/')}/{rel}"
    day = dt.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
    if m := DJI_NAME.match(name):
        return f"DJI Device/OsmoPocket4JP/{m.group(1)}/{name}"  # how the Pocket 4 uploads: one folder per day
    if IPHONE_NAME.match(name):
        return f"IPhone ProRes/{name}"
    if SONY_PREFIXED.match(name):
        return f"a7v/{name}"  # the a7 V's own uploads: flat, numbered with the a7V_ prefix
    if SONY_CARD.match(name):
        return f"a7v/{day}/{name}"  # card numbering (C0001) restarts per card: a folder per day keeps them apart
    return f"Uploads/{day}/{rel}"


def md5_file(path: Path, progress=None) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        while chunk := f.read(8 * MiB):
            h.update(chunk)
            if progress:
                progress(len(chunk))
    return h.hexdigest()


class Progress:
    """`@progress <fraction> <what>` lines for the Dailies app (at most two a second), with --progress."""

    def __init__(self, on: bool):
        self.on, self.last = on, 0.0
        self.lock = threading.Lock()

    def __call__(self, frac: float, what: str, force: bool = False) -> None:
        if not self.on:
            return
        with self.lock:
            now = time.monotonic()
            if force or now - self.last >= 0.5:
                self.last = now
                print(f"@progress {min(max(frac, 0), 1):.3f} {what}", flush=True)


def cmd_ingest(args) -> None:
    from boto3.s3.transfer import TransferConfig

    target = args.to
    be = load_backend(args) if target != "drive" else drive_only_backend(args)
    inboxes, cold = tier_args(args)
    items = []
    for f, rel in expand_paths(args.sources):
        if f.name in INGEST_JUNK:
            continue
        st = f.stat()
        items.append({"source": str(f), "path": ingest_route(f.name, rel, st.st_mtime, args.dest), "size": st.st_size})
    if not items:
        raise Fail("nothing to ingest")
    dup = [p for p, n in Counter(i["path"] for i in items).items() if n > 1]
    if dup:
        raise Fail(f"two dropped files would land on the same path: {', '.join(dup[:5])}; use --dest")
    total = sum(i["size"] for i in items)
    say(f"ingest {len(items)} files ({fmt_gb(total)}) to {target}")
    for i in items[:8]:
        say(f"  {Path(i['source']).name} -> {i['path']}")
    if len(items) > 8:
        say(f"  ... and {len(items) - 8} more")
    if args.dry_run:
        return
    prog = Progress(args.progress)
    # Rough share of the time per phase: hashing reads the card, uploading writes it, read-back and Drive follow
    phases = {"hash": (0, 0.25), "r2": (0.25, 0.7), "readback": (0.7, 0.85), "drive": (0.85, 1.0)} \
        if target == "both" else {"hash": (0, 0.3), "r2": (0.3, 0.85), "readback": (0.85, 1.0), "drive": (0.3, 1.0)}

    def at(phase: str, frac: float) -> float:
        a, b = phases[phase]
        return a + (b - a) * frac

    # 1. hash the card's bytes: what every copy must match
    t0, done = time.monotonic(), [0]

    def tick(n):
        done[0] += n
        prog(at("hash", done[0] / max(total, 1)), "Reading the card")

    for i in items:
        i["md5"] = md5_file(Path(i["source"]), tick)
    say(f"hashed {fmt_gb(total)} in {time.monotonic() - t0:.0f} s")

    # One config per run: the receiver and a drop-zone ingest may run at once.
    hid = f"ingest-{os.getpid()}"
    conf = run_conf(be, inboxes, hid, cold) if target != "r2" else run_conf(be, [], hid)
    receipt = {"created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "target": target,
               "bucket": be.bucket, "sources": args.sources, "files": items}
    try:
        targets_r2 = target in ("r2", "both")
        targets_drive = target in ("drive", "both")
        if targets_r2:
            client = s3_client(be, max_pool=args.concurrency + 2)
            part = parse_size(args.part_size)
            cfg = TransferConfig(multipart_threshold=part, multipart_chunksize=part, max_concurrency=args.concurrency,
                                 use_threads=True)
            t1, sent = time.monotonic(), 0
            up = [0]

            def sent_cb(n):
                up[0] += n
                prog(at("r2", up[0] / max(total, 1)), "Uploading to R2")

            for i in items:
                try:
                    head = client.head_object(Bucket=be.bucket, Key=i["path"])
                    i["r2"] = "present"  # proven (or found to differ) by the read-back below; never overwritten
                    say(f"in R2 already: {i['path']}" if head["ContentLength"] == i["size"] else
                        f"conflict: R2 has a different file at {i['path']}")
                    sent_cb(i["size"])
                    continue
                except client.exceptions.ClientError as e:
                    if e.response.get("Error", {}).get("Code") not in ("404", "NoSuchKey", "NotFound"):
                        raise
                client.upload_file(i["source"], be.bucket, i["path"], Config=cfg, Callback=sent_cb,
                                   ExtraArgs={"Metadata": {"src-md5": i["md5"], "src-size": str(i["size"])}})
                sent += i["size"]
                i["r2"] = "uploaded"
                say(f"up {i['path']} ({fmt_gb(i['size'])})")
            s = time.monotonic() - t1
            if sent:
                say(f"uploaded {fmt_gb(sent)} in {s:.0f} s ({mbit(sent, s) or 0:.0f} Mbit/s)")
            prog(at("readback", 0), "Reading R2 back to check it", force=True)
            readback = r2_md5_by_download(conf, f"{REMOTE}:{be.bucket}", [i["path"] for i in items])
            for i in items:
                ok = readback.get(i["path"], "").lower() == i["md5"]
                i["r2"] = "verified" if ok else "conflict"
            say(f"R2: {sum(i['r2'] == 'verified' for i in items)}/{len(items)} read back and match the card")

        if targets_drive:
            prog(at("drive", 0), "Copying to Google Drive", force=True)
            ensure_cold_folder(conf, cold)
            if target == "both":
                # archive from R2 (fast, server side to Drive), proven against the R2 read-back we already have
                ok_paths = [i["path"] for i in items if i["r2"] == "verified"]
                for u in tier_units([], ok_paths, inboxes, cold, be.bucket):
                    top = u["hot"][len(f"{REMOTE}:{be.bucket}"):].strip("/")
                    known = {(p[len(top) + 1:] if top else p): readback[p] for p in ok_paths
                             if (not top or p.startswith(top + "/")) and p in readback}
                    rec = run_tier_unit(conf, "archive", u, transfers=args.transfers, known_r2_md5=known)
                    for rel, md5 in (rec.get("drive_md5") or {}).items():
                        full = f"{top}/{rel}" if top else rel
                        for i in items:
                            if i["path"] == full:
                                i["drive"] = "verified" if md5.lower() == i["md5"] else "conflict"
            else:
                for i in items:
                    home = drive_homes(i["path"].rsplit("/", 1)[0], inboxes, cold)
                    if not home:
                        i["drive"] = "no home"
                        continue
                    dst = f"{home[0]}/{i['path'].rsplit('/', 1)[1]}"
                    have = list_files(conf, home[0], hashes=True, missing_ok=True).get(i["path"].rsplit("/", 1)[1])
                    if have is None:
                        p = subprocess.run([rclone_bin(), "copyto", i["source"], dst, "--config", str(conf),
                                            "--drive-chunk-size", "64M", "--drive-stop-on-upload-limit",
                                            "--log-level", "NOTICE"], env=rclone_env(), capture_output=True, text=True)
                        if p.returncode != 0:
                            i["drive"] = "failed"
                            warn(f"{i['path']}: {redact(p.stderr.strip()[-300:])}")
                            continue
                        have = list_files(conf, home[0], hashes=True, missing_ok=True).get(i["path"].rsplit("/", 1)[1])
                    i["drive"] = "verified" if have and (have.get("md5") or "").lower() == i["md5"] else "conflict"
                    say(f"Drive {i['drive']}: {i['path']}")
            for i in items:
                i.setdefault("drive", "not copied")
            say(f"Drive: {sum(i['drive'] == 'verified' for i in items)}/{len(items)} match the card")
    finally:
        save_drive_token_from(conf)
        conf.unlink(missing_ok=True)

    need = [k for k, on in (("r2", target in ("r2", "both")), ("drive", target in ("drive", "both"))) if on]
    prog(1, "Done", force=True)
    receipt["safe_to_format"] = all(i.get(k) == "verified" for i in items for k in need)
    receipt["problems"] = [{"path": i["path"], **{k: i.get(k) for k in need}} for i in items
                           if any(i.get(k) != "verified" for k in need)]
    out = Path(args.receipt).expanduser() if args.receipt else (
        _private_dir(state_dir() / "receipts") / f"{dt.datetime.now():%Y%m%dT%H%M%S}-ingest.json")
    write_private(out, json.dumps(receipt, indent=2) + "\n")
    say(f"receipt: {out}")
    if receipt["safe_to_format"]:
        say(f"SAFE TO FORMAT: all {len(items)} files are proven in {' and '.join(need)}")
    else:
        raise Fail(f"{len(receipt['problems'])} files are not proven everywhere; do not format the card (see {out})")


def drive_only_backend(args) -> Backend:
    """R2 settings if there are any; else a placeholder, for a machine that only sends to Drive (the receiver on a
    home server). The placeholder's remote is written into the run config but never used."""
    try:
        return load_backend(args)
    except Fail:
        return Backend(endpoint="https://r2.invalid", bucket="unused", access_key_id="", secret_access_key="",
                       session_token=None, provider="Cloudflare")


# --------------------------------------------------------------------------------------------
# Receive: cameras upload here over FTP on their own schedule (the a7 V's FTP Transfer runs when it is on Wi-Fi,
# often while charging), and each file goes to its Drive home through `ingest --to drive`. A file is deleted from
# this machine only once Drive's MD5 matches it; anything else stays and is tried again.
#
#   <state>/receive/incoming/   what the camera is writing (FTP home; partial files are deleted)
#   <state>/receive/ready/<id>/ finished uploads waiting for Drive, one folder each so names never collide
#   <state>/receive/conflicts/  Drive already has a different file at that path: kept, never overwritten
#   <state>/receive/received.jsonl  one line per file proven in Drive (what enrichment will read)

RECEIVE_LOGIN = "receive-login.json"
RECEIVE_INBOXES = ["a7v", "DJI Device", "IPhone ProRes"]
RECEIVE_AGENT = APP_ID + ".receive"


def receive_dir() -> Path:
    return _private_dir(state_dir() / "receive")


def receive_login_path() -> Path:
    return state_dir() / RECEIVE_LOGIN


def read_receive_login() -> dict:
    p = receive_login_path()
    if not p.exists():
        raise Fail("no camera login yet: run `dailies-cloud receive-login` first")
    data = json.loads(p.read_text())
    if not data.get("user") or not data.get("password"):
        raise Fail(f"{p} needs user and password")
    add_secret(data["password"])
    return data


def cmd_receive_login(args) -> None:
    """The user and password the camera signs in with. Plain FTP on the home network, so a file (0600) is enough;
    it also keeps working for a launch agent with the Keychain locked."""
    import getpass

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass(f"Password for camera user {args.user!r}: ")
        if getpass.getpass("Again: ") != password:
            raise Fail("the passwords differ")
    if len(password) < 8:
        raise Fail("use at least 8 characters")
    write_private(receive_login_path(), json.dumps({"user": args.user, "password": password}) + "\n")
    say(f"camera login saved for {args.user!r} ({receive_login_path()}); restart the receiver to use it")


def rlog(*parts) -> None:
    say(dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), *parts)


class Receiver:
    """Sends finished uploads to Drive one at a time, oldest first, and retries what didn't make it."""

    def __init__(self, inboxes: list[str], cold: str | None, retry_s: float = 600):
        self.root = receive_dir()
        self.incoming = _private_dir(self.root / "incoming")
        self.ready = _private_dir(self.root / "ready")
        self.conflicts = _private_dir(self.root / "conflicts")
        self.receipts = _private_dir(self.root / "receipts")
        self.inboxes, self.cold, self.retry_s = inboxes, cold, retry_s
        self.cv = threading.Condition()
        self.queue: list[Path] = []
        self.busy: Path | None = None
        self.stopping = False

    def recover(self) -> None:
        """After a restart: finished uploads go back in the queue; what was half written is gone (the camera sends
        it again)."""
        for f in sorted(self.ready.rglob("*")):
            if f.is_file():
                self.add(f)
        for f in self.incoming.rglob("*"):
            if f.is_file():
                rlog(f"dropping a partial upload from before the restart: {f.name}")
                f.unlink(missing_ok=True)

    def landed(self, path: Path) -> None:
        """A whole file arrived: move it out of the camera's view and queue it."""
        if path.name in INGEST_JUNK or path.name.startswith("."):
            path.unlink(missing_ok=True)
            return
        box = self.ready / f"{dt.datetime.now():%Y%m%dT%H%M%S}-{pysecrets.token_hex(3)}"
        box.mkdir(mode=0o700)
        dest = box / path.name
        os.replace(path, dest)
        rlog(f"received {path.name} ({fmt_size(dest.stat().st_size)})")
        self.add(dest)

    def add(self, path: Path) -> None:
        with self.cv:
            if path not in self.queue and path != self.busy:
                self.queue.append(path)
                self.cv.notify()

    def ingest(self, path: Path) -> dict:
        """`ingest --to drive` in its own process (its failures can't take the server down); returns the receipt."""
        receipt = self.receipts / f"{path.parent.name}.json"
        cmd = [sys.executable, str(Path(__file__).resolve()), "ingest", str(path), "--to", "drive",
               "--receipt", str(receipt)]
        for name in self.inboxes:
            cmd += ["--drive-inbox", name]
        if self.cold:
            cmd += ["--cold-tier", self.cold]
        p = subprocess.run(cmd, capture_output=True, text=True)
        for line in (p.stdout + p.stderr).splitlines():
            if line.strip():
                rlog("  " + redact(line))
        if not receipt.exists():
            return {"safe_to_format": False, "files": [], "problems": [{"error": f"ingest exited {p.returncode}"}]}
        return json.loads(receipt.read_text())

    def handle(self, path: Path) -> None:
        if not path.exists():
            return
        receipt = self.ingest(path)
        item = (receipt.get("files") or [{}])[0]
        if receipt.get("safe_to_format"):
            entry = {"received": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "name": path.name,
                     "drive_path": item.get("path"), "size": item.get("size"), "md5": item.get("md5")}
            with open(self.root / "received.jsonl", "a") as f:
                f.write(json.dumps(entry) + "\n")
            path.unlink(missing_ok=True)
            shutil.rmtree(path.parent, ignore_errors=True)
            rlog(f"in Drive and proven: {item.get('path')}; removed here")
        elif item.get("drive") == "conflict":
            dest = self.conflicts / path.parent.name
            os.replace(path.parent, dest)
            rlog(f"Drive has a different file at {item.get('path')}: kept in {dest}, never overwritten")
        else:
            rlog(f"not in Drive yet ({item.get('drive') or 'failed'}): {path.name}; trying again in "
                 f"{self.retry_s / 60:.0f} min")
            t = threading.Timer(self.retry_s, self.add, [path])
            t.daemon = True
            t.start()

    def run(self) -> None:
        while True:
            with self.cv:
                while not self.queue and not self.stopping:
                    self.cv.wait()
                if self.stopping:
                    return
                self.busy = self.queue.pop(0)
            try:
                self.handle(self.busy)
            except Exception as e:  # keep serving; the file stays in ready/ for the next restart or retry
                rlog(f"error with {self.busy.name}: {type(e).__name__}: {redact(str(e))}")
            finally:
                with self.cv:
                    self.busy = None

    def stop(self) -> None:
        with self.cv:
            self.stopping = True
            self.cv.notify_all()


def make_ftp_server(receiver: Receiver, login: dict, host: str, port: int, passive: tuple[int, int],
                    min_free: int):
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import ThreadedFTPServer

    auth = DummyAuthorizer()
    # e/l: change into and list folders; m: make folders (cameras make a dated hierarchy); w: store; a: append
    # (resume); f/d: rename and delete their own files in the inbox. Nothing here can reach outside incoming/.
    auth.add_user(login["user"], login["password"], str(receiver.incoming), perm="elmwafd")

    class CameraHandler(FTPHandler):
        authorizer = auth
        banner = "Dailies receiver ready."
        passive_ports = range(passive[0], passive[1] + 1)
        permit_foreign_addresses = False
        timeout = 600  # a camera can pause between files for a while

        def on_login(self, username):
            rlog(f"{self.remote_ip} signed in as {username}")

        def on_login_failed(self, username, password):
            rlog(f"{self.remote_ip}: wrong login for {username!r}")

        def on_file_received(self, file):
            receiver.landed(Path(file))

        def on_incomplete_file_received(self, file):
            rlog(f"upload cut off: {Path(file).name}; the camera will send it again")
            Path(file).unlink(missing_ok=True)

        def ftp_STOR(self, file, mode="w"):
            if shutil.disk_usage(receiver.root).free < min_free:
                rlog(f"refusing {Path(file).name}: less than {fmt_gb(min_free)} free here")
                self.respond("452 Not enough space on this machine right now.")
                return
            return super().ftp_STOR(file, mode)

    server = ThreadedFTPServer((host, port), CameraHandler)
    server.max_cons = 16
    return server


def receive_agent_plist(args) -> Path:
    return Path.home() / "Library/LaunchAgents" / f"{RECEIVE_AGENT}.plist"


def install_receive_agent(args) -> None:
    import plistlib

    uv = shutil.which("uv")
    if not uv:
        raise Fail("uv not found on PATH")
    cmd = [uv, "run", "--directory", str(TOOL_DIR), "dailies-cloud", "receive", "--port", str(args.port),
           "--passive-ports", args.passive_ports, "--min-free", args.min_free]
    for name in (args.drive_inbox or RECEIVE_INBOXES):
        cmd += ["--drive-inbox", name]
    log = logs_dir() / "receive.log"
    plist = {"Label": RECEIVE_AGENT, "ProgramArguments": cmd, "RunAtLoad": True, "KeepAlive": True,
             "ThrottleInterval": 30, "StandardOutPath": str(log), "StandardErrorPath": str(log),
             "EnvironmentVariables": {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"}}
    path = receive_agent_plist(args)
    path.parent.mkdir(parents=True, exist_ok=True)
    domain = f"gui/{os.getuid()}"
    subprocess.run(["launchctl", "bootout", f"{domain}/{RECEIVE_AGENT}"], capture_output=True)
    path.write_bytes(plistlib.dumps(plist))
    p = subprocess.run(["launchctl", "bootstrap", domain, str(path)], capture_output=True, text=True)
    if p.returncode != 0:
        raise Fail(f"launchctl bootstrap: {p.stderr.strip()}")
    say(f"receiver runs at login and stays up ({path}); log: {log}")


def uninstall_receive_agent(args) -> None:
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{RECEIVE_AGENT}"], capture_output=True)
    receive_agent_plist(args).unlink(missing_ok=True)
    say("receiver stopped and removed from login")


def cmd_receive(args) -> None:
    if args.install:
        read_receive_login()
        read_drive_remote()
        return install_receive_agent(args)
    if args.uninstall:
        return uninstall_receive_agent(args)
    login = read_receive_login()
    read_drive_remote()  # fail now, not at the first upload, if Drive isn't signed in here
    lo, _, hi = args.passive_ports.partition("-")
    inboxes = check_inbox_names(args.drive_inbox or RECEIVE_INBOXES)
    receiver = Receiver(inboxes, check_cold_folder(args.cold_tier, inboxes))
    receiver.recover()
    threading.Thread(target=receiver.run, name="to-drive", daemon=True).start()
    server = make_ftp_server(receiver, login, args.host, args.port, (int(lo), int(hi or lo)),
                             parse_size(args.min_free))
    rlog(f"receiving on {args.host}:{args.port} (passive {args.passive_ports}) as {login['user']!r}; "
         f"to Drive: {', '.join(inboxes)}; {len(receiver.queue)} waiting from before")
    try:
        server.serve_forever(handle_exit=True)
    finally:
        receiver.stop()


def read_google_client(path: Path) -> tuple[str, str]:
    """client_id and client_secret from the JSON Google Cloud Console downloads for a Desktop app client."""
    if not path.exists():
        raise Fail(f"{path} missing: create a Desktop app OAuth client in Google Cloud Console and save its "
                   f"downloaded JSON there (see README, 'Your own Google client')")
    if path.stat().st_mode & 0o077:
        raise Fail(f"refusing to read {path}: mode {oct(path.stat().st_mode & 0o777)}; run: chmod 600 {shlex.quote(str(path))}")
    try:
        d = json.loads(path.read_text())
    except ValueError:
        raise Fail(f"{path} is not JSON")
    c = d.get("installed") or d.get("web") or d
    cid, secret = c.get("client_id"), c.get("client_secret")
    if not cid or not secret:
        raise Fail(f"{path} has no client_id/client_secret")
    add_secret(secret)
    return cid, secret


def cmd_drive_signin(args) -> None:
    """Sign Google Drive in with the user's own OAuth client (rclone's shared one is being retired).
    The secret goes from the downloaded JSON into a 0600 config, never into argv or the shell history."""
    cid, secret = read_google_client(Path(args.client_json).expanduser() if args.client_json
                                      else state_dir() / GOOGLE_CLIENT_JSON)
    tmp = state_dir() / "gdrive-signin.conf"
    write_private(tmp, f"[{DRIVE_REMOTE}]\ntype = drive\nscope = drive\nclient_id = {cid}\n"
                       f"client_secret = {secret}\n")
    try:
        say("opening Google sign-in in your browser (an unverified-app warning is expected for your own client: "
            "Advanced -> Go to ...)")
        proc = subprocess.run([rclone_bin(), "config", "reconnect", f"{DRIVE_REMOTE}:", "--config", str(tmp),
                               "--auto-confirm"], env=rclone_env(), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=args.timeout)
        log = redact(proc.stdout)
        import configparser

        cp = configparser.ConfigParser(interpolation=None)
        cp.read(tmp)
        if proc.returncode != 0 or not cp.has_option(DRIVE_REMOTE, "token"):
            raise Fail(f"Drive sign-in failed ({proc.returncode}): {log.strip()[-600:]}")
        add_secret(cp[DRIVE_REMOTE]["token"])
        check = subprocess.run([rclone_bin(), "about", f"{DRIVE_REMOTE}:", "--json", "--config", str(tmp)],
                               env=rclone_env(), capture_output=True, text=True)
        if check.returncode != 0:
            raise Fail(f"signed in, but Drive refused a test call: {redact(check.stderr.strip()[-400:])}")
        write_private(drive_conf_path(), tmp.read_text())
        about = json.loads(check.stdout)
        say(f"Drive connected with your own client ({fmt_size(about.get('used', 0))} used of "
            f"{fmt_size(about.get('total', 0))}); saved to {drive_conf_path()}")
        say("remount the drive (or click Remount in Dailies) so the mount uses it")
    finally:
        tmp.unlink(missing_ok=True)


def write_htpasswd(path: Path, user: str, password: str) -> Path:
    """rc credentials go to rclone through a 0600 htpasswd file, never env vars or argv (which a DEBUG log
    would echo): the rc password can dump the remote's config, so it is as good as the R2 secret."""
    digest = base64.b64encode(hashlib.sha1(password.encode()).digest()).decode()
    write_private(path, f"{user}:{{SHA}}{digest}\n")
    return path


def registry_path() -> Path:
    return state_dir() / "mounts.json"


def load_registry() -> dict:
    p = registry_path()
    reg = json.loads(p.read_text()) if p.exists() else {}
    for e in reg.values():
        add_secret(e.get("rc_pass"))
    return reg


def save_registry(reg: dict) -> None:
    write_private(registry_path(), json.dumps(reg, indent=2) + "\n")


def save_entry(entry: dict) -> None:
    reg = load_registry()
    reg[mount_key(Path(entry["mountpoint"]))] = entry
    save_registry(reg)


def drop_entry(entry: dict) -> None:
    reg = load_registry()
    reg.pop(mount_key(Path(entry["mountpoint"])), None)
    save_registry(reg)


def unescape_mount_path(s: str) -> str:
    """/proc/self/mounts escapes space, tab, newline and backslash as octal (\\040 ...)."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def mount_table() -> list[tuple[str, str]]:
    """(mountpoint, fs type) rows from the kernel's mount table. Unlike os.path.ismount, this still lists a
    FUSE mount whose rclone has died (stat on it fails with ENOTCONN)."""
    rows = []
    try:
        if Path("/proc/self/mounts").exists():
            for ln in Path("/proc/self/mounts").read_text().splitlines():
                f = ln.split()
                if len(f) >= 3:
                    rows.append((unescape_mount_path(f[1]), f[2]))
        else:
            for ln in subprocess.run(["mount"], capture_output=True, text=True, timeout=10).stdout.splitlines():
                m = re.match(r".+? on (.+) \(([^,)]+)", ln)
                if m:
                    rows.append((m.group(1), m.group(2)))
    except Exception:
        pass
    return rows


def is_mounted(mp: Path) -> bool:
    """True for a live mount and for a dead one (still in the mount table, or ENOTCONN)."""
    key = os.path.realpath(str(mp))
    if any(m == key for m, _ in mount_table()):
        return True
    try:
        os.lstat(mp)
        return os.path.ismount(mp)
    except OSError as e:
        return e.errno == errno.ENOTCONN


def mount_is_dead(mp: Path) -> bool:
    """Mounted, but its server is gone: stat answers ENOTCONN ('Transport endpoint is not connected')."""
    try:
        os.stat(mp)
        return False
    except OSError as e:
        return e.errno in (errno.ENOTCONN, errno.EIO)


def pid_alive(pid: int) -> bool:
    try:
        r = os.waitpid(pid, os.WNOHANG)
        if r[0] == pid:
            return False
    except ChildProcessError:
        pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def pid_is_rclone(pid: int) -> bool:
    try:
        if Path(f"/proc/{pid}/cmdline").exists():
            return b"rclone" in Path(f"/proc/{pid}/cmdline").read_bytes()
        out = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True).stdout
        return "rclone" in out
    except Exception:
        return False


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rc_call(entry: dict, method: str, params: dict | None = None, timeout: float = 10) -> dict:
    req = urllib.request.Request(f"http://127.0.0.1:{entry['rc_port']}/{method}",
                                 data=json.dumps(params or {}).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    tok = base64.b64encode(f"{entry['rc_user']}:{entry['rc_pass']}".encode()).decode()
    req.add_header("Authorization", f"Basic {tok}")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as r:
        return json.load(r)


def mount_key(mp: Path) -> str:
    return os.path.realpath(str(mp))  # non-strict: fine on a dead mount


def rclone_env() -> dict:
    """The environment for rclone: none of the user's RCLONE_* settings (a DEBUG log would echo their values,
    and they could change what is measured)."""
    return {k: v for k, v in os.environ.items() if not k.startswith("RCLONE_")}


def start_mount(entry: dict) -> None:
    """Start rclone for a registry entry and wait until the mount and rc answer."""
    mp = Path(entry["mountpoint"])
    if is_mounted(mp):
        raise Fail(f"{mp} is already mounted" + (" (dead: its server has gone)" if mount_is_dead(mp) else "") +
                   f"; run: dailies-cloud unmount {shlex.quote(str(mp))}")
    mp.mkdir(parents=True, exist_ok=True)
    cache = Path(entry["cache_dir"])
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    log = Path(entry["log"])
    log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not Path(entry["conf"]).exists():
        raise Fail(f"{entry['conf']} is gone; mount again with: dailies-cloud mount {shlex.quote(str(mp))}")
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.chmod(log, 0o600)
    with os.fdopen(fd, "a") as lf:
        lf.write(f"\n--- start {dt.datetime.now().isoformat(timespec='seconds')}\n")
        lf.flush()
        proc = subprocess.Popen(entry["argv"], env=rclone_env(), stdin=subprocess.DEVNULL, stdout=lf,
                                stderr=subprocess.STDOUT, start_new_session=True)
    entry["pid"] = proc.pid
    save_entry(entry)  # at once, so an interrupted start can still be found and unmounted
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise Fail(f"rclone exited ({proc.returncode}); log tail:\n{tail(log)}")
        if is_mounted(mp) and not mount_is_dead(mp):
            try:
                rc_call(entry, "core/version", timeout=2)
                return
            except Exception:
                pass
        time.sleep(0.2)
    stop_mount(entry)
    raise Fail(f"mount did not come up in 30 s; log tail:\n{tail(log)}")


def tail(path: Path, n: int = 20) -> str:
    try:
        return redact("\n".join(path.read_text(errors="replace").splitlines()[-n:]))
    except OSError:
        return "(no log)"


def unmount_cmds(entry: dict, force: bool) -> list[list[str]]:
    mp = str(entry["mountpoint"])
    if sys.platform == "darwin":
        return [["diskutil", "unmount", "force", mp], ["umount", "-f", mp]] if force else [["umount", mp]]
    if entry.get("mode") == "nfsmount":
        return [["umount", "-l", mp]] if force else [["umount", mp]]
    if force:
        return [["fusermount3", "-uz", mp], ["fusermount", "-uz", mp], ["umount", "-l", mp]]
    return [["fusermount3", "-u", mp], ["fusermount", "-u", mp], ["umount", mp]]


def stop_mount(entry: dict) -> None:
    """Unmount, then stop rclone. A busy live mount is left alone (Fail): killing rclone under an open file
    would leave a dead mount. A dead mount (rclone gone) is force-unmounted. Raises Fail unless the
    mountpoint is out of the mount table at the end."""
    mp = Path(entry["mountpoint"])
    pid = entry.get("pid")
    if pid:
        alive = pid_alive(pid) and pid_is_rclone(pid)
    else:
        alive = is_mounted(mp) and not mount_is_dead(mp)
    errors: list[str] = []

    def attempt(force: bool) -> None:
        for c in unmount_cmds(entry, force):
            if not is_mounted(mp):
                return
            if shutil.which(c[0]):
                p = subprocess.run(c, capture_output=True, text=True)
                if p.returncode != 0:
                    errors.append(f"{' '.join(c[:-1])}: {p.stderr.strip() or p.returncode}")

    if is_mounted(mp):
        attempt(force=False)
    if is_mounted(mp):
        if alive:
            raise Fail(f"{mp} is busy: close files on it (Resolve, Finder, a shell cd'd into it) and retry"
                       + (f" ({'; '.join(errors)})" if errors else ""))
        attempt(force=True)  # dead mount: nothing left to lose
    if pid and alive:
        # FUSE: rclone exits once the kernel unmounts. nfsmount: rclone is the NFS server and keeps running
        # after an external umount, so stop it now.
        deadline = time.monotonic() + (0 if entry.get("mode") == "nfsmount" else 10)
        while pid_alive(pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        if pid_alive(pid) and pid_is_rclone(pid):
            os.kill(pid, signal.SIGTERM)
            deadline = time.monotonic() + 10
            while pid_alive(pid) and time.monotonic() < deadline:
                time.sleep(0.1)
            if pid_alive(pid):
                os.kill(pid, signal.SIGKILL)
    if is_mounted(mp):
        raise Fail(f"could not unmount {mp}: " + ("; ".join(errors) or "still in the mount table"))


def remount_cold(entry: dict) -> None:
    """Unmount, wipe the VFS cache, mount again. If interrupted half way, put the mount back (or drop the
    registry entry and say so), so the user's mount isn't silently left down."""
    try:
        stop_mount(entry)
        shutil.rmtree(entry["cache_dir"], ignore_errors=True)
        start_mount(entry)
    except BaseException:
        mp = Path(entry["mountpoint"])
        if not is_mounted(mp):
            try:
                start_mount(entry)
                warn(f"remount interrupted; {mp} is mounted again")
            except BaseException as e2:
                drop_entry(entry)
                warn(f"remount interrupted and {mp} could not be mounted again ({redact(str(e2))}); "
                     f"run: dailies-cloud mount {shlex.quote(str(mp))}")
        raise
    save_entry(entry)


def managed_mount_for(path: Path) -> dict | None:
    rp = str(Path(path).resolve())
    for key, entry in load_registry().items():
        if (rp == key or rp.startswith(key.rstrip("/") + "/")) and is_mounted(Path(key)):
            return entry
    return None


def check_bucket(be: Backend, prefix: str | None) -> None:
    """Fail early, with a clear message, if the bucket is missing or these keys can't list it."""
    client = s3_client(be)
    try:
        client.list_objects_v2(Bucket=be.bucket, Prefix=(prefix or "").strip("/"), MaxKeys=1)
    except client.exceptions.NoSuchBucket:
        raise Fail(f"bucket {be.bucket!r} not found at {be.host}: create it first "
                   "(Cloudflare dashboard -> R2 -> Create bucket)") from None
    except client.exceptions.ClientError as e:
        code = e.response.get("Error", {}).get("Code", "?")
        raise Fail(f"cannot list bucket {be.bucket!r} at {be.host}: {code} (bucket name, token scope?)") from None
    except Exception as e:
        raise Fail(f"cannot reach {be.host}: {type(e).__name__}: {redact(str(e))}") from None


def in_mount_table(mp: Path) -> bool:
    """In the kernel's table: never stats the mount (a stat on a dead NFS mount can hang)."""
    return any(m == str(mp) for m, _ in mount_table())


def ensure_prepared(mp: Path) -> bool:
    """For `mount --if-needed` (login items): True if our rclone already serves mp. A mount left over
    from before a logout (in the table, its rclone gone) is force-unmounted; a stale registry entry
    (after a reboot) is dropped. Something else mounted at mp is an error."""
    entry = load_registry().get(mount_key(mp))
    alive = bool(entry and entry.get("pid") and pid_alive(entry["pid"]) and pid_is_rclone(entry["pid"]))
    if in_mount_table(mp):
        if alive:
            return True
        if entry is None:
            raise Fail(f"{mp} is mounted, but not by dailies-cloud")
        say(f"{mp}: rclone {entry.get('pid')} is gone; clearing the dead mount")
        for c in unmount_cmds(entry, force=True):
            if in_mount_table(mp):
                if shutil.which(c[0]):
                    subprocess.run(c, capture_output=True, text=True, timeout=60)
        if in_mount_table(mp):
            raise Fail(f"could not clear the dead mount at {mp}")
    if entry:
        if alive:  # rclone up but not mounted: it would hold the rc port and cache
            os.kill(entry["pid"], signal.SIGTERM)
        drop_entry(entry)
    return False


def wait_for_bucket(be: Backend, prefix: str | None, seconds: float) -> None:
    """check_bucket, retried while the endpoint can't be reached (network not up yet at login)."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            check_bucket(be, prefix)
            return
        except Fail as e:
            if "cannot reach" not in str(e) or time.monotonic() >= deadline:
                raise
            say(f"waiting for the network: {e}")
            time.sleep(5)


def cmd_mount(args) -> None:
    be = load_backend(args)
    rclone = rclone_bin()
    mp = Path(os.path.realpath(Path(args.mountpoint).expanduser()))
    if args.if_needed and ensure_prepared(mp):
        say(f"{mp} is already mounted")
        return
    if is_mounted(mp):
        raise Fail(f"{mp} is already a mount point" + (" (dead: its server has gone)" if mount_is_dead(mp) else "")
                   + f"; run: dailies-cloud unmount {shlex.quote(str(mp))}")
    if args.profile not in PROFILES:
        raise Fail(f"unknown profile {args.profile}; have: {', '.join(PROFILES)}")
    mode = args.mode or "mount"
    if mode == "mount" and sys.platform.startswith("linux") and not Path("/dev/fuse").exists():
        raise Fail("/dev/fuse missing: install fuse3, or use --mode nfsmount")
    wait_for_bucket(be, args.prefix, args.wait)
    mp.mkdir(parents=True, exist_ok=True)
    hid = hashlib.sha256(str(mp).encode()).hexdigest()[:10]
    inboxes = check_inbox_names(args.drive_inbox or [])
    cold_tier = check_cold_folder(args.cold_tier, inboxes)
    if (inboxes or cold_tier) and args.prefix:
        raise Fail("--drive-inbox/--cold-tier show the whole bucket merged with Drive; they can't be combined with --prefix")
    conf = write_rclone_conf(be, state_dir() / f"rclone-{hid}.conf", inboxes, cold_tier)
    if cold_tier:  # the union can't list an alias whose folder doesn't exist yet
        subprocess.run([rclone, "mkdir", f"{COLD_REMOTE}:", "--config", str(conf)], env=rclone_env(),
                       capture_output=True, check=False, timeout=120)
    rc_user, rc_pass = "dailies", pysecrets.token_urlsafe(18)
    add_secret(rc_pass)
    htpasswd = write_htpasswd(state_dir() / f"rc-{hid}.htpasswd", rc_user, rc_pass)
    cache = Path(args.cache_dir).expanduser() if args.cache_dir else default_cache_dir(hid, args.read_write)
    if args.cold:
        shutil.rmtree(cache, ignore_errors=True)
    remote = f"{MERGED_REMOTE}:" if inboxes or cold_tier else f"{REMOTE}:{be.bucket}" + (f"/{args.prefix.strip('/')}" if args.prefix else "")
    if cache.is_dir() and (prev := adopt_vfs_cache(cache, remote, be.bucket)):
        say(f"cache: moved what {prev} had cached under {remote}, within the cache cap "
            "(rclone re-fetches any file whose fingerprint changed)")
    extra = [*shlex.split(args.extra or ""), *(args.rclone_args or [])]
    # Cache limits go between the profile and the user's flags: rclone takes the last value of a flag.
    flags = ["--vfs-cache-mode", "full", *PROFILES[args.profile]["flags"],
             *cache_limit_flags(cache, args.cache_max_size, args.cache_min_free), *extra]
    if not args.read_write:
        flags.append("--read-only")
    if args.log_level == "DEBUG":
        warn("DEBUG logs every request rclone makes (paths, headers minus secrets); delete the log when done")
    port = args.rc_port or free_port()
    log = logs_dir() / f"mount-{hid}.log"
    argv = [rclone, mode, remote, str(mp), "--config", str(conf), "--cache-dir", str(cache),
            *flags, "--rc", "--rc-addr", f"127.0.0.1:{port}", "--rc-htpasswd", str(htpasswd),
            "--log-level", args.log_level, "--log-file", str(log)]
    entry = {"mountpoint": str(mp), "mode": mode, "profile": args.profile, "profile_doc": PROFILES[args.profile]["doc"],
             "flags": flags, "argv": argv, "remote": remote, "cache_dir": str(cache), "rc_port": port,
             "rc_user": rc_user, "rc_pass": rc_pass, "conf": str(conf), "htpasswd": str(htpasswd),
             "log": str(log), "rclone_version": tool_version([rclone, "version"]),
             "backend": be.public(), "label": args.label or f"r2-rclone-{args.profile}", "drive_inboxes": inboxes,
             "cold_tier": cold_tier}
    try:
        start_mount(entry)
    except BaseException:
        if not is_mounted(mp):
            drop_entry(entry)
            remove_mount_files(entry)
        raise
    save_entry(entry)
    say(f"mounted {remote} at {mp} ({mode}, profile {args.profile}{', cold cache' if args.cold else ''})")
    say(f"flags: {' '.join(flags)}")
    say(f"cache: {cache}   rc: 127.0.0.1:{port}   log: {entry['log']}")


def vfs_cache_key(remote: str) -> Path:
    """Where rclone keeps a remote's VFS cache under --cache-dir/vfs (and vfsMeta): <name>/<path>."""
    name, _, path = remote.partition(":")
    return Path(name) / path.strip("/") if path.strip("/") else Path(name)


def adopt_vfs_cache(cache: Path, remote: str, bucket: str) -> str | None:
    """rclone keys its VFS cache by remote. The whole bucket is `r2:<bucket>` in a plain mount and `footage:`
    in a merged one (Drive inbox / cold tier), with the same file paths, so turning the merged view on or off
    would start from an empty cache and strand the old one on disk, where rclone neither counts it against
    the cache cap nor ever evicts it. Move the cached files (data in vfs/, fingerprints in vfsMeta/) to the
    new remote's place so they are counted and evicted like any other. rclone compares each file's stored
    fingerprint on open and re-fetches it if it differs. Between r2: and the union it usually does differ
    (the union's includes the modtime: "size,modtime," vs "size,"), so expect those files to be fetched
    again once; rewriting rclone's fingerprints ourselves would tie this to rclone internals.
    Returns the remote adopted from."""
    whole = [f"{REMOTE}:{bucket}", f"{MERGED_REMOTE}:"]
    if remote not in whole:
        return None
    dst_key = vfs_cache_key(remote)
    adopted = None
    for other in whole:
        src_key = vfs_cache_key(other)
        if other == remote or not (cache / "vfs" / src_key).is_dir():
            continue
        for top in ("vfs", "vfsMeta"):
            src, dst = cache / top / src_key, cache / top / dst_key
            if not src.is_dir():
                continue
            for f in sorted(src.rglob("*")):
                if f.is_file() or f.is_symlink():
                    t = dst / f.relative_to(src)
                    if t.exists():  # the new remote already cached this path: it is the newer copy
                        f.unlink()
                    else:
                        t.parent.mkdir(parents=True, exist_ok=True)
                        f.rename(t)
            shutil.rmtree(src, ignore_errors=True)
            d = src.parent  # drop now-empty parents up to vfs/ (e.g. vfs/r2)
            while d != cache / top and d.is_dir() and not any(d.iterdir()):
                d.rmdir()
                d = d.parent
        adopted = other
    return adopted


def remove_mount_files(entry: dict) -> None:
    """The per-mount rclone config (holds the keys) and rc htpasswd: only needed while mounted."""
    if (entry.get("drive_inboxes") or entry.get("cold_tier")) and entry.get("conf") and Path(entry["conf"]).exists():
        save_drive_token_from(Path(entry["conf"]))
    for k in ("conf", "htpasswd"):
        if entry.get(k):
            Path(entry[k]).unlink(missing_ok=True)


def cmd_profiles(args) -> None:
    if args.json:
        print(json.dumps({"profiles": PROFILES, "cache_max_size": "auto", "cache_cap_max": CACHE_CAP_MAX,
                          "cache_cap_share": CACHE_CAP_SHARE, "cache_min_free": CACHE_MIN_FREE}, indent=2))
        return
    for k, v in PROFILES.items():
        say(f"{k}: {v['doc']}\n    {' '.join(v['flags']) or '(rclone defaults)'}")
    say(f"every profile: --vfs-cache-mode full, cache cap --cache-max-size (default auto: min({fmt_rclone_size(CACHE_CAP_MAX)}, "
        f"{CACHE_CAP_SHARE:.0%} of free disk)), floor --cache-min-free (default {CACHE_MIN_FREE})")


def cmd_unmount(args) -> None:
    mp = Path(os.path.realpath(Path(args.mountpoint).expanduser()))
    reg = load_registry()
    entry = reg.get(mount_key(mp))
    if entry is None and not is_mounted(mp):
        raise Fail(f"{mp} is not mounted")
    stop_mount(entry or {"mountpoint": str(mp), "mode": "mount"})
    if entry:
        if args.wipe_cache and entry.get("cache_dir"):
            shutil.rmtree(entry["cache_dir"], ignore_errors=True)
        remove_mount_files(entry)
        drop_entry(entry)
    say(f"unmounted {mp}")


def mount_public(entry: dict) -> dict:
    return {k: entry[k] for k in ("mode", "profile", "profile_doc", "flags", "remote", "rclone_version", "backend",
                                  "mountpoint") if k in entry}


# --------------------------------------------------------------------------------------------
# Measuring what a backend actually fetched


def rc_bytes(entry: dict) -> dict:
    s = rc_call(entry, "core/stats")
    return {"bytes": s.get("bytes", 0), "transferring": len(s.get("transferring") or [])}


def cache_dir_bytes(entry: dict) -> int | None:
    """Bytes the VFS cache holds on disk (allocated blocks of the sparse cache files). rclone's own
    vfs/stats bytesUsed only moves on its cache poll interval, so it reads 0 right after a test."""
    root = Path(entry["cache_dir"]) / "vfs"
    return dir_bytes(root) if root.exists() else 0


SETTLE_QUIET_S = 1.0  # minimum stillness; for rclone the handle-cache wait below is added
SETTLE_MARGIN_S = 2.0
BLOCKS_QUIET_S = 3.0
SETTLE_LIMIT_S = 600.0


def parse_duration(s: str) -> float:
    total, rest = 0.0, s.strip()
    if re.fullmatch(r"[\d.]+", rest):
        return float(rest)
    for num, unit in re.findall(r"([\d.]+)(ms|s|m|h)", rest):
        total += float(num) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[unit]
    return total


def rc_quiet_s(entry: dict) -> float:
    """How long rclone can sit on bytes it has fetched but not yet accounted. A closed file's handle is kept
    for --vfs-handle-caching (default 5 s); only when it is dropped are its downloaders stopped and the data
    in their read buffers accounted in core/stats (and written to the cache). Measured with rclone 1.76: a
    probe showed 3 MiB until +5.3 s after close, then 19 MiB, matching the wire."""
    v = flag_value(entry.get("flags") or [], "--vfs-handle-caching")
    try:
        hc = parse_duration(v) if v is not None else 5.0
    except (ValueError, KeyError):
        hc = 5.0
    return max(SETTLE_QUIET_S, hc + SETTLE_MARGIN_S)


def rc_settled(entry: dict, quiet: float | None = None, limit: float = SETTLE_LIMIT_S) -> dict:
    """core/stats once rclone has stopped fetching for this test: nothing listed as transferring and the
    byte count still for `quiet` s (default: longer than the handle cache, see rc_quiet_s). No silent cap:
    past `limit` the snapshot is returned with settled=False and the sample is flagged."""
    quiet = rc_quiet_s(entry) if quiet is None else quiet
    t0 = time.monotonic()
    last = rc_bytes(entry)
    still_since = t0
    while True:
        now = time.monotonic()
        if last["transferring"] == 0 and now - still_since >= quiet:
            settled = True
            break
        if now - t0 >= limit:
            settled = False
            break
        time.sleep(0.2)
        cur = rc_bytes(entry)
        if cur["bytes"] != last["bytes"] or cur["transferring"]:
            still_since = time.monotonic()
        last = cur
    last["settled"] = settled
    last["settle_s"] = time.monotonic() - t0
    last["quiet_s"] = quiet
    return last


def inblock() -> int:
    return resource.getrusage(resource.RUSAGE_SELF).ru_inblock + resource.getrusage(resource.RUSAGE_CHILDREN).ru_inblock


def allocated(paths: list[Path]) -> list[tuple[int | None, int | None]]:
    out = []
    for p in paths:
        try:
            st = p.stat()
            out.append((st.st_blocks * 512, st.st_size))
        except OSError:
            out.append((None, None))
    return out


def partly_local(blocks: list[tuple[int | None, int | None]]) -> bool:
    return any(a is not None and sz and a < 0.98 * sz for a, sz in blocks)


class Meter:
    """Bytes fetched from the backend during a test: rclone rc stats for a managed mount, else the change in
    allocated blocks (a cloud file that is only partly local, like Drive for desktop's), else unknown.

    Snapshots: `before` (settled), `marks` taken by the test itself (e.g. when playback starts), `at_end`
    (the instant the test returns) and `after` (settled: everything the test caused, read-ahead included)."""

    def __init__(self, paths: list[Path], entry: dict | None, quiet_before: float | None = None):
        """quiet_before: a shorter wait for the opening snapshot, when the caller knows the mount was just
        remounted or the previous Meter already settled (default: the full wait)."""
        self.paths, self.entry, self.quiet_before = paths, entry, quiet_before
        self.marks: dict[str, dict] = {}

    def snap(self, settle: bool, blocks_moved: bool = False, quiet: float | None = None) -> dict:
        s: dict = {"inblock": inblock()}
        if self.entry:
            s["rc"] = rc_settled(self.entry, quiet) if settle else rc_bytes(self.entry)
            if settle:
                s["cache_bytes"] = cache_dir_bytes(self.entry)
        s["blocks"] = allocated(self.paths)
        if settle and not self.entry and (blocks_moved or partly_local(s["blocks"])):
            # a cloud file (Drive): wait until its local allocation stops growing, so a background fetch
            # the test started is counted here rather than in the next test
            t0 = time.monotonic()
            still_since, settled = t0, False
            while time.monotonic() - t0 < SETTLE_LIMIT_S:
                time.sleep(0.25)
                cur = allocated(self.paths)
                if cur != s["blocks"]:
                    s["blocks"], still_since = cur, time.monotonic()
                elif time.monotonic() - still_since >= BLOCKS_QUIET_S:
                    settled = True
                    break
            s["blocks_settled"], s["settle_s"] = settled, time.monotonic() - t0
        return s

    def mark(self, name: str) -> None:
        self.marks[name] = self.snap(settle=False)

    def __enter__(self):
        self.before = self.snap(settle=True, quiet=self.quiet_before)
        return self

    def __exit__(self, *exc):
        self.at_end = self.snap(settle=False)  # what arrived while the test ran
        moved = self.at_end["blocks"] != self.before["blocks"]
        self.after = self.snap(settle=True, blocks_moved=moved)  # plus read-ahead still in flight when it stopped
        return False

    def _delta(self, a: dict, b: dict) -> int | None:
        if self.entry:
            return a["rc"]["bytes"] - b["rc"]["bytes"]
        alloc_a, alloc_b = [x[0] for x in a["blocks"]], [x[0] for x in b["blocks"]]
        if None in alloc_a or None in alloc_b:
            return None
        return sum(alloc_a) - sum(alloc_b)

    def result(self) -> dict:
        b, a, e = self.before, self.after, self.at_end
        out: dict = {"bytes": None, "source": "unknown"}
        dib = a["inblock"] - b["inblock"]
        out["os_inblock"] = dib
        if sys.platform.startswith("linux"):
            out["os_block_read_bytes"] = dib * 512
        if self.entry:
            out["source"] = "rclone-rc core/stats"
            out["bytes"] = self._delta(a, b)
            out["bytes_during_test"] = self._delta(e, b)
            for name, m in self.marks.items():
                out[f"bytes_at_{name}"] = self._delta(m, b)
            out["settled_before"] = b["rc"]["settled"]
            out["settled_after"] = a["rc"]["settled"]
            out["settle_after_s"] = a["rc"]["settle_s"]
            # still moving when the test started: the previous test's read-ahead is in these numbers
            out["contaminated"] = not b["rc"]["settled"]
            if a.get("cache_bytes") is not None and b.get("cache_bytes") is not None:
                out["vfs_cache_growth"] = a["cache_bytes"] - b["cache_bytes"]
            if not a["rc"]["settled"]:
                warn(f"rclone was still fetching {a['rc']['settle_s']:.0f} s after the test; bytes are a lower bound "
                     "and the next sample is contaminated")
            return out
        delta = self._delta(a, b)
        if delta is not None and (delta != 0 or partly_local(b["blocks"])):
            out["bytes"] = delta
            out["source"] = "st_blocks delta"
            out["bytes_during_test"] = self._delta(e, b)
            for name, m in self.marks.items():
                out[f"bytes_at_{name}"] = self._delta(m, b)
            if "blocks_settled" in a:
                out["settled_after"] = a["blocks_settled"]
                out["settle_after_s"] = a["settle_s"]
            out["contaminated"] = not b.get("blocks_settled", True)
        return out


# --------------------------------------------------------------------------------------------
# Page cache and cold state


def can_drop_page_cache() -> tuple[bool, str]:
    """Checked once before cold runs, so a missing sudo doesn't silently turn 'cold' into 'warm'."""
    if sys.platform.startswith("linux"):
        if os.access("/proc/sys/vm/drop_caches", os.W_OK):
            return True, "root"
        if shutil.which("sudo") and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
            return True, "sudo -n"
        return False, "needs root (or passwordless sudo) to write /proc/sys/vm/drop_caches"
    if sys.platform == "darwin":
        if os.geteuid() == 0:
            return True, "root"
        if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
            return True, "sudo -n"
        return False, "`sudo purge` needs a password: run `sudo -v` first (or add a NOPASSWD rule for purge)"
    return False, "unsupported OS"


def drop_page_cache() -> dict:
    os.sync()
    if sys.platform.startswith("linux"):
        try:
            Path("/proc/sys/vm/drop_caches").write_text("3\n")
            return {"page_cache_dropped": True, "how": "echo 3 > /proc/sys/vm/drop_caches"}
        except OSError as e:
            p = subprocess.run(["sudo", "-n", "sh", "-c", "sync; echo 3 > /proc/sys/vm/drop_caches"],
                               capture_output=True, text=True) if shutil.which("sudo") else None
            if p is not None and p.returncode == 0:
                return {"page_cache_dropped": True, "how": "sudo -n drop_caches"}
            return {"page_cache_dropped": False, "how": f"not dropped: {e.strerror} (needs root)"}
    if sys.platform == "darwin":
        cmd = ["purge"] if os.geteuid() == 0 else ["sudo", "-n", "purge"]
        try:
            if os.geteuid() != 0:
                subprocess.run(["sudo", "-n", "-v"], capture_output=True)  # keep the sudo timestamp fresh
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if p.returncode == 0:
                return {"page_cache_dropped": True, "how": " ".join(cmd)}
            warn("page cache NOT dropped: sudo's timestamp has expired (run `sudo -v`); this cold sample is marked")
            return {"page_cache_dropped": False, "how": "not dropped: sudo purge needs a password "
                                                        "(run `sudo -v` first or add a NOPASSWD rule)"}
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"page_cache_dropped": False, "how": f"not dropped: {e}"}
    return {"page_cache_dropped": False, "how": "not dropped: unsupported OS"}


class ToolWarmup:
    """Dropping the page cache also evicts ffprobe's and PyAV's shared libraries, so the first cold test
    would time loading them. After each drop, run both tools on tiny local clips (made once, at start), so
    only the media file's own pages are cold. The time this takes is recorded as its own baseline."""

    def __init__(self):
        import tempfile

        import av  # noqa: F401  (import now: the first file's first-frame must not pay for it)

        self.dir = Path(tempfile.mkdtemp(prefix="dailies-cloud-warmup-"))
        self.clips = []
        for name, codec in (("w.mp4", ["-c:v", "libx265", "-x265-params", "log-level=error", "-tag:v", "hvc1"]),
                            ("w.mov", ["-c:v", "prores_ks", "-profile:v", "3"])):
            try:
                ff("-f", "lavfi", "-i", "testsrc2=s=64x64:r=30:d=0.1", "-pix_fmt", "yuv422p10le" if name == "w.mov"
                   else "yuv420p10le", *codec, str(self.dir / name))
                self.clips.append(self.dir / name)
            except Fail:
                pass

    def run(self) -> float:
        t0 = time.perf_counter()
        for c in self.clips:
            subprocess.run(["ffprobe", "-v", "error", "-show_format", "-show_streams", "-of", "json", str(c)],
                           capture_output=True)
            try:
                cont, v = open_av(c)
                for _f in cont.decode(v):
                    break
                cont.close()
            except Exception:
                pass
        return time.perf_counter() - t0

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


EVICTED_MAX_FRACTION = 0.05


def evict(path: Path, evict_cmd: str) -> dict:
    """Run the user's evict command, then check the file really went: a 'cold' Drive sample read from local
    data would look far better than Drive is. Exit codes can't be trusted (spikes/evict.swift prints its
    error and exits 0), so judge by allocated blocks, polling a few seconds for File Provider to finish."""
    cmd = evict_cmd.replace("{}", shlex.quote(str(path)))
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    info: dict = {"method": "evict-cmd", "evict_exit": p.returncode}
    alloc, size = None, None
    deadline = time.monotonic() + 10
    while True:
        try:
            st = path.stat()
            alloc, size = st.st_blocks * 512, st.st_size
        except OSError:
            break
        if alloc <= EVICTED_MAX_FRACTION * size or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    info["allocated_after_evict"], info["size"] = alloc, size
    info["evict_ok"] = alloc is not None and size is not None and alloc <= EVICTED_MAX_FRACTION * max(size, 1)
    if not info["evict_ok"]:
        msg = (p.stdout + p.stderr).strip()[-300:]
        warn(f"eviction of {path.name} did not work ({(alloc or 0) / MiB:.1f} of {(size or 0) / MiB:.1f} MiB still "
             f"local, exit {p.returncode}{': ' + msg if msg else ''}); this cold sample is marked NOT cold. "
             "Quit apps holding the file (Resolve) and retry")
    return info


def make_cold(path: Path, entry: dict | None, evict_cmd: str | None, drop: bool,
              warmup: ToolWarmup | None = None) -> dict:
    info: dict = {}
    if entry:
        t0 = time.perf_counter()
        remount_cold(entry)
        info["method"] = "rclone remount with wiped VFS cache"
        info["remount_s"] = time.perf_counter() - t0
    elif evict_cmd:
        info.update(evict(path, evict_cmd))
    else:
        info["method"] = "page cache only (file data may still be local)"
    info.update(drop_page_cache() if drop else {"page_cache_dropped": False, "how": "skipped (--no-drop-cache)"})
    if warmup and info["page_cache_dropped"]:
        info["tool_warmup_s"] = warmup.run()
    # valid = the data really had to come from the backend
    if entry:
        info["valid"] = True  # a new mount has no page cache of its own and an empty VFS cache
    elif evict_cmd:
        info["valid"] = info["evict_ok"]
    else:
        info["valid"] = info["page_cache_dropped"]
    return info


# --------------------------------------------------------------------------------------------
# bench fs: editing access patterns, through any path


def open_av(path: Path):
    import av

    c = av.open(str(path))
    v = c.streams.video[0]
    v.thread_type = "AUTO"
    return c, v


def t_probe(path: Path, **_) -> dict:
    t0 = time.perf_counter()
    run(["ffprobe", "-v", "error", "-show_format", "-show_streams", "-of", "json", str(path)])
    return {"wall_s": time.perf_counter() - t0}


def t_first_frame(path: Path, **_) -> dict:
    t0 = time.perf_counter()
    c, v = open_av(path)
    try:
        t_open = time.perf_counter() - t0
        for _frame in c.decode(v):
            break
    finally:
        c.close()
    return {"wall_s": time.perf_counter() - t0, "open_s": t_open}


def seek_decode(c, v, t: float) -> tuple[int, float | None]:
    """Seek to keyframe at/before t, decode up to the frame at t (what a playhead jump costs)."""
    tb = float(v.time_base)
    base = (v.start_time or 0) * tb
    fps = float(v.average_rate or 30)
    c.seek(int((base + t) / tb), stream=v, backward=True, any_frame=False)
    n = 0
    limit = int(fps * 10)
    for frame in c.decode(v):
        n += 1
        ft = frame.time
        if ft is None or ft >= base + t - 0.5 / fps or n >= limit:
            return n, ft
    return n, None


def t_scrub(path: Path, positions: list[float], **_) -> dict:
    """All seeks in one open, like a playhead. The first seek after a cold start is reported on its own:
    its read-ahead can fill the cache for later seeks on a short clip, so later 'cold' seeks may be hits."""
    t0 = time.perf_counter()
    c, v = open_av(path)
    samples = []
    try:
        t_open = time.perf_counter() - t0
        for pos in positions:
            t1 = time.perf_counter()
            n, _ = seek_decode(c, v, pos)
            samples.append({"pos_s": round(pos, 3), "latency_s": time.perf_counter() - t1, "frames_decoded": n})
    finally:
        c.close()
    lat = stats([s["latency_s"] for s in samples])
    return {"wall_s": time.perf_counter() - t0, "open_s": t_open, "latency": lat, "samples": samples,
            "first_seek_s": samples[0]["latency_s"] if samples else None,
            "later_latency": stats([s["latency_s"] for s in samples[1:]])}


def t_play(path: Path, start: float, seconds: float, decode: bool = True, mark=None, **_) -> dict:
    t0 = time.perf_counter()
    c, v = open_av(path)
    try:
        if start > 0:
            seek_decode(c, v, start)
        t_ready = time.perf_counter() - t0
        if mark:
            mark("ready")  # bytes fetched from here on are what playback itself pulled
        tb = float(v.time_base)
        t1 = time.perf_counter()
        first = last = None
        frames = pkt_bytes = 0
        dur = 1 / float(v.average_rate or 30)
        streams = c.streams.video[0] if decode else None
        for pkt in c.demux(streams) if decode else c.demux():
            pkt_bytes += pkt.size
            if pkt.stream.type != "video" or pkt.pts is None:
                continue
            pt = pkt.pts * tb
            first = pt if first is None else min(first, pt)
            last = pt if last is None else max(last, pt)
            if decode:
                frames += len(v.decode(pkt))
            else:
                frames += 1
            if last - first + dur >= seconds:
                break
        wall = time.perf_counter() - t1
    finally:
        c.close()
    media = (last - first + dur) if first is not None else 0.0
    return {"wall_s": wall, "ready_s": t_ready, "media_s": media, "frames": frames,
            "realtime_factor": media / wall if wall > 0 else None,
            "realtime_factor_incl_start": media / (wall + t_ready) if wall + t_ready > 0 else None,
            "demuxed_bytes": pkt_bytes, "demuxed_mbps": mbit(pkt_bytes, wall)}


def t_read(path: Path, read_bytes: int, **_) -> dict:
    fd = os.open(path, os.O_RDONLY)
    n = 0
    t0 = time.perf_counter()
    try:
        while n < read_bytes:
            b = os.read(fd, min(MiB, read_bytes - n))
            if not b:
                break
            n += len(b)
    finally:
        os.close(fd)
    s = time.perf_counter() - t0
    return {"wall_s": s, "bytes": n, "mbps": mbit(n, s)}


FS_TESTS = {"probe": t_probe, "first-frame": t_first_frame, "scrub": t_scrub, "play": t_play,
            "demux": lambda path, **kw: t_play(path, decode=False, **kw), "read": t_read}
FS_MODES = ("cold", "warm")


def scrub_positions(seed: int, n: int, duration: float) -> list[float]:
    """Seeded fractions of the clip, so every backend scrubs to the same places in the same clip."""
    rnd = random.Random(seed)
    span = max(duration - 0.5, 0.0)
    return [rnd.random() * span for _ in range(n)]


def flag_value(flags: list[str], name: str) -> str | None:
    val = None
    for i, f in enumerate(flags):
        if f == name and i + 1 < len(flags):
            val = flags[i + 1]
        elif f.startswith(name + "="):
            val = f.split("=", 1)[1]
    return val


def readahead_bytes(entry: dict) -> int:
    """How far rclone reads beyond what was asked: --vfs-read-ahead (default 0) + --buffer-size (16M)."""
    fl = entry.get("flags") or []
    try:
        return parse_size(flag_value(fl, "--vfs-read-ahead") or "0") + parse_size(flag_value(fl, "--buffer-size") or "16M")
    except Fail:
        return 0


def split_list(s: str) -> list[str]:
    return [x.strip() for x in s.split(",") if x.strip()]


def cmd_bench_fs(args) -> None:
    tests = split_list(args.tests)
    for t in tests:
        if t not in FS_TESTS:
            raise Fail(f"unknown test {t}; have: {', '.join(FS_TESTS)}")
    modes = split_list(args.modes)
    bad = [m for m in modes if m not in FS_MODES]
    if bad or not modes:
        raise Fail(f"--modes takes cold and/or warm, got {args.modes!r}")
    if not tests:
        raise Fail("--tests is empty")
    if args.scrub < 1:
        raise Fail("--scrub must be at least 1")
    if args.play_seconds <= 0:
        raise Fail("--play-seconds must be > 0")
    read_bytes = parse_size(args.read_size)
    files = [Path(f).expanduser() for f in args.files]
    for f in files:
        if not f.is_file():
            raise Fail(f"not a file: {f}")
    entries = {str(f): managed_mount_for(f) for f in files}
    first_entry = next((e for e in entries.values() if e), None)
    label = args.label or (first_entry["label"] if first_entry else "path")
    drop = not args.no_drop_cache
    if "cold" in modes:
        if drop:
            ok, why = can_drop_page_cache()
            if not ok:
                raise Fail(f"cold runs need the OS page cache dropped, and it can't be: {why}. "
                           "Fix that, or pass --no-drop-cache (cold samples are then marked)")
        if not first_entry and not args.evict_cmd:
            warn("cold runs on an unmanaged path only drop the OS page cache; for a Drive for desktop file "
                 "pass --evict-cmd (see README) or its data stays local")
    warmup = ToolWarmup()
    out_files = []
    prev_settled = False
    try:
        for f in files:
            entry = entries[str(f)]
            probe = ffprobe(f)
            meta = media_summary(f, probe)
            if entry:
                meta["readahead_bytes"] = readahead_bytes(entry)
                meta["smaller_than_readahead"] = meta["size"] <= meta["readahead_bytes"]
                if meta["smaller_than_readahead"]:
                    warn(f"{f.name} ({meta['size'] / MiB:.0f} MiB) fits in the profile's read-ahead "
                         f"({meta['readahead_bytes'] / MiB:.0f} MiB): one cold read can pull the whole file, so later "
                         "cold seeks and bytes fetched say little; use longer clips")
            positions = scrub_positions(args.seed, args.scrub, meta["duration"])
            say(f"== {f.name}: {meta['size'] / MiB:.1f} MiB, {meta['bit_rate'] / 1e6:.0f} Mbit/s, "
                f"{meta['duration']:.2f} s, backend {label}" + (f" (managed rclone mount, {entry['profile']})" if entry else ""))
            results = {}
            for t in tests:
                results[t] = {}
                for mode in modes:
                    cold = make_cold(f, entry, args.evict_cmd, drop, warmup) if mode == "cold" else None
                    # just remounted, or the previous test's meter waited for rclone to go quiet: a short
                    # check is enough; otherwise wait the full handle-cache time
                    short = entry is not None and (cold is not None or prev_settled)
                    meter = Meter([f], entry, quiet_before=SETTLE_QUIET_S if short else None)
                    kw = {"positions": positions, "start": args.play_from, "seconds": args.play_seconds,
                          "read_bytes": read_bytes, "mark": meter.mark}
                    with meter:
                        r = FS_TESTS[t](f, **kw)
                    r["fetched"] = meter.result()
                    prev_settled = bool(r["fetched"].get("settled_after"))
                    if cold:
                        r["cold"] = cold
                    if t in ("play", "demux") and r.get("wall_s"):
                        fe = r["fetched"]
                        during, at_ready = fe.get("bytes_during_test"), fe.get("bytes_at_ready")
                        # playback rate: only bytes fetched during the timed loop, over the timed loop
                        if during is not None and at_ready is not None:
                            r["fetched_mbps"] = mbit(during - at_ready, r["wall_s"])
                        # including open + seek (moov at the end, read-ahead): over the whole span
                        if during is not None:
                            r["fetched_mbps_incl_start"] = mbit(during, r["wall_s"] + r["ready_s"])
                    results[t][mode] = r
                    say("  " + fs_line(t, mode, r))
            out_files.append({"path": str(f), "media": meta, "managed_mount": bool(entry), "tests": results})
    finally:
        warmup.close()
    backend = {"type": "rclone-mount" if first_entry else "path"}
    if first_entry:
        backend.update(mount_public(first_entry))
    write_results(args, "fs", label, {
        "backend": backend, "params": {"seed": args.seed, "scrub": args.scrub, "play_from": args.play_from,
                                       "play_seconds": args.play_seconds, "read_size": args.read_size,
                                       "tests": tests, "modes": modes, "evict_cmd": args.evict_cmd,
                                       "drop_page_cache": drop},
        "files": out_files})


def fs_line(t: str, mode: str, r: dict) -> str:
    fe = r["fetched"]
    fb = fe["bytes"]
    fetched = f"fetched {fb / MiB:.1f} MiB" if fb is not None else "fetched unknown"
    if fe.get("bytes_during_test") is not None and fb is not None and fe["bytes_during_test"] != fb:
        fetched += f" ({fe['bytes_during_test'] / MiB:.1f} while running, rest read-ahead)"
    if fe.get("contaminated"):
        fetched += " [CONTAMINATED: previous read-ahead still running]"
    pc = ""
    if r.get("cold"):
        c = r["cold"]
        pc = " [page cache " + ("dropped" if c["page_cache_dropped"] else "NOT dropped") + "]"
        if not c.get("valid", True):
            pc += " [NOT COLD]"
    ms = lambda x: "–" if x is None else f"{x:.3f} s"  # noqa: E731
    if t == "scrub":
        lat, later = r["latency"], r.get("later_latency") or {"n": 0}
        body = f"first {ms(r.get('first_seek_s'))}"
        if later.get("n"):
            body += f", later p50 {ms(later['p50'])} p95 {ms(later['p95'])} max {ms(later['max'])}"
        body += f" (n={lat.get('n', 0)}, open {r['open_s']:.3f} s)"
    elif t in ("play", "demux"):
        body = (f"{r['media_s']:.2f} media s in {r['wall_s']:.2f} s (+{r['ready_s']:.2f} s start) = "
                f"{r['realtime_factor'] or 0:.2f}x realtime, {r['demuxed_mbps'] or 0:.0f} Mbit/s demuxed")
        if r.get("fetched_mbps") is not None:
            body += f", {r['fetched_mbps']:.0f} Mbit/s fetched while playing"
    elif t == "read":
        body = f"{r['bytes'] / MiB:.0f} MiB in {r['wall_s']:.2f} s = {r['mbps'] or 0:.0f} Mbit/s"
    else:
        body = f"{r['wall_s']:.3f} s"
    return f"{t:<11} {mode:<4} {body}; {fetched}{pc}"


# --------------------------------------------------------------------------------------------
# bench api: the object store directly


def pick_key(client, be: Backend, prefix: str) -> tuple[str, int]:
    best = None
    pager = client.get_paginator("list_objects_v2")
    for page in pager.paginate(Bucket=be.bucket, Prefix=prefix):
        for o in page.get("Contents", []):
            if best is None or o["Size"] > best[1]:
                best = (o["Key"], o["Size"])
    if not best:
        raise Fail(f"no objects under s3://{be.bucket}/{prefix} (upload some first)")
    return best


def timed_get(client, bucket: str, key: str, start: int, length: int, chunk: int = 64 * KiB) -> dict:
    """One ranged GET. ttfb_s = time to the response headers (the first byte back); first_chunk_s = time to
    the first 64 KiB of body (includes a 64 KiB transfer, slow start on a fresh connection)."""
    t0 = time.perf_counter()
    resp = client.get_object(Bucket=bucket, Key=key, Range=f"bytes={start}-{start + length - 1}")
    t_hdr = time.perf_counter() - t0
    body = resp["Body"]
    first = body.read(min(chunk, length))
    t_first = time.perf_counter() - t0
    n = len(first)
    while True:
        b = body.read(MiB)
        if not b:
            break
        n += len(b)
    total = time.perf_counter() - t0
    return {"offset": start, "bytes": n, "ttfb_s": t_hdr, "first_chunk_s": t_first, "total_s": total}


def cpu_seconds() -> float:
    ru = resource.getrusage(resource.RUSAGE_SELF)
    return ru.ru_utime + ru.ru_stime


def sweep_level(be: Backend, key: str, size: int, psz: int, conc: int, per_worker: int, rnd: random.Random) -> dict:
    """One timed run at one concurrency, on a fresh pool warmed with `conc` tiny GETs first (so the timed
    requests don't each pay a TCP/TLS handshake), recording this process's CPU: a GIL-bound Python client
    plateaus near one core, which would otherwise look like the network saturating."""
    c = s3_client(be, max_pool=conc)
    get = functools.partial(timed_get, c, be.bucket, key)
    with ThreadPoolExecutor(conc) as ex:
        list(ex.map(lambda off: get(off, 1), [rnd.randrange(0, size) for _ in range(conc)]))
    jobs = [rnd.randrange(0, size - psz + 1) for _ in range(conc * per_worker)]
    cpu0, t0 = cpu_seconds(), time.perf_counter()
    with ThreadPoolExecutor(conc) as ex:
        res = list(ex.map(lambda off: get(off, psz), jobs))
    wall = time.perf_counter() - t0
    cpu = cpu_seconds() - cpu0
    nbytes = sum(r["bytes"] for r in res)
    return {"requests": len(res), "bytes": nbytes, "wall_s": wall, "mbps": mbit(nbytes, wall),
            "cpu_s": cpu, "cpu_cores": cpu / wall if wall > 0 else None,
            "latency_samples_s": [r["total_s"] for r in res], "ttfb_samples_s": [r["ttfb_s"] for r in res],
            "pool": pool_stats(c)}


CLIENT_BOUND_CORES = 0.9


def cmd_bench_api(args) -> None:
    if args.n < 1 or args.per_worker < 1:
        raise Fail("--n and --per-worker must be at least 1")
    be = load_backend(args)
    rnd = random.Random(args.seed)
    c0 = s3_client(be)
    if args.key:
        key, size = args.key, c0.head_object(Bucket=be.bucket, Key=args.key)["ContentLength"]
    else:
        key, size = pick_key(c0, be, args.prefix or "")
    say(f"object: {key} ({size / MiB:.1f} MiB) at {be.host}" + (" via HTTPS proxy" if proxy_in_use(be.endpoint) else ""))
    series = {}

    c = s3_client(be)
    lat = []
    for _ in range(args.n):
        t0 = time.perf_counter()
        c.head_object(Bucket=be.bucket, Key=key)
        lat.append(time.perf_counter() - t0)
    series["head"] = {"samples_s": lat, "summary": stats(lat), "first_s": lat[0], "pool": pool_stats(c)}
    say(f"HEAD          p50 {stats(lat)['p50'] * 1000:.1f} ms  p95 {stats(lat)['p95'] * 1000:.1f} ms  "
        f"first {lat[0] * 1000:.1f} ms")

    for sz in [parse_size(s) for s in args.sizes.split(",")]:
        sz = min(sz, size)
        c = s3_client(be)
        samples = [timed_get(c, be.bucket, key, rnd.randrange(0, size - sz + 1), sz) for _ in range(args.n)]
        ttfb = stats([s["ttfb_s"] for s in samples])
        tot = stats([s["total_s"] for s in samples])
        series[f"range_{fmt_size(sz)}"] = {"size": sz, "samples": samples, "ttfb": ttfb, "total": tot,
                                           "first_chunk": stats([s["first_chunk_s"] for s in samples]),
                                           "pool": pool_stats(c)}
        say(f"GET {fmt_size(sz):>6}    ttfb p50 {ttfb['p50'] * 1000:.1f} ms p95 {ttfb['p95'] * 1000:.1f} ms   "
            f"total p50 {tot['p50'] * 1000:.1f} ms p95 {tot['p95'] * 1000:.1f} ms  "
            f"({mbit(sz, tot['p50']):.0f} Mbit/s at p50)")

    seq = min(parse_size(args.seq_size), size)
    c = s3_client(be)
    s = timed_get(c, be.bucket, key, 0, seq, chunk=MiB)
    s["mbps"] = mbit(s["bytes"], s["total_s"])
    series["sequential"] = {**s, "pool": pool_stats(c)}
    say(f"sequential    {s['bytes'] / MiB:.0f} MiB in {s['total_s']:.2f} s = {s['mbps']:.0f} Mbit/s (1 stream)")

    sweep = []
    psz = min(parse_size(args.sweep_size), size)
    for conc in [int(x) for x in split_list(args.sweep)]:
        runs = [sweep_level(be, key, size, psz, conc, args.per_worker, rnd) for _ in range(max(args.repeats, 1))]
        med = statistics.median(r["mbps"] for r in runs)
        cores = max((r["cpu_cores"] or 0) for r in runs)
        row = {"concurrency": conc, "repeats": len(runs), "mbps": med, "mbps_runs": [r["mbps"] for r in runs],
               "requests": sum(r["requests"] for r in runs), "bytes": sum(r["bytes"] for r in runs),
               "latency": stats([x for r in runs for x in r["latency_samples_s"]]),
               "ttfb": stats([x for r in runs for x in r["ttfb_samples_s"]]),
               "cpu_cores": cores, "client_bound": cores >= CLIENT_BOUND_CORES, "pool": runs[-1]["pool"],
               "runs": [{k: v for k, v in r.items() if not k.endswith("_samples_s")} for r in runs]}
        sweep.append(row)
        say(f"parallel {conc:>3}  {med:.0f} Mbit/s aggregate (median of {len(runs)}: "
            f"{', '.join('%.0f' % r['mbps'] for r in runs)}; {runs[0]['requests']} x {fmt_size(psz)} each), "
            f"per-request p50 {row['latency']['p50'] * 1000:.0f} ms, client CPU {cores:.2f} cores"
            + ("  <- client-bound" if row["client_bound"] else ""))
    sat = None
    for a, b in zip(sweep, sweep[1:], strict=False):
        if b["mbps"] < a["mbps"] * 1.10:
            sat = a["concurrency"]
            break
    best = max(sweep, key=lambda r: r["mbps"]) if sweep else None
    client_bound = any(r["client_bound"] for r in sweep if sat is None or r["concurrency"] <= (sat * 2))
    if sweep:
        say(f"saturation: ~{sat or sweep[-1]['concurrency']} concurrent requests"
            + ("" if sat else " (still scaling at the top of the sweep)") +
            f"; best {best['mbps']:.0f} Mbit/s at {best['concurrency']}"
            + ("; WARNING: this client used ~1 core, so the plateau may be the client, not the link" if client_bound else ""))
    write_results(args, "api", args.label or f"{be.provider.lower()}-api", {
        "backend": {"type": "s3-api", **be.public()}, "object": {"key": key, "size": size},
        "params": {"n": args.n, "sizes": args.sizes, "seq_size": seq, "sweep": args.sweep, "sweep_size": psz,
                   "per_worker": args.per_worker, "repeats": args.repeats, "seed": args.seed,
                   "note": "fresh boto3 session (own connection pool) per series; pool = connections made vs requests; "
                           "ttfb = time to response headers; sweep pools warmed with one tiny GET per worker"},
        "series": series, "sweep": sweep,
        "summary": {"saturation_concurrency": sat, "still_scaling": sat is None, "client_bound": client_bound,
                    "best_mbps": best["mbps"] if best else None, "best_concurrency": best["concurrency"] if best else None}})


# --------------------------------------------------------------------------------------------
# warm: pull a shoot into the VFS cache


def load_list(path: Path, what: str) -> list[str]:
    text = path.read_text()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    if isinstance(data, list):
        return [str(x) for x in data]
    if isinstance(data, dict) and "clips" in data:
        if what == "proxies":
            return [c["proxy"] for c in data["clips"] if c.get("proxy")]
        return [c["original"] for c in data["clips"]]
    raise Fail(f"{path}: expected a Dailies manifest, a JSON list or one path per line")


def map_path(p: str, maps: list[tuple[str, str]], root: Path) -> Path:
    for old, new in maps:
        if p.startswith(old):
            p = new + p[len(old):]
            break
    q = Path(p).expanduser()
    return q if q.is_absolute() else root / q


def warm_one(path: Path, what: str, head: int, tailn: int) -> dict:
    t0 = time.perf_counter()
    n = 0
    try:
        size = path.stat().st_size
        with open(path, "rb", buffering=0) as f:
            if what == "headers" and size > head + tailn:
                ranges = [(0, head), (size - tailn, tailn)]
            else:
                ranges = [(0, size)]
            for off, ln in ranges:
                f.seek(off)
                left = ln
                while left > 0:
                    b = f.read(min(4 * MiB, left))
                    if not b:
                        break
                    n += len(b)
                    left -= len(b)
        s = time.perf_counter() - t0
        return {"path": str(path), "size": size, "read": n, "seconds": s, "mbps": mbit(n, s)}
    except OSError as e:
        return {"path": str(path), "error": f"{e.strerror or e}"}


def cmd_warm(args) -> None:
    src = Path(args.list).expanduser()
    paths = load_list(src, args.what)
    maps = []
    for m in args.map or []:
        if "=" not in m:
            raise Fail(f"--map wants OLD=NEW, got {m!r}")
        maps.append(tuple(m.split("=", 1)))
    root = Path(args.root).expanduser() if args.root else src.parent
    files = [map_path(p, maps, root) for p in paths]
    if not files:
        raise Fail(f"{src}: no files listed" + (" (no clip has a proxy)" if args.what == "proxies" else ""))
    managed = [managed_mount_for(f) for f in files]
    entry = next((e for e in managed if e), None)
    n_managed = sum(e is not None for e in managed)
    if n_managed == 0:
        types = sorted({fs_type(f) or "?" for f in files if f.exists()})
        warn(f"none of the {len(files)} files is on a dailies-cloud mount ({', '.join(types) or 'none exist'}): this "
             "reads them where they are and warms nothing in R2's cache. Map them onto the mount with --map OLD=NEW "
             "(Dailies proxies live under ~/Movies/Dailies/<day>/<camera>/: upload them and add a second --map)")
    elif n_managed < len(files):
        warn(f"only {n_managed} of {len(files)} files are on a dailies-cloud mount; the others: "
             + ", ".join(str(f) for f, e in zip(files, managed, strict=True) if not e)[:500])
    cold = None
    if args.cold:
        if not entry:
            raise Fail("--cold needs the files on a mount made by dailies-cloud mount")
        if not args.no_drop_cache:
            ok, why = can_drop_page_cache()
            if not ok:
                raise Fail(f"--cold needs the OS page cache dropped, and it can't be: {why} (or pass --no-drop-cache)")
        cold = make_cold(files[0], entry, None, not args.no_drop_cache)
    meter = Meter([f for f in files if f.exists()], entry)
    head, tailn = parse_size(args.head_size), parse_size(args.tail_size)
    with meter:
        t0 = time.perf_counter()
        with ThreadPoolExecutor(args.jobs) as ex:
            res = list(ex.map(lambda f: warm_one(f, args.what, head, tailn), files))
        wall = time.perf_counter() - t0
    fetched = meter.result()
    nread = sum(r.get("read", 0) for r in res)
    for r in res:
        if "error" in r:
            say(f"  FAIL {r['path']}: {r['error']}")
        else:
            say(f"  {Path(r['path']).name}: {r['read'] / MiB:.1f} of {r['size'] / MiB:.1f} MiB in {r['seconds']:.2f} s")
    fb = fetched["bytes"]
    say(f"warm {args.what}: {len(files)} files, read {nread / MiB:.1f} MiB in {wall:.2f} s = {mbit(nread, wall) or 0:.0f} "
        f"Mbit/s; fetched " + (f"{fb / MiB:.1f} MiB ({fetched['source']})" if fb is not None else "unknown"))
    label = args.label or (entry["label"] if entry else "path")
    backend = {"type": "rclone-mount" if entry else "path", **(mount_public(entry) if entry else {})}
    write_results(args, "warm", label, {
        "backend": backend, "what": args.what, "source": src.name, "jobs": args.jobs,
        "head_size": head, "tail_size": tailn, "files": res, "fetched": fetched, "cold": cold,
        "summary": {"files": len(files), "failed": sum("error" in r for r in res), "on_managed_mount": n_managed,
                    "bytes_read": nread,
                    "seconds": wall, "mbps": mbit(nread, wall), "fetched_bytes": fb}})
    if any("error" in r for r in res):
        raise Fail(f"{sum('error' in r for r in res)} file(s) could not be read")


# --------------------------------------------------------------------------------------------
# Prefetch: what a Resolve timeline uses, read through the mount ahead of time so the first jump to any cut is
# served from the VFS cache. `resolve.py media --json` lists every use with its source in/out; a time maps to a
# byte offset by its share of the clip's duration (close for the cameras' near-constant-bitrate codecs), padded
# either side. The header and trailer (container metadata; DJI keeps its moov at the end) are read too.


def prefetch_ranges(size: int, duration: float | None, spans: list[tuple[float, float]], pad_s: float,
                    head: int, tail: int) -> list[tuple[int, int]]:
    """Byte ranges [a, b) to read for these source spans, merged."""
    rs = [(0, min(head, size)), (max(0, size - tail), size)]
    if duration and duration > 0:
        per_s = size / duration
        for a, b in spans:
            lo = max(0, int((a - pad_s) * per_s))
            hi = min(size, int((b + pad_s) * per_s) + 1)
            rs.append((lo, hi))
    else:  # no duration: the whole file
        rs.append((0, size))
    rs.sort()
    out = [list(rs[0])]
    for a, b in rs[1:]:
        if a <= out[-1][1] + MiB:  # close enough: one read
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [(a, b) for a, b in out if b > a]


def to_mount_path(path: str, reg: dict) -> str:
    """A path on a managed mount as is; a Drive for desktop path (…/My Drive/<key>) mapped onto a managed mount that
    shows Drive (same key); else unchanged."""
    p = Path(path)
    for e in reg.values():
        if str(p).startswith(e["mountpoint"].rstrip("/") + "/"):
            return path
    if "/My Drive/" in path:
        key = path.split("/My Drive/", 1)[1]
        for e in reg.values():
            if (e.get("drive_inboxes") or e.get("cold_tier")) and is_mounted(Path(e["mountpoint"])):
                return str(Path(e["mountpoint"]) / key)
    return path


def read_ranges(path: Path, ranges: list[tuple[int, int]], chunk: int = 4 * MiB) -> int:
    n = 0
    fd = os.open(path, os.O_RDONLY)
    try:
        for a, b in ranges:
            off = a
            while off < b:
                got = os.pread(fd, min(chunk, b - off), off)
                if not got:
                    break
                off += len(got)
                n += len(got)
    finally:
        os.close(fd)
    return n


def cmd_prefetch(args) -> None:
    doc = json.loads(sys.stdin.read() if args.media == "-" else Path(args.media).expanduser().read_text())
    timelines = doc.get("timelines") or []
    if args.timeline:
        timelines = [t for t in timelines if t["name"] == args.timeline]
        if not timelines:
            raise Fail(f"no timeline {args.timeline!r} in {doc.get('project')}")
    elif not args.all and doc.get("current_timeline"):
        timelines = [t for t in timelines if t["name"] == doc["current_timeline"]] or timelines
    reg = load_registry()
    spans: dict[str, list[tuple[float, float]]] = {}
    durs: dict[str, float] = {}
    for t in timelines:
        for u in t["uses"]:
            p = to_mount_path(u["path"], reg)
            spans.setdefault(p, []).append((u["in"], u["out"]))
            if u.get("duration"):
                durs[p] = u["duration"]
    on_mount = [p for p in spans if managed_mount_for(Path(p))]
    skipped = len(spans) - len(on_mount)
    if not on_mount:
        raise Fail("none of the timeline's files is on the R2 drive; nothing to prefetch")
    head, tailn, pad = parse_size(args.head_size), parse_size(args.tail_size), args.pad
    plan = []
    for p in on_mount:
        try:
            size = os.stat(p).st_size
        except OSError as e:
            warn(f"{p}: {e}")
            continue
        rs = prefetch_ranges(size, durs.get(p), spans[p], pad, head, tailn)
        plan.append((p, size, rs, sum(b - a for a, b in rs)))
    total = sum(x[3] for x in plan)
    say(f"prefetch {', '.join(t['name'] for t in timelines)}: {len(plan)} files, {fmt_gb(total)} of "
        f"{fmt_gb(sum(x[1] for x in plan))}" + (f" ({skipped} files not on the R2 drive)" if skipped else ""))
    if args.dry_run:
        for p, size, rs, n in plan:
            say(f"  {Path(p).name}: {len(rs)} ranges, {fmt_gb(n)} of {fmt_gb(size)}")
        return
    prog = Progress(args.progress)
    done, lock = [0], threading.Lock()
    t0 = time.monotonic()

    def one(item):
        p, size, rs, n = item
        try:
            got = read_ranges(Path(p), rs)
        except OSError as e:
            return p, str(e)
        with lock:
            done[0] += got
            prog(done[0] / max(total, 1), f"Prefetching {Path(p).name}")
        return p, None

    with ThreadPoolExecutor(args.jobs) as ex:
        res = list(ex.map(one, plan))
    s = time.monotonic() - t0
    bad = [(p, e) for p, e in res if e]
    for p, e in bad:
        warn(f"{Path(p).name}: {e}")
    prog(1, "Done", force=True)
    say(f"prefetched {fmt_gb(done[0])} in {s:.0f} s ({mbit(done[0], s) or 0:.0f} Mbit/s); "
        "the timeline's cuts now play from the cache")
    if bad:
        raise Fail(f"{len(bad)} files could not be read")


# --------------------------------------------------------------------------------------------
# report


def fnum(x, fmt="{:.2f}") -> str:
    return "–" if x is None else fmt.format(x)


def cmd_report(args) -> None:
    docs = []
    for p in args.results:
        pp = Path(p).expanduser()
        if not pp.exists():
            warn(f"skipping {pp}: not found")
            continue
        for f in sorted(pp.glob("*.json")) if pp.is_dir() else [pp]:
            try:
                d = json.loads(f.read_text())
                if d.get("tool") == "dailies-cloud":
                    d["_file"] = f.name
                    docs.append(d)
            except (OSError, json.JSONDecodeError):
                warn(f"skipping {f}")
    if not docs:
        raise Fail("no dailies-cloud results found in " + ", ".join(args.results))
    docs.sort(key=lambda d: d["timestamp"])
    md = render_report(docs)
    if args.out:
        Path(args.out).write_text(md)
        say(f"wrote {args.out}")
    else:
        print(md)


def latest(docs: list[dict], kind: str, key=lambda d: d["label"], keep=lambda d: True) -> dict:
    out: dict = {}
    for d in docs:
        if d["kind"] == kind and keep(d):
            out[key(d)] = d  # later timestamps win
    return out


def latest_uploads(docs: list[dict]) -> dict:
    """Per label, the newest run that uploaded something: a re-run that skipped every file says nothing
    about throughput. A label with only all-skipped runs shows its newest."""
    real = latest(docs, "upload", keep=lambda d: d["summary"].get("uploaded", 0) > 0)
    for lab, d in latest(docs, "upload").items():
        real.setdefault(lab, d)
    return real


def merge_fs(docs: list[dict]) -> dict:
    """Per label, every clip ever benchmarked under it (newest run per clip and test), so running one clip or
    one test at a time (a Drive run per evicted file, say) keeps them all."""
    out: dict = {}
    for d in docs:
        if d["kind"] != "fs":
            continue
        m = out.setdefault(d["label"], {"files": {}, "docs": []})
        m["docs"].append(d)
        for f in d["files"]:
            # docs are sorted by time: per clip and test, the newer run wins (runs of single tests add up)
            prev = m["files"].get(f["media"]["name"])
            m["files"][f["media"]["name"]] = {**f, "tests": {**(prev or {}).get("tests", {}), **f["tests"]}}
    for m in out.values():
        m["files"] = list(m["files"].values())
    return out


def cell_flags(r: dict, mode: str) -> str:
    s = ""
    if mode == "cold" and r.get("cold"):
        c = r["cold"]
        if not c.get("valid", c.get("page_cache_dropped", True)):
            s += "*"
    if (r.get("fetched") or {}).get("contaminated"):
        s += "†"
    return s


def table_row(fss: dict, labels: list[str], name: str, t: str, metric: str, get, fmt: str,
              unknown: str = "–") -> list[str]:
    """One report row: a metric of a test for one clip, "cold / warm" per backend; [] if nobody has it."""
    cells, any_val = [], False
    for lab in labels:
        f = next((f for f in fss[lab]["files"] if f["media"]["name"] == name), None)
        tr = (f or {}).get("tests", {}).get(t)
        if not tr:
            cells.append("–")
            continue
        vals = []
        for mode in ("cold", "warm"):
            r = tr.get(mode)
            try:
                val = get(r) if r else None
            except (KeyError, TypeError):
                val = None
            any_val |= val is not None
            vals.append(((unknown if val is None else fnum(val, fmt)) + cell_flags(r, mode)) if r else "–")
        cells.append(" / ".join(vals))
    return [f"| {t} | {metric} | " + " | ".join(cells) + " |"] if any_val else []


def render_report(docs: list[dict]) -> str:
    L = ["# dailies-cloud results", ""]
    ups = latest_uploads(docs)
    if ups:
        L += ["## Upload", "", "| backend | files | MiB | s | Mbit/s | part | concurrency |", "|---|---|---|---|---|---|---|"]
        for lab, d in ups.items():
            s = d["summary"]
            L.append(f"| {lab} | {s['uploaded']} (+{s['skipped']} skipped) | {s['bytes'] / MiB:.0f} | "
                     f"{s['seconds']:.1f} | {fnum(s['mbps'], '{:.0f}')} | {fmt_size(d['part_size'])} | {d['concurrency']} |")
        L.append("")
    apis = latest(docs, "api")
    if apis:
        sizes = []
        for d in apis.values():
            sizes += [k for k in d["series"] if k.startswith("range_") and k not in sizes]
        L += ["## Object store API (no mount)", "",
              "| backend | HEAD p50 ms | " + " | ".join(f"GET {k[6:]} ttfb / total p50 ms" for k in sizes) +
              " | 1-stream Mbit/s | best parallel Mbit/s (at N) | saturates at | conns reused |",
              "|---" * (5 + len(sizes)) + "|---|"]
        for lab, d in apis.items():
            se = d["series"]
            cells = []
            for k in sizes:
                r = se.get(k)
                cells.append(f"{r['ttfb']['p50'] * 1000:.0f} / {r['total']['p50'] * 1000:.0f}" if r else "–")
            sm = d["summary"]
            reused = all((v.get("pool") or {}).get("connections_reused") for v in se.values()
                         if isinstance(v, dict) and (v.get("pool") or {}).get("requests", 0) > 1)
            sat = (f"{sm['saturation_concurrency']}" if sm["saturation_concurrency"]
                   else f">{d['sweep'][-1]['concurrency']}" if d["sweep"] else "–")
            if sm.get("client_bound"):
                sat += " (client CPU-bound)"
            L.append(f"| {lab} | {se['head']['summary']['p50'] * 1000:.1f} | " + " | ".join(cells) +
                     f" | {fnum(se['sequential']['mbps'], '{:.0f}')} | {fnum(sm['best_mbps'], '{:.0f}')} "
                     f"({sm['best_concurrency']}) | {sat} | {'yes' if reused else 'no'} |")
        L += ["", "ttfb = time to the response headers.", ""]
    fss = merge_fs(docs)
    if fss:
        labels = list(fss)
        names: list[str] = []
        for d in fss.values():
            names += [f["media"]["name"] for f in d["files"] if f["media"]["name"] not in names]
        fs_types = {lab: sorted({f["media"].get("fs_type") or "?" for f in d["files"]}) for lab, d in fss.items()}
        L += ["## Editing access patterns (bench fs)", "",
              "Each cell is **cold / warm**. Cold = cache emptied before the run (see notes), warm = immediately again. "
              "Fetched = bytes the backend actually delivered, read-ahead included (? = no way to tell on that "
              "filesystem). `*` = the cold sample was NOT really cold (eviction failed or page cache not dropped). "
              "`†` = the previous test's read-ahead was still arriving when this one started.", "",
              "Filesystems: " + "; ".join(f"`{lab}` {', '.join(t)}" for lab, t in fs_types.items()), ""]
        rows = [("probe", "ffprobe s", lambda r: r["wall_s"], "{:.2f}"),
                ("first-frame", "s", lambda r: r["wall_s"], "{:.2f}"),
                ("scrub", "first seek s", lambda r: r["first_seek_s"], "{:.3f}"),
                ("scrub", "later seeks p50 s", lambda r: r["later_latency"]["p50"], "{:.3f}"),
                ("scrub", "p95 s", lambda r: r["latency"]["p95"], "{:.3f}"),
                ("scrub", "max s", lambda r: r["latency"]["max"], "{:.3f}"),
                ("play", "start s (open+seek)", lambda r: r["ready_s"], "{:.2f}"),
                ("play", "realtime x (decode)", lambda r: r["realtime_factor"], "{:.2f}"),
                ("play", "realtime x incl. start", lambda r: r["realtime_factor_incl_start"], "{:.2f}"),
                ("play", "fetched Mbit/s while playing", lambda r: r.get("fetched_mbps"), "{:.0f}"),
                ("demux", "start s (open+seek)", lambda r: r["ready_s"], "{:.2f}"),
                ("demux", "realtime x (I/O only)", lambda r: r["realtime_factor"], "{:.2f}"),
                ("demux", "realtime x incl. start", lambda r: r["realtime_factor_incl_start"], "{:.2f}"),
                ("demux", "fetched Mbit/s while playing", lambda r: r.get("fetched_mbps"), "{:.0f}"),
                ("read", "Mbit/s", lambda r: r["mbps"], "{:.0f}")]
        for name in names:
            meta = next(f["media"] for d in fss.values() for f in d["files"] if f["media"]["name"] == name)
            v = next((s for s in meta["streams"] if s["codec_type"] == "video"), {})
            small = [lab for lab, d in fss.items() for f in d["files"]
                     if f["media"]["name"] == name and f["media"].get("smaller_than_readahead")]
            L += [f"### {name}", "",
                  f"{v.get('codec_name')} {v.get('profile', '')} {v.get('width')}x{v.get('height')} "
                  f"{v.get('avg_frame_rate')}, {meta['size'] / MiB:.0f} MiB, {meta['bit_rate'] / 1e6:.0f} Mbit/s, "
                  f"{meta['duration']:.1f} s, moov {'at end' if meta.get('moov_at_end') else 'first'}", ""]
            if small:
                L += [f"Smaller than the read-ahead of {', '.join(f'`{x}`' for x in small)}: one cold read can pull "
                      "the whole file there, so its later cold seeks and bytes fetched understate a real clip.", ""]
            L += ["| test | metric | " + " | ".join(labels) + " |", "|---|---" + "|---" * len(labels) + "|"]
            for t in dict.fromkeys(r[0] for r in rows):
                for t2, metric, get, fmt in rows:
                    if t2 == t:
                        L += table_row(fss, labels, name, t, metric, get, fmt)
                L += table_row(fss, labels, name, t, "fetched MiB", lambda r: r["fetched"]["bytes"] / MiB, "{:.1f}",
                               unknown="?")
            L.append("")
    warms = latest(docs, "warm", key=lambda d: (d["label"], d["what"], bool(d.get("cold"))))
    if warms:
        L += ["## Cache warming", "",
              "| backend | what | start | files | failed | on mount | read MiB | s | Mbit/s | fetched MiB |",
              "|---|---|---|---|---|---|---|---|---|---|"]
        for (lab, _, _), d in warms.items():
            s = d["summary"]
            fb = s.get("fetched_bytes")
            failed = s.get("failed", 0)
            L.append(f"| {lab} | {d['what']} | {'cold' if d.get('cold') else 'as is'} | {s['files']} | "
                     f"{'**' + str(failed) + '**' if failed else 0} | {s.get('on_managed_mount', '?')} | "
                     f"{s['bytes_read'] / MiB:.1f} | {s['seconds']:.2f} | "
                     f"{fnum(s['mbps'], '{:.0f}')} | {'?' if fb is None else f'{fb / MiB:.1f}'} |")
        L.append("")
    L += ["## Notes", ""]
    for d in docs:
        if d["kind"] not in ("fs", "api", "warm", "upload"):
            continue
        b = d.get("backend", {})
        bits = [f"`{d['label']}` {d['kind']} {d['timestamp']} on {d['host']['os']} ({d['host']['cpu_count']} CPUs)"]
        bk = b.get("backend") or b
        if bk.get("endpoint_host"):
            bits.append(f"endpoint {bk['endpoint_host']}" + (" via HTTPS proxy" if bk.get("proxy_in_use") else ""))
        if b.get("flags") is not None:
            bits.append(f"{b.get('rclone_version')} {b.get('mode')} profile `{b.get('profile')}`: "
                        f"`{' '.join(b['flags'])}`")
        if d["kind"] == "fs":
            bits.append("clips " + ", ".join(f["media"]["name"] for f in d["files"]))
            samples = [r for f in d["files"] for t in f["tests"].values() for r in t.values()]
            colds = [r["cold"] for r in samples if r.get("cold")]
            if colds:
                dropped = sum(c["page_cache_dropped"] for c in colds)
                invalid = sum(not c.get("valid", c["page_cache_dropped"]) for c in colds)
                methods = sorted({c["method"] for c in colds})
                bits.append(f"cold via {', '.join(methods)}; page cache dropped {dropped}/{len(colds)}"
                            + (f"; **{invalid} cold samples not really cold**" if invalid else ""))
            contaminated = sum(bool((r.get("fetched") or {}).get("contaminated")) for r in samples)
            if contaminated:
                bits.append(f"**{contaminated} samples contaminated by earlier read-ahead**")
        if d["kind"] == "upload" and d["summary"].get("materialize_s"):
            bits.append(f"{d['summary']['materialize_s']:.1f} s spent making cloud-only sources local (not in Mbit/s)")
        L.append("- " + "; ".join(bits))
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------------------------
# CLI


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="dailies-cloud", description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def backend_opts(p):
        p.add_argument("--creds", help=f"JSON credentials file, mode 0600 (default {DEFAULT_CREDS}); env R2_* wins")
        p.add_argument("--bucket", help="override R2_BUCKET")
        p.add_argument("--insecure-endpoint", action="store_true",
                       help="allow a plain http:// endpoint that is not on this machine (sends tokens in clear)")

    def results_opts(p):
        p.add_argument("--label", help="backend label for results, e.g. r2-rclone-tuned, drive-desktop, local")
        p.add_argument("--results-dir", help=f"default {TOOL_DIR / 'results'}")

    p = sub.add_parser("gen", help="make synthetic camera-shaped media (+ proxies, manifest)")
    p.add_argument("--out", required=True)
    p.add_argument("--seconds", type=float, default=10)
    p.add_argument("--kind", default="iphone,dji", help="comma list: iphone,dji")
    p.add_argument("--tile", type=float, default=2, help="unique seconds encoded, then repeated without re-encoding")
    p.add_argument("--noise", type=int, default=6, help="noise strength (detail -> bitrate)")
    p.add_argument("--prores-q", type=int, default=16, help="prores_ks -qscale:v (lower = bigger)")
    p.add_argument("--dji-bitrate", default="120M")
    p.add_argument("--proxy-bitrate", default="15M")
    p.set_defaults(func=cmd_gen)

    p = sub.add_parser("upload", help="multipart-upload files/dirs to the bucket")
    backend_opts(p)
    results_opts(p)
    p.add_argument("paths", nargs="+")
    p.add_argument("--prefix", default="")
    p.add_argument("--part-size", default="64M")
    p.add_argument("--concurrency", type=int, default=8)
    p.add_argument("--force", action="store_true")
    p.add_argument("--materialize-cmd", help="shell command that makes a cloud-only source fully local, {} = path "
                                             "(default: read it through the mount); timed apart from the upload")
    p.set_defaults(func=cmd_upload)

    p = sub.add_parser("mount", help="rclone mount/nfsmount the bucket with a named VFS profile")
    backend_opts(p)
    p.add_argument("mountpoint")
    p.add_argument("--profile", default="default", help="one of: " + ", ".join(PROFILES))
    p.add_argument("--mode", choices=["mount", "nfsmount"], help="mount (FUSE: Linux, macFUSE, FUSE-T) or nfsmount (macOS, no kext)")
    p.add_argument("--prefix", help="mount only this prefix of the bucket")
    p.add_argument("--cold", action="store_true", help="wipe the VFS cache dir first")
    p.add_argument("--cache-dir")
    p.add_argument("--cache-max-size", default="auto",
                   help="VFS cache cap, e.g. 30G; auto (default) = min(50G, 25%% of free disk), off = no cap")
    p.add_argument("--if-needed", action="store_true",
                   help="do nothing if this tool's rclone already serves the mountpoint; clear a dead one first "
                        "(for login items)")
    p.add_argument("--wait", type=float, default=0,
                   help="seconds to keep retrying while the endpoint can't be reached (network not up yet)")
    p.add_argument("--cache-min-free", default=CACHE_MIN_FREE,
                   help=f"evict from the cache to keep this much disk free (default {CACHE_MIN_FREE}; off = no floor)")
    p.add_argument("--extra", help="extra rclone flags as one string, e.g. \"--vfs-read-ahead 1G\"; a lone flag "
                                   "needs the = form (--extra=--no-checksum), or put flags after --")
    p.add_argument("rclone_args", nargs="*", metavar="-- RCLONE_FLAGS",
                   help="extra rclone flags after a --, e.g. mount ~/r2 -- --no-checksum --vfs-read-ahead 1G")
    p.add_argument("--read-write", action="store_true", help="default is --read-only")
    p.add_argument("--drive-inbox", action="append", metavar="FOLDER",
                   help="a top-level My Drive folder cameras upload to (repeatable): the Drive home of its paths, shown "
                        "in the mount merged with R2 at the same paths")
    p.add_argument("--cold-tier", metavar="FOLDER",
                   help=f"the My Drive folder that is home to every other path (e.g. \"{DEFAULT_COLD_FOLDER}\"): "
                        "shown in the mount at their usual paths")
    p.add_argument("--rc-port", type=int)
    p.add_argument("--log-level", default="NOTICE", choices=["ERROR", "NOTICE", "INFO", "DEBUG"])
    p.add_argument("--label")
    p.set_defaults(func=cmd_mount)

    p = sub.add_parser("unmount", help="unmount a mount made by this tool")
    p.add_argument("mountpoint")
    p.add_argument("--wipe-cache", action="store_true")
    p.set_defaults(func=cmd_unmount)

    p = sub.add_parser("profiles", help="list mount profiles and their flags")
    p.add_argument("--json", action="store_true", help="machine-readable, for the Dailies app")
    p.set_defaults(func=cmd_profiles)

    bench = sub.add_parser("bench", help="benchmarks").add_subparsers(dest="bench", required=True)
    p = bench.add_parser("api", help="HEAD / ranged GET / sequential / parallel against the object store")
    backend_opts(p)
    results_opts(p)
    p.add_argument("--key", help="object to test (default: largest under --prefix)")
    p.add_argument("--prefix", default="")
    p.add_argument("--n", type=int, default=20)
    p.add_argument("--sizes", default="64K,1M,4M,16M")
    p.add_argument("--seq-size", default="512M")
    p.add_argument("--sweep", default="1,2,4,8,16,32")
    p.add_argument("--sweep-size", default="8M")
    p.add_argument("--per-worker", type=int, default=3, help="requests per concurrent worker in the sweep")
    p.add_argument("--repeats", type=int, default=2, help="timed runs per sweep level (median is used)")
    p.add_argument("--seed", type=int, default=1)
    p.set_defaults(func=cmd_bench_api)

    p = bench.add_parser("fs", help="editing access patterns through any path (R2 mount, Drive, local)")
    results_opts(p)
    p.add_argument("files", nargs="+")
    p.add_argument("--tests", default=",".join(FS_TESTS))
    p.add_argument("--modes", default="cold,warm")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--scrub", type=int, default=20, help="number of seek positions")
    p.add_argument("--play-from", type=float, default=0.0)
    p.add_argument("--play-seconds", type=float, default=10.0)
    p.add_argument("--read-size", default="256M")
    p.add_argument("--evict-cmd", help="shell command run before each cold test, {} = file path "
                                       "(e.g. Drive: \"swift ../spikes/evict.swift {}\")")
    p.add_argument("--no-drop-cache", action="store_true")
    p.set_defaults(func=cmd_bench_fs)

    p = sub.add_parser("warm", help="read a shoot's files through the mount so the VFS cache holds them")
    results_opts(p)
    p.add_argument("list", help="Dailies manifest.json, a JSON list of paths, or one path per line")
    p.add_argument("--what", choices=["originals", "proxies", "headers"], default="originals")
    p.add_argument("--root", help="base for relative paths (default: the list's folder)")
    p.add_argument("--map", action="append", help="OLD=NEW path prefix rewrite (repeatable), e.g. Drive root -> mount")
    p.add_argument("--head-size", default="8M")
    p.add_argument("--tail-size", default="8M")
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--cold", action="store_true", help="remount with an empty cache first (managed mounts)")
    p.add_argument("--no-drop-cache", action="store_true")
    p.set_defaults(func=cmd_warm)

    def tier_opts(p):
        p.add_argument("--cold-tier", default=DEFAULT_COLD_FOLDER, metavar="FOLDER",
                       help=f"My Drive folder that is home to paths outside the inbox folders (default {DEFAULT_COLD_FOLDER})")
        p.add_argument("--drive-inbox", action="append", metavar="FOLDER",
                       help="top-level My Drive folder cameras upload to; home of its own paths (repeatable)")

    p = sub.add_parser("tiers", help="per bucket folder: what is only in R2, in both, only in Drive")
    backend_opts(p)
    tier_opts(p)
    p.add_argument("--depth", type=int, default=1, help="folder depth to group by (default 1: moab, a7v, ...)")
    p.add_argument("--json", action="store_true", help="machine-readable, for the Dailies app")
    p.add_argument("--files-from", metavar="LIST",
                   help="instead of folders: JSON state (hot_only/both/cold_only/differs/missing) of these files")
    p.set_defaults(func=cmd_tiers)

    for verb, doc in TIER_VERBS.items():
        p = sub.add_parser(verb, help=doc)
        backend_opts(p)
        results_opts(p)
        tier_opts(p)
        p.add_argument("paths", nargs="*", help="bucket folders as seen in the mount, e.g. moab \"IPhone ProRes\"")
        p.add_argument("--files-from", metavar="LIST",
                       help="also these files: bucket paths, one per line (- for stdin), e.g. a shoot's clips")
        p.add_argument("--min-age", default="15m" if verb == "hot" else "0",
                       help="skip Drive files changed more recently (a camera may still be uploading)")
        p.add_argument("--transfers", type=int, default=4)
        p.add_argument("--dry-run", action="store_true")
        p.set_defaults(func=cmd_tier, verb=verb)

    p = sub.add_parser("ingest", help="upload a card or folder: route by camera, verify every copy against the "
                                      "source's MD5, write a 'safe to format' receipt")
    backend_opts(p)
    tier_opts(p)
    p.add_argument("sources", nargs="+", help="files or folders (a mounted card, a DCIM folder, ...)")
    p.add_argument("--to", choices=["both", "r2", "drive"], default="both",
                   help="both (default): R2 now, then archived to Drive; r2: hot only; drive: its Drive home only")
    p.add_argument("--dest", help="put everything under this bucket folder (keeps the dropped layout) instead of "
                                  "routing by camera")
    p.add_argument("--receipt", help="write the receipt here (default: <state>/receipts/)")
    p.add_argument("--part-size", default="64M")
    p.add_argument("--concurrency", type=int, default=8)
    p.add_argument("--transfers", type=int, default=4)
    p.add_argument("--dry-run", action="store_true", help="show where each file would go")
    p.add_argument("--progress", action="store_true", help="print '@progress <0-1> <what>' lines (for the app)")
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("receive", help="an FTP server cameras upload to; each file goes to its Drive home and is "
                                       "deleted here once Drive's copy is proven")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=21)
    p.add_argument("--passive-ports", default="50000-50049", help="data ports (default 50000-50049)")
    p.add_argument("--min-free", default="20G", help="refuse uploads with less free disk than this (default 20G)")
    p.add_argument("--cold-tier", default=DEFAULT_COLD_FOLDER, metavar="FOLDER")
    p.add_argument("--drive-inbox", action="append", metavar="FOLDER",
                   help=f"camera folders in My Drive (default: {', '.join(RECEIVE_INBOXES)})")
    p.add_argument("--install", action="store_true", help="run it at login, kept up by launchd, with these options")
    p.add_argument("--uninstall", action="store_true", help="stop it and remove it from login")
    p.set_defaults(func=cmd_receive)

    p = sub.add_parser("receive-login", help="set the user and password cameras sign in to the receiver with")
    p.add_argument("--user", default="camera")
    p.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    p.set_defaults(func=cmd_receive_login)

    import enrich  # noqa: PLC0415  (its own module: transcripts, the vision model, day logs)

    enrich.add_parser(sub)

    p = sub.add_parser("prefetch", help="read what a Resolve timeline uses (resolve.py media --json) through the "
                                        "mount, so its cuts play from the cache")
    p.add_argument("media", help="JSON from `resolve.py media --json` (- for stdin)")
    p.add_argument("--timeline", help="this timeline (default: the one Resolve is showing)")
    p.add_argument("--all", action="store_true", help="every timeline of the project")
    p.add_argument("--pad", type=float, default=3.0, help="seconds of source either side of each use (default 3)")
    p.add_argument("--head-size", default="4M")
    p.add_argument("--tail-size", default="8M")
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--progress", action="store_true", help="print '@progress <0-1> <what>' lines (for the app)")
    p.set_defaults(func=cmd_prefetch)

    p = sub.add_parser("drive-signin", help="sign Google Drive in with your own OAuth client "
                                            f"(<state>/{GOOGLE_CLIENT_JSON}, from Google Cloud Console)")
    p.add_argument("--client-json", help=f"default: ~/Library/Application Support/Dailies/cloud/{GOOGLE_CLIENT_JSON}")
    p.add_argument("--timeout", type=float, default=600)
    p.set_defaults(func=cmd_drive_signin)

    p = sub.add_parser("creds", help="R2 credentials in the Keychain: set (JSON from --file or stdin), show, delete")
    p.add_argument("action", choices=["set", "show", "delete"])
    p.add_argument("--file", help="read the JSON from this file (mode 0600) instead of stdin")
    p.add_argument("--remove-file", action="store_true", help="with set --file: delete the file once saved")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_creds)

    p = sub.add_parser("paths", help="where state, cache and logs live")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_paths)

    p = sub.add_parser("report", help="markdown comparison of results JSON files")
    p.add_argument("results", nargs="*", default=[str(TOOL_DIR / "results")])
    p.add_argument("--out")
    p.set_defaults(func=cmd_report)
    return ap


def main(argv: list[str] | None = None) -> None:
    register_known_secrets()
    args = build_parser().parse_args(argv)
    try:
        if moved := migrate_legacy_home():
            warn(f"moved out of {LEGACY_HOME}: {', '.join(moved)}")
        args.func(args)
    except Fail as e:
        print("error: " + redact(str(e)), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as e:  # keep secrets out of tracebacks too
        print(f"error: {type(e).__name__}: {redact(str(e))}", file=sys.stderr)
        if os.environ.get("DAILIES_CLOUD_DEBUG"):
            import traceback

            print(redact(traceback.format_exc()), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
