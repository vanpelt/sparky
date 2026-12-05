"""End to end against moto's S3 server (a local stand-in for R2): gen, upload, bench api, mount, bench fs,
warm, report, unmount. Run: cd tools/dailies/cloud && uv run pytest -q"""

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

SECRET = "not-a-real-secret-9f8e7d6c"
LOOPBACK = "127.0.0.1,localhost"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rclone_available() -> bool:
    return bool(shutil.which("rclone") or Path("~/.local/bin/rclone").expanduser().exists())


def fuse_available() -> bool:
    if sys.platform == "darwin":
        return Path("/Library/Filesystems/macfuse.fs").exists() or Path("/usr/local/lib/libfuse-t.dylib").exists()
    return Path("/dev/fuse").exists() and bool(shutil.which("fusermount3") or shutil.which("fusermount"))


@pytest.fixture(scope="module")
def moto():
    port = free_port()
    env = dict(os.environ, NO_PROXY=LOOPBACK, no_proxy=LOOPBACK)
    exe = Path(sys.executable).with_name("moto_server")
    cmd = [str(exe)] if exe.exists() else [sys.executable, "-m", "moto.server"]
    proc = subprocess.Popen([*cmd, "-H", "127.0.0.1", "-p", str(port)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(100):
        try:
            opener.open(url + "/", timeout=1)
            break
        except Exception:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("moto_server did not start")
    import boto3

    boto3.client("s3", endpoint_url=url, region_name="us-east-1", aws_access_key_id="testing",
                 aws_secret_access_key=SECRET).create_bucket(Bucket="dailies")
    yield url
    proc.terminate()
    proc.wait(10)


@pytest.fixture(scope="module")
def work(tmp_path_factory, moto):
    d = tmp_path_factory.mktemp("dc")
    env = dict(os.environ, NO_PROXY=LOOPBACK, no_proxy=LOOPBACK, DAILIES_CLOUD_HOME=str(d / "home"),
               R2_ENDPOINT=moto, R2_BUCKET="dailies", R2_ACCESS_KEY_ID="testing", R2_SECRET_ACCESS_KEY=SECRET,
               R2_SESSION_TOKEN="session-token-abcdef", R2_PROVIDER="Other")
    w = {"dir": d, "env": env, "results": d / "results", "media": d / "media", "mnt": d / "mnt", "out": []}
    yield w
    # leave nothing mounted, even after a failure (a dead FUSE mount isn't os.path.ismount)
    if Path("/proc/self/mounts").exists():
        for ln in Path("/proc/self/mounts").read_text().splitlines():
            mp = ln.split()[1].replace("\\040", " ")
            if mp.startswith(str(d)):
                cli(w, "unmount", mp, check=False)
                if mp in Path("/proc/self/mounts").read_text():
                    subprocess.run(["fusermount3", "-uz", mp], check=False)
    elif w["mnt"].exists() and os.path.ismount(w["mnt"]):
        cli(w, "unmount", str(w["mnt"]), check=False)
    # nothing secret anywhere we wrote or printed
    for f in w["results"].glob("*.json"):
        assert SECRET not in f.read_text(), f
    for out in w["out"]:
        assert SECRET not in out


def cli(w, *args, check=True, env=None):
    p = subprocess.run([sys.executable, "-m", "dailies_cloud", *args], env=env or w["env"], capture_output=True,
                       text=True, timeout=600)
    w["out"].append(p.stdout + p.stderr)
    if check and p.returncode != 0:
        raise AssertionError(f"dailies-cloud {' '.join(args)} failed:\n{p.stdout}\n{p.stderr}")
    return p


def results(w, kind):
    return [json.loads(f.read_text()) for f in sorted(w["results"].glob(f"*-{kind}-*.json"))]


def test_creds_file_must_be_private(tmp_path):
    f = tmp_path / "r2.json"
    f.write_text(json.dumps({"endpoint": "https://x.r2.cloudflarestorage.com", "bucket": "b",
                             "access_key_id": "AKID", "secret_access_key": SECRET}))
    f.chmod(0o644)
    env = {k: v for k, v in os.environ.items() if not k.startswith("R2_")}
    env["DAILIES_CLOUD_HOME"] = str(tmp_path / "home")
    p = subprocess.run([sys.executable, "-m", "dailies_cloud", "bench", "api", "--creds", str(f)], env=env,
                       capture_output=True, text=True)
    assert p.returncode == 1 and "refusing to read" in p.stderr and SECRET not in p.stderr + p.stdout


def test_gen(work):
    p = cli(work, "gen", "--out", str(work["media"]), "--seconds", "2")
    assert "Mbit/s" in p.stdout
    # proxies laid out like Dailies' Shoot.proxyPath: <day folder>/<camera>/<name>.mov
    for rel in ("IMG_0001.MOV", "DJI_20261129120500_0001_D.MP4", "iphone/IMG_0001.mov",
                "dji/DJI_20261129120500_0001_D.mov", "manifest.json"):
        assert (work["media"] / rel).exists(), rel
    assert "moov at end" in [ln for ln in p.stdout.splitlines() if ln.startswith("DJI_")][0]
    m = json.loads((work["media"] / "manifest.json").read_text())
    assert {c["camera"] for c in m["clips"]} == {"iphone", "dji"}
    p = cli(work, "gen", "--out", str(work["dir"] / "x"), "--kind", "iphon", check=False)
    assert p.returncode == 1 and "--kind" in p.stderr


def test_upload(work):
    p = cli(work, "upload", str(work["media"]), "--prefix", "shoot1", "--part-size", "8M",
            "--results-dir", str(work["results"]), "--label", "moto-upload")
    assert "Mbit/s" in p.stdout
    p = cli(work, "upload", str(work["media"]), "--prefix", "shoot1", "--part-size", "8M",
            "--results-dir", str(work["results"]), "--label", "moto-upload")
    assert p.stdout.count("skip ") == 5
    # the all-skipped re-run must not replace the real upload numbers in the report
    md = cli(work, "report", str(work["results"])).stdout
    assert "| moto-upload | 5 (+0 skipped) |" in md


def test_bench_api(work):
    cli(work, "bench", "api", "--prefix", "shoot1", "--n", "3", "--sizes", "64K,1M", "--seq-size", "16M",
        "--sweep", "1,2,4", "--per-worker", "2", "--results-dir", str(work["results"]), "--label", "moto-api")
    (r,) = results(work, "api")
    assert r["backend"]["endpoint_host"] == "127.0.0.1"
    assert r["series"]["head"]["summary"]["n"] == 3
    assert [s["concurrency"] for s in r["sweep"]] == [1, 2, 4]
    assert r["series"]["range_64K"]["pool"]["requests"] == 3
    s = r["series"]["range_1M"]["samples"][0]
    assert s["ttfb_s"] <= s["first_chunk_s"] <= s["total_s"]
    assert all(lv["repeats"] == 2 and lv["cpu_cores"] is not None for lv in r["sweep"])


def test_input_checks(work):
    env = dict(work["env"], R2_ENDPOINT="http://storage.example.com")
    p = cli(work, "bench", "api", "--n", "1", env=env, check=False)
    assert p.returncode == 1 and "refusing plain http://" in p.stderr
    clip = str(work["media"] / "iphone/IMG_0001.mov")
    for bad, msg in ((["--scrub", "0"], "--scrub"), (["--modes", "cold,wram"], "--modes")):
        p = cli(work, "bench", "fs", clip, "--results-dir", str(work["dir"] / "r-bad"), *bad, check=False)
        assert p.returncode == 1 and msg in p.stderr, p.stderr
    empty = work["dir"] / "no-results"
    empty.mkdir()
    p = cli(work, "report", str(empty), check=False)
    assert p.returncode == 1 and "no dailies-cloud results" in p.stderr


def test_failed_eviction_is_not_cold(work):
    """evict.swift prints its error and exits 0: the tool must judge eviction by allocated blocks."""
    clip = work["media"] / "iphone/IMG_0001.mov"
    res = work["dir"] / "r-evict"
    p = cli(work, "bench", "fs", str(clip), "--tests", "probe", "--label", "fake-drive", "--results-dir", str(res),
            "--evict-cmd", "echo 'evict error: Resource busy'")
    assert "NOT COLD" in p.stdout and "eviction of IMG_0001.mov did not work" in p.stderr
    (r,) = [json.loads(f.read_text()) for f in res.glob("*.json")]
    cold = r["files"][0]["tests"]["probe"]["cold"]["cold"]
    assert cold["evict_ok"] is False and cold["valid"] is False
    assert "*" in cli(work, "report", str(res)).stdout.split("| probe | ffprobe s |")[1].split("|")[1]


@pytest.mark.skipif(not (rclone_available() and fuse_available()), reason="needs rclone and FUSE")
def test_mount_bench_warm_report(work):
    mnt = work["mnt"]
    p = cli(work, "mount", str(work["dir"] / "mnt-nb"), "--bucket", "nosuchbucket", check=False)
    assert p.returncode == 1 and "not found" in p.stderr and not (work["dir"] / "mnt-nb").exists()
    p = cli(work, "mount", str(mnt), "--profile", "scrub", "--cold", "--", "--no-checksum")
    assert os.path.ismount(mnt) and "--vfs-read-chunk-streams 4" in p.stdout and "--no-checksum" in p.stdout
    assert "--vfs-cache-max-size" in p.stdout and "--vfs-cache-min-free-space 10G" in p.stdout
    home = Path(work["env"]["DAILIES_CLOUD_HOME"])
    (conf,) = home.glob("rclone-*.conf")  # one config per mount
    assert oct(conf.stat().st_mode & 0o777) == "0o600" and "session_token" in conf.read_text()
    entry = json.loads((home / "mounts.json").read_text())[str(mnt.resolve())]
    assert entry["rc_pass"] not in " ".join(entry["argv"])  # rc password via htpasswd file, not argv/env
    try:
        clip = mnt / "shoot1/DJI_20261129120500_0001_D.MP4"
        cli(work, "bench", "fs", str(clip), "--scrub", "3", "--play-seconds", "1", "--read-size", "8M",
            "--results-dir", str(work["results"]))
        (r,) = results(work, "fs")
        assert r["label"] == "r2-rclone-scrub" and r["backend"]["profile"] == "scrub"
        assert "--vfs-read-chunk-size" in r["backend"]["flags"]
        t = r["files"][0]["tests"]
        assert set(t) == {"probe", "first-frame", "scrub", "play", "demux", "read"}
        assert t["probe"]["cold"]["fetched"]["source"].startswith("rclone-rc")
        assert t["probe"]["cold"]["fetched"]["bytes"] > 0
        assert t["probe"]["cold"]["fetched"]["settled_after"] is True
        assert t["probe"]["cold"]["fetched"]["vfs_cache_growth"] > 0
        assert t["play"]["cold"]["fetched"]["bytes_at_ready"] is not None
        assert t["scrub"]["cold"]["first_seek_s"] is not None
        assert t["read"]["warm"]["fetched"]["bytes"] == 0  # second read came from the VFS cache
        assert t["read"]["cold"]["cold"]["method"].startswith("rclone remount")
        assert len(t["scrub"]["cold"]["samples"]) == 3
        assert r["files"][0]["media"]["moov_at_end"] is True

        # the same test on the local copy, same seed: same scrub positions
        cli(work, "bench", "fs", str(work["media"] / clip.name), "--scrub", "3", "--play-seconds", "1",
            "--read-size", "8M", "--label", "local", "--results-dir", str(work["results"]))
        local = [x for x in results(work, "fs") if x["label"] == "local"][0]
        pos = lambda x: [s["pos_s"] for s in x["files"][0]["tests"]["scrub"]["warm"]["samples"]]
        assert pos(local) == pos(r)

        # a second clip under the same label: the report must keep both
        cli(work, "bench", "fs", str(work["media"] / "iphone/IMG_0001.mov"), "--tests", "probe", "--modes", "warm",
            "--label", "local", "--results-dir", str(work["results"]))

        # warm the shoot's headers through the mount, from the manifest
        cli(work, "warm", str(work["media"] / "manifest.json"), "--root", str(mnt / "shoot1"),
            "--what", "headers", "--head-size", "1M", "--tail-size", "1M", "--cold",
            "--results-dir", str(work["results"]))
        (wr,) = results(work, "warm")
        assert wr["summary"]["files"] == 2 and wr["summary"]["failed"] == 0
        assert wr["summary"]["bytes_read"] == 4 * 1024 * 1024 and wr["summary"]["fetched_bytes"] > 0

        p = cli(work, "report", str(work["results"]))
        md = p.stdout
        for s in ("## Object store API", "## Editing access patterns", "r2-rclone-scrub", "local",
                  "| scrub | first seek s |", "## Cache warming", "moto-api", "### IMG_0001.mov",
                  "### DJI_20261129120500_0001_D.MP4"):
            assert s in md, s
    finally:
        cli(work, "unmount", str(mnt))
    assert not os.path.ismount(mnt)
    assert not list(home.glob("rclone-*.conf")), "unmount must delete the mount's config (it holds the keys)"


def mounted(mp: Path) -> bool:
    return any(ln.split()[1] == str(mp.resolve()) for ln in Path("/proc/self/mounts").read_text().splitlines())


@pytest.mark.skipif(not (rclone_available() and fuse_available()) or sys.platform != "linux",
                    reason="needs rclone and FUSE on Linux")
def test_unmount_dead_mount(work):
    """rclone killed under the mount: unmount must clear it (os.path.ismount says False for a dead FUSE mount)."""
    mnt = work["dir"] / "mnt-dead"
    cli(work, "mount", str(mnt))
    entry = json.loads((Path(work["env"]["DAILIES_CLOUD_HOME"]) / "mounts.json").read_text())[str(mnt.resolve())]
    os.kill(entry["pid"], 9)
    time.sleep(0.5)
    assert mounted(mnt)
    p = cli(work, "mount", str(mnt), check=False)
    assert p.returncode == 1 and "dead" in p.stderr
    cli(work, "unmount", str(mnt))
    assert not mounted(mnt)
    p = cli(work, "unmount", str(mnt), check=False)
    assert p.returncode == 1 and "not mounted" in p.stderr
