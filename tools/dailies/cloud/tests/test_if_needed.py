"""`mount --if-needed` (what the login item runs): no-op on a live mount, clear a dead one, drop a stale entry."""

from pathlib import Path

import pytest

import dailies_cloud as dc

MP = Path("/Users/someone/r2")


@pytest.fixture
def world(monkeypatch):
    w = {"table": [], "registry": {}, "alive": set(), "ran": [], "dropped": [], "killed": []}
    monkeypatch.setattr(dc, "mount_table", lambda: [(m, "nfs") for m in w["table"]])
    monkeypatch.setattr(dc, "load_registry", lambda: w["registry"])
    monkeypatch.setattr(dc, "pid_alive", lambda pid: pid in w["alive"])
    monkeypatch.setattr(dc, "pid_is_rclone", lambda pid: True)
    monkeypatch.setattr(dc, "drop_entry", lambda e: w["dropped"].append(e["mountpoint"]))
    monkeypatch.setattr(dc.os, "kill", lambda pid, sig: w["killed"].append(pid))
    monkeypatch.setattr(dc.shutil, "which", lambda c: c)

    def run(cmd, **kw):
        w["ran"].append(cmd)
        if str(MP) in w["table"]:
            w["table"].remove(str(MP))

    monkeypatch.setattr(dc.subprocess, "run", run)
    return w


def entry(pid):
    return {"mountpoint": str(MP), "mode": "nfsmount", "pid": pid}


def test_live_mount_is_left_alone(world):
    world["table"].append(str(MP))
    world["registry"][str(MP)] = entry(42)
    world["alive"].add(42)
    assert dc.ensure_prepared(MP) is True
    assert world["ran"] == [] and world["dropped"] == []


def test_dead_mount_is_cleared(world):
    world["table"].append(str(MP))
    world["registry"][str(MP)] = entry(42)  # rclone 42 died at logout
    assert dc.ensure_prepared(MP) is False
    assert world["ran"] and "force" in " ".join(world["ran"][0]) + " -f"
    assert world["dropped"] == [str(MP)] and str(MP) not in world["table"]


def test_stale_entry_after_reboot_is_dropped(world):
    world["registry"][str(MP)] = entry(42)
    assert dc.ensure_prepared(MP) is False
    assert world["ran"] == [] and world["dropped"] == [str(MP)]


def test_someone_elses_mount_is_an_error(world):
    world["table"].append(str(MP))
    with pytest.raises(dc.Fail, match="not by dailies-cloud"):
        dc.ensure_prepared(MP)


def test_wait_for_bucket_retries_only_unreachable(monkeypatch):
    calls = []

    def check(be, prefix):
        calls.append(1)
        if len(calls) < 3:
            raise dc.Fail("cannot reach example: ConnectionError")

    monkeypatch.setattr(dc, "check_bucket", check)
    monkeypatch.setattr(dc.time, "sleep", lambda s: None)
    dc.wait_for_bucket(None, None, 60)
    assert len(calls) == 3
    monkeypatch.setattr(dc, "check_bucket", lambda be, p: (_ for _ in ()).throw(dc.Fail("bucket 'x' not found")))
    with pytest.raises(dc.Fail, match="not found"):
        dc.wait_for_bucket(None, None, 60)
