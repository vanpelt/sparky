"""State, cache and logs in the macOS places, and the one-time move out of ~/.config/dailies-cloud."""

import json
import sys
from pathlib import Path

import pytest

import dailies_cloud as dc

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="macOS locations")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.delenv("DAILIES_CLOUD_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    legacy = tmp_path / ".config/dailies-cloud"
    monkeypatch.setattr(dc, "LEGACY_HOME", legacy)
    monkeypatch.setattr(dc, "DEFAULT_CREDS", legacy / "r2.json")
    # never the real Keychain: a dict stands in for it
    kc: dict = {}
    monkeypatch.setattr(dc, "keychain_enabled", lambda: True)
    monkeypatch.setattr(dc, "keychain_read", lambda: kc.get("v"))
    monkeypatch.setattr(dc, "keychain_write", lambda d: kc.__setitem__("v", d))
    monkeypatch.setattr(dc, "is_mounted", lambda mp: str(mp).endswith("live"))
    return tmp_path, legacy, kc


def test_locations(home):
    h, _, _ = home
    assert dc.state_dir() == h / "Library/Application Support/Dailies/cloud"
    assert dc.cache_root() == h / "Library/Caches/dev.sparky.dailies/rclone"
    assert dc.logs_dir() == h / "Library/Logs/Dailies"
    # a writable mount's pending uploads must not sit where macOS may purge them
    assert dc.default_cache_dir("abc", read_write=True).is_relative_to(dc.state_dir())
    assert dc.default_cache_dir("abc", read_write=False).is_relative_to(dc.cache_root())


def test_migrate_legacy_home(home):
    h, legacy, kc = home
    (legacy / "cache/downhid/vfs").mkdir(parents=True)
    (legacy / "cache/downhid/vfs/a.MP4").write_text("cached")
    (legacy / "cache/livehid/vfs").mkdir(parents=True)
    (legacy / "logs").mkdir()
    (legacy / "logs/mount-downhid.log").write_text("old")
    (legacy / "logs/mount-livehid.log").write_text("live")
    reg = {"/x/down": {"mountpoint": "/x/down", "cache_dir": str(legacy / "cache/downhid")},
           "/x/live": {"mountpoint": "/x/live", "cache_dir": str(legacy / "cache/livehid"),
                       "conf": str(legacy / "rclone-livehid.conf"), "htpasswd": str(legacy / "rc-livehid.htpasswd"),
                       "log": str(legacy / "logs/mount-livehid.log")}}
    for name, text in (("mounts.json", json.dumps(reg)), ("gdrive.conf", "[gdrive]\n"), ("rclone-livehid.conf", "k"),
                       ("rc-livehid.htpasswd", "p"), ("rclone-run-old.conf", "stale"),
                       ("r2.json", json.dumps({"bucket": "b", "account_id": "a", "access_key_id": "id",
                                               "secret_access_key": "sk"}))):
        dc.write_private(legacy / name, text)

    moved = dc.migrate_legacy_home()
    assert "mount registry" in moved and "R2 credentials -> Keychain" in moved and "cache downhid" in moved

    state = dc.state_dir()
    assert json.loads((state / "mounts.json").read_text()) == reg
    assert (state / "gdrive.conf").stat().st_mode & 0o777 == 0o600
    assert kc["v"]["secret_access_key"] == "sk" and not (legacy / "r2.json").exists()
    # the mount that is down: cache and log moved
    assert (dc.cache_root() / "downhid/vfs/a.MP4").read_text() == "cached"
    assert (dc.logs_dir() / "mount-downhid.log").exists()
    # the live mount keeps everything its rclone is using; a stale run config goes
    for keep in ("cache/livehid", "logs/mount-livehid.log", "rclone-livehid.conf", "rc-livehid.htpasswd"):
        assert (legacy / keep).exists(), keep
    assert not (legacy / "rclone-run-old.conf").exists()

    # once that mount is down, the next run finishes the move and removes the old folder
    dc.is_mounted = lambda mp: False
    for f in ("rclone-livehid.conf", "rc-livehid.htpasswd"):  # what unmount deletes
        (legacy / f).unlink()
    assert "cache livehid" in dc.migrate_legacy_home()
    assert not legacy.exists()
    assert dc.migrate_legacy_home() == []


def test_new_registry_wins(home):
    _, legacy, _ = home
    dc.save_registry({"/m": {"mountpoint": "/m", "profile": "new"}})
    dc.write_private(legacy / "mounts.json", json.dumps({"/m": {"mountpoint": "/m", "profile": "old"}}))
    dc.migrate_legacy_home()
    assert dc.load_registry()["/m"]["profile"] == "new"
