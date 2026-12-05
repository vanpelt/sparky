"""Hot (R2) / cold (Drive) tiers and the Drive sign-in helper (no network)."""

import configparser
import datetime as dt
import json

import pytest

import dailies_cloud as dc
from test_drive_inbox import backend, drive_conf  # noqa: F401  (fixture)


def read(conf):
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(conf)
    return cp


def test_cold_tier_in_merged_view(drive_conf, tmp_path):
    cp = read(dc.write_rclone_conf(backend(), tmp_path / "m.conf", ["a7v"], "Dailies Cold"))
    assert cp["cold"]["type"] == "alias" and cp["cold"]["remote"] == "gdrive:Dailies Cold"
    assert cp["footage"]["upstreams"] == "r2:footage-bucket inbox::nc cold::nc"


def test_cold_tier_without_inbox(drive_conf, tmp_path):
    cp = read(dc.write_rclone_conf(backend(), tmp_path / "m.conf", [], "Dailies Cold"))
    assert "inbox" not in cp
    assert cp["footage"]["upstreams"] == "r2:footage-bucket cold::nc"


def test_cold_folder_cannot_be_an_inbox():
    with pytest.raises(dc.Fail, match="also a Drive inbox"):
        dc.check_cold_folder("a7v", ["a7v"])
    assert dc.check_cold_folder(None) is None
    assert dc.check_cold_folder(" Dailies Cold/ ") == "Dailies Cold"


@pytest.mark.parametrize("bad", ["", "/", "..", "moab/../x", "a//b", "./moab"])
def test_tier_paths(bad):
    with pytest.raises(dc.Fail):
        dc.check_tier_path(bad)


def test_tier_path_trimmed():
    assert dc.check_tier_path("/a7v/2026-11-29/") == "a7v/2026-11-29"


def test_only_readback_matches_are_verified():
    paths = ["ok.MP4", "case.MP4", "gone.MP4", "short.MP4", "nohash.MP4", "bad.MP4"]
    drive = {"ok.MP4": {"size": 5, "md5": "aa"}, "case.MP4": {"size": 5, "md5": "BB"},
             "short.MP4": {"size": 4, "md5": "cc"}, "nohash.MP4": {"size": 5, "md5": None},
             "bad.MP4": {"size": 5, "md5": "dd"}}
    r2 = {p: {"size": 5} for p in paths if p != "gone.MP4"}
    readback = {"ok.MP4": "aa", "case.MP4": "bb", "bad.MP4": "ee"}
    c = dc.classify_copies(paths, drive, r2, readback)
    assert c == {"verified": ["ok.MP4", "case.MP4"], "missing": ["gone.MP4"], "size_differs": ["short.MP4"],
                 "no_md5": ["nohash.MP4"], "mismatch": ["bad.MP4"]}


def test_tier_rows_group_by_top_folder():
    hot = {"moab/a.MP4": {"size": 10}, "moab/day2/b.MP4": {"size": 5}, "loose.txt": {"size": 1},
           "IPhone ProRes/IMG_1.MOV": {"size": 4}}
    drive = {"a7v/x.MP4": {"size": 7}, "moab/old.MP4": {"size": 3}, "moab/a.MP4": {"size": 10},
             "IPhone ProRes/IMG_1.MOV": {"size": 4}}
    rows = {r["path"]: r for r in dc.tier_rows(hot, drive, inboxes=["IPhone ProRes"])}
    m = rows["moab"]
    assert (m["hot_only_files"], m["hot_only_bytes"], m["both_files"], m["cold_only_bytes"]) == (1, 5, 1, 3)
    assert (m["hot_bytes"], m["drive_bytes"], m["state"]) == (15, 13, "mixed")
    assert rows["a7v"]["state"] == "cold" and rows["a7v"]["drive_bytes"] == 7
    assert rows["IPhone ProRes"]["state"] == "hot" and rows["IPhone ProRes"]["inbox"]
    assert rows[""]["hot_only_bytes"] == 1
    assert "moab/day2" in {r["path"] for r in dc.tier_rows(hot, drive, depth=2)}


def test_drive_homes():
    assert dc.drive_homes("IPhone ProRes/2026", ["IPhone ProRes"], "Dailies Cold") == \
        ["gdrive:IPhone ProRes/2026", "cold:IPhone ProRes/2026"]
    assert dc.drive_homes("moab", ["IPhone ProRes"], "Dailies Cold") == ["cold:moab"]
    assert dc.drive_homes("moab", [], None) == []


def test_plan_never_overwrites_drive():
    hot = {"a": {"size": 1}, "b": {"size": 2}, "c": {"size": 3}}
    drive = {"b": {"size": 2, "mtime": None}, "c": {"size": 9}, "d": {"size": 4, "mtime": None}}
    arch = dc.plan_tier("archive", hot, drive, 0)
    assert arch["copy"] == ["a"] and arch["prove"] == ["a"] and arch["differs"] == ["c"]
    # cold proves what it copies and what was already in both, before deleting any of it from R2
    assert dc.plan_tier("cold", hot, drive, 0)["prove"] == ["a", "b"]
    hot_plan = dc.plan_tier("hot", hot, drive, 0)
    assert hot_plan["copy"] == ["d"] and hot_plan["differs"] == ["c"]


def test_hot_waits_for_uploads_to_settle():
    now = dt.datetime.now(dt.timezone.utc)
    fresh = (now - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    stale = (now - dt.timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    plan = dc.plan_tier("hot", {}, {"new": {"size": 1, "mtime": fresh}, "old": {"size": 1, "mtime": stale}},
                        dc.parse_age("15m"))
    assert plan["copy"] == ["old"] and plan["skipped"] == ["new"]


def test_google_client_json(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"installed": {"client_id": "123.apps.googleusercontent.com",
                                           "client_secret": "GOCSPX-shh"}}))
    p.chmod(0o600)
    assert dc.read_google_client(p) == ("123.apps.googleusercontent.com", "GOCSPX-shh")
    assert "GOCSPX-shh" not in dc.redact("secret GOCSPX-shh")
    p.chmod(0o644)
    with pytest.raises(dc.Fail, match="refusing"):
        dc.read_google_client(p)
    with pytest.raises(dc.Fail, match="Google Cloud Console"):
        dc.read_google_client(tmp_path / "missing.json")


def test_cache_follows_the_bucket_into_the_merged_view(tmp_path):
    c = tmp_path / "cache"
    for top in ("vfs", "vfsMeta"):
        (c / top / "r2" / "bkt" / "moab").mkdir(parents=True)
        (c / top / "r2" / "bkt" / "moab" / "a.MP4").write_text(top + "-old-a")
        (c / top / "r2" / "bkt" / "moab" / "b.MP4").write_text(top + "-old-b")
    # the merged mount already cached b itself: its copy wins
    (c / "vfs" / "footage" / "moab").mkdir(parents=True)
    (c / "vfs" / "footage" / "moab" / "b.MP4").write_text("vfs-new-b")
    assert dc.adopt_vfs_cache(c, "footage:", "bkt") == "r2:bkt"
    assert (c / "vfs" / "footage" / "moab" / "a.MP4").read_text() == "vfs-old-a"
    assert (c / "vfs" / "footage" / "moab" / "b.MP4").read_text() == "vfs-new-b"
    assert (c / "vfsMeta" / "footage" / "moab" / "a.MP4").read_text() == "vfsMeta-old-a"
    assert not (c / "vfs" / "r2").exists() and not (c / "vfsMeta" / "r2").exists()
    # and back to a plain mount
    assert dc.adopt_vfs_cache(c, "r2:bkt", "bkt") == "footage:"
    assert (c / "vfs" / "r2" / "bkt" / "moab" / "a.MP4").exists() and not (c / "vfs" / "footage").exists()


def test_prefix_mount_cache_is_left_alone(tmp_path):
    c = tmp_path / "cache"
    (c / "vfs" / "r2" / "bkt").mkdir(parents=True)
    (c / "vfs" / "r2" / "bkt" / "x").write_text("x")
    assert dc.adopt_vfs_cache(c, "r2:bkt/moab", "bkt") is None
    assert (c / "vfs" / "r2" / "bkt" / "x").exists()
