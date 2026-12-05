"""Hot (R2) / cold (Drive) tiers and the Drive sign-in helper (no network)."""

import configparser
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
    hot = {"moab/a.MP4": {"size": 10}, "moab/day2/b.MP4": {"size": 5}, "loose.txt": {"size": 1}}
    cold = {"a7v/x.MP4": {"size": 7}, "moab/old.MP4": {"size": 3}}
    rows = {r["path"]: r for r in dc.tier_rows(hot, cold)}
    assert rows["moab"] == {"path": "moab", "hot_files": 2, "hot_bytes": 15, "cold_files": 1, "cold_bytes": 3}
    assert rows["a7v"]["hot_files"] == 0 and rows["a7v"]["cold_bytes"] == 7
    assert rows[""]["hot_bytes"] == 1
    assert "moab/day2" in {r["path"] for r in dc.tier_rows(hot, cold, depth=2)}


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
