"""Drive inbox: the merged-view rclone config and the migrate verification rules (no network)."""

import configparser
import datetime as dt
import json
import os
from pathlib import Path

import pytest

import dailies_cloud as dc

TOKEN = json.dumps({"access_token": "ya29.secret-access", "refresh_token": "1//secret-refresh", "expiry": "2030-01-01T00:00:00Z"})


@pytest.fixture
def drive_conf(tmp_path, monkeypatch):
    monkeypatch.setenv("DAILIES_CLOUD_HOME", str(tmp_path / "state"))
    p = tmp_path / "gdrive.conf"
    p.write_text(f"[gdrive]\ntype = drive\nscope = drive\nclient_id = \nclient_secret = \ntoken = {TOKEN}\nteam_drive = \n")
    p.chmod(0o600)
    monkeypatch.setenv("DAILIES_DRIVE_CONF", str(p))
    return p


def backend():
    return dc.Backend(endpoint="https://acct.r2.cloudflarestorage.com", bucket="footage-bucket",
                      access_key_id="AKIDEXAMPLE", secret_access_key="s3cr3t-key", session_token=None,
                      provider="Cloudflare")


def test_merged_view_config(drive_conf, tmp_path):
    conf = dc.write_rclone_conf(backend(), tmp_path / "m.conf", ["DJI Device", "a7v"])
    assert oct(conf.stat().st_mode & 0o777) == "0o600"
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(conf)
    assert cp["r2"]["type"] == "s3"
    assert cp["gdrive"]["type"] == "drive" and cp["gdrive"]["skip_gdocs"] == "true"
    assert cp["inbox"]["type"] == "combine"
    assert cp["inbox"]["upstreams"] == '"DJI Device=gdrive:DJI Device" "a7v=gdrive:a7v"'
    assert cp["footage"]["type"] == "union"
    # R2 is listed first: the whole bucket (moab/ and migrated camera folders) plus the Drive inbox,
    # which never receives new files (:nc)
    assert cp["footage"]["upstreams"] == "r2:footage-bucket inbox::nc"
    assert "cold" not in cp


def test_plain_mount_has_no_drive(tmp_path, monkeypatch):
    monkeypatch.setenv("DAILIES_CLOUD_HOME", str(tmp_path / "state"))
    conf = dc.write_rclone_conf(backend(), tmp_path / "m.conf")
    assert "gdrive" not in conf.read_text()


def test_drive_token_is_redacted(drive_conf):
    dc.read_drive_remote()
    assert "secret-refresh" not in dc.redact(f"oops {TOKEN}")
    assert "1//secret-refresh" not in dc.redact("refresh 1//secret-refresh")


def test_drive_conf_must_be_private(drive_conf):
    drive_conf.chmod(0o644)
    with pytest.raises(dc.Fail, match="refusing"):
        dc.read_drive_remote()


def test_missing_drive_conf_says_how_to_sign_in(tmp_path, monkeypatch):
    monkeypatch.setenv("DAILIES_DRIVE_CONF", str(tmp_path / "nope.conf"))
    with pytest.raises(dc.Fail, match="rclone config create gdrive drive"):
        dc.read_drive_remote()


@pytest.mark.parametrize("bad", ["", "a/b", "..", 'x"y', "a=b"])
def test_inbox_names_are_top_level_folders(bad):
    with pytest.raises(dc.Fail):
        dc.check_inbox_names([bad])


def test_inbox_names_trimmed_and_unique():
    assert dc.check_inbox_names([" a7v/ ", "DJI Device"]) == ["a7v", "DJI Device"]
    with pytest.raises(dc.Fail, match="repeat"):
        dc.check_inbox_names(["a7v", "a7v/"])


def test_compare_only_md5_matches_are_verified():
    drive = {"a.MP4": {"size": 10, "md5": "AA"}, "b.MP4": {"size": 10, "md5": "bb"},
             "c.MP4": {"size": 10, "md5": "cc"}, "d.MP4": {"size": 10, "md5": "dd"},
             "e.MP4": {"size": 10, "md5": None}}
    r2 = {"a.MP4": {"size": 10, "md5": "aa"},  # case-insensitive match
          "b.MP4": {"size": 10, "md5": "XX"},  # same size, different bytes
          "c.MP4": {"size": 9, "md5": "cc"},   # truncated
          "e.MP4": {"size": 10, "md5": "ee"}}  # Drive has no hash
    c = dc.compare_inbox(drive, r2)
    assert c["verified"] == ["a.MP4"]
    assert sorted(c["unverified"]) == ["b.MP4", "e.MP4"]
    assert c["size_differs"] == ["c.MP4"]
    assert c["only_drive"] == ["d.MP4"]


def test_min_age():
    now = dt.datetime.now(dt.timezone.utc)
    old = (now - dt.timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    new = (now - dt.timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    assert dc.older_than(old, dc.parse_age("1h"))
    assert not dc.older_than(new, dc.parse_age("1h"))
    assert dc.older_than(new, 0)
    assert not dc.older_than(None, 60)


def test_refreshed_token_is_saved_back(drive_conf, tmp_path):
    run = tmp_path / "run.conf"
    run.write_text(drive_conf.read_text().replace("secret-access", "fresh-access"))
    dc.save_drive_token_from(run)
    assert "fresh-access" in drive_conf.read_text()
    assert oct(drive_conf.stat().st_mode & 0o777) == "0o600"


def test_token_from_another_client_is_not_saved_back(drive_conf, tmp_path):
    run = tmp_path / "run.conf"
    run.write_text(drive_conf.read_text().replace("secret-access", "stale-access"))
    # signed in again with the user's own client while the run was going
    drive_conf.write_text(drive_conf.read_text().replace("client_id = ", "client_id = 123.apps.googleusercontent.com")
                          .replace("secret-access", "new-client-access"))
    dc.save_drive_token_from(run)
    assert "new-client-access" in drive_conf.read_text() and "stale-access" not in drive_conf.read_text()
