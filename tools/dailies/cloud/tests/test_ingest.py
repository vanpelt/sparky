"""Ingest (the drop zone) and file-list tier units. The end-to-end part runs against moto (a local stand-in for R2)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import dailies_cloud as dc
from test_e2e import LOOPBACK, SECRET, moto, rclone_available  # noqa: F401  (fixture)

T = 1764450000.0  # 2025-11-29 local-ish; only the day matters


def test_routes_by_camera():
    r = dc.ingest_route
    assert r("DJI_20261129155910_0061_D.MP4", "DCIM/DJI_001/DJI_20261129155910_0061_D.MP4", T) == \
        "DJI Device/OsmoPocket4JP/20261129/DJI_20261129155910_0061_D.MP4"
    assert r("DJI_20261129155910_0061_D.LRF", "x", T).endswith("20261129/DJI_20261129155910_0061_D.LRF")
    assert r("IMG_1048.MOV", "IMG_1048.MOV", T) == "IPhone ProRes/IMG_1048.MOV"
    assert r("a7V_0126.MP4", "PRIVATE/M4ROOT/CLIP/a7V_0126.MP4", T) == "a7v/a7V_0126.MP4"
    day = dc.dt.datetime.fromtimestamp(T).strftime("%Y-%m-%d")
    assert r("C0001.MP4", "PRIVATE/M4ROOT/CLIP/C0001.MP4", T) == f"a7v/{day}/C0001.MP4"
    assert r("C0001M01.XML", "x", T) == f"a7v/{day}/C0001M01.XML"
    assert r("render.mov", "exports/render.mov", T) == f"Uploads/{day}/exports/render.mov"
    assert r("IMG_1048.MOV", "card/IMG_1048.MOV", T, dest="moab/day3") == "moab/day3/card/IMG_1048.MOV"


def test_units_group_files_by_drive_home():
    us = dc.tier_units(["moab"], ["IPhone ProRes/IMG_1.MOV", "IPhone ProRes/IMG_2.MOV", "Uploads/x/r.mov",
                                  "DJI Device/OsmoPocket4JP/20261129/a.MP4"],
                       ["IPhone ProRes", "DJI Device"], "Dailies Cold", "b")
    by = {u["name"]: u for u in us}
    assert by["moab"]["hot"] == "r2:b/moab" and by["moab"]["only"] is None
    assert by["IPhone ProRes"]["hot"] == "r2:b/IPhone ProRes"
    assert by["IPhone ProRes"]["only"] == ["IMG_1.MOV", "IMG_2.MOV"]
    assert by["IPhone ProRes"]["homes"][0] == "gdrive:IPhone ProRes"
    assert by["DJI Device"]["only"] == ["OsmoPocket4JP/20261129/a.MP4"]
    assert by["(cold folder)"] == {"name": "(cold folder)", "hot": "r2:b", "homes": ["cold:"], "only": ["Uploads/x/r.mov"]}
    with pytest.raises(dc.Fail, match="no Drive home"):
        dc.tier_units([], ["Uploads/x"], [], None, "b")


def test_file_list(tmp_path):
    p = tmp_path / "l.txt"
    p.write_text("a/b.MOV\n\n/a/b.MOV/\nc d/e.MP4\n")
    assert dc.read_file_list(str(p)) == ["a/b.MOV", "c d/e.MP4"]
    p.write_text("a/../b\n")
    with pytest.raises(dc.Fail):
        dc.read_file_list(str(p))


@pytest.mark.skipif(not rclone_available(), reason="rclone needed to read R2 back")
def test_ingest_to_r2_proves_and_never_overwrites(tmp_path, moto):  # noqa: F811
    env = dict(os.environ, NO_PROXY=LOOPBACK, no_proxy=LOOPBACK, DAILIES_CLOUD_HOME=str(tmp_path / "home"),
               R2_ENDPOINT=moto, R2_BUCKET="dailies", R2_ACCESS_KEY_ID="testing", R2_SECRET_ACCESS_KEY=SECRET,
               R2_PROVIDER="Other")
    card = tmp_path / "card" / "DCIM"
    card.mkdir(parents=True)
    (card / "IMG_9001.MOV").write_bytes(os.urandom(3 * 1024 * 1024))
    (card / ".DS_Store").write_bytes(b"x")

    def ingest(*extra):
        receipt = tmp_path / "receipt.json"
        p = subprocess.run([sys.executable, "-m", "dailies_cloud", "ingest", str(tmp_path / "card"), "--to", "r2",
                            "--receipt", str(receipt), *extra], env=env, capture_output=True, text=True, timeout=300)
        return p, json.loads(receipt.read_text()) if receipt.exists() else None

    p, rc = ingest()
    assert p.returncode == 0, p.stdout + p.stderr
    assert "SAFE TO FORMAT" in p.stdout
    assert rc["safe_to_format"] and [f["path"] for f in rc["files"]] == ["IPhone ProRes/IMG_9001.MOV"]
    assert rc["files"][0]["r2"] == "verified"

    # the same card again: nothing uploaded, still proven
    p, rc = ingest()
    assert p.returncode == 0 and "in R2 already" in p.stdout and rc["safe_to_format"]

    # a different file at the same path is a conflict, not an overwrite
    (card / "IMG_9001.MOV").write_bytes(os.urandom(3 * 1024 * 1024))
    (tmp_path / "receipt.json").unlink()
    p, rc = ingest()
    assert p.returncode != 0 and "do not format" in p.stderr
    assert rc["files"][0]["r2"] == "conflict" and not rc["safe_to_format"]
