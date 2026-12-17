"""Enrichment's own logic, without Drive or models: which files count, what waits, what the description keeps."""

import datetime as dt
import json

import pytest

import dailies_cloud as dc
import enrich


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("DAILIES_CLOUD_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def test_originals_and_proxies():
    assert enrich.is_original("a7V_0245.MP4")
    assert enrich.is_original("C0001.MP4")
    assert enrich.is_original("IMG_1048.MOV")
    assert enrich.is_original("DJI_20261129155910_0061_D.MP4")
    for proxy in ("a7V_0245S03.MP4", "C0001M01.XML", "DJI_20261129155910_0061_D.LRF"):
        assert not enrich.is_original(proxy)
    assert enrich.proxy_names("a7V_0245.MP4")[0] == "a7V_0245S03.MP4"
    assert enrich.proxy_names("DJI_20261129155910_0061_D.MP4") == ["DJI_20261129155910_0061_D.LRF"]


def rec(text=""):
    return {"vision": {"title": "Dog on a beach", "summary": "A dog runs.", "setting": "outdoor beach",
                       "shot": "wide, handheld", "tags": ["beach", "dog"]},
            "transcript": {"text": text}}


def test_description_keeps_what_others_wrote_and_replaces_its_own():
    first = enrich.description_text(rec("Go get it!"), "Shot for Mom")
    assert first.startswith("Dog on a beach\n") and "Said: “Go get it!”" in first
    assert first.endswith("Shot for Mom") and enrich.MARK in first
    again = enrich.description_text(rec(), first)
    assert again.count(enrich.MARK) == 1 and "Go get it" not in again and again.endswith("Shot for Mom")


def test_long_transcripts_are_cut():
    d = enrich.description_text(rec("word " * 2000), None)
    assert "…”" in d and len(d) < 4000


def test_received_waits_for_the_proxy_and_skips_proxies(home):
    now = dt.datetime.now(dt.timezone.utc)
    old = (now - dt.timedelta(minutes=5)).isoformat()
    new = now.isoformat()
    lines = [{"received": old, "name": "a7V_0001.MP4", "drive_path": "a7v/a7V_0001.MP4"},
             {"received": old, "name": "a7V_0001S03.MP4", "drive_path": "a7v/a7V_0001S03.MP4"},
             {"received": new, "name": "a7V_0002.MP4", "drive_path": "a7v/a7V_0002.MP4"}]
    (dc.receive_dir() / "received.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    todo, cursor = enrich.pending_from_received(0, settle_s=90)
    assert todo == ["a7v/a7V_0001.MP4"]  # the proxy isn't a clip; the newest waits for its proxy
    todo, cursor2 = enrich.pending_from_received(cursor, settle_s=0)
    assert todo == ["a7v/a7V_0002.MP4"] and cursor2 > cursor
    assert enrich.pending_from_received(cursor2, settle_s=0) == ([], cursor2)


def test_local_day():
    assert enrich.local_day({"recorded": "nonsense"}) is None
    day = enrich.local_day({"recorded": "2026-12-17T02:28:44Z"})
    assert day in ("2026-12-16", "2026-12-17")  # depends on this machine's time zone


def test_titles_are_short_and_never_generic():
    assert enrich.tidy_title("Scene Description", "A dog runs on a beach. It is windy.") == "A dog runs on a beach"
    assert enrich.tidy_title("one two three four five six seven eight nine ten", "") == \
        "One two three four five six seven eight…"
    assert enrich.tidy_title("Dog on a beach.", "x") == "Dog on a beach"
    assert enrich.tidy_title("Three frames showing a table with a glass", "x") == "A table with a glass"
