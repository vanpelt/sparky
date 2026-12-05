"""VFS cache limits: the cap follows free disk space instead of a fixed size."""

from collections import namedtuple
from pathlib import Path

import dailies_cloud as dc

GiB = dc.GiB
Usage = namedtuple("Usage", "total used free")


def flags_with_free(monkeypatch, tmp_path: Path, free: int, held: int = 0, **kw) -> list[str]:
    monkeypatch.setattr(dc.shutil, "disk_usage", lambda p: Usage(free * 4, free * 3, free))
    monkeypatch.setattr(dc, "dir_bytes", lambda p: held)
    return dc.cache_limit_flags(tmp_path / "cache", kw.get("max_size", "auto"), kw.get("min_free", dc.CACHE_MIN_FREE))


def test_auto_cap_is_a_quarter_of_free_space(monkeypatch, tmp_path):
    assert flags_with_free(monkeypatch, tmp_path, 22 * GiB) == [
        "--vfs-cache-max-size", "5G", "--vfs-cache-min-free-space", "10G"]


def test_auto_cap_tops_out_at_50g(monkeypatch, tmp_path):
    assert flags_with_free(monkeypatch, tmp_path, 2000 * GiB)[:2] == ["--vfs-cache-max-size", "50G"]


def test_auto_cap_counts_what_the_cache_already_holds(monkeypatch, tmp_path):
    (tmp_path / "cache").mkdir()
    # 2 GiB free, but the cache already holds 18 GiB it could give back: 25% of 20 GiB
    assert flags_with_free(monkeypatch, tmp_path, 2 * GiB, held=18 * GiB)[:2] == ["--vfs-cache-max-size", "5G"]


def test_auto_cap_is_at_least_1g(monkeypatch, tmp_path):
    assert flags_with_free(monkeypatch, tmp_path, 100 * dc.MiB)[:2] == ["--vfs-cache-max-size", "1G"]


def test_explicit_and_off(monkeypatch, tmp_path):
    assert flags_with_free(monkeypatch, tmp_path, GiB, max_size="30G", min_free="off") == ["--vfs-cache-max-size", "30G"]
    assert flags_with_free(monkeypatch, tmp_path, GiB, max_size="off", min_free="512M") == [
        "--vfs-cache-min-free-space", "512M"]


def test_profiles_carry_no_fixed_cache_cap():
    for name, p in dc.PROFILES.items():
        assert "--vfs-cache-max-size" not in p["flags"], name
