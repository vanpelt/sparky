"""Prefetch: a Resolve timeline's uses as byte ranges to read through the R2 drive."""

import dailies_cloud as dc


def test_prefetch_ranges():
    M = dc.MiB
    size = 1000 * M  # 100 s of footage: 10 MiB a second
    rs = dc.prefetch_ranges(size, 100.0, [(10, 12), (12.5, 14), (50, 51)], pad_s=1, head=4 * M, tail=8 * M)
    assert rs[0] == (0, 4 * M)                    # header
    assert rs[1] == (90 * M, 150 * M + 1)         # 9..15 s: the two close spans read as one
    assert rs[2] == (490 * M, 520 * M + 1)        # 49..52 s
    assert rs[-1] == (992 * M, size)              # trailer (DJI keeps its moov there)
    # no duration known: the whole file
    assert dc.prefetch_ranges(10 * M, None, [(1, 2)], 1, 4 * M, 8 * M) == [(0, 10 * M)]


def test_prefetch_maps_drive_paths_onto_the_r2_drive(monkeypatch):
    monkeypatch.setattr(dc, "is_mounted", lambda mp: True)
    reg = {"/Users/x/r2": {"mountpoint": "/Users/x/r2", "drive_inboxes": ["IPhone ProRes"]}}
    drive = "/Users/x/Library/CloudStorage/GoogleDrive-a@b/My Drive/IPhone ProRes/IMG_1.MOV"
    assert dc.to_mount_path(drive, reg) == "/Users/x/r2/IPhone ProRes/IMG_1.MOV"
    assert dc.to_mount_path("/Users/x/r2/moab/a.MP4", reg) == "/Users/x/r2/moab/a.MP4"
    assert dc.to_mount_path("/Volumes/card/x.MP4", reg) == "/Volumes/card/x.MP4"
