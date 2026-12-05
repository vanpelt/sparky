"""`resolve.py media` against a fake Resolve project. Run: uv run --with pytest pytest -q"""

import resolve as r


class MPI:
    def __init__(self, path, fps=30.0):
        self.p = {"File Path": path, "FPS": fps}

    def GetClipProperty(self, k):
        return self.p.get(k)


class Item:
    def __init__(self, path, a, b):
        self.mpi, self.a, self.b = (MPI(path) if path else None), a, b

    def GetMediaPoolItem(self):
        return self.mpi

    def GetSourceStartTime(self):
        return self.a

    def GetSourceEndTime(self):
        return self.b


class Timeline:
    def __init__(self, name, video, audio=()):
        self.name, self.tracks = name, {"video": [video], "audio": [list(audio)]}

    def GetName(self):
        return self.name

    def GetTrackCount(self, kind):
        return len(self.tracks[kind])

    def GetItemListInTrack(self, kind, n):
        return self.tracks[kind][n - 1]


class Folder:
    def __init__(self, clips, subs=()):
        self.clips, self.subs = clips, list(subs)

    def GetClipList(self):
        return self.clips

    def GetSubFolderList(self):
        return self.subs


class Project:
    def __init__(self, timelines, root):
        self.t, self.root = timelines, root

    def GetName(self):
        return "Moab"

    def GetTimelineCount(self):
        return len(self.t)

    def GetTimelineByIndex(self, n):
        return self.t[n - 1]

    def GetCurrentTimeline(self):
        return self.t[0]

    def GetMediaPool(self):
        return self

    def GetRootFolder(self):
        return self.root


def test_media_reads_every_timeline_and_the_pool():
    a, b, c = "/Users/x/r2/moab/a.MP4", "/Users/x/r2/moab/b.MP4", "/Users/x/r2/moab/c.MP4"
    t1 = Timeline("Cut 1", [Item(a, 0, 4), Item(a, 5, 9), Item(a, 60, 62), Item(None, 0, 1)], [Item(b, 10, 20)])
    t2 = Timeline("Cut 2", [Item(b, 15, 30)])
    m = r.project_media(Project([t1, t2], Folder([MPI(a), MPI(c)], [Folder([MPI(b)])])))
    assert m["project"] == "Moab" and m["current_timeline"] == "Cut 1"
    # pieces of one clip within 2 s of each other are one span to fetch
    assert m["timelines"][0]["uses"] == [{"path": a, "in": 0, "out": 9}, {"path": a, "in": 60, "out": 62},
                                         {"path": b, "in": 10, "out": 20}]
    assert m["timelines"][1]["uses"] == [{"path": b, "in": 15, "out": 30}]
    assert m["unused_in_pool"] == [c]
