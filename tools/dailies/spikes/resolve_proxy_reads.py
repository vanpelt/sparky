"""M0 Resolve spike: linked proxies vs proxy-first, measuring how much of each original Drive materialises."""
import os, sys, time, json, subprocess
API = "/Library/Application Support/Blackmagic Design/DaVinci Resolve/Developer/Scripting"
os.environ.setdefault("RESOLVE_SCRIPT_API", API)
os.environ.setdefault("RESOLVE_SCRIPT_LIB", "/Applications/DaVinci Resolve/DaVinci Resolve.app/Contents/Libraries/Fusion/fusionscript.so")
sys.path.append(os.path.join(API, "Modules"))
import DaVinciResolveScript as dvr

M = os.path.expanduser("~/Library/CloudStorage/GoogleDrive-<account>/My Drive")
P = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxies")
ORIG = {
    "IMG_1050": f"{M}/IPhone ProRes/IMG_1050.MOV",
    "IMG_1054": f"{M}/IPhone ProRes/IMG_1054.MOV",
    "DJI_0061": f"{M}/DJI Device/OsmoPocket4JP/20261129/DJI_20261129155910_0061_D.MP4",
}
PROXY = {"IMG_1050": f"{P}/IMG_1050.mov", "IMG_1054": f"{P}/IMG_1054.mov", "DJI_0061": f"{P}/DJI_20261129155910_0061_D.mp4"}
NAME = "Dailies M0 spike"

def du():
    out = {}
    for k, p in ORIG.items():
        out[k] = round(os.stat(p).st_blocks * 512 / 1e6, 1)
    return out

def connect():
    for _ in range(90):
        r = dvr.scriptapp("Resolve")
        if r and r.GetProjectManager(): return r
        time.sleep(2)
    sys.exit("no Resolve")

r = connect()
pm = r.GetProjectManager()
cmd = sys.argv[1]
if cmd == "du":
    print(json.dumps(du()))
elif cmd == "setup":
    cur = pm.GetCurrentProject()
    print("current project before:", cur.GetName() if cur else None)
    proj = pm.LoadProject(NAME) or pm.CreateProject(NAME)
    assert proj and proj.GetName() == NAME, "could not open scratch project"
    proj.SetSetting("timelineFrameRate", "29.97")
    mp = proj.GetMediaPool(); root = mp.GetRootFolder()
    print("du before import", du())
    linked = mp.AddSubFolder(root, "linked"); mp.SetCurrentFolder(linked)
    t = time.time()
    items = mp.ImportMedia([ORIG["IMG_1050"], ORIG["DJI_0061"]])
    print(f"imported originals in {time.time()-t:.1f}s:", [i.GetName() for i in items])
    for i in items:
        key = "IMG_1050" if "IMG" in i.GetName() else "DJI_0061"
        print("  LinkProxyMedia", key, i.LinkProxyMedia(PROXY[key]))
    pf = mp.AddSubFolder(root, "proxy-first"); mp.SetCurrentFolder(pf)
    items2 = mp.ImportMedia([PROXY["IMG_1054"]])
    print("imported proxy:", [i.GetName() for i in items2])
    print("  LinkFullResolutionMedia", items2[0].LinkFullResolutionMedia(ORIG["IMG_1054"]))
    time.sleep(5)
    print("du after import+link", du())
    mp.SetCurrentFolder(linked)
    tl1 = mp.CreateTimelineFromClips("M0 linked", items)
    mp.SetCurrentFolder(pf)
    tl2 = mp.CreateTimelineFromClips("M0 proxy-first", items2)
    print("timelines", bool(tl1), bool(tl2))
    time.sleep(5)
    print("du after timelines", du())
elif cmd == "props":
    proj = pm.GetCurrentProject(); mp = proj.GetMediaPool()
    for f in mp.GetRootFolder().GetSubFolderList():
        for c in f.GetClipList():
            p = c.GetClipProperty()
            keep = {k: p.get(k) for k in ["File Name", "File Path", "Proxy", "Proxy Media Path", "Input Color Space", "Gamma Notes", "Resolution", "Frames", "Video Codec", "Audio Codec", "Audio Ch", "Start TC"]}
            print(f.GetName(), json.dumps(keep))
elif cmd == "timeline":
    proj = pm.GetCurrentProject()
    want = sys.argv[2]
    for i in range(1, proj.GetTimelineCount() + 1):
        tl = proj.GetTimelineByIndex(i)
        if tl.GetName() == want: print("set", proj.SetCurrentTimeline(tl))
    print("current:", proj.GetCurrentTimeline().GetName())
