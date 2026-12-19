"""Check one or more local Mugshot archives without extracting photos."""
import json
import sys
from pathlib import Path
from zipfile import ZipFile


def check(path):
    with ZipFile(path) as z:
        def read(name):
            return json.loads(z.read(name))

        meta = read("metadata.json")
        if meta.get("sessionType") == "photos":
            manifests = sorted(n for n in z.namelist() if n.startswith("rear/") and n.endswith("/manifest.json"))
            if not manifests:
                raise ValueError("no photo manifests")
            print(Path(path).name, "rear photos")
            for name in manifests:
                manifest = read(name)
                photos = manifest["photos"]
                for photo in photos:
                    z.getinfo(photo["path"])
                    for crop in photo.get("eyeCrops", {}).values():
                        z.getinfo(crop)
                print(manifest["purpose"], len(photos), "of", manifest["plannedPhotos"], "photos")
            return
        width, height = meta["depthSize"]
        frames = meta["frames"]
        times, skew, filtered, tracked = [], [], 0, 0
        max_error = 0
        hits = [0] * 13
        for index in range(1, frames + 1):
            base = f"frames/{index:06d}"
            f = read(base + ".json")
            z.getinfo(f["calibration"])
            z.getinfo(base + ".jpg")
            if z.getinfo(base + ".depth.f32").file_size != width * height * 4:
                raise ValueError(f"{base} depth length")
            rgb, depth = f["rgbPTS"], f["depthPTS"]
            times.append(rgb["value"] / rgb["timescale"])
            skew.append(abs(depth["value"] / depth["timescale"] - times[-1]))
            filtered += f["filtered"]
            if "coverageRegion" in f:
                hits[f["coverageRegion"]] += 1
            if not f.get("faceTracked"):
                continue
            tracked += 1
            if z.getinfo("frames/" + f["faceVertices"]).file_size != meta["vertexCount"] * 12:
                raise ValueError(f"{base} vertex length")
            a, b, c = f["cameraToWorld"], f["faceToCamera"], f["faceToWorld"]
            for i in range(4):
                for j in range(4):
                    value = sum(a[i][k] * b[k][j] for k in range(4))
                    max_error = max(max_error, abs(value - c[i][j]))
        if tracked:
            if max_error > 1e-4:
                raise ValueError(f"inconsistent pose matrices, max residual {max_error}")
            if z.getinfo("topology/uv.f32").file_size != meta["vertexCount"] * 8:
                raise ValueError("UV length")
            if z.getinfo("topology/triangles.u32").file_size != meta["triangleCount"] * 12:
                raise ValueError("index length")
        if meta.get("mode") == "ARKit":
            if meta.get("sessionType") == "expressions":
                segments = read("expressions.json")["segments"]
                if sum(s["lastFrame"] - s["firstFrame"] + 1 for s in segments) != frames:
                    raise ValueError("expression frame counts")
            elif [r["accepted"] for r in read("coverage.json")["regions"]] != hits:
                raise ValueError("coverage counts")
            if tracked != meta["trackedFrames"]:
                raise ValueError("tracking count")
        duration = times[-1] - times[0]
        print(Path(path).name, meta.get("mode", "AVFoundation"))
        print("RGB", meta["rgbSize"], "depth", meta["depthSize"])
        print(frames, "pairs,", round(duration, 3), "s,",
              round((frames-1)/duration, 2) if duration else None, "fps")
        print("filtered", filtered, "incomplete", meta.get("incompleteCallbacks"),
              "busy", meta.get("busyCallbacks"), "tracked", tracked)
        print("skew >1 µs", sum(s > 1e-6 for s in skew),
              "max ms", round(max(skew)*1000, 3))
        if tracked:
            print("coverage", hits, "max pose residual", max_error)


if __name__ == "__main__":
    if not sys.argv[1:]:
        sys.exit("usage: uv run benchmark.py scan.zip [second.zip ...]")
    for archive in sys.argv[1:]:
        check(archive)
