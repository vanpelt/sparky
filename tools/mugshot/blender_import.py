"""Import an ARKit Mugshot ZIP into Blender. Run inside Blender's Python."""
from pathlib import Path
from zipfile import ZipFile
import json
import sys

import bpy
import numpy as np


def read_take(path):
    with ZipFile(path) as z:
        info = json.loads(z.read("metadata.json"))
        if info.get("mode") != "ARKit" or not info.get("trackedFrames"):
            raise ValueError("Select a Tracked or Expressions ZIP with tracked faces")
        triangles = np.frombuffer(z.read("topology/triangles.u32"), "<u4").reshape(-1, 3)
        uv = np.frombuffer(z.read("topology/uv.f32"), "<f4").reshape(-1, 2)
        samples, times, weights = [], [], []
        for i in range(1, info["frames"] + 1):
            prefix = f"frames/{i:06d}"
            frame = json.loads(z.read(prefix + ".json"))
            if not frame.get("faceTracked"):
                continue
            times.append(frame["timestamp"])
            weights.append(frame["blendShapes"])
            samples.append(np.frombuffer(z.read(prefix + ".face.f32"), "<f4").reshape(-1, 3))
    if not samples or len(uv) != info["vertexCount"] or triangles.max() >= len(uv):
        raise ValueError("Invalid or empty tracked geometry")
    names = sorted(set().union(*(w.keys() for w in weights)))
    values = np.array([[w.get(k, 0) for k in names] for w in weights])
    # Face-local meters, rotating +Y up into Blender's +Z up.
    positions = np.stack(samples)[:, :, [0, 2, 1]]
    positions[:, :, 1] *= -1
    if positions.shape[1] != len(uv) or not np.isfinite(positions).all():
        raise ValueError("Invalid face samples")
    return triangles, uv, np.array(times), names, values, positions


def fit_rig(triangles, uv, names, values, positions):
    # Estimate local linear shape deltas. Shrink weakly observed controls.
    x = values - values.mean(axis=0)
    y = positions.reshape(len(positions), -1).astype(float)
    delta = np.linalg.solve(x.T @ x + 0.08 * np.eye(len(names)), x.T @ (y - y.mean(axis=0)))
    neutral = y.mean(axis=0) - values.mean(axis=0) @ delta
    mesh = bpy.data.meshes.new("Mugshot face")
    mesh.from_pydata(neutral.reshape(-1, 3).tolist(), [], triangles.tolist())
    mesh.update()
    layer = mesh.uv_layers.new(name="ARKit")
    for loop in mesh.loops:
        u, v = uv[loop.vertex_index]
        layer.data[loop.index].uv = (float(u), 1 - float(v))
    obj = bpy.data.objects.new("Mugshot performance", mesh)
    bpy.context.collection.objects.link(obj)
    obj.shape_key_add(name="Neutral")
    for name, change in zip(names, delta):
        key = obj.shape_key_add(name=name, from_mix=False)
        key.data.foreach_set("co", (neutral + change).astype(np.float32))
    obj["weakly_observed"] = ", ".join(n for n, span in zip(names, np.ptp(values, axis=0)) if span < 0.1)
    return obj


def import_take(path, target=None):
    """Create a fitted face or animate matching shape keys on a supplied object."""
    faces, uv, times, names, values, vertices = read_take(path)
    obj = target if target is not None else fit_rig(faces, uv, names, values, vertices)
    keys = obj.data.shape_keys
    if not keys:
        raise ValueError("Target must have shape keys")
    if keys.animation_data and keys.animation_data.action:
        raise ValueError("Use an object without an active shape-key action")
    scene = bpy.context.scene
    frames = 1 + (times - times[0]) * scene.render.fps / scene.render.fps_base
    mapped = 0
    for name, series in zip(names, values.T):
        key = keys.key_blocks.get(name) or keys.key_blocks.get(name.replace("Left", "_L").replace("Right", "_R"))
        if key is None:
            continue
        mapped += 1
        for frame, value in zip(frames, series):
            key.value = float(value)
            key.keyframe_insert(data_path="value", frame=float(frame))
    if not mapped:
        raise ValueError("No matching ARKit shape keys")
    scene.frame_end = max(scene.frame_end, int(np.ceil(frames[-1])))
    scene.frame_set(1)
    print(f"Mugshot imported {len(times)} tracked frames and {mapped} controls on {obj.name}")
    return obj


if __name__ == "__main__":
    args = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
    if len(args) != 2:
        raise SystemExit("Pass -- scan.zip new-output.blend")
    output = Path(args[1]).resolve()
    if output.suffix != ".blend" or output.exists():
        raise ValueError("Choose a new .blend filename")
    if not bpy.app.background or bpy.data.filepath:
        raise RuntimeError("Use a fresh background Blender instance for CLI export")
    bpy.ops.wm.read_factory_settings(use_empty=True)
    import_take(args[0])
    bpy.ops.wm.save_as_mainfile(filepath=str(output))
