# Sutro

Orbit San Francisco’s Sutro Tower in WebGL 2. From the Sparky root, run
`./dev` and open http://127.0.0.1:8000/tools/sutro/. The static page loads its
model and Three.js locally. Use a recent browser with gzip DecompressionStream support.

- Drag to orbit. Scroll or pinch to zoom. Pan with the right mouse button or two fingers.
- Double-click or double-tap a part to move the orbit center there.
- Press 1–4 for Overview, Structure, Crown, and Antennas. R resets the camera.
- Use + and − for zoom, Space for auto orbit, and F for fullscreen where supported.
- Switch between Day, Fog, and Sunset independently of the camera.

The model is a visual reconstruction based on the [official tower tour](https://explore.sutrotower.com/tour).
The hillside, vegetation, cable routes, equipment, and deck dimensions are approximate.
The lighting uses a shadow-casting sun, sky fill and a procedural sky. Fog integrates
density along the view ray up to each surface. These are real-time approximations of
the Blender scene. The sky renders at lower resolution than the steelwork.

## Assets and checks

The gzip asset contains one GLB in meters, Y up. The six tower groups come first,
then station, terrain and woodland. Preserve this order when replacing the model
with `gzip -n -9 -c Sutro.glb > sutro.glb.gz`. The loader accepts both compressed and
server-decoded responses. The browser modules in vendor are the Three.js 0.180.0
distribution and its OrbitControls, GLTFLoader and BufferGeometryUtils modules,
under the included MIT license.

Check the four presets, drag, wheel, focus, auto orbit, reset, fullscreen and all
three sky modes on wide and narrow screens. Check the browser console for shader
errors. No build step or external API keys are required.
