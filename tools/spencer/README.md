# Spencer, Iowa

Open [The view from my childhood](https://cvp.sh/sparky/tools/spencer/) or open `index.html` locally. All graphics and sound are generated locally. No photos are served.

Drag across the scene to look around. Scroll to zoom or use Scene settings. Double-click to recenter. Click the symbols under the clock to jump to midnight, sunrise, midday or sunset. A fresh tab opens at 4:45 p.m. on December 1, 1988, the winter we moved to Spencer. Reset scene returns to that first sunset. Day, Week and Month each show one sunrise and sunset per cycle. At midnight the date advances one day, seven days or one calendar month. The monthly calendar remembers the original day through short months.

A new tab starts in Week at 8×. Each week takes three seconds, so 53 weeks take 2 minutes 39 seconds plus nine seconds per automatic storm. At 1× each cycle lasts 24 seconds. Day starts at 1× and goes up to 16×, Week goes up to 8×, and Month starts at 2× and goes up to 4×. Use the − and + controls or keys, and click the rate to restore 1×. Each mode remembers its speed. Reloading restores the calendar, playback and scene settings when session storage is available. Sound always starts muted. Unmute on a summer evening to hear the crickets. They go quiet during storms. Select Now in settings to return to Spencer time.

**Parallax drift** in Scene settings moves the camera in a slow circle around your chosen viewpoint. The slider controls the size of the circle, starting at 20%. Each loop takes 32 seconds, even when the calendar is paused. Drag to move the center or move the mouse to look around. Set the slider to zero to keep only manual movement. Turning off Ambient motion or enabling the system’s Reduce Motion preference disables drift, even if the tab has a saved setting.

On supported phones, turn on **Tilt to look** in Scene settings and allow motion access if prompted. Hold the phone at a comfortable angle, then turn it slightly to look around. Recenter sets a new neutral angle. Tilt works with the drift slider at zero, and touch and mouse movement still work with both effects on. The page uses orientation locally and does not save sensor readings or enable tilt on reload.

## Storm patrol

Type `storm` or select Storm patrol in settings to call up fresh weather in the current season. Use `springstorm`, `summerstorm`, `fallstorm` (or `autumnstorm`) and `winterstorm` to switch seasons and start the storm together. Watch for the leading edge of the clouds, slanting rain, hail bouncing on the lawn, drops on the window and winter thundersnow. Unmute to hear the delay between the lightning and thunder. These visits run for 22–26 seconds even when summoned from a still scene. Escape or Clear skies ends the storm early.

One short storm is scheduled on a random spring, summer or autumn date per calendar year. It holds the calendar briefly, then playback continues. The schedule and years already seen are saved for the tab. Reduced motion skips the annual storm and softens the light and precipitation in storms you request.

## Other visits

Speed run from now jumps to today in Spencer and cycles through spring grazing, summer crops, the Fourth of July, autumn crops, harvest grazing and winter. One circuit takes 55 seconds at 1× plus any storm. Click a season or scrub the day to leave the tour. Corn and soy alternate every March 1. The settings panel includes crop and paint choices, a date picker and shortcuts to the fireworks and herd. Fireworks appear from 9:30 p.m. until midnight on July 3–5 in Day, during the week containing July 4 in Week, and during July in Month. CoCo visits briefly once per season, tracked by tab. Select 🐶 next to Storm patrol or type `coco` for a visit on demand. Tap CoCo while she’s out to play. Select 🐱, type `smokey` or tap the date four times to summon Smokey. Birds fly near the tree about every four simulated hours during daylight, with at least four real seconds between attempts at faster speeds. A cardinal occasionally banks close to the kitchen window, at most once in a given season per tab.

For the Pleiades, try February 15 around 10:30 p.m. Central with low cloud cover. In December try 2 a.m. The camera looks due west from Spencer (43.14° N, 95.15° W). [Seven members of M45](https://atlas.starparty.ca/asterisms/pleiades-seven-sisters) are projected from their [local directions](https://aa.usno.navy.mil/faq/alt_az), using Central time, [mean sidereal time](https://aa.usno.navy.mil/faq/GAST) and first-order precession from J2000. The field of view is estimated. The pattern is drawn at 2.5 times its angular size for legibility. Haze, cloud cover and [solar twilight](https://aa.usno.navy.mil/faq/sun_approx) soften the stars. The rest of the sky is illustrative.

When the scene has focus, use Space to play, Left/Right for ten-minute jumps, Up/Down for seasons and 0 to center.

## Changing the view

- `land.js` paints four transparent planes. The reference frame is 2048 × 1152 with 256 units of horizontal and 144 of vertical overscan. Move the tower in town(), adjust the branch calls in tree(), and change the palettes in leaves and crops. The seeded generator keeps details stable across frames.
- `light.js` shades and composites the planes with WebGL 2. Edit beats to change sky colors at each minute offset from sunrise or sunset. The second and third arguments after p in texcoord() control depth and framing. The 2D fallback simplifies the sky and light.
- `app.js` holds the seasonal clock, camera, weather, particles and synthesized sound. Each season has a representative sunrise and sunset in minutes from local midnight. The light path is artistic, with both dawn and dusk in view.
- `almanac.js` defines the Central Time clock, calendar, crop cycle and session storage. It also defines playback rates, calendar steps and date labels.
- `storm.js` generates cloud banks, lightning channels, precipitation and the annual storm schedule. The thunder and wind are synthesized in `app.js`.
- `yard.js` draws the animated animals and fireworks.
- `style.css` and `index.html` contain the controls. There is no build step.

Run `pnpm test` for calendar and playback smoke tests. Run `pnpm run standalone /tmp/Spencer-Iowa.html` to produce a standalone `Spencer-Iowa.html` with the same controls and rendering.
