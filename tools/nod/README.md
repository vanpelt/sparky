# Nod

A native macOS remote for the DJI Osmo Pocket: a live view of what the camera
sees, and the gimbal under your pointer. Pan, tilt, zoom, record.

```bash
./bundle.sh                 # build Nod.app and open it
open .build/Nod.app --args --demo   # straight into the demo camera
```

Needs Xcode 26+ (it builds with SwiftPM; `bundle.sh` wraps the binary in an
app bundle so Bluetooth and Local Network permissions work).

## Using it

**Try the Demo** first — no camera needed. It starts a pretend Pocket on
localhost that speaks the real protocol and streams a desert at dusk you can
look around in.

**Connect Camera** runs three steps:

1. **Wake the camera** over Bluetooth, the way DJI Mimo does. The camera may
   ask you to confirm on its screen. Its Wi-Fi comes up about 20 s later.
2. **Join its Wi-Fi.** While paired, Nod asks the camera for its network name
   and password (the camera hands both over, as it does to Mimo), then asks
   you once whether to switch; after that it switches on its own. You never
   type the password. Disconnecting puts your Mac back on the network it came
   from. (Joining through CoreWLAN needs Location access, which is how macOS
   gates network names; without it Nod falls back to `networksetup`.)
3. **Say hello** — the UDP handshake on `192.168.2.1:9004`. Quit DJI Mimo
   first; the camera only talks to one app.

| To | Do |
|---|---|
| Look around | Drag the picture, use the joystick, or arrow keys / WASD |
| Go faster / finer | Hold Shift / Option |
| Zoom | Scroll, pinch, `+` `−` `0`, or the 1× 2× 4× chips; double-click toggles 2× |
| Record | Space |
| Photo | Return |
| Choose where photos and clips go | The save-to button left of the shutter: this Mac, the camera, or both |
| Save a still to this Mac regardless | ⌘S |
| Level the horizon | L, or click the attitude dial |
| Grid | G |

Controls fade when the pointer rests.

**A sharper picture over USB.** Plug the camera into the Mac and choose
*Webcam* when it asks. The Wi-Fi link keeps working for pan, tilt and
settings, and Nod takes the picture from USB instead — up to 3840×2160 at 30
fps, against 1280×720 over Wi-Fi. A source button appears in the status bar
to switch back. Stills and Mac recordings are made from whichever picture is
showing, so over USB they are 4K.

**Where things are saved.** By default Nod keeps photos and clips on the Mac:
stills (HEIC) in `~/Pictures/Nod`, clips in `~/Movies/Nod`. These are the live
view (720p over Wi-Fi, up to 4K over USB), clips re-encoded as HEVC and without
sound — not the camera's own files.

**Full-quality recordings, wirelessly.** When a clip recorded on the camera
ends — started from Nod or from the camera's own button — Nod finds it in the
camera's file list and copies the original into `~/Movies/Nod` over Wi-Fi
(about 40 MB/s here). So *Save on the Camera* gives you the camera's real 4K
file on the Mac a moment after you stop. Turn this off under the save-to
button ("Copy Camera Recordings to This Mac"). "Then Delete Them from the
Camera" (off by default) frees the camera's storage once the copy is verified.

**Click to focus.** Click the picture and the camera is asked to focus there.

**Zoomed stills keep their size.** Zooming the preview crops the frame, so a
2× still would have a quarter of the pixels. Nod scales the crop back up to
the full frame with VideoToolbox's super-resolution model (macOS 26+; about
two seconds a still, and macOS fetches the model the first time), falling
back to its fast scaler and then to Lanczos. Zoomed *recordings* are not
cropped at all: clips always hold the whole frame. Choose
*Save on the Camera* (or *Both*) to roll the camera itself. Everything shot
appears on a shelf above the attitude dial, marked with where it went; click
one to show it in Finder.

## What's proven and what isn't

Built from the protocol documented by
[DJI-Wifi-Connect](https://github.com/sniffingpickles/DJI-Wifi-Connect) for the
Pocket 3, DJI's command names from
[dji-firmware-tools](https://github.com/o-gs/dji-firmware-tools), and the media
and mode notes in [Osmosis](https://github.com/KonradIT/osmosis) — then checked
against a real **Pocket 4**:

- **Works on the Pocket 4:** Bluetooth wake, handshake, telemetry (attitude,
  battery, camera state) and gimbal speed commands.
- **Video:** the Pocket 4 streams 1280×720 **HEVC**, not the Pocket 3's H.264,
  with a private NAL (type 63) ahead of each frame. Nod detects either codec.
  HEVC decoding is verified on a stream captured from the camera; the first
  keyframe can take about five seconds to arrive after connecting.
- **Zoom is preview zoom** — Nod magnifies the picture; the recording is
  unaffected. The camera's own zoom command isn't in the known protocol.
- **Record on the camera** is DJI's "Do Record" (`0x02/0x02`, 1 = start, 0 =
  stop); confirmed. The Pocket 3 reference's `0x20`/`0x21` are really "Scene
  Mode Set/Get".
- **Photo on the camera** is "Do Capture Photo" (`0x02/0x01 [01]`), which a
  camera in video mode refuses with `D9`. Nod then switches the shooting mode
  to Photo (`0x02/0xE1 [05]`, per the Osmosis/Kaze notes), shoots, and
  switches back. That sequence has not been tried on the camera yet.
- **Originals over Wi-Fi.** The file list is `0x00/0x26` (answered in `0x00/0x27`
  chunks) and files come from the camera's lighttpd at
  `http://192.168.2.1/v2?storage=1&path=DCIM/…` (storage 1 = built-in memory,
  0 = card), no authentication, ranges supported. Confirmed on the Pocket 4 in
  shooting mode, without entering playback: a 13 MB 4K clip copied in 0.3 s.
  The newest clip is picked by file name, so custom naming schemes may confuse
  it. The camera also has FTP on port 21 and a DUML TCP port on 7001, unused.
- **Focus point.** "Focus Region Get" (`0x02/0x31`) replies `00`, x and y as
  floats (0.5, 0.5 at rest), then 14 zero bytes. Click-to-focus sends "Focus
  Region Set" (`0x02/0x30`) with x and y; untested on the camera.
- **Camera state** ("Camera State Info", `0x80`) matches DJI's documented
  layout on the Pocket 4: mode, card inserted, free space and time remaining
  decode sensibly. The recording flag (bits 6–7) is unconfirmed until the
  camera is seen recording.
- **Resolution and frame rate** are read from "Camera Shot Params" (`0x81`,
  bytes 0x0D/0x0E). Confirmed on the Pocket 4 by changing them on the camera:
  resolution 10 = 1080p, 16 = 4K; rate 1 = 24, 3 = 30, 4 = 48, 5 = 50, 6 = 60.
  "Video Format Get" (`0x19`) replies `00, resolution, rate, 00 00 00`, so
  Nod's picker sends "Video Format Set" (`0x18`) as `resolution, rate, 00 00
  00`. The get is confirmed; the set is not yet. Work-mode get (`0x11`) and
  video-quality get (`0x1B`) are refused (code `E0`).
- **Format picker:** "Video Format Set" works on the Pocket 4. It accepts
  1080p and 4K at 24–60 and refuses 2.7K and 4K at 120 with code `EE`.
- **A stalled stream.** The camera sends keyframes rarely and refuses DJI's
  old "Request IFrame" (`0x02/0xB3`). Nod keeps decoding the Wi-Fi stream even
  while the picture comes from USB, so switching back needs nothing. If the
  Wi-Fi picture does stall, Nod first sends the keyframe request Mimo-style
  clients use (`0x09/0xA8` to the video processor; untested here), then opens
  a new session after 3, 8 and 12 s of silence, then falls back to USB or
  gives up with a message.
- **Colour profile** is DJI's "digital filter": byte 0x1F of Shot Params,
  read with "Digital Effect Get" (`0x43`, reply `00, value`) and set with
  "Digital Effect Set" (`0x42`, one byte). Confirmed on the Pocket 4: `3F`
  Normal and `17` D-Log both set successfully. `3C` (assumed HDR) was refused
  with `EE` in webcam mode, where the camera's own menu doesn't offer it.
- **USB webcam mode** presents a UVC camera (1920×1080 and 3840×2160 at
  24/25/30, plus vertical 1080×1920 and 1728×3072) and a USB microphone. The
  Wi-Fi link works alongside it. Confirmed: Nod shows 3840×2160 from USB while
  connected over Wi-Fi. Sound is not recorded yet.
- **Live-view resolution** over Wi-Fi is 1280×720 and nothing documented
  raises it. The only wireless route to 1080p is the camera's RTMP livestream
  mode (set up over Bluetooth; the camera joins your network and pushes to a
  server), which Moblin supports for the Pocket 4. *Camera › 1080p Livestream
  Experiment…* tries it: Nod sets the camera streaming over Bluetooth and
  opens `ffplay` as the viewer, with arrows that send gimbal speeds over
  Bluetooth. Untested — it exists to learn the delay and whether control
  survives. For a sharp picture use USB; for a sharp recording, record on the
  camera and let Nod copy the original.
- **Deleting from the camera** is `0x00/0x28` with the file's handle (in the
  list record, 10 bytes before its `19 06` tag; the size is 14 bytes before).
  On a Pocket 4 handles are `0x40100000 + shot number × 0x40`. Confirmed: a
  throwaway clip was copied, deleted (`00 00`), and a fresh listing showed
  only that clip gone. Nod deletes only when the copy's size matches the
  listed size and the handle fits the other files' pattern.
- **Wi-Fi details over Bluetooth:** DJI's "AP SSID Get" (`0x07`) and "AP
  Passphrase Get" (`0x0E`) in the Wi-Fi set both work on the Pocket 4 once
  paired; replies are `return code, length, text`.
- **Gimbal axes:** on the Pocket 4 the speed command and the attitude push are
  both ordered pitch, roll, yaw. The Pocket 3 reference has yaw first; Nod uses
  the Pocket 4 order, so a Pocket 3 may need them swapped back.
- **Level** drives tilt toward 0° using attitude feedback; it reverses once if
  the angle is getting worse, then gives up. Not yet tried on the camera.
- After an unclean exit the camera ignores new handshakes for several seconds.

## Debugging a camera

```bash
swift run nod-probe                       # against the mock
swift run nod-probe 192.168.2.1           # against a camera you're on Wi-Fi with
swift run nod-probe 192.168.2.1 --seconds 20 --still --raw out.raw --dump out.bin
swift run nod-probe --decode out.bin frame.png      # decode a saved stream offline
swift run nod-probe 192.168.2.1 --ask 02:19         # send a command, print the reply
open .build/Nod.app --args --connect --ask 02:19@3  # same, but Nod wakes the camera first; replies go to camera.log
```

Prints packet counts by frame type, every DUML command the camera pushes, and
decoded attitude/battery — the first thing to run if the Pocket 4 behaves
differently.

## Layout

```
Sources/NodKit/      no UI; reusable
  DUML.swift         DUML packets, CRCs, the 8-byte UDP frame
  DJILink.swift      handshake, ACK windows, keep-alives, gimbal + camera commands, telemetry
  AnnexB.swift       splits the byte stream into NAL units
  VideoDecoder.swift H.264/HEVC access units → VideoToolbox → pixel buffers
  BLEWaker.swift     Bluetooth pairing that switches the camera's Wi-Fi on
  MediaList.swift    the camera's file list, download URLs and delete request
  BLELivestream.swift  the camera's RTMP livestream mode, set up over Bluetooth
  MockCamera.swift   a fake Pocket: same protocol, VideoToolbox-encoded synthetic scene
  UDPSocket.swift    BSD socket with a receive thread
Sources/NodApp/      SwiftUI
  Rig.swift          the one model: connection, telemetry, input shaping
  VideoPipeline.swift  decoded frames → AVSampleBufferDisplayLayer, stills
  WiFi.swift         find and join the camera's network (CoreWLAN)
  USBCamera.swift    the camera as a UVC webcam: the high-resolution picture source
  StreamLab.swift    the 1080p livestream experiment window
  Capture.swift      save-to target, Mac movie recorder, captures, camera.log
  StillEnhancer.swift  upscales zoomed stills to full size; writes HEIC
  Viewfinder.swift, Controls.swift, WelcomeView.swift, GimbalGlyph.swift
  Tour.swift         `Nod --tour <dir>`: self-driving demo that saves snapshots
Sources/NodProbe/    the nod-probe CLI
Scripts/make-icon.swift   draws Resources/AppIcon.png
```

Not affiliated with DJI.
