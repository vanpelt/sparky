# Rig — design

*Working name. Status: prototype written, not yet built or run on hardware (see README.md). 2026-12-03.*

An iPhone app that runs a two-camera rig: a **Sony a7 V** with the **E PZ 18-160** (close-ups,
zoom) and a **DJI Osmo Pocket 4** in the same cage (the wide shot). It keeps the cameras'
settings matched, rolls the Pocket when the Sony rolls, and hands Dailies clips it can line up
(see `tools/dailies/DESIGN.md` on PR #105, where Sony is milestone M2+).

## Wishlist and verdict

| # | Wish | Sony a7 V | Pocket 4 | Verdict |
|---|---|---|---|---|
| 1 | Settings in sync (log, bitrate, WB, fps, shutter) | **Read and write** over Wi-Fi PTP/IP (Sony Camera Remote Command; a7 V added Feb 2026) | **Read** fps, resolution and mode from the status push (if Pocket 4 speaks DJI's published protocol). **No public write command** for any setting | Sony: yes. DJI: check and warn now; set only after reverse-engineering Mimo |
| 2 | Record together, triggered by the Sony's own button | Camera reports record start and stop: BLE remote notification `02 D5 20`/`02 D5 00`, and a property-change event over PTP/IP | Record start/stop over BLE is in DJI's published protocol (`1D/03`). Tested on Action/360, **not on Pocket** | Very likely, **phone only, no relay hardware** |
| 3 | Focus follows the Sony | Focus position is readable over PTP/IP (movie mode only, per a 7RM5 report). It is a lens-step value, not metres | No known focus command over BLE | Last, and probably not worth it (see §5) |

The pleasant surprise: **neither wish 1 nor wish 2 needs the iPhone to join the DJI's Wi-Fi.**
The Pocket's control and status run over BLE. Wi-Fi is only needed for the Sony, and there the
camera joins the iPhone's network, not the other way round.

## 1. What each camera exposes

### DJI Osmo Pocket 4: BLE only

There is no official Osmo SDK, but there are two DJI BLE protocols in the open:

- **DJI's own "R SDK" camera protocol** ([dji-sdk/Osmo-GPS-Controller-Demo][dji-demo]). This is
  what DJI's GPS remote speaks. Frames start `0xAA` with CRC-16 and CRC-32. GATT service `FFF0`;
  write `FFF5`, notify `FFF4`. Officially supported on Action 4, 5 Pro and 6 and Osmo 360;
  **Pocket not listed.** Docs are under DJI's EULA; the demo code is MIT.
  - `00/19` connection request. First pairing shows a code on the camera that you accept; after
    that `verify_mode 0` reconnects silently.
  - `1D/03` record start (0) / stop (1). `1D/04` mode switch. `00/1A` sleep; wake by advertising.
  - `1D/05` subscribe to status with `push_mode 3`. The camera then pushes `1D/02` on every change:
    mode, `camera_status` (`0x03` = recording), resolution, **fps index**, EIS, record time,
    remaining space, battery.
  - `00/11` key report: the remote says "my Record button was pressed".
- **DUML over BLE**, reverse-engineered from Mimo. Frames start `0x55`, CRC-8 then CRC-16.
  [Moblin][moblin] (iOS, Swift, MIT) uses it to pair and to join the camera to Wi-Fi for RTMP
  streaming. Moblin **recognises the Pocket 4** (manufacturer data model bytes `21 00`; Pocket 4
  Pro `DA 00`) and its README says it was tested with one. [lib-osmo-ble][lib-osmo-ble]
  documents the Pocket 3: pairing PIN, Wi-Fi join, livestream config, gimbal telemetry and
  commands, and a ~10 Hz `CameraStatus` blob with no field layout.

Nobody documents a BLE command that **changes a setting**: frame rate, resolution, D-Log M,
bitrate, WB, ISO, shutter or focus. Mimo can change them, so the commands exist; we would have to
capture them (see Spike S5).

Pocket 4 hardware notes: BLE 5.4, Wi-Fi 6, and timecode that DJI says drifts under one frame in
8 hours. The DJI clips in Dailies' 2026-11-29 shoot had timecode about 2 minutes off, so the
Pocket's timecode was never set to anything.

### Sony a7 V: BLE remote + Wi-Fi PTP/IP

- **BLE remote** (the RMT-P1BT protocol; [freemote][freemote], [furble][furble]). Service
  `8000FF00-FF00-FFFF-FFFF-FFFFFFFFFFFF`; write `FF01`, notify `FF02`. Bonded pairing from the
  camera's *Bluetooth Rmt Ctrl* menu.
  - Commands: record down/up `01 0F`/`01 0E`; shutter half and full; AF-On; C1. Zoom T/W
    `02 45 xx`/`02 47 xx` with a speed byte, which drives the PZ 18-160's power zoom. Focus near/far
    `02 6B`/`02 6D`.
  - Notifications on `FF02`: focus `02 3F 20/00`, shutter `02 A0`, **recording
    `02 D5 20` (started) / `02 D5 00` (stopped).** Whether this fires when recording starts from
    the camera's own button is not documented anywhere I could read: Spike S2.
- **Wi-Fi PTP/IP** ([Camera Remote Command][crc], Sony's published PTP extension; the a7 V was
  added in the February 2026 release). Set up under *Access Authen.*: user, password and an SSH
  fingerprint. Sony's C++ SDK runs on Windows, macOS and Linux, not iOS. But
  [RemoteCam][remotecam]'s iPhone app speaks SSH + PTP/IP directly, so a native iOS client is
  proven, and you have your own reverse-engineered client.
  - Covers exposure, WB, focus mode, file format and frame rate, live view (~1024×576, ~8 fps on
    the A7S III), record, and property-change events.
  - Focus position (`FocusPositionCurrentValue`/`FocusPositionSetting`) and zoom position are in
    the SDK. One report says a 7RM5 refuses the absolute set commands over USB and only reports
    focus position in movie mode ([sony-remote PR #3][sony-remote]).
  - The camera talks to **one remote at a time**: close Creators' App.
  - Sony warns that the older "Camera Control PTP 2" commands may stop working on some models
    from 2027. Use the current command set.

## 2. Architecture: the phone is the hub

```
            BLE (bonded)                         BLE (DJI pairing)
 Sony a7 V ───────────────┐            ┌──────────────── Osmo Pocket 4
  FF01/FF02: record, zoom │            │ FFF4/FFF5: record, status push,
  rec-state notifications │  iPhone    │ (settings once reverse-engineered)
                          ├── app ─────┤
 Sony a7 V ───────────────┘            
  Wi-Fi PTP/IP over SSH: settings, events, focus/zoom position, live view
  (camera joins the iPhone's Personal Hotspot, or the UniFi travel router)
```

- **Record relay (wish 2).** Sony `FF02` says "recording started" → app writes `1D/03 start` to
  the Pocket. Both are BLE, and **iOS keeps delivering BLE notifications and accepts writes while
  the app is in the background or the phone is locked** (`bluetooth-central` background mode plus
  state restoration). A Wi-Fi TCP socket gets no such guarantee. So the relay runs on BLE, and
  Wi-Fi is for setup and the monitoring screen. Fallback: the PTP/IP property-change event, with
  the app in the foreground.
- **Start offset doesn't matter.** Expect the Pocket to start somewhere between about 100 and
  400 ms after the Sony. Dailies lines up overlapping coverage in post, by timecode or audio, so
  a frame-accurate start isn't needed, only that both cameras are rolling. Also relay *stop*, and
  show a red banner if one camera is rolling and the other isn't.
- **Settings check (wish 1).** A "rig profile" holds fps, resolution, log, WB K, shutter angle and
  bitrate. Pressing *Match* writes the profile to the Sony over PTP/IP and compares it against the
  Pocket's status push. Until Pocket writes are known, the app tells you what to change on the
  Pocket by hand, and suggests saving it as a Pocket custom mode so it's one tap next time.
- **Timecode.** Set the Sony to Free Run time-of-day (over PTP/IP if the property is writable). If
  the Pocket's timecode can be set from Mimo or a DJI Mic 3, Dailies can line up the two cameras
  by timecode instead of audio. Worth checking in Mimo.
- **Zoom.** The PZ 18-160 is a power zoom, so the app can drive it: zoom presets ("wide to
  waist-up") and a slider, over BLE (`02 45/47 speed`) or PTP/IP.

### Network for the Sony

1. **iPhone Personal Hotspot** (RemoteCam's documented setup): the a7 V joins it as a client
   (*Wi-Fi Connect → Access Point Set*). Nothing else to carry; the phone keeps cellular data.
   The app needs the Local Network permission. Hotspot needs a carrier plan that allows it.
2. **UniFi travel router**: phone and Sony both join it. Use this when the hotspot misbehaves or
   when the Mac running Dailies should also see the camera. No firmware hacking needed.

### When an ESP32 would help

Not for v1. It helps if the relay has to work with **no phone at all**, or if Spike S6 fails: an
ESP32 on the cage, acting as BLE central to both cameras, runs `FF02 → 1D/03` the same way. The
phone app would then only configure it.

**Board: M5StickS3** (K150, about $21). It has an ESP32-S3 (BLE 5; NimBLE holds several central
connections), 8 MB flash and 8 MB PSRAM, a 1.14" 135×240 screen to use as a tally ("● BOTH",
"⚠ POCKET"), two buttons, a speaker, an IMU, a 250 mAh battery and USB-C. It also has a Grove port
(5 V, G9, G10) and a Hat2 header. Neither existing project targets it, but both port easily:

- [M5StickCPlus2_Remote_For_DJI_Osmo][m5-dji]: DJI's camera protocol on the older M5StickC Plus2
  with ESP-IDF. Record, mode, sleep and wake on an Action 5 Pro. The author's own code has no
  stated licence, so use it as a reference and write our own; RigKit's `Osmo*` types are the
  spec.
- [furble][furble]: Sony BLE remote pairing on the M5StickC family (MIT).

The 250 mAh battery won't last a shoot with BLE and the screen on, so run it from the rig's
USB-C power bank. Old StickC Hats (Mini JoyC, EncoderC, 18650C) don't fit the S3.

The CN105 board in the drawer is fine for bench tests if its chip has BLE: ESP32, -C3, -S3 and
-C6 do. Many CN105 adapters use an ESP8266, and neither it nor the ESP32-S2 has BLE.

### A physical zoom rocker

Yes, it's a thing. Sony's own **GP-VPT2BT** grip has a zoom lever that drives power-zoom lenses
over the same BLE remote protocol. But the camera may only take one BLE remote at a time, so a
grip and our relay could fight over it.

Making our own gives variable speed. The BLE zoom commands take a speed byte, `0x10`–`0x8F`, and
`ZoomRocker` in RigKit maps a −1…+1 position onto it (dead zone, curve, 8 steps, and a write only
when the step changes). Two places to put the rocker:

- **On the phone:** done in the prototype, a spring-return slider on the main screen.
- **On the M5StickS3:** a spring-return thumb joystick or zoom rocker on the Grove
  port. G9 and G10 are ADC1 pins on the S3, so one axis is one `analogRead`. The same `ZoomRocker`
  logic, ported to C++, feeds the Sony BLE link the stick already holds for the relay. Use a
  self-centring part: a broadcast-style zoom rocker feels right, and a cheap 2-axis thumbstick
  module works for a first try. The IMU could even do tilt-to-zoom.

### The UniFi Travel Router as the relay

Possible, but riskier than an ESP32. What's known (from [chgeuer/utr][utr], an MIT Rust tool for
the UTR, model `ea06`):

- **SSH:** login `ui`/`ui` at `192.168.29.1`, can be switched on through the UniFi app or API.
  Forum reports say SSH was refused on firmware 6.6.115.
- **Bluetooth:** it has a BLE radio, which Ubiquiti's own management daemon uses: a GATT service
  `69b6a9f0-…` with a NaCl-encrypted shell. A BLE controller can be central and peripheral at
  once, so our relay could share it, if BlueZ or `/dev/hci*` is reachable from the shell.
- **Screen:** 135×240 LCD, the same size as the M5StickC's. `utr` already draws PNGs on it, so it
  could show the tally.
- **Unknown:** SoC and architecture (for cross-compiling), free flash and RAM, whether anything
  outside the config survives a reboot or a firmware update, and whether the shell is root.

Cons: firmware updates will probably wipe it; Ubiquiti's daemon might hold the radio; it's a
bigger box to power on the cage. Pro: one box is both the network (Monitor & Control's router
mode, and PTP/IP for the Match step) and the relay. Worth a 15-minute probe: SSH in and run
`uname -a; cat /proc/cpuinfo; free; df -h; mount; ls /sys/class/bluetooth /dev/hci* 2>&1; ps w | grep -i -e bt -e blue; which bluetoothctl btmgmt hciconfig hcitool python3`.
If `hci0` is there and the root filesystem has a writable overlay that survives reboot, it's
viable. Otherwise use the ESP32.

## 2a. Running beside Sony's Monitor & Control

Sony's [Monitor & Control][mc] (a7 V supported) is a far better monitor than anything we'd build
on PTP/IP live view (~8 fps, 1024×576). So Rig should be a **background companion**: you use
Monitor & Control, and Rig keeps the Pocket in step.

The constraint: **the a7 V takes one Wi-Fi remote at a time**, and Monitor & Control holds it. So
while you're monitoring, Rig has no PTP/IP session with the Sony. That splits Rig's work:

| Work | Link | Runs while you're in Monitor & Control? |
|---|---|---|
| Record relay (Sony rolls → Pocket rolls) | BLE + BLE | **Yes.** `bluetooth-central` background mode wakes Rig for each notification, and it can write to the Pocket. State restoration relaunches it if iOS kills it for memory (not if you swipe it away). |
| Pocket status (rolling, fps, battery, space) | BLE | **Yes**, same mechanism |
| Rig status on screen | Live Activity | **Yes.** A Live Activity in the Dynamic Island and on the lock screen ("● both rolling", "⚠ Pocket stopped", Pocket battery). Rig updates it locally when a BLE event wakes it. Plus a notification banner and haptic on a mismatch. |
| Sony settings check or apply | PTP/IP | **No.** Do it *before* opening Monitor & Control: Rig connects, matches the profile, disconnects. Monitor & Control then shows the same settings. |
| Sony settings changed later in Monitor & Control | – | Rig can't see them. Re-check when you come back to Rig. |

What iOS won't allow: keeping a PTP/IP socket alive in the background, or drawing on top of
another app. iPhone has no split screen. On an **iPad**, Split View or Stage Manager can show
Monitor & Control and Rig side by side, so Rig can stay in the foreground.

Network: Monitor & Control's Bluetooth-pairing route has the iPhone join the **camera's own
access point**, and Sony says to turn Personal Hotspot off. That's fine for Rig in this mode,
since it only needs BLE. Its other route, through a wireless router, works with the UniFi travel
router, and then Rig's PTP/IP step can run on the same network before you hand over.

The unknown is BLE. Monitor & Control pairs with the a7 V over Bluetooth to set up Wi-Fi, and Rig
wants the same camera's BLE **remote** service (`8000FF00…`) for the record notifications. Does
the a7 V allow both at once from the same phone (Spike S6)? If not, the ESP32 earns its place: it
pairs with the Sony as a separate remote, so the camera has the phone (Monitor & Control) and a
remote (the ESP32), and it relays `FF02 → 1D/03` to the Pocket by itself. Rig then only
configures the ESP32 and shows its status.

## Results on the hardware (2026-12-03)

- **S2: yes.** The a7 V notifies `02 D5 20` / `02 D5 00` on `FF02` when its own record button
  starts and stops recording, and the relay fires on it.
- **S1: DUML, not DJI's camera protocol.** The Pocket 4 never answers `00/19`. It pairs over DUML
  (Moblin's request; it answers `00 03` or `00 02`, then pushes once you accept, and `00 01` from
  then on; `00 06` right after a Wi-Fi session closes, and asking again 3 s later works).
- **The Pocket 4 can't be made to record over Bluetooth.** **Do Record** (`02/02`, 1 start, 0
  stop) to `0x08` is answered `00` but nothing records; to the camera (`0x01`) it gets no answer;
  to `0x07` `E0`. `PocketProbe.swift` tried 11 variants on the hardware: other receivers, Moblin's
  clean-up, Mimo's heartbeat, answering the Pocket's own requests (`00/81` with Mimo's "APP"
  blob), Mimo's registration, and the Osmo Nano's Bluetooth handshake. None recorded. The camera
  does answer `02/8E` key reads over Bluetooth (about 15 keys, `PocketKeyScan`), but no key is a
  record switch. DJI's official remote protocol (`0xAA`) needs `FA` in byte 4 of the advert; the
  Pocket 4 advertises `aa 08 21 00 00 …`. Four other projects failed the same way
  ([research/](research/pocket4-bluetooth-record.md)).
- **It records over Wi-Fi, in station mode, on the Sony's network.** Over Bluetooth: `07/48 [01]`
  (answered `00 00`), ~10 s, `07/47` with the length-prefixed SSID and password (answered
  `00 00` then `00 00 00`). The Pocket joins as a client, keeps it across app launches, and
  answers on TCP 7001. Rig finds it with a subnet sweep of 7001, opens Nod's UDP 9004 session
  (TCP 7001 poke, handshake, ~50 Hz acks, 5 Hz `02/8E 00 01 14 00` heartbeat) and sends Do Record
  to `0x01`: `00`, and camera state (`02/80` byte 0) goes `01` idle → `41` starting → `81`
  recording → `C1` stopping → `01`. The Pocket was recording about 1.3 s after the command
  (including up to 1 s of the Mac's command-file polling). `07/39` and `02/E1` got no answer over
  Bluetooth. **Station mode doesn't survive a power cycle**: after one the Pocket answers the
  pair request `00 03` ("waiting") for ~20 s with no prompt on screen, then `00 01` to a repeat;
  Rig repeats it every 3 s, then sends the Pocket back to the network (~25 s more). Untested: a
  WPA3 network, the Personal Hotspot, and whether the session survives the phone sleeping (Rig reconnects before a
  record command if it went quiet).
- **No recording state over Bluetooth**, but over Wi-Fi there is. Over Bluetooth the Pocket pushes
  `00/F1`, `21/06`, `21/08`, `04/38`, `0D/02` (battery) and some requests (`00/74`, `00/81`,
  `00/A6`, `00/DA`, `07/46`), never "Camera State Info" (`02/80`). Over Wi-Fi it pushes `02/80`,
  so Rig shows the Pocket's real state, including its own record button.
- **S3: yes.** Rig finds the a7 V on home Wi-Fi by sweeping the subnet, logs in over SSH and opens
  PTP/IP.

## 3. Spikes (with the hardware, before building the app)

Each answers a yes/no question. All need a real iPhone and both cameras.

| Spike | Question | How | If no |
|---|---|---|---|
| **S1** | Does the Pocket 4 speak DJI's R SDK protocol (`00/19` connect, `1D/03` record, `1D/05` status)? | Port the demo's frame and CRCs to CoreBluetooth; scan for manufacturer data `AA 08 … FA`; connect, accept on the Pocket, toggle record, subscribe to status | Use DUML via Moblin's pairing, and find the record command in an S5 capture |
| **S2** | Does the a7 V notify `02 D5 20` on `FF02` when its **own** button starts recording? | Bond as a BLE remote, subscribe to `FF02`, press the body's record button | Use the PTP/IP property-change event (foreground only), or poll |
| **S3** | Can an iPhone app drive the a7 V over PTP/IP on Personal Hotspot? | Your existing client, or a port of RemoteCam's iOS path: connect with Access Authen; read and write frame rate, record setting, picture profile, WB K, shutter, ISO, timecode; watch events; read focus position in movie mode; drive the PZ 18-160's zoom | Travel router; or USB-C PTP from the phone (a different transport, same commands) |
| **S4** | Can all three links run at once? Sony BLE remote, Pocket BLE and Sony Wi-Fi. | Spikes S1–S3 in one app; record ten takes with the phone locked | Drop the Sony BLE link and use PTP/IP events |
| **S5** | Which BLE commands does Mimo send to change Pocket settings? | Install Apple's **Bluetooth logging profile** on the iPhone, use Mimo to change fps, D-Log M, bitrate, WB and shutter one at a time, take a sysdiagnose, open the HCI log in PacketLogger, decode the `0x55` frames with Moblin's `DjiMessage` parser | If Mimo sets these over Wi-Fi rather than BLE, settings stay manual (checked, not set) |

| **S6** | Can Rig hold the Sony's BLE remote link while Monitor & Control is connected? | Connect Monitor & Control (Bluetooth pairing route), then from Rig in the background subscribe to `FF02` and roll from the body; check that Monitor & Control keeps its connection | ESP32 as a separate BLE remote and relay (§2a) |

S1 and S2 alone decide wish 2. S3 and S5 decide wish 1. S6 decides whether the phone can do it
all alongside Monitor & Control.

## 4. Building it

The prototype is in this folder (README.md has the steps):

- **`RigKit/`**: plain Swift, tested with `swift test`.
  - `OsmoFrame`/`Osmo`: DJI's camera protocol. Both CRCs are checked against a captured frame from
    DJI's demo; the CRC-16 is ARC seeded `0x3AA3` and the CRC-32 is IEEE seeded `0x3AA3`, neither
    with a final XOR.
  - `DUMLFrame`: the older framing, for reading captures.
  - `SonyRemote`: the BLE remote.
  - `SonyPTP`: PTP/IP, ported from RemoteCam (MIT) behind a `PTPIPChannels` protocol.
  - `RecordRelay`, `ZoomRocker`, `RigCheck`: the rig logic, as pure state with no I/O, so an
    ESP32 port can copy it line for line.
- **`App/`**: SwiftUI, XcodeGen and iOS 17.
  - `BLEHub` holds one restorable `CBCentralManager` for both cameras.
  - `SonyRemoteLink` and `PocketLink` are the two BLE links.
  - `SonyWiFi` runs RemoteCam's libssh2 transport (`CamSSH.c`) with `SonyPTP` on top.
  - One screen covers the spikes, a log can be shared, and a local notification fires when the
    cameras disagree.
- **Not yet:** the Live Activity (needs a widget extension target), rig profiles with *Apply*,
  per-take JSON for Dailies, Sony live view, and decoding Sony's PTP events instead of polling
  every 0.5 s.
- **Built, not yet run on the cameras:** RigKit's tests pass (`swift test`), and the app builds,
  signs and installs on an iPhone 17 Pro (2026-12-03). DUML's CRCs are also checked against a
  frame a DJI RS gimbal accepted (from the dji-bte Ronin library). If the Pocket ignores DJI's
  camera protocol, the app falls back to DUML: the pairing Moblin and Nod (`tools/nod`) use on
  this Pocket 4, then Nod's "Do Record" (`0x02/0x02`) and camera-state decoding (`0x02/0x80`,
  `0x81`), all proven over Wi-Fi and untried over Bluetooth.
- **Licences:** RemoteCam's code is MIT (see NOTICES.md). DJI's protocol docs are under DJI's
  EULA, so RigKit is written from them, not copied; one captured frame is used as a test vector.
- **For Dailies:** after each take, log `{take, sony start, pocket start, settings}` to a small
  JSON in iCloud Drive. Dailies can use it to pair the a7 V and Pocket clips into coverage groups
  without guessing.

## 5. Why focus sync is last

- The Sony reports focus as a lens-specific step value, not a distance. Turning it into metres
  needs a calibration table for each lens and each zoom position. The PZ 18-160 is a zoom, so
  that is a 2-D table.
- Nobody has found a BLE command that sets the Pocket's focus.
- The Pocket has a short focal length and a 1" sensor, so its depth of field is already deep at
  wide framing, and its own AF/ActiveTrack keeps the subject sharp. A focus mismatch on the wide
  camera rarely shows.

If S5 turns up a manual-focus distance command, revisit it: lock both cameras' AF onto the same
subject with a Sony AF-On press (BLE `01 15`) plus Pocket subject tracking. That gets most of the
benefit without mapping focal planes.

[dji-demo]: https://github.com/dji-sdk/Osmo-GPS-Controller-Demo
[moblin]: https://github.com/eerimoq/Moblin
[lib-osmo-ble]: https://github.com/yigitkonur/lib-osmo-ble
[freemote]: https://github.com/coral/freemote
[furble]: https://github.com/gkoh/furble
[crc]: https://support.d-imaging.sony.co.jp/app/cameraremotecommand/en/index.html
[remotecam]: https://github.com/RemingtonWilcox/RemoteCam
[sony-remote]: https://github.com/bgrigsby8/sony-remote/pull/3
[mc]: https://helpguide.sony.net/promobile/mc/v1/en/contents/connecting_bluetooth.html
[m5-dji]: https://github.com/theserialhobbyist/M5StickCPlus2_Remote_For_DJI_Osmo
[utr]: https://github.com/chgeuer/utr
