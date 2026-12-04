# Open-source BLE projects and captures: starting/stopping recording on DJI Osmo Pocket 3/4 (and DUML-over-BLE siblings)

Research date: 2026-12-03. About 30 repos were shallow-cloned and grepped (list at the end). "HW-confirmed" means the source says it was tested on a real camera. It does not mean I verified it.

**Bottom line:** I found no open-source project or published capture that starts recording on a Pocket 3, Pocket 4 or Pocket 4 Pro over BLE alone. Four independent groups tried it on Pocket hardware and all failed:
- djibt
- OpenPocketCine
- Cabina
- Action Multicam

Two Mimo HCI captures also failed to show any Pocket capture command going over BLE. Every project that does record on a Pocket sends the standard DUML `0x02/0x02 [01]/[00]` to camera `0x01` over a different link:
- the camera's Wi-Fi datalink (TCP 7001 poke, then UDP 9004), on SoftAP or in station mode, or
- USB-C vendor bulk interface 4.

The **Osmo Nano** is different. It does record over BLE DUML with exactly `0x02/0x02 [01]` sent to `0x01`, after a specific wake/keepalive handshake. Three independent projects confirm this on hardware.

---

## Q1. Do the named projects record over BLE, and with what bytes?

### Takeaway
None of the Pocket-focused projects records over BLE:
- lib-osmo-ble, OsmoBar, Moblin, node-osmo, mopus085, Kaze, PocketStudio, OpenPocketCine, pocket3-control, Pocket+ and Cabina do not.
- Those that record on a Pocket (PocketStudio, Kaze, OpenPocketCine, Cabina, sniffingpickles) send `0x02/0x02` over Wi-Fi UDP or USB.
- Projects that do record over BLE DUML target the Osmo Nano (Action Multicam, nano-dash, GarminOsmoNano, edgecam). shutterlink also claims it for the Osmo Action.

### Cited Findings

**Pocket projects — no BLE record**
- **lib-osmo-ble** (Pocket 3, Node.js):
  - Covers pairing, Wi-Fi and RTMP over BLE only. No record command.
  - Its README says gimbal motor commands are "sent and parsed correctly, but the Osmo Pocket 3 silently ignores them over BLE alone. likely requires active WiFi streaming first."
  - Its key transport finding: DUML only works when written to `fff5` (write-without-response). Writes to `fff3` are silently ignored.
  - [lib-osmo-ble README](https://github.com/yigitkonur/lib-osmo-ble), [PROTOCOL.md](https://github.com/yigitkonur/lib-osmo-ble/blob/main/PROTOCOL.md)
  - coolboy/dji-osmo-ble-protocol is a copy of the same content. [coolboy](https://github.com/coolboy/dji-osmo-ble-protocol/blob/main/PROTOCOL.md)
- **Moblin** (`Moblin/Integrations/Dji/DjiDevice/DjiDevice.swift`):
  - BLE targets: pair `0x0702`; prepare/start/stop stream `0x0802`; configure `0x0102`; Wi-Fi setup `0x0702`.
  - Types: `0x8E0240` (stop/configure), `0xE10240` (prepare), `0x780840` (start).
  - No record command. Moblin issue #554 (Pocket 4P stuck on "Preparing to livestream") is about RTMP only; the reporter says Pocket 4 support needs Moblin 35.5.0.
  - [DjiDevice.swift](https://github.com/eerimoq/moblin/blob/main/Moblin/Integrations/Dji/DjiDevice/DjiDevice.swift), [issue #554](https://github.com/eerimoq/moblin/issues/554)
- **samrat/OsmoBar** (Pocket 3, macOS): BLE is used only for telemetry (`0D/02` battery, `04/05` gimbal) and Wi-Fi AP wake (`53/10`). Camera control goes over USB UVC, with DUML `0x02/0x8E` settings on the Pro path. No BLE record. — [OsmoBar README](https://github.com/samrat/OsmoBar)
- **mopus085-design/dji-pocket-3-control:** Only gimbal control, via BLE pairing check, then camera Wi-Fi, then TCP registration, then UDP session. No recording. — [README](https://github.com/mopus085-design/dji-pocket-3-control)
- **djictl / xaionaro:** Defines `CommandIDTakeRecord = 0x02` in cmd set `0x02`, but nothing in the repo calls it. The CLI only does BLE livestream. — [message_type.go](https://github.com/xaionaro-go/djictl/blob/main/pkg/duml/message_type.go), [xaionaro message_types.md](https://github.com/xaionaro/reverse-engineering-dji/blob/main/mimo/ble/message_types.md)
- **prwhite/djibt** (R-SDK `0xAA` app for Action/360):
  - Explicitly gave up on Pockets: "their capture controls (record/photo/gimbal) are **gated behind a Wi-Fi session, not available over BLE**".
  - Its backlog adds that "canonical capture opcodes `0x01/0x01`, `0x01/0x02`, `0x01/0x7c` sent over BLE got zero camera response; two Mimo BLE sniffs showed no Pocket control traffic". This was a hardware proof-of-concept on a Pocket 3, closed 2026-06-14.
  - [djibt README](https://github.com/prwhite/djibt), [BACKLOG.md](https://github.com/prwhite/djibt/blob/main/BACKLOG.md)

**Pocket projects that record — over Wi-Fi UDP or USB**
- **zqqf16/PocketStudio** (macOS; Pocket 3 on hardware; Pocket 4/4P using the same code path, not hardware-confirmed):
  - Flow: BLE wakes the Wi-Fi AP, the Mac joins the AP, then UDP 9004.
  - `startRecording` = cmd `0x02/0x02` payload `[01]`; `stopRecording` = `[00]`.
  - Sent App(2) → Camera(1, id 0), flags `0x40`. Timelapse/hyperlapse use the shutter `0x02/0x01 [01]/[00]` instead.
  - Its 1 Hz camera heartbeat over UDP is `0x02/0x8E [00 01 14 00]`, the same request this rig got an answer to over BLE.
  - The older DJI-Wifi-Connect record opcodes `0x20/0x21` got no reply on a real Pocket 3 and were dropped.
  - [CameraProtocol.swift](https://github.com/zqqf16/PocketStudio/blob/main/PocketStudio/Core/CameraProtocol.swift), [AGENTS.md §4–5](https://github.com/zqqf16/PocketStudio/blob/main/AGENTS.md), [DJI-Wifi-Connect README](https://github.com/sniffingpickles/DJI-Wifi-Connect)
- **brianmerchant/Kaze-for-DJI** (Pocket 3, iOS + Android):
  - `02/02`: receiver type `0x01`, receiver id 0, cmdType 2 (flags `0x40`); payload `01` = start, `00` = stop. Labelled "CAPTURE_CONFIRMED + PHYSICALLY_CONFIRMED".
  - Sent over the UDP/9004 datalink after a TCP/7001 poke.
  - Acceptance is not proof. Confirm via the `02/80` status, byte 0: `0x01` idle → `0x41`/`0xC1` transition → `0x81` recording.
  - [POCKET3_DUML_PROTOCOL.md §8](https://github.com/brianmerchant/Kaze-for-DJI/blob/main/docs/POCKET3_DUML_PROTOCOL.md)
- **erik-sutton95/OpenPocketCine** (primary test camera Pocket 4 Pro; also Pocket 4 and Pocket 3) — the most direct evidence for Pocket 4:
  - Its BLE handbook says: "`02/02` to the standard camera receiver (`01`) uses `01` to start recording and `00` to stop. **The initial BLE recording experiment received no command replies.**"
  - A later probe on shared Wi-Fi succeeded through TCP 7001 and UDP 9004 with normal session framing. Both commands replied `00`, and the `02/80` status went stopped → recording → stopped.
  - The handbook caveats that this is specific to the tested Pocket 4 Pro firmware.
  - [handbook protocol/ble.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/ble.md) (rendered at [opencapture.org/openpocketcine/docs](https://opencapture.org/openpocketcine/docs/))
- **Dagel4k/cabina** (Pocket 4, PC):
  - README: "DJI settings are **not** applied over the BLE control endpoint (it only acknowledges). They travel as DUML over the camera's **USB-C vendor BULK interface 4** (host address `0x2a`)."
  - Recording = `0x02/0x02`, `[01]` start / `[00]` stop.
  - USB requires sender `0x2a`; "sending from `0x02` gets no reply".
  - Its docs/STATUS.md says `0x02/0x18` over BLE "Ack `00` a los 64 valores ... nunca cambia" (Spanish: acked `00` for all 64 values, never changed anything). PROTOCOL.md calls the BLE `fff5`/DM36X endpoint "only acks (`00`)".
  - This matches this rig's result exactly: `0x02/0x02` sent to receiver `0x08` returns `00` and does nothing.
  - [Cabina README](https://github.com/Dagel4k/cabina), [docs/PROTOCOL.md](https://github.com/Dagel4k/cabina/blob/main/docs/PROTOCOL.md), [docs/STATUS.md](https://github.com/Dagel4k/cabina/blob/main/docs/STATUS.md)
  - Internal conflict: Cabina's [CONTROL.md](https://github.com/Dagel4k/cabina/blob/main/docs/CONTROL.md) calls USB `0x02/0x02 [01]` a **toggle** ("[00] se porta raro" — Spanish: `[00]` behaves oddly). Its README says it is not a toggle.
- **Leeksov/pocket3-control:** Python scaffold with a BLE transport and a `record start` CLI. Its own status says numeric cmd_set/cmd_id are "pending ... Commands raise `CommandUnresolved`", so it is untested. Its iOS Mimo binary analysis names `StartRecordAction` / `record_video_req` and routes through `DJIServicePort{BLE|MFI|USB|UDT|TCP}`, but does not say which port record uses. — [README](https://github.com/Leeksov/pocket3-control), [docs/commands.md](https://github.com/Leeksov/pocket3-control/blob/main/docs/commands.md)
- **FerdiCildiz/pocket-plus** (Pocket 2/3/4/4P, macOS): Records the USB webcam feed to the Mac. "Battery and recording status are read over Bluetooth". It does not start camera recording over BLE. — [README](https://github.com/FerdiCildiz/pocket-plus)

**Projects that do record over BLE DUML**
- **dstrat28/action-multicam-remote** (iOS + Watch + CarPlay, App Store):
  - Support table: Osmo Nano "Yes / HW tested". **Osmo Pocket 3: Support "No", Hardware Tested "Yes"** — tested and rejected.
  - Action 4/5 Pro/6 and Osmo 360 use DJI's R SDK (`0xAA` frames, cmd `0x1D/0x03`).
  - The Nano BLE DUML record path (`djiRecordPackets`) sends App `0x02` → camera `0x01`, flags `0x40`:
    1. `0x01/0x21` empty ("special start video"), or `0x01/0x22` to stop;
    2. `0x02/0x02 [01]` (or `[00]`);
    3. on stop only, also `0x02/0x7C [00]`.
  - Its Nano handshake runs before recording:
    1. `00/2B [04 00]` → `0xF0`
    2. `07/45` SetPairingPIN → `0x07`
    3. `00/2B [01 01]` → `0xF0` (then 1 Hz keepalive)
    4. `53/10 [00 00 00 00]` → `0x1C`
    5. `00/32 [31 31 00 00 00]` → `0x88`
    6. config subscriptions `00/99` → `0x28`
  - [camera-support.md](https://github.com/dstrat28/action-multicam-remote/blob/main/docs/camera-support.md), [DJIExperimentalBLEClient.swift](https://github.com/dstrat28/action-multicam-remote/blob/main/ActionCamRemote/Bluetooth/DJIExperimentalBLEClient.swift), [DJINanoProtocol.swift](https://github.com/dstrat28/action-multicam-remote/blob/main/ActionCamRemote/Bluetooth/DJINanoProtocol.swift)
- **levi2m/nano-dash** (Osmo Nano, Android + PC script; HW-confirmed on one Nano):
  - Record = `02/02`; first payload byte `1` starts, anything else stops.
  - Reply codes: `0` accepted; **`0xD6` USB attached**; `0xDF` already recording. "With USB connected the camera refuses to start recording."
  - Start reply arrives about 550 ms after sending; the `02/80` recording bit sets after 1.15–1.5 s.
  - Its PC script `tools/ble-spike/nano_ble.py` sends: `00/2B 04 00`→`F0`, pair, keepalive `00/2B 01 01`→`F0`, wake `53/10 00000000`→`1C`, then `02/02 01`→`01`.
  - [docs/PROTOCOL.md](https://github.com/levi2m/nano-dash/blob/main/docs/PROTOCOL.md), [nano_ble.py](https://github.com/levi2m/nano-dash/blob/main/tools/ble-spike/nano_ble.py)
- **Gnzlt/GarminOsmoNano** (Garmin watch; "field-tested with an Osmo Nano ... (mode, record, stop, photo)"). Its BLE rules:
  - subscribe the CCCDs of both FFF4 and FFF5;
  - write `01 00` to the FFF4 *value* with response, then wait ~200 ms;
  - space frames ≥120 ms apart;
  - **answer every camera request (flags `0x40`) with flags `0xC0`, same seq — unanswered, the camera drops the link**;
  - send a keepalive every second;
  - `0x02/0x02` is not a toggle.
  - [AGENTS.md](https://github.com/Gnzlt/GarminOsmoNano/blob/main/AGENTS.md)
  - mralexsaavedra/edgecam (Garmin Edge, Nano) does the same. — [edgecam](https://github.com/mralexsaavedra/edgecam)
- **rover1312/shutterlink** (ESP32-C3, "DJI Osmo Action (DUML over BLE)"):
  - Code header claims "Field-tested: pairing + record start/stop".
  - Code sends `0x02/0x02 [01]/[00]` from `0x02` to `0x01`, flags `0x40`, msg-id big-endian.
  - Keepalive is `0x00/0xF1 [00]` to `0x01`. Pairing uses `0x07/0x45` with identifier `"001749319286102"` + `"osmo"`.
  - Weak evidence: its README still says record is `0x0A/0x0D`, and a code comment calls that "drift, no backing". Which Action model was tested is unclear (a comment mentions an Action 2).
  - [dji_camera.cpp](https://github.com/rover1312/shutterlink/blob/main/src/dji_camera.cpp), [README](https://github.com/rover1312/shutterlink)

**Reference frames and reply codes (Osmosis)**
- **KonradIT/Osmosis** (Android; Pocket 3 "Verified on hardware"; documents Pocket 4 / 4 Pro too):
  - Its transport table puts BLE (`fff5`/`fff4`) for "pairing, wake, WiFi credentials, settings" and the UDP datalink for "media list, HTTP offload, control, status".
  - Start record: `0x02/0x02`, App → Camera `0x01`, `cmd_type 0x40`, payload `[01]`. Example DUML frame: `55 0e 04 66 02 01 02 04 40 02 02 01 4e 61`. Stop frame: `55 0e 04 66 02 01 02 04 40 02 02 00 c7 70`.
  - Reply codes: `00` ok; `d8` resource not ready; `d9` wrong state; `df` wrong parameter (also `[01]` while already recording); `e3` bad/missing parameter; `e0` not supported; *no reply* = "receiver does not exist".
  - It warns that on an Xtra Edge Pro, "commands to receiver `0x01` get no reply at all, while pairing, wake and status pushes work normally". That is the same symptom this rig sees on the Pocket 4 over BLE.
  - [MEDIA_PROTOCOL.md](https://github.com/KonradIT/Osmosis/blob/main/MEDIA_PROTOCOL.md)

### Inferences
- This rig's three Pocket 4 results each have a precedent:
  - `0x02/0x02 [01]` → `0x08` returns `00` and does nothing: Cabina's "BLE fff5/DM36X endpoint only acks `00`".
  - → `0x01` gives no reply: OpenPocketCine's "initial BLE recording experiment received no command replies", and Osmosis's "no reply = receiver does not exist" behaviour on Xtra.
  - → `0x07` gives `E0`: wrong receiver.
- Together this strongly suggests the Pocket 4 firmware does not route camera-receiver (`0x01`) commands from the BLE link at all. BLE sessions reach the Wi-Fi module (`0x07`), the DM36X/DM368 processor (`0x08`) and the session endpoints (`0xF0`, `0x1C`, `0x28`, `0x88`).
- The one camera-receiver exchange that does work over BLE — `0x02/0x8E` GET to `0x01` — may be relayed as a cached parameter answer rather than a true camera-dispatcher route. This is speculation; Mimo's Action 6 capture also shows `02/8E 00 01 08 00` → `01` answered over BLE.
- The working recipes for a Pocket 4 are therefore:
  - **(a)** Use BLE only for pairing and credentials:
    1. read the AP SSID/PSK with `07/07` and `07/0E`;
    2. join the camera AP (192.168.2.1);
    3. TCP 7001 poke, then UDP 9004 handshake;
    4. wait for the first 34-byte telemetry window;
    5. send `0x02/0x02 [01]` → `0x01`.
  - **(b)** Station mode (OpenPocketCine Multiview, HW-confirmed on Pocket 4 Pro, Pocket 3 and Nano):
    1. over BLE: `07/48 [01]` → `0x07` (switch to STA), wait about 10 s, then `07/47` (packed SSID + PSK) → `0x07`;
    2. the camera joins the shared network or phone hotspot;
    3. run the same TCP 7001 / UDP 9004 session on the LAN address and send `02/02`.
  - **(c)** USB-C bulk interface 4 with sender `0x2a`. Not practical from an iPhone.
- The Nano works over BLE where the Pocket does not. That points to a product-line difference (the Nano is designed to be a BLE-controlled body), not a missing handshake step on this side. Still, the Nano handshake (`00/2B` session open, keepalive, `53/10` wake, answering camera requests) is cheap to try on the Pocket 4 as a last BLE-only experiment. It is untested on Pocket 4.

### Gaps
- I found no project that tried the full Nano handshake (`00/2B 04 00` → `F0`, 1 Hz `00/2B 01 01`, `53/10` → `1C`, `00/32` → `88`, `00/99` subscriptions, answering every `0x40` request) *and then* `02/02` → `01` on a Pocket 4, with the result written down. The OpenPocketCine note does not list which preconditions its "initial BLE recording experiment" used.
- The Multicam extra frames `0x01/0x21` / `0x01/0x22` ("special start/stop video", empty payload) are untested on Pockets. Multicam itself lists Pocket 3 as tested and unsupported.
- No public Pocket 4 Mimo HCI capture is published. OpenPocketCine and Cabina keep raw captures private.

---

## Q2. Are there BTSnoop/HCI captures or write-ups of DJI Mimo pressing record on a Pocket 3/4 over BLE only?

### Takeaway
No. Every published Mimo HCI analysis says Mimo moves camera control onto Wi-Fi. On Pocket 4, Pocket 3 and Action 6, the captures show only pairing, setup, credential reads and telemetry on BLE. No record or setting writes appear there.

### Cited Findings
- **Cabina** — Pocket 4, Android HCI snoop:
  - "Two tight HCI captures (change resolution in Mimo, then force-close it) show **no resolution command of any kind over BLE** — only pairing, setup (`0x02/0x8e → DM36X` payload `00011c00`, ...) and gimbal telemetry."
  - Conclusion: "camera settings (resolution, recording, live view) travel over the camera's Wi-Fi control channel ... not BLE."
  - Captured Mimo pairing: `APP->WIFI REQ 0x07/0x45 pl = 0f <ident:15B> 04 <pin:4B> 01 01` → reply `00 01` (authorized). A trailing `01 01` was needed for `00 01`; without it the reply was `00 02`.
  - Mimo's follow-ups on cmd set `0x07`: `0xba` (answered `e0` even for Mimo), `0x39`, `0x07`, `0x0e`, `0x0c`.
  - [docs/PROTOCOL.md §3b, §5](https://github.com/Dagel4k/cabina/blob/main/docs/PROTOCOL.md)
- **djibt** — Pocket 3: "two Mimo BLE sniffs showed no Pocket control traffic"; the phone joins the camera AP during Mimo use. — [BACKLOG.md](https://github.com/prwhite/djibt/blob/main/BACKLOG.md)
- **OpenPocketCine** — Action 6, iPhone PacketLogger, Mimo 2.12.0, firmware V01.02.0521. The full BLE startup sequence Mimo sends (app sender `02`, flags `40`):

  | # | Command → receiver | Payload | Reply |
  |---|---|---|---|
  | 1 | `07/45` → `07` | `20 <32B id> 04 <4-digit ASCII PIN>` | `00 01` |
  | 2 | `00/4F` → `48` | `04 00 00 00 00 FF FF FF FF` | — |
  | 3 | `00/2B` → `F0` | `04 00` | `00` |
  | 4 | `00/32` → `88` | `31 31 00 00 00` | 60-byte identity |
  | 5 | `02/8E` → `08` | `00 01 1C 00` | `01 00 01 00 00 01 00`, flags `80` |
  | 6 | `08/79` → `08` | `01` | — |
  | 7 | `02/8E` → `01` | `00 01 08 00` | `00 00 01 08 00 01 01` (param `0008` = RockSteady) |
  | 8 | `07/39` → `07` | `00` | `00 00` (AP mode) |
  | 9 | `00/2B` → `F0` | `01 01` | — |
  | 10 | `07/07` → `07` | `00` | SSID |
  | 11 | `07/0E` → `07` | `00` | password |

  - Then the phone switches to the network session.
  - Transport details: Mimo writes `01 00` only to the FFF4 CCCD (no direct FFF4 "arm" write); MTU is 517; ATT Write Command `0x52` on FFF5.
  - [action-6/bluetooth.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/devices/action-6/bluetooth.md)
- **OpenPocketCine** — Pocket 4 Pro phone-side HCI capture of Mimo livestream. Over BLE: `02/e1 [1a]` → `08`, `07/47` → `07`, `08/78` → `08` (JSON config), then `02/8e [01 01 1a 00 01 01]` → `08` to start and `[01 01 1a 00 01 02]` to end. No record command appears. — [protocol/ble.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/ble.md)
- **xaionaro/reverse-engineering-dji:** Publishes the Wireshark dissector and capture workflow (`adb bugreport` → `FS/data/misc/bluetooth/logs/btsnoop_hci.log`). The published annotated frames cover pairing, Wi-Fi and RTMP only. — [repo](https://github.com/xaionaro/reverse-engineering-dji), [lib-osmo-ble reference/xaionaro-message-types.md](https://github.com/yigitkonur/lib-osmo-ble/blob/main/reference/xaionaro-message-types.md)

### Inferences
- In normal use, Mimo never sends record over BLE to a Pocket. It always has Wi-Fi up when the record button is live. A BLE-only Mimo record capture may therefore not exist to collect.
- One untested way to check: deny Mimo Wi-Fi (for example, refuse the AP join) and see whether its record button is greyed out.

### Gaps
- No published capture shows Mimo in a BLE-only state with a record attempt.
- The Pocket 4P **Osmo FrameTap** remote has a physical shutter/record button and supports Bluetooth and Wi-Fi ([Notebookcheck](https://www.notebookcheck.net/Osmo-FrameTap-New-DJI-Osmo-Pocket-accessory-reveals-itself-before-release.1191817.0.html); the Pocket 4P manual lists the remote's shutter/record button). Its link protocol is undocumented, and no capture of it exists publicly. This may be the only first-party "remote record" path for Pocket 4-class cameras, but it probably uses Wi-Fi (unverified).
- The DJI Mic transmitter buttons that start/stop recording on Pocket bodies use a separate DJI audio link. I found nothing showing they use FFF0 DUML.

---

## Q3. Do Osmo Action/360/Nano DUML-over-BLE projects record via `0x02/0x8E` key/value sets, and with which key?

### Takeaway
No project records through `0x02/0x8E`. Recording everywhere is `0x02/0x02`; Action/360 apps instead use the official R-SDK `0x1D/0x03`. `0x02/0x8E` is a parameter GET/SET keyed by a 16-bit key. The keys found map to livestream, stabilization, audio, focus and selfie flip — none to recording.

### Cited Findings
- `0x02/0x8E` payload grammar:
  - SET: `01 01 <key u16-LE> <len> <value>`.
  - GET request: `00 01 <key u16-LE>`.
  - Camera GET reply: `00 00 01 <key> <len> <value…>`. For example, Action 6 `02/8E 00 01 08 00` → `00 00 01 08 00 01 01` ([OpenPocketCine Action 6](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/devices/action-6/bluetooth.md)).
  - This rig's `[00 01 14 00]` → `00 00 01 14 00 03 00 00 00` fits the same grammar: key `0x0014`, 3-byte value `00 00 00`.
- Known keys:

  | Key | Receiver | Meaning | Source |
  |---|---|---|---|
  | `0x001A` | `0x0802` | Livestream: `01` start, `02` stop | Osmosis §34 |
  | `0x001C` | `0x0802` | "Prepare, stage 2" (GET form `00 01 1c 00`) | Osmosis |
  | `0x0008` | `0x0102` | Image stabilization: `00` off … `04` HorizonBalancing (Action 5 Pro uses device byte `0x1a`) | Osmosis §35 |
  | `0x000f` | camera | ISO limit | OPC commands |
  | `0x0020` | camera | Audio channel | OPC commands |
  | `0x0038` | camera | Selfie Flip | OPC commands |
  | `0x003B` | camera | Focus/tracking | OPC commands |
  | `0x004C` | camera | Vocal boost | OPC commands |
  | `0x0000`, `0x000A`, `0x000E`, `0x0034` | camera | Pro toggle, voice, language, shutter limit (Action 6) | OPC Action 6 commands |
  | `0x0014` | camera | 1 Hz camera heartbeat GET (meaning unknown) | PocketStudio |

  Links: [Osmosis §32–35](https://github.com/KonradIT/Osmosis/blob/main/MEDIA_PROTOCOL.md), [OPC protocol/commands.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/commands.md), [OPC action-6/commands.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/devices/action-6/commands.md), [PocketStudio CameraProtocol.swift](https://github.com/zqqf16/PocketStudio/blob/main/PocketStudio/Core/CameraProtocol.swift)
- Action 4/5 Pro/6 and Osmo 360 BLE apps (djibt, Action Multicam) record with the R-SDK `0xAA` frame, `CmdSet 0x1D / CmdID 0x03`. Multicam's payload is `u32-LE 0x33FF0000`, then `00` (start) or `01` (stop), then `00 00 00 00`. The Pocket line does not speak R-SDK. — [djibt README](https://github.com/prwhite/djibt), [Multicam DJIExperimentalBLEClient.swift `recordControl`](https://github.com/dstrat28/action-multicam-remote/blob/main/ActionCamRemote/Bluetooth/DJIExperimentalBLEClient.swift)

### Inferences
- I found no evidence of a "record" key under `0x02/0x8E`. Sweeping keys with SET on a Pocket is risky: OpenPocketCine notes mode-value scanning once hung a Nano. If anyone sweeps, use GET only.

### Gaps
- I found no complete key table for `0x02/0x8E` on Pocket 4. Key `0x0014`'s meaning is unknown.

---

## Q4. GitHub code search: "8E0240", "0x8E", "DoRecord", "startRecord" with "Pocket" or "fff5"

### Takeaway
`gh search code` was weak for these strings, so I cloned candidate repos and grepped them. Every `0x8E0240` hit is the Moblin/node-osmo livestream type. Every Pocket "startRecord" hit is a Wi-Fi-UDP or USB implementation of `0x02/0x02`.

### Cited Findings
- `0x8E0240` appears only as stream start/stop/configure:
  - [Moblin DjiDevice.swift](https://github.com/eerimoq/moblin/blob/main/Moblin/Integrations/Dji/DjiDevice/DjiDevice.swift)
  - [lib-osmo-ble PROTOCOL.md](https://github.com/yigitkonur/lib-osmo-ble/blob/main/PROTOCOL.md) ("StartStopStreaming | 0x8E0240 | 0x0802")
- `startRecording` with Pocket: PocketStudio (`CameraCommand.startRecording` = `0x02/0x02 [01]`, sent over UDP). — [CameraProtocol.swift](https://github.com/zqqf16/PocketStudio/blob/main/PocketStudio/Core/CameraProtocol.swift)
- `djiSendStartRecord` with fff5 (Osmo Action, BLE): shutterlink. — [dji_camera.cpp](https://github.com/rover1312/shutterlink/blob/main/src/dji_camera.cpp)
- `0x02, 0x02` with FFF5 (Nano, BLE): Action Multicam, nano-dash, GarminOsmoNano (links above).
- Repos found via `gh search repos` that do *not* record over BLE: OsmoOffload (Pocket 4 Pro media offload over Wi-Fi), YPYT1/PocketGlance (Pocket 4P monitor over Wi-Fi), Pocket3Direct-Android (gimbal over UDP), pocket-plus (USB). `rexlanz1/ESP32-DJI-Osmo-Remote` is an empty repo. — [OsmoOffload](https://github.com/intermittech/OsmoOffload), [Pocket3Direct-Android](https://github.com/brianmerchant/Pocket3Direct-Android)

### Inferences
- The search was broad and consistent. If someone has done BLE-only Pocket recording, it is not in any public repo indexed by GitHub search as of 2026-12-03.

### Gaps
- I found no Flipper Zero app, Home Assistant integration or Apple Watch app that controls a Pocket over BLE. Garmin and Watch apps exist only for the Nano and the Action/360 line.
- GitHub code search for exact hex strings (`8E0240` + `fff5`) gave little useful output through `gh`, so these notes rely on cloned-repo greps. Repos outside the search results could have been missed.

---

### Practical BLE-session details useful to the rig, whether or not BLE record ever works

All of the following are HW-confirmed on other bodies; none is confirmed on Pocket 4 unless stated.

**GATT setup**
- Subscribe the CCCDs on both FFF4 and FFF5.
- Optionally write `01 00` to the FFF4 value. Mimo's Action 6 capture does not do this; Osmosis, Cabina and GarminOsmoNano do.
- Write without response on FFF5, spaced 100–500 ms apart.
- MTU: Osmosis says 500 (517 stopped answers on Nano); Mimo on Action 6 uses 517.
- Sources: [Osmosis](https://github.com/KonradIT/Osmosis/blob/main/MEDIA_PROTOCOL.md), [OPC ble.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/ble.md)

**Session and wake**
- `00/2B [04 00]` → `0xF0` once, before pairing.
- `00/2B [01 01]` → `0xF0` at 1 Hz.
- `53/10 [00 00 00 00]` → `0x1C` wakes the AP. Pocket 3 answers `e0` to it, but the AP still comes up via the `00/2B` session.
- Wake commands sent to `0x01` get `e0`.
- Source: [Osmosis §21 / "Waking a sleeping camera" / quirks](https://github.com/KonradIT/Osmosis/blob/main/MEDIA_PROTOCOL.md)

**Pairing authorization level**
- Mimo's Pocket 4 SetPairingPIN carries a trailing `01 01` and gets `00 01` (authorized). Without it, Cabina got `00 02`. — [Cabina §3b/§5](https://github.com/Dagel4k/cabina/blob/main/docs/PROTOCOL.md)
- Even when authorized, Cabina's BLE camera writes were still not applied.

**Station-mode provisioning over BLE (Pocket 4 Pro / Pocket 3 / Nano HW-confirmed)**
1. `07/39 [00]` → `0x07`: read Wi-Fi role. AP = `00 00`, STA = `00 01`; Pocket 3 and Nano answer `E0`.
2. `07/48 [01]` → `0x07`: switch to STA.
3. Wait about 10 s.
4. `07/47 [len SSID][SSID][len PSK][PSK]` → `0x07`: success is `00 00` or `00 00 00`.
5. Then TCP 7001 / UDP 9004 on the LAN, and `02/02` works.

Select the shooting mode **before** switching to STA. WPA3 networks failed on Nano, and WPA2 worked. — [OPC ble.md "Experimental station Wi-Fi"](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/ble.md)

**USB caveat**
- The Nano refuses to record while USB is attached (`0xD6`). If the Pocket 4 behaves the same, a USB cable on the rig could block recording on any transport. Untested on Pocket 4. — [nano-dash PROTOCOL.md](https://github.com/levi2m/nano-dash/blob/main/docs/PROTOCOL.md)

**Repos examined (shallow clones, 2026-12-03):**
- yigitkonur/lib-osmo-ble
- coolboy/dji-osmo-ble-protocol
- datagutt/node-osmo
- eerimoq/moblin
- samrat/OsmoBar
- KonradIT/Osmosis
- prwhite/djibt
- zqqf16/PocketStudio
- sniffingpickles/DJI-Wifi-Connect
- erik-sutton95/OpenPocketCine
- erik-sutton95/OpenCine
- brianmerchant/Kaze-for-DJI
- brianmerchant/Pocket3Direct-Android
- dstrat28/action-multicam-remote
- rover1312/shutterlink
- Dagel4k/cabina
- Leeksov/pocket3-control
- FerdiCildiz/pocket-plus
- YPYT1/PocketGlance
- intermittech/OsmoOffload
- xaionaro/reverse-engineering-dji
- xaionaro-go/djictl
- levi2m/nano-dash
- Gnzlt/GarminOsmoNano
- mralexsaavedra/edgecam
- mopus085-design/dji-pocket-3-control
- rexlanz1/ESP32-DJI-Osmo-Remote (empty)
