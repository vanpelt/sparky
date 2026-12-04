# DJI official Bluetooth camera-control protocols/SDKs and Osmo Pocket 3 / Pocket 4 support

Research date: 2026-12-03. Primary sources: the dji-sdk GitHub org (checked live via `gh`), the Osmo-GPS-Controller-Demo repo at HEAD (cloned), its issues, DJI/press firmware pages, and (for the "how" where no official doc exists) community reverse-engineering repos, clearly labelled as such.

## Q1. Which devices do DJI's official BLE protocol/SDK repos support, and is Pocket 3 or Pocket 4 mentioned?

### Takeaway
DJI has exactly one public BLE camera-control protocol for Osmo cameras: the "DJI R SDK" protocol in dji-sdk/Osmo-GPS-Controller-Demo. It officially supports Osmo Action 4, Action 5 Pro, Action 6 and Osmo 360 only. A DJI engineer stated in May 2025 that Pocket 3 does not support it and "can not be controlled via Bluetooth". Pocket 4 is not mentioned anywhere in the repo, its docs, commits or issues as of Dec 2026. No other DJI repo (no "Osmo-Camera-Control", "DJI-Osmo-SDK" or similar) exists in the dji-sdk org.

### Cited Findings
- The dji-sdk org's repos (listed 2026-12-03) are drone, Cloud, Payload, Edge, Onboard, Windows, RoboMaster and Tello SDKs, plus Osmo-GPS-Controller-Demo. There is no other Osmo/handheld camera-control repo. — [github.com/dji-sdk](https://github.com/dji-sdk)
- The demo README lists required hardware as "DJI Osmo 360 or DJI Osmo Action 6 / 5 Pro / 4". protocol.md says the R SDK protocol controls "handheld devices (such as the DJI Osmo 360, DJI Osmo Action 6 / 5 Pro / 4)". — [README](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/README.md), [docs/protocol.md](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/protocol.md)
- The device_id table in the DATA-segment doc: Osmo Action 4 = 0xFF33, Action 5 Pro = 0xFF44, Osmo 360 = 0xFF66, Action 6 = 0xFF55, and "Osmo Nano: Not supported yet. Please wait for a future firmware update." There is no Pocket entry. — [docs/protocol_data_segment.md](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/protocol_data_segment.md)
- Commit history: the initial commit is 2025-02-27. Osmo 360 docs were added 2025-08-12, Osmo 360 + 1D02 details 2025-11-03, and Action 6 support 2025-11-17. That last commit is still the latest on main as of 2026-12-03, so there have been no protocol-doc commits in 2026. — [commits](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/commits/main)
- Issue #4 "Add support for Pocket3?" (opened 2025-05-17, still open). A user changed the advert filter so a Pocket 3 was found. It connected (service found, notify handle 0x2d, write handle 0x30, MTU 500), but the 51-byte 0x00/0x19 connection request timed out with no reply. This is the same symptom as ours on the Pocket 4. — [issue #4](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/issues/4)
- In the same issue, DJI's dji-eric (2025-05-21) replied that Osmo Pocket 3 does not support the DJI R SDK protocol. On 2025-05-27 he wrote that "the Pocket 3 can not be controlled via Bluetooth". He added that the DJI Mic's link button starts and stops Pocket 3 recording using a "private link protocol", and repeated that Pocket 3 "currently doesn't support control via the DJI R SDK Protocol". — [issue #4](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/issues/4)
- In issue #9 (2025-09), DJI's djizachy said: "Currently supported devices are Osmo Action 4, Osmo Action 5 Pro, and Osmo 360" (before Action 6 was added). — [issue #9](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/issues/9)
- In issue #10 (Osmo Nano), djizachy said: "Osmo Nano is not supported for now… it will be available in a future firmware update." This shows support is enabled per model in camera firmware, not in the SDK. Later commenters (into 2026) report it is still unsupported. — [issue #10](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/issues/10)
- Issue #20 (2026-03-25) asks, in Chinese, whether the project has stopped updating, since nobody has answered issues for a long time. Several 2026 issues (#22, #24, #25) have no DJI reply. — [issues list](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/issues)
- A grep of every doc and source file at HEAD found no "Pocket" string anywhere in the repo. — [repo](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo)

### Inferences
- If DJI says Pocket 3 isn't supported, Pocket 4 hasn't been added, and Nano has been waiting a year for a firmware enable, then the Pocket 4 very probably does not implement the R SDK (0xAA) protocol. Our silent 0x00/0x19 matches Pocket 3's documented behaviour exactly.
- Support depends on camera firmware. If DJI ever adds the Pocket 4, it would arrive as a Pocket 4 firmware update plus a new device_id row in protocol_data_segment.md. Neither has happened.

### Gaps
- No DJI statement specifically about the Pocket 4 (a 2026 product) was found in the repo, the issues, or on developer.dji.com.

## Q2. The full R SDK protocol: framing, connection request, verification, UUIDs, advertising, pairing mode

### Takeaway
The protocol uses service 0xFFF0, notify on 0xFFF4 and write on 0xFFF5. It runs as a 4-step 0x00/0x19 handshake with verify_mode 1 on first pairing (the camera shows a code pop-up) or 0 when already paired. There is no camera menu setting for "third-party remote". The one hard gate is in the advertising data: R SDK-capable cameras advertise manufacturer data with bytes [0]=0xAA, [1]=0x08, [4]=0xFA. The Pocket 3 advertised byte 4 = 0x00, so it isn't R SDK-capable. **Check the Pocket 4's advert byte 4: if it isn't 0xFA, the camera firmware has no R SDK server, and nothing we send will change that.**

### Cited Findings
**Frame layout** (little-endian), from [protocol.md](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/protocol.md):

| Field | Offset | Size | Notes |
|---|---|---|---|
| SOF | 0 | 1 | 0xAA |
| Ver/Length | 1 | 2 | bits [15:10] version (0), [9:0] total frame length, LSB first |
| CmdType | 3 | 1 | [4:0] response type (0 none, 1 optional, 2–31 required); [5] 0=command, 1=response |
| ENC | 4 | 1 | [4:0] pad length, [7:5] 0=none, 1=AES256 |
| RES | 5 | 3 | reserved |
| SEQ | 8 | 2 | sequence; the reply echoes it |
| CRC-16 | 10 | 2 | over SOF..SEQ |
| DATA | 12 | n | CmdSet, CmdID, payload |
| CRC-32 | 12+n | 4 | over SOF..DATA |

- The worked example in the doc (Mode Switch to Hyperlapse, seq 5) is `AA 1B 00 01 00 00 00 00 05 00 57 EE 1D 04 00 00 33 FF 0A 01 47 39 36 F4 FA E1 D0`. Use it to check our CRC16/CRC32 implementation byte for byte. — [protocol_data_segment.md](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/protocol_data_segment.md)

**Connection Request, CmdSet 0x00 / CmdID 0x19.** The command payload is 33 bytes, so the full frame is 51 bytes. Source: [protocol_data_segment.md](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/protocol_data_segment.md).

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 4 | device_id u32 | sender's device ID |
| 4 | 1 | mac_addr_len | 6 |
| 5 | 16 | mac_addr[16] | sender MAC, zero-padded |
| 21 | 4 | fw_version u32 | 0 (0 also suppresses firmware-update pushes) |
| 25 | 1 | conidx | reserved |
| 26 | 1 | verify_mode | 0 = already paired (the camera decides from saved history); 1 = first pairing (the camera shows a code pop-up); 2 = verification result (camera to remote) |
| 27 | 2 | verify_data u16 | random code; in mode 2, 0 = allow and 1 = reject |
| 29 | 4 | reserved | |

- The response payload is device_id u32 + ret_code u8 + reserved[4]. In the remote's own response, reserved carries the camera number. — same source
- **Handshake sequence:** (1) the remote sends 0x19 with verify_mode 1 (first pairing) or 0. (2) The camera ACKs immediately. (3) The camera then sends its own 0x19 command with verify_mode=2 and verify_data 0 (allow) or 1 (reject), carrying the camera's device_id. (4) The remote sends a response frame with the camera number in reserved. If rejected, disconnect and don't retry during that scan. — same source
- **GATT:** service 0xFFF0, notify 0xFFF4 (camera to remote; notifications must be enabled), write 0xFFF5 (remote to camera). Only frames starting 0xAA are R SDK traffic. Action 5 Pro also emits 0x55 (DUML) frames on FFF4, which should be ignored. — [Q&A.md §1, §13](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/Q&A.md), [getting_started_guide.md §3.1](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/getting_started_guide.md)
- **Advertising gate:** "When bytes 0, 1, and 4 of the manufacturer field are 0xAA, 0x08, and 0xFA respectively, it indicates that the camera is a supported device." This is implemented in `bsp_link_is_dji_camera_adv` in ble/ble.c (`data[0]==0xAA && data[1]==0x08 && data[4]==0xFA`). — [getting_started_guide.md](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/getting_started_guide.md), [Q&A.md §4](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/Q&A.md), [ble/ble.c](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/ble/ble.c)
- On the Pocket 3, byte 4 was 0x00, not 0xFA. The issue #4 reporter had to change the filter to `data[4]==0xFA || (data[2]==0x20 && data[3]==0x00)` to see it at all. — [issue #4](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/issues/4)
- 0xAA 0x08 is the DJI company ID 0x08AA (little-endian). The model id follows: Pocket 3 = 0x20, Pocket 4 = 0x21, Pocket 4 Pro = 0x22. This comes from a community source, not DJI. — [OpenPocketCine handbook, BLE pairing](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/ble.md)
- **Camera-side setting:** the only setting DJI documents is "On the camera, pull down the menu, tap Settings, go to Wireless Connection, ensure that wireless connection is enabled, and reset the connection." There is no "third-party remote" or "GPS remote" pairing mode. Pairing happens in-protocol through verify_mode=1 and an on-screen confirmation. — [Q&A.md §12](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/Q&A.md)
- **Write chunking:** issue #14 (2025-11-26) reports that Action 4 and 5 Pro do not accept 0x0019 when it is split into 20-byte writes, only as a single 51-byte write. The MTU must be raised first (the demo logs MTU=500). — [issue #14](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/issues/14)
- **Record:** Recording Control is CmdSet 0x1D / CmdID 0x03. The payload is device_id u32 + record_ctrl u8 (0 = start, 1 = stop) + reserved[4], and the reply is ret_code u8 + reserved[4]. DJI recommends Key Reporting (0x00/0x11) instead, with key_code 0x01 (record button), mode 0x01 (event) and key_value u16 0x0000 (short press). — [protocol_data_segment.md](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/protocol_data_segment.md), [Q&A.md §11](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/Q&A.md)
- **Other commands:** status subscription is 0x1D/0x05 with push_mode 3 and push_freq 20 (fixed at 2 Hz), and it answers with 0x1D/0x02 pushes. Power mode is 0x00/0x1A (0 normal, 3 sleep). Wake-up is a 2 s advertisement with manufacturer data `'W','K','P'` + camera MAC reversed. It requires a recent prior connection and less than 30 minutes asleep, and issue #24 reports that phone-based wake doesn't work. — [protocol_data_segment.md](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/protocol_data_segment.md), [issue #24](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/issues/24)

### Inferences
- If our 0x19 was a single 51-byte write after the MTU exchange, with FFF4 notifications enabled and CRCs that match the doc example, then nothing was "missed" in the handshake. The silence means the camera has no R SDK server, which is exactly what happened with the Pocket 3.
- A quick decisive check: log the Pocket 4's manufacturer data. Expect `AA 08 21 ?? xx` with xx ≠ 0xFA.

### Gaps
- The doc gives no device_id value for the remote itself. Community code uses values such as 0x33FF0000 or 0x12345703 (see the frames in issues #4 and #14), and it does not appear to matter.

## Q3. developer.dji.com: any Osmo / Pocket SDK?

### Takeaway
No. The DJI developer site's only handheld coverage is the legacy Mobile SDK (Osmo, Osmo Pro/RAW, Osmo+, Osmo Mobile, Osmo Mobile 2). There is no Pocket SDK, and nothing covers Pocket 3 or Pocket 4.

### Cited Findings
- The Mobile SDK describes itself as covering "aircraft and handheld camera products". Its product table lists the handhelds Osmo, Osmo Pro and Osmo Mobile. — [MSDK introduction](https://developer.dji.com/mobile-sdk/documentation/introduction/mobile_sdk_introduction.html), [product introduction](https://developer.dji.com/mobile-sdk/documentation/introduction/product_introduction.html)
- The iOS API handheld model constants are Osmo, Osmo Pro, Osmo RAW, Osmo Mobile, Osmo+ and Osmo Mobile 2. — [DJIHandheld](https://developer.dji.com/api-reference/ios-api/Products/Handheld/DJIHandheld.html)
- The dji-sdk org has no Osmo/Pocket SDK repo other than Osmo-GPS-Controller-Demo. — [github.com/dji-sdk](https://github.com/dji-sdk)

### Gaps
- I did not log into developer.dji.com, so a gated or partner-only SDK can't be ruled out. Nothing public references one.

## Q4. Pocket 4 firmware release notes: remote control, GPS remote, Bluetooth accessories

### Takeaway
The Pocket 4's Bluetooth remote story is DJI's own Osmo FrameTap accessory, added in Pocket 4 firmware V01.03.1005 (2026-08-19), plus DJI Mic link-button recording. No release note mentions the R SDK, GPS remotes or third-party Bluetooth control.

### Cited Findings
- Pocket 4 firmware: V01.03.1005 (2026-08-19) added Osmo FrameTap support (remote gimbal direction/composition control). v01.03.14.04 (2026-09-17) ships with FrameTap firmware v01.02.08.02, which installs separately through Mimo. Pocket 4P firmware: 01.01.71.20 (2026-08-19) and 01.01.71.31 (Sept 2026). The roundup reports that "No firmware note mentions Bluetooth, GPS, or third-party products." — [Newsshooter firmware roundup, 2026-10-05](https://www.newsshooter.com/2026/10/05/dji-osmo-pocket-4-and-4p-firmware-roundup/)
- A later Pocket 4P build, V01.02.1149 (Nov 2026), covers zoom, lens switching and presets only. — [Newsshooter, 2026-11-05](https://www.newsshooter.com/2026/11/05/dji-osmo-pocket-4p-firmware-v01-02-1149-adds-18x-zoom-smoother-lens-switching-and-stage-and-sunset-presets/)
- FrameTap and the DJI Mimo app "still cannot connect to the camera at the same time". The FrameTap FCC filing lists both Bluetooth and Wi-Fi. — [Newsshooter roundup](https://www.newsshooter.com/2026/10/05/dji-osmo-pocket-4-and-4p-firmware-roundup/), [Notebookcheck](https://www.notebookcheck.net/Osmo-FrameTap-New-DJI-Osmo-Pocket-accessory-reveals-itself-before-release.1191817.0.html)
- The Pocket 4 lists "BLE 5.4, BR/EDR" as its Bluetooth protocol. — [DJI Pocket 4 support/specs](https://www.dji.com/my/support/product/osmo-pocket-4)

### Inferences
- Like Mic-to-Pocket, FrameTap control is DJI's private link, and it is a single-controller slot shared with Mimo. That suggests the Pocket 4's wireless control channel is the DUML/Mimo-style session, not the R SDK.

### Gaps
- I couldn't fetch DJI's official Pocket 4 release-notes PDF (dl.djicdn.com), so the version list comes from press roundups, which sometimes differ on version strings.

## Q5. Does DJI's Osmo Action GPS Bluetooth Remote Controller support Pocket 3 or Pocket 4?

### Takeaway
No evidence that it does. DJI and retailers list Action 4, Action 5 Pro, Action 6 and Osmo 360, which are the same models as the R SDK, because that remote is the R SDK reference device.

### Cited Findings
- The demo doc says: "Taking the Osmo Action GPS Bluetooth controller released by DJI as a reference, this accessory can establish Bluetooth connections with devices such as DJI Osmo Action 6 / 5 Pro / 4 and Osmo 360". — [getting_started_guide.md](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/blob/main/docs/getting_started_guide.md)
- In issue #4, a user notes that the GPS remote works with the Action 4 and 5 but "it's not working for Pocket3". — [issue #4](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo/issues/4)
- DJI's store and retailer Q&A name Action 4, Action 5 Pro, Action 6 and Osmo 360. No listing names any Pocket. — [DJI Store](https://store.dji.com/product/osmo-action-gps-bluetooth-remote-controller), [B&H](https://www.bhphotovideo.com/c/product/1776328-REG/dji_cp_os_00000281_01_osmo_action_gps_bluetooth.html)
- The community ESP32 remote built on the R SDK (KonradIT/DJI-ESP32-Remote, fork of rhoenschrat/DJI-Remote) supports only Action 4/5 Pro/6 and Osmo 360. — [DJI-ESP32-Remote README](https://github.com/KonradIT/DJI-ESP32-Remote)

### Gaps
- DJI's official FAQ for the remote doesn't explicitly exclude the Pocket 4. The finding rests on its absence from every compatibility list.

## Q6. Then how can Pocket 4 record be triggered over BLE? (non-official, community evidence)

### Takeaway
There's no official route. The best public evidence is the OpenPocketCine protocol handbook, which is reverse-engineered and tested on the Pocket 4 Pro. It records with DUML `0x02/0x02`, payload `[01]` start / `[00]` stop, sent from sender `02` to **receiver `01` (camera), not `08`**, flags `0x40`, after app-level pairing. That only worked over the Wi-Fi DUML session (UDP 9004 after a TCP 7001 poke). **The handbook says its BLE record attempt got no replies.** Receiver `08` is used for live-view/livestream commands. So an ACK from `08` to `02/02` is not the camera's record path.

### Cited Findings
- **BLE setup for the Pocket family:** service fff0, notify fff4, write fff5. Request MTU 517, enable both CCCDs (`01 00`), then "arm pairing (write `01 00` to `fff4`)". fff5 writes are without-response and "must be paced (~100–500 ms apart) or they drop". Pairing is DUML SetPairingPIN `0x07/0x45`, payload `packString(identifier) + packString("osmo")`. A reply of `00 01` means already paired and `00 02` means approve on screen; first-time approval arrives as a `0x07/0x46` request that must be ACKed. — [OpenPocketCine handbook: BLE pairing](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/ble.md)
- **Command catalog:** "`0x02/0x02` record start/stop: `[01]` start / `[00]` stop (Osmosis Nano; Pocket 4 uses `rcv=0x01`)". Live view `0x09/0xa8` is "Pocket `rcv=0x08`". — [OpenPocketCine commands.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/commands.md)
- **The key caveat, from ble.md:** "Recording commands remain distinct from livestream start/end: `02/02` to the standard camera receiver (`01`) uses `01` to start recording and `00` to stop. The initial BLE recording experiment received no command replies. A subsequent shared-Wi-Fi probe succeeded through TCP 7001 and UDP 9004 with normal session framing: both commands replied `00`, and `02/80` status changed stopped → recording → stopped". It also says to wait for the initial 34-byte telemetry window before stamping command sequences. — [OpenPocketCine ble.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/ble.md)
- **Pocket 4 Pro Mimo capture:** `02/02 [01]` and `[00]`, receiver `01`, each with a paired `00` reply, and recording status independently went active and then inactive. — [OpenPocketCine pocket-4-pro/slow-motion.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/devices/pocket-4-pro/slow-motion.md)
- **DUML frame:** `55 | len | ver/len-hi | crc8(hdr) | sender | receiver | seq u16le | flags | set | cmd | payload | crc16 u16le`. Flags are 0x40 request, 0xC0 response, 0x00 notify. — [OpenPocketCine duml-frame.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/duml-frame.md)
- **Connection order:** BLE scan → GATT → app pairing → read Wi-Fi creds (`0x07/0x07` SSID, `0x07/0x0e` password) → join the camera SoftAP (192.168.2.1) → UDP DUML 9004 after a TCP 7001 poke → handshake, register (`0x00/0x81`, `0x00/0x88` keepalive ~1 Hz), subscribe (`0x00/0x99`). "BLE is control only." — [OpenPocketCine connection.md](https://github.com/erik-sutton95/OpenPocketCine/blob/main/handbook/src/content/docs/protocol/connection.md)
- Osmosis (KonradIT) reports Pocket 3 and Pocket 4/4 Pro as "Verified on hardware" for media offload over BLE pairing plus Wi-Fi. Its README lists a recording indicator as future work, and it has no record-start command. — [osmosis README](https://github.com/KonradIT/osmosis)
- The Pocket 3 BLE reverse-engineering repo (coolboy) covers pairing, Wi-Fi setup and RTMP livestream over BLE, and contains no record command. — [coolboy/dji-osmo-ble-protocol](https://github.com/coolboy/dji-osmo-ble-protocol/blob/main/PROTOCOL.md)

### Inferences
- Our result (`02/02` to `08` ACKed, nothing records) is consistent with `08` being the wrong module. The camera is `01`. Our own PocketProbe already includes `01` targets, and OpenPocketCine's BLE try at `01` also got no replies. The documented working path is `02/02 → 01` over the Wi-Fi DUML session after registration and keepalive (`0x00/0x88`), not over the BLE GATT channel.
- Things worth trying over BLE, all unverified: send `0x00/0x81` register and `0x00/0x88` keepalive over fff5 before `02/02 → 01`; pace writes 100–500 ms apart; make sure the `01 00` arm write to fff4 was done. Otherwise accept the Wi-Fi hop: read the SSID and password over BLE, join the SoftAP, use UDP 9004. That matches Nod's Wi-Fi-confirmed Do Record noted in our PocketLink.swift.

### Gaps
- No public source shows Pocket 4 recording started purely over BLE. It's unknown whether the camera routes `01`-addressed DUML from the BLE link at all, or only the pairing/Wi-Fi (`07`) and livestream (`08`) modules. The FrameTap and DJI Mic links prove some wireless record path exists, but DJI calls it a "private link protocol" and it is undocumented.
