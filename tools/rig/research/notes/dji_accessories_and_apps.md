# How DJI accessories and apps trigger Pocket 3 / Pocket 4 recording without Wi-Fi

Research date: 2026-12-03. Pocket 4 launched in 2026; Pocket 4P launched worldwide on July 30, 2026. Where something is a seller's claim, a user report, or my inference, it is labeled that way.

## Q1. What does DJI officially use to trigger recording remotely, and over which transport? (The official DJI BLE remote protocol)

### Takeaway
DJI has published a BLE camera-remote protocol: the open-source **Osmo-GPS-Controller-Demo**, which backs the Osmo Action GPS Bluetooth Remote Controller. It uses **the same GATT service as our app (FFF0, write FFF5, notify FFF4)**, but its frames are **0xAA "DJI R SDK" frames, not 0x55 DUML**. It has its own connect/verify handshake (0x00/0x19) and its own record command (0x1D/0x03), plus a key report (0x00/0x11) that simulates the record button. Officially it supports only Action 4/5 Pro/6 and Osmo 360. Pocket 3 and Pocket 4 are not listed. Even so, this is the most likely "DJI's own BLE record path", and we should test it on the Pocket 4.

### Cited Findings
- The repo is DJI's ESP32-C6 demo for "parsing, processing and sending the DJI R SDK protocol to control the camera". MIT licence. Supported cameras: "DJI Osmo 360 or DJI Osmo Action 6 / 5 Pro / 4". Pocket 3/4 and Nano are not mentioned. A single click of the BOOT button starts or stops recording. — [dji-sdk/Osmo-GPS-Controller-Demo](https://github.com/dji-sdk/Osmo-GPS-Controller-Demo)
- BLE: service **0xFFF0**. **0xFFF4 = notify (camera→remote; notifications must be enabled)**. **0xFFF5 = write (remote→camera)**. — [Q&A.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/Q&A.md)
- A camera counts as supported when its BLE advertising manufacturer data has **byte0=0xAA, byte1=0x08, byte4=0xFA**. — [Q&A.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/Q&A.md)
- The FAQ says to ignore any frame that does not start with 0xAA: "Osmo Action 5 Pro sends some 0x55 frames, but Action 4 doesn't". So DUML (0x55) and R-SDK (0xAA) frames share the same FFF4/FFF5 pipe on at least Action 5 Pro. — [Q&A.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/Q&A.md)
- Frame format (little-endian): SOF `0xAA` | Ver/Length u16 (bits 15:10 version=0, bits 9:0 total length) | CmdType u8 (bits 4:0 response type 0=none, 1=optional, 2–31=mandatory; bit 5 0=cmd, 1=resp) | ENC u8 (bits 7:5 encryption 0=none, 1=AES256; bits 4:0 pad) | RES 3 bytes | SEQ u16 | CRC16 over SOF..SEQ | DATA = CmdSet, CmdID, payload | CRC32 over SOF..DATA. The CRC parameters are in `custom_crc16.c` and `custom_crc32.c` in the repo. — [protocol.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/protocol.md)
- Command table: 0x00/0x00 version query; **0x00/0x11 key report**; 0x00/0x17 GPS push; **0x00/0x19 connection request**; 0x00/0x1A power mode; 0x1D/0x02 camera status push; **0x1D/0x03 record control**; 0x1D/0x04 mode switch; 0x1D/0x05 status subscription. — [protocol.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/protocol.md), [protocol_data_segment.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/protocol_data_segment.md)
- **Connection request 0x00/0x19** (33 bytes): device_id u32 | mac_len u8 | mac[16] | fw_version u32 (set 0 to suppress firmware-push prompts) | conidx u8 | verify_mode u8 (0 = no verification / use saved pairing history, 1 = verification needed (pop-up on camera), 2 = verification result) | verify_data u16 (random code, or the result) | reserved[4].
  - Flow: the remote sends the request (verify_mode 1 the first time, 0 once paired). The camera ACKs. The camera then sends **its own** 0x00/0x19 with verify_mode 2, where verify_data 0x0000 = allowed and 0x0001 = rejected. The remote must answer that request (reserved = camera number, 0 for a single camera).
  - [protocol_data_segment.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/protocol_data_segment.md)
- **Record control 0x1D/0x03**: payload device_id u32 | record_ctrl u8 (**0x00 = start, 0x01 = stop**) | reserved[4]. Response: ret_code (0 = ok, 1 = parse error, 2 = execution failed, 0xFF = undefined). — [protocol_data_segment.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/protocol_data_segment.md)
- **Key report 0x00/0x11**: key_code u8 (**Record = 0x01**, QS = 0x02, Snapshot = 0x03) | mode u8 (0 = press/release state, 1 = event) | key_value u16 (mode 0: 0 = press, 1 = release; mode 1: 0 = short, 1 = long, 2 = double, 3 = triple, 4 = quadruple). DJI's FAQ **recommends key reporting (0x0011) over record control (0x1D03)** for shooting. — [protocol_data_segment.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/protocol_data_segment.md), [Q&A.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/Q&A.md)
- Status push 0x1D/0x02: byte 1 camera_status (0 = screen off, 1 = live, 2 = playback, **3 = photo/recording**, 5 = pre-recording). Bytes 5–6 record_time, byte 28 power_mode (3 = sleep), byte 37 battery %. Subscribe with 0x1D/0x05 push_mode = 3 (periodic + on change), push_freq = 0x14. — [protocol_data_segment.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/protocol_data_segment.md)
- device_id values: Action 4 = 0xFF33, Action 5 Pro = 0xFF44, Action 6 = 0xFF55, Osmo 360 = 0xFF66. Nano is "not yet supported (awaiting firmware)". No Pocket entry. — [protocol_data_segment.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/protocol_data_segment.md)
- Wake from sleep: broadcast BLE advertising for about 2 s with manufacturer data `0A FF 57 4B 50` followed by the target MAC reversed (the sample is `0A FF 57 4B 50 31 32 33 34 35 36`). This only works if the remote connected recently and the camera has been asleep for 30 minutes or less. — [protocol_data_segment.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/protocol_data_segment.md)
- Connection can fail "if wireless connection is disabled in the camera's settings". — [Q&A.md](https://raw.githubusercontent.com/dji-sdk/Osmo-GPS-Controller-Demo/main/docs/Q&A.md)
- The retail DJI Osmo Action GPS Bluetooth Remote Controller lists Osmo 360, Action 6, Action 5 Pro and Action 4. No Pocket is listed. Osmo 360 support arrived in camera firmware v01.01.06.20. — [DJI Store](https://store.dji.com/product/osmo-action-gps-bluetooth-remote-controller?vid=144561), [B&H](https://www.bhphotovideo.com/c/product/1776328-REG/dji_cp_os_00000281_01_osmo_action_gps_bluetooth.html), [Notebookcheck](https://www.notebookcheck.net/DJI-Osmo-360-receives-major-new-firmware-and-app-updates-with-new-features-added.1081393.0.html)
- Osmotic's CONTROL.md says DJI's GPS-controller demo does **not** support Pocket 3 (Action/360 only). — [Osmotic CONTROL.md](https://raw.githubusercontent.com/smithplus/Osmotic/main/docs/CONTROL.md)

### Inferences
- Our symptom: DUML 0x02/0x02 is ACKed by 0x08, nothing records, and camera 0x01 ignores it over BLE. This fits the camera only accepting BLE remote-record commands from a peer that has completed the **R-SDK 0x00/0x19 connect/verify handshake**, which is a different session from Moblin's DUML 0x07/0x45 Wi-Fi pairing. Unverified.
- **Highest-value experiment:**
  1. Check whether the Pocket 4's advertisement has manufacturer bytes AA 08 .. .. FA.
  2. On FFF0, send an 0xAA-framed 0x00/0x19 with verify_mode = 1 and a random code, then accept the camera's verify_mode 2 request.
  3. Send 0x00/0x11 (key 0x01, mode 1, value 0 = short press) or 0x1D/0x03 (0x00 = start).

  Third-party "Pocket 3/4/4P + Action + 360 + Nano" remotes (Q4) suggest the Pocket firmware may speak this same protocol even though DJI does not document it. Speculative.
- The R-SDK frames start with 0xAA, so if the Pocket 4 sends any 0xAA frames on FFF4 today, our DUML parser is probably discarding them. Log raw FFF4 bytes.

### Gaps
- No official or community confirmation that Pocket 3 or Pocket 4 accepts 0x00/0x19 / 0x1D/0x03 over BLE.
- The CRC16/CRC32 polynomials and initial values were not extracted; they are in the repo's `custom_crc16.c` and `custom_crc32.c`.
- The device_id a remote should use for itself (vs. the camera's) was not fully clarified. Read `connect_logic.c` in the repo.

## Q2. Osmo FrameTap (DJI's official Pocket 4/4P remote) and other DJI remotes

### Takeaway
DJI's only official remote for the Pocket 4 line is the **Osmo FrameTap**. It is a 29 g touchscreen live-view remote, with a 25 m range (under 10 m recommended), and its button starts and stops recording. It arrived on Pocket 4P at launch (June/July 2026) and on Pocket 4 with firmware V01.03.1005 (Aug 19, 2026). **DJI does not publish its radio transport.** It cannot be connected at the same time as the Mimo app. The Pocket 3 has no official DJI remote.

### Cited Findings
- FAQ: "Osmo FrameTap is a remote controller with a touchscreen for live view." Range "up to 25 meters", with under 10 m recommended. To pair, update firmware via Mimo, then search for nearby devices on the FrameTap. Shutter button: "Press once to take a photo or start/stop a video recording." FrameTap firmware updates need Wi-Fi + Bluetooth on the phone. — [DJI Pocket 4 FAQ](https://www.dji.com/uk/osmo-pocket-4/faq?set_region=GB)
- Pocket 4 V01.03.1005 (Aug 19, 2026) added "Osmo FrameTap support". Pocket 4 v01.03.14.04 (Sep 17, 2026) and Pocket 4P 01.01.71.31 (Sep 2026) shipped with FrameTap firmware v01.02.08.02, installed through Mimo. — [Newsshooter firmware roundup](https://www.newsshooter.com/2026/10/05/dji-osmo-pocket-4-and-4p-firmware-roundup/)
- The June 29, 2026 Pocket 4P launch release notes say the remote does not support simultaneous connection to a mobile device and the Pocket 4P. Users report FrameTap + Mimo still cannot connect together. FrameTap + DJI Mic 3/Mic Mini 2S could not coexist on shipping firmware, but users report it works on 01.01.71.20/.31 (undocumented by DJI). FrameTap shows a live 4K/60 feed. — [DroneXL, Sep 4 2026](https://dronexl.co/2026/09/04/dji-osmo-pocket-4p-frametap-dji-mic-simultaneous-firmware/)
- Digital Camera World says the Pocket 4 "doesn't have a remote" (its own detachable remote) and contrasts it with the Osmo Mobile 8P's detachable touchscreen remote. — [Digital Camera World](https://www.digitalcameraworld.com/cameras/action-cameras/does-dji-have-an-answer-for-the-insta360-lunas-remote-touchscreen-yes-but-its-not-on-the-dji-osmo-pocket-4p-you-can-already-buy-it)
- Pocket 4 radios: Wi-Fi 802.11a/b/g/n/ac/ax on 2.4/5.1/5.8 GHz, and Bluetooth BLE 5.4 + BR/EDR. — [DJI Pocket 4 support/specs](https://www.dji.com/my/support/product/osmo-pocket-4)

### Inferences
- FrameTap is mutually exclusive with the Mimo app, and the Mimo link is Wi-Fi + BLE. This suggests FrameTap takes the same "remote controller" slot, probably a camera Wi-Fi AP or Wi-Fi-direct link for 4K live view, with BLE for discovery and wake. Speculative: no source states FrameTap's transport. Live view at 25 m makes BLE-only unlikely.
- FrameTap is probably not a good BLE-only template. The GPS-remote R-SDK protocol (Q1) is the more likely BLE record path.

### Gaps
- FrameTap's transport (Wi-Fi vs. proprietary vs. BLE) and FCC ID/filing were not found. Searching the FCC database for the FrameTap's FCC ID would settle the radio bands.
- Whether FrameTap works on Pocket 3: no source says it does.

## Q3. DJI Mic 2 / Mic Mini / Mic 3 transmitters and Pocket recording

### Takeaway
DJI officially says Mic 2 / Mic Mini / Mic 3 transmitters connect **directly to Pocket 3 (and Pocket 4) over Bluetooth ("OsmoAudio")**, with no receiver. **I found no DJI documentation or credible report that a transmitter button starts or stops recording on a Pocket 3 or Pocket 4.** The transmitter's record button controls its own internal recording. Its linking button can trigger phone capture only via the phone's volume-button behaviour.

### Cited Findings
- The Mic 2 transmitter "pairs directly with Osmo Pocket 3 or Osmo Action 4 over Bluetooth". Pocket 3 can take 2 transmitters, Action 4 one. Pressing the record button in standalone mode starts or stops the transmitter's **internal** recording. When linked to a phone, the link button "takes a photo or starts/stops recording on a connected mobile device" only where the phone's volume button does that. — [DJI Mic 2 FAQ](https://dji.com/mic-2/faq), [DJI Mic 2 manual (Adorama)](https://www.adorama.com/col/productManuals/DJIMIC21TX.pdf)
- DJI: the transmitter connects directly to Osmo Action 5 Pro, Action 4 or Pocket 3 "via DJI OsmoAudio" without a receiver. — [DJI wireless-microphone equipment page](https://www.dji.com/wireless-microphone/equipment/pocket-and-action)
- Mic 3: supports "direct Bluetooth connection to Osmo 360, Osmo Action 5 Pro, Osmo Action 4, or Osmo Pocket 3 without a receiver". — [DJI Mic 3 FAQ](https://www.dji.com/mic-3/faq)
- Pocket 4: supports direct connection to Mic 3, Mic 2 and Mic Mini (up to two transmitters). Pairing is done from camera System Settings > wireless mic > linking mode, with auto-reconnect afterwards. The original DJI Mic needs its receiver. The FAQ does not mention start/stop recording from the mic. — [DJI Pocket 4 FAQ](https://www.dji.com/uk/osmo-pocket-4/faq?set_region=GB)
- Pocket 4P 01.01.71.31 lists compatible transmitters as Mic Mini 2, Mic 3, Mic Mini and Mic 2. — [Newsshooter](https://www.newsshooter.com/2026/10/05/dji-osmo-pocket-4-and-4p-firmware-roundup/)
- Pocket 3 firmware notes about Mic 2 cover only recording gain, transmitter auto-power-off from the camera (needs Mic 2 TX v04.03.08.31), and mic use while livestreaming (v01.04.08.02, Mic 2 TX v04.04.05.13). None mentions camera record control from the mic. — [DroneDJ Feb 2024](https://dronedj.com/2024/02/02/dji-pocket-3-firmware-2024/), [DroneDJ May 2024](https://dronedj.com/2024/05/17/dji-pocket-3-camera-firmware/)
- A dated DJI Pocket 3 FAQ entry says Pocket 3 "does not support a direct connection to DJI Mic" (receiver needed). This applies to the original DJI Mic and is consistent with the newer pages that cover Mic 2/Mini/3. — [DJI Pocket 3 FAQ](https://www.dji.com/br/osmo-pocket-3/faq)

### Inferences
- The camera can power off the transmitter, so the camera↔transmitter Bluetooth link carries control messages. A reverse path (TX button → camera record) is technically plausible but undocumented. Not a good template for our app.
- The "OsmoAudio" link is described as Bluetooth, but it is a DJI-proprietary profile carrying 48 kHz/24-bit audio, so it is unlikely to be standard BLE GATT. Speculative.

### Gaps
- No reverse engineering of the OsmoAudio Mic↔Pocket link was found.
- No hands-on report confirms or refutes mic-button → Pocket record on Pocket 3 or Pocket 4.

## Q4. DJI Mimo app, Apple Watch, and third-party "Bluetooth" remotes

### Takeaway
DJI's own docs always say to turn on **both Wi-Fi and Bluetooth** for Mimo control of Pocket 3/4. I found no evidence of a Mimo BLE-only "quick control" mode. Open-source Pocket 3 clients (Osmotic) send the DUML record command over the **Wi-Fi UDP datalink**, not BLE. Mimo's Apple Watch control is documented only for Osmo Mobile gimbals. Several third-party remotes claim Pocket 3/4/4P support over Bluetooth, and one notes it "Cannot Work with DJI Mimo App Simultaneously". That points to the DJI control protocol (exclusive remote slot) rather than HID, but no teardown was found.

### Cited Findings
- DJI: to connect Pocket 4 to Mimo, enable Wi-Fi and Bluetooth for "equipment control, firmware update, and material export". There is a 2.4 GHz Wi-Fi fallback for phones without 5.8 GHz. — [DJI Pocket 4 FAQ](https://www.dji.com/uk/osmo-pocket-4/faq?set_region=GB). Pocket 3 uses the same Wi-Fi + Bluetooth instruction. — [DJI Pocket 3 support](https://dji.com/support/product/osmo-pocket-3)
- The Mimo App Store description: controls Osmo Pocket / Action / Mobile "via Bluetooth or Wi-Fi". "What's New" lists Apple Watch control **for Osmo Mobile gimbals** (watchOS 9+). Recent versions add Pocket 4 support and Auto File Transfer for Pocket 4P. — [DJI Mimo, App Store](https://apps.apple.com/us/app/id1431720653)
- **Osmotic** (open-source Mac app, Pocket 3 tested; Pocket 4/4 Pro listed as "same protocol, verified in Osmosis", not yet hardware-tested): BLE is used for pairing and wake. Record, photo and mode switching run "all over Wi-Fi". — [Osmotic GitHub](https://github.com/smithplus/Osmotic)
  - **Record = DUML `0x02/0x02` payload `[01]` start / `[00]` stop**. It is not a toggle: sending `[01]` while recording returns `df`. Addressing is "App `0x02` → Camera `0x01`, cmd_type `0x40`" over the UDP datalink.
  - Confirm by reading `0x02/0x80` byte 0 bit 7. On Pocket 3 that byte goes 01→41→81 on start and c1→01 on stop.
  - Photo `0x02/0x01 [01]`; mode `0x02/0xE1 [m]`.
  - Source: [Osmotic CONTROL.md](https://raw.githubusercontent.com/smithplus/Osmotic/main/docs/CONTROL.md)
- Osmotic BLE details:
  - Writes `01 00` to the FFF4 CCCD, then waits about 200 ms. FFF5 is write-without-response with about 60 ms spacing.
  - Pairing sequence: `0x00/0x2b [04 00]` → 0xF0, then `0x07/0x45` (identity + "osmo"), then answer the camera's `0x07/0x46` request, then `0x53/0x10` → 0x1C, then `0x07/0x07` SSID, then `0x07/0x0e` password.
  - **Every incoming request (flags 0x40) must get a response with flags 0xC0.**
  - Receiver byte = (id<<5)|type: App 0x02, Camera 0x01, WiFi 0x07, DM368 0x08.
  - Datalink is UDP 9004 at 192.168.2.1 for Pocket 3/Nano/Action 5–6/Pocket 4, with a 1 Hz keep-alive `0x00/0x88`.
  - Source: [Osmotic PROTOCOL.md](https://raw.githubusercontent.com/smithplus/Osmotic/main/docs/PROTOCOL.md)
- Other reverse-engineering projects:
  - node-osmo (TypeScript, "Action 3/4/5 and Pocket 3" over BLE): pairing, Wi-Fi, resolution/fps/bitrate, RTMP live. **No record start/stop.** Credits Spillmaker and Moblin. — [datagutt/node-osmo](https://github.com/datagutt/node-osmo)
  - xaionaro's djictl got Pocket 3 livestreaming working, then the author paused. — [xaionaro/reverse-engineering-dji](https://backiee.wasmer.app/http_github_com/xaionaro/reverse-engineering-dji)
  - Osmotic's CONTROL.md also cites the Kaze and OpenPocketCine projects (Pocket 3 fw 01.06.10.04) for live-view requests to receiver 0x08 or 0x41. — [Osmotic CONTROL.md](https://raw.githubusercontent.com/smithplus/Osmotic/main/docs/CONTROL.md)
- Third-party remotes (seller claims, unverified):
  - MOVMAX "Wireless Remote Controller for DJI Osmo Pocket 4/3/2", Bluetooth. — [Amazon](https://www.amazon.com/Wireless-Controller-Bluetooth-Connetction-Accessories/dp/B0G3X46NP9)
  - COMITOK remote for "DJI Pocket 3/4/4P" with zoom/flip/gimbal/mode control, works with a mic, "Cannot Work with DJI Mimo App Simultaneously". The listing's compatibility also includes Pocket Nano, Osmo 360 and Action 4/5 Pro/6. — [Amazon listing title/search snippet](https://www.amazon.com/COMITOK-Remote-Control-Support-Simultaneously/dp/B0HK8FNNMF) (page returned 503; details from the search snippet only)
  - "Bluetooth Remote Control for DJI Osmo Pocket 4p/4/3 Mini Smart Remote". — [Amazon JP](https://www.amazon.co.jp/Bluetooth%E3%83%AA%E3%83%A2%E3%82%B3%E3%83%B3-%E3%83%9F%E3%83%8B%E3%82%B9%E3%83%9E%E3%83%BC%E3%83%88%E3%83%AA%E3%83%A2%E3%82%B3%E3%83%B3-%E3%83%9E%E3%82%B8%E3%83%83%E3%82%AF%E3%83%86%E3%83%BC%E3%83%97-USB-C%E5%85%85%E9%9B%BB%E5%BC%8F-Vlog%E3%83%BB%E3%83%90%E3%82%A4%E3%82%AF%E3%83%BB%E3%82%A2%E3%82%A6%E3%83%88%E3%83%89%E3%82%A2%E6%92%AE%E5%BD%B1%E7%94%A8%E3%82%A2%E3%82%AF%E3%82%B7%E3%83%A7%E3%83%B3%E3%82%AB%E3%83%A1%E3%83%A9/dp/B0HF82WWCF)
- Ulanzi's Pocket 3 guidance points to a wireless module for phone Bluetooth/Wi-Fi connection, not a camera shutter remote. — [Ulanzi blog](https://www.ulanzi.com/en-eu/blogs/guides/must-have-accessories-for-new-osmo-pocket-3-users)
- Pocket 4 local record triggers: a double-click starts recording with preset settings (a second click does not stop it), and gesture control can start and stop recording. — [Engadget review](https://engadget.com/cameras/dji-osmo-pocket-4-review-the-only-vlogging-camera-youll-ever-need-120000374.html)

### Inferences
- Remotes covering Pocket 3/4/4P, Action 4/5 Pro/6, 360 and Nano match the DJI R-SDK remote family, and they conflict with Mimo the way FrameTap does. That suggests these products speak DJI's 0xAA R-SDK BLE protocol (Q1) and that Pocket 3/4 firmware accepts it. A camera-side "remote" slot that allows one controller at a time would explain the Mimo conflict. Speculative but testable. Buying one (e.g. COMITOK) and sniffing it with nRF Sniffer/PacketLogger would give a definitive capture.
- In Osmotic, DUML 0x02/0x02 to camera 0x01 is the working record command, but **over the Wi-Fi UDP datalink**. Over BLE, our 0x08 ACK without action, plus 0x01 silence, is consistent with the camera not routing cmdset 0x02 from the BLE DUML channel. Check also that we use `[01]` start / `[00]` stop with cmd_type 0x40 and that we answer every camera 0x40 request with 0xC0. A fallback that is known to work: complete the 0x07/0x45 pairing, bring up the AP (`0x53/0x10`), join it, and send 0x02/0x02 over UDP 9004.
- No evidence found that Pocket 3/4 supports standard BLE HID (volume-up) shutter remotes. HID shutters are a phone-camera mechanism; the Mic 2 doc ties the "linking button records" feature to phones' volume buttons.

### Gaps
- No official Mimo release note mentioning a BLE-only Pocket remote mode, a "Bluetooth shutter", or HID support was found.
- No teardown or BLE capture of any third-party Pocket 3/4 remote was found.
- No evidence either way that the DJI Osmo Action GPS Bluetooth Remote pairs with Pocket 3/4. Worth a direct test if one is available.
- Apple Watch control of the Pocket 3/4 is not documented. Only Osmo Mobile is.
- DJI RS gimbal / Osmo Mobile "camera control" for the Pocket: nothing found.
