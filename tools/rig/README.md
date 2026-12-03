# Rig

An iPhone app that runs the Sony a7 V + DJI Osmo Pocket 4 rig: the Pocket rolls when the Sony
rolls, the two cameras' settings are checked against each other, and the PZ lens zooms from a
rocker. It's a prototype for the spikes in [DESIGN.md](DESIGN.md).

- `RigKit/`: the protocols, as plain Swift with no Apple frameworks, so they're testable anywhere:
  DJI's camera protocol and DUML framing, Sony's Bluetooth remote, Sony PTP/IP (ported from
  RemoteCam), the record relay and the zoom rocker.
- `App/`: the iOS app. CoreBluetooth links to both cameras, the Sony Wi-Fi link (SSH + PTP/IP via
  libssh2, from RemoteCam), and one screen for the spikes.

## Build (on a Mac)

Needs Xcode, [XcodeGen](https://github.com/yonaskolb/XcodeGen) and cmake:

```bash
brew install xcodegen cmake
```

Run the library's tests:

```bash
cd tools/rig/RigKit && swift test
```

Build the app. The first run also builds libssh2 and Mbed TLS for iPhone into `App/deps/`:

```bash
cd tools/rig/App && DEVELOPMENT_TEAM=<team id> BUNDLE_ID=<your.bundle.id> ./build-iphone.sh
```

Or run `xcodegen generate` in `App/` and open `Rig.xcodeproj` to run it on the phone from Xcode.
It needs a real iPhone: the simulator has no Bluetooth.

## Running the spikes

1. **Pair.** Tap **Cameras**.
   - **Sony:** *Menu › Network › Bluetooth*: Bluetooth Function on, Bluetooth Rmt Ctrl on, then
     Pairing. Pick it as the Sony and tap **Press Record**; iOS asks to pair.
   - **Pocket:** pick it as the Pocket and accept the code on its screen.
2. **S1 (Pocket):** the Pocket row should reach *Connected* and show its mode and frame rate. Then
   try **Start**/**Stop**. If it never connects, the log shows what the Pocket sent back. A `DUML`
   line means it wants the older protocol.
3. **S2 (Sony):** press the a7 V's own record button. The log should show `Sony FF02 02 d5 20` and
   then `Relay: start the Pocket`.
4. **S3 (Sony Wi-Fi):** *Sony settings over Wi-Fi*. The camera joins the iPhone's Personal Hotspot
   (*Network › Wi-Fi › Access Point Set*) with *Remote Shooting* on. Enter the user and password
   from *Access Authen. Info*. Turn on *Show every property* to find the a7 V's picture profile,
   timecode and focus/zoom codes.
5. **S4/S6:** lock the phone, or open Monitor & Control, and roll the Sony from its button.
6. **Zoom:** drag the rocker. Further from the centre is faster; let go to stop.

The log's share button exports everything for the spike notes.
