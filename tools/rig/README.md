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

Build the app, sign it, and install it on the plugged-in iPhone (unlock it so it launches). The
first run also builds libssh2 and Mbed TLS for iPhone into `App/deps/`:

```bash
cd tools/rig/App && DEVELOPMENT_TEAM=QCUUU7QVF7 BUNDLE_ID=com.vanpelt.rig ./build-iphone.sh
```

Or run `xcodegen generate` in `App/` and open `Rig.xcodeproj` to run it on the phone from Xcode.
It needs a real iPhone: the simulator has no Bluetooth.

Every session's log is saved to `Documents/rig.log` on the phone (Files › On My iPhone › Rig).
Pull it to the Mac with:

```bash
cd tools/rig/App && BUNDLE_ID=com.vanpelt.rig ./pull-log.sh
```

## Running the spikes

1. **Pair.** Tap **Cameras**.
   - **Sony:** *Menu › Network › Bluetooth*: Bluetooth Function on, Bluetooth Rmt Ctrl on, then
     Pairing. Pick it as the Sony and tap **Press Record**; iOS asks to pair.
   - **Pocket:** pick it as the Pocket and accept the code on its screen.
2. **S1 (Pocket):** the Pocket row should reach *Connected* and show its mode and frame rate. Then
   try **Start**/**Stop**. If the Pocket sends nothing back in DJI's camera protocol within 4 s,
   Rig pairs over DUML the way Moblin and Nod (`tools/nod`) do (accept on the Pocket's screen) and
   the row says *Connected over DUML*. That's what the Pocket 4 does: Start/Stop send DJI's "Do
   Record" and the Pocket answers OK. It doesn't report its recording state over Bluetooth, so the
   Recording row is its last answer. **Pair again**
   starts over with DJI's camera protocol. Quit Mimo and Nod first: the Pocket talks to one app.
3. **S2 (Sony):** press the a7 V's own record button. The log should show `Sony FF02 02 d5 20` and
   then `Relay: start the Pocket`.
4. **S3 (Sony Wi-Fi):** *Sony settings over Wi-Fi*. Put the camera on the same network as the
   phone (home Wi-Fi, or the iPhone's Personal Hotspot) with *Remote Shooting* on. Leave the
   address empty and tap **Connect**: Rig tries where the camera was last time, else sweeps the
   network for it (Sony's port 64321, then an SSH greeting that looks like a Sony's). The first
   time, allow Local Network access and tap Connect again. Enter the user and password from
   *Access Authen. Info*. Turn on *Show every property* to find the a7 V's picture profile,
   timecode and focus/zoom codes.
5. **S4/S6:** lock the phone, or open Monitor & Control, and roll the Sony from its button.
6. **Zoom:** drag the rocker. Further from the centre is faster; let go to stop.

The log's share button exports everything for the spike notes.

Testing from the Mac without touching the phone: `LAUNCH_ARGS=--pocket-test ./build-iphone.sh`
records 3 s on the Pocket once it connects; `--find-sony` runs the Wi-Fi search. Then `./pull-log.sh`.
