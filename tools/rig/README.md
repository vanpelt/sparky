# Rig

An iPhone app that runs the Sony a7 V + DJI Osmo Pocket 4 rig: the Pocket rolls when the Sony
rolls, the two cameras' settings are checked against each other, and the PZ lens zooms from a
rocker. It's a prototype for the spikes in [DESIGN.md](DESIGN.md).

- `RigKit/`: the protocols, as plain Swift with no Apple frameworks, so they're testable anywhere:
  DJI's camera protocol and DUML framing, Sony's Bluetooth remote, Sony PTP/IP (ported from
  RemoteCam), the record relay and the zoom rocker.
- `App/`: the iOS app. CoreBluetooth links to both cameras, the Sony Wi-Fi link (SSH + PTP/IP via
  libssh2, from RemoteCam), the Pocket Wi-Fi link (DJI's UDP datalink, from Nod), and one screen
  for the spikes.
- `research/`: why the Pocket 4 records over Wi-Fi and not Bluetooth (report and notes).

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
2. **S1 (Pocket):** the Pocket pairs over Bluetooth (DUML, the way Moblin and Nod do; accept on
   its screen the first time) and the Bluetooth row says *Connected over DUML*. Bluetooth can't
   make a Pocket 4 record (see [research/](research/pocket4-bluetooth-record.md)), so the first
   time tap **Set up Pocket Wi-Fi** and enter the network the phone and the Sony are on (WPA2).
   Rig sends the Pocket there over Bluetooth ("station mode"), finds it on the network (port 7001)
   and opens DJI's Wi-Fi datalink to it. The Wi-Fi row then shows its address, and the Mode and
   Recording rows show what the Pocket itself reports. **Start**/**Stop** and the relay go over
   Wi-Fi. The Pocket stays on the network: later launches find it without Bluetooth. Quit Mimo and
   Nod first: the Pocket talks to one app.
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

Testing from the Mac without touching the phone: `./rig-command.sh` drops a command into the
running app (it's picked up within a second), then `./pull-log.sh` shows what happened:

```bash
cd tools/rig/App && BUNDLE_ID=com.vanpelt.rig ./rig-command.sh wifi-record start
```

Commands: `wifi-record start|stop` (Pocket over Wi-Fi), `wifi` (find or send the Pocket to the
network), `record start|stop [target]` (Do Record over Bluetooth), `probe [step]` and `scan` (the
Bluetooth experiments), `test`, `find-sony`. Launch arguments (`LAUNCH_ARGS=--pocket-test` and so
on) also work but devicectl doesn't always pass them.
