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

Build the app, sign it, and install it on every plugged-in iPhone (unlock them so it launches). The
first run also builds libssh2 and Mbed TLS for iPhone into `App/deps/`:

```bash
cd tools/rig/App && ./build-iphone.sh            # DEVICE=Duo ./build-iphone.sh for just one phone
```

It signs for the repo's team (Dolores Labs, `QCUUU7QVF7`) as `com.vanpelt.rig` with the keychain's
Apple Development certificate; `DEVELOPMENT_TEAM` and `BUNDLE_ID` pick others. The Developer ID
certificate and the `sparky` notary profile are for the repo's Mac apps: an iPhone app isn't
notarized. A new phone is added to the team's profile on its first build (Developer Mode on).

Or run `xcodegen generate` in `App/` and open `Rig.xcodeproj` to run it on the phone from Xcode.
The cameras need a real iPhone: the simulator has no Bluetooth.

To look at the UI in the simulator, build the libraries for it once (`SIMULATOR=1 ./build-deps.sh`),
then launch with a made-up rig: `--demo` (both rolling, frame rates differ), `--demo-calm` (standing
by, matched) or `--demo-waking` (the Pocket just powered on); add `--demo-bottom` to start scrolled
down. The headless simulator can't unfold an iPhone Duo, so to see the opened layout run an iPad
simulator with `--demo-size=669x951` (opened, upright), `951x669` (opened, sideways) or `466x678`
(closed):

```bash
xcrun simctl launch booted com.vanpelt.rig --demo
```

The app icon is drawn by `App/Icon/make-icon.swift` (light, dark and tinted); the in-app mark
(`RigMark`) uses the same proportions. Rerun it after changing either:

```bash
cd tools/rig/App && swift Icon/make-icon.swift Sources/Assets.xcassets/AppIcon.appiconset
```

Every session's log is saved to `Documents/rig.log` on the phone (Files › On My iPhone › Rig).
Pull it to the Mac with:

```bash
cd tools/rig/App && BUNDLE_ID=com.vanpelt.rig ./pull-log.sh
```

## The screen

- **The mark is the record button.** Two lenses, the a7 V's and the Pocket's. A camera that's
  rolling lights its rim; the overlap lights red only when both are, so a one-sided take shows at a
  glance. Tap it to roll: through the a7 V when it's there (the Pocket follows), else the Pocket.
  Under it, the take clock.
- **Camera cards** show each camera's state in words (*Rolling*, *Standing by*, *Waking up*,
  *Joining Wi-Fi*…), frame rate and size, the two links and battery. Tap one for its settings;
  touch and hold for one-camera record and **Pair again**.
- **Match** puts the settings side by side. Frame rate counts as out of sync: the card turns
  amber, the phone taps, and a notification goes out if Rig's in the background. When the a7 V
  offers the Pocket's rate, **Set the a7 V to …** fixes it over Wi-Fi (not while rolling).
  Resolution and framing are shown but never count against you: a vertical or 1080p B-cam can be
  on purpose.
- **Reconnecting needs no taps.** A Pocket that has just powered on answers "waiting" for ~20 s;
  Rig keeps asking every 3 s until it says "paired", then sends it back to Wi-Fi (station mode
  doesn't survive a power cycle). While paired, if the Pocket goes quiet for 8 s Rig pings it and
  reconnects if there's no answer. Both Wi-Fi links are looked for again every 10–30 s, and the
  a7 V reconnects over Wi-Fi at launch if it was connected last time.

## Running the spikes

1. **Pair.** Tap **+**.
   - **Sony:** *Menu › Network › Bluetooth*: Bluetooth Function on, Bluetooth Rmt Ctrl on, then
     Pairing. Pick it as the Sony and tap the mark; iOS asks to pair.
   - **Pocket:** pick it as the Pocket and accept the code on its screen.
2. **S1 (Pocket):** the Pocket pairs over Bluetooth (DUML, the way Moblin and Nod do; accept on
   its screen the first time) and the Bluetooth row says *Connected over DUML*. Bluetooth can't
   make a Pocket 4 record (see [research/](research/pocket4-bluetooth-record.md)), so the first
   time tap the Pocket card: it shows the network the phone is on (allow location: iOS only gives
   the network's name to apps that have it), so type its password once (WPA2) and tap **Send the
   Pocket to …**. Rig sends the Pocket there over Bluetooth ("station mode"), finds it on the
   network (port 7001) and opens DJI's Wi-Fi datalink to it. Rig keeps each network's password
   and moves the Pocket when the phone changes networks; **Another network** takes any other. The Wi-Fi row then shows its address, and the Mode and
   Recording rows show what the Pocket itself reports. **Start**/**Stop** and the relay go over
   Wi-Fi. The Pocket stays on the network: later launches find it without Bluetooth. Quit Mimo and
   Nod first: the Pocket talks to one app.
3. **S2 (Sony):** press the a7 V's own record button. The log should show `Sony FF02 02 d5 20` and
   then `Relay: start the Pocket`.
4. **S3 (Sony Wi-Fi):** *Sony settings over Wi-Fi*. Put the camera on the same network as the
   phone (home Wi-Fi, or the iPhone's Personal Hotspot) with *Remote Shooting* on. Leave the
   address empty and tap **Connect**: Rig tries where the camera was last time, else sweeps the
   phone's networks and the ones either camera was last seen on (VLANs that route to each other) (Sony's port 64321, then an SSH greeting that looks like a Sony's). The first
   time, allow Local Network access and tap Connect again. Enter the camera's login from
   *MENU › Network › Network Option › Access Authen. Settings* (Access Authen. On; *Access Authen.
   Info* shows the factory User and Password, or set your own). It is not the Wi-Fi Direct
   password: that one is for joining the camera's own DIRECT-… network. Turn on *Show every property* to find the a7 V's picture profile,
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
