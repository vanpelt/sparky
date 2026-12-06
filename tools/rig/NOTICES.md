# Third-party notices

Rig is part of sparky. It borrows from these projects:

- **RemoteCam** (RemingtonWilcox/RemoteCam), MIT. `App/Sources/WiFi/CamSSH.c` and `Bridging.h` are
  copied from its iPhone app. `RigKit/Sources/RigKit/Sony/SonyPTP.swift` is ported from its
  `Camera.swift` (PTP/IP handshake, property parsing, operations) and `Format.swift` (value names).
  `App/build-deps.sh` and `App/project.yml` follow its build. Licence below.
- **Moblin** (eerimoq/Moblin), MIT, © 2023 Erik Moqvist. DJI model bytes and the DUML frame layout
  and CRC parameters come from its `DjiDeviceModel.swift` and `DjiMessage.swift`. No code was copied.
- **DJI Osmo-GPS-Controller-Demo** (dji-sdk). The camera protocol's frame layout, CRC parameters and
  command fields are written from its documentation; one captured frame from its `test/test_gps.c` is
  used as a test vector. No DJI code or documents are copied. DJI's protocol documents are under
  DJI's EULA.
- **freemote** (coral/freemote, Apache-2.0) and **furble** (gkoh/furble, MIT), crediting Greg Leeds'
  reverse engineering: the Sony Bluetooth remote's UUIDs, byte codes and advertisement flags.
- **libssh2** (BSD-3-Clause) and **Mbed TLS** (Apache-2.0) are downloaded and built by
  `App/build-deps.sh`; they are not in this repository.

## RemoteCam licence

MIT License

Copyright (c) 2026 Remington Wilcox

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
