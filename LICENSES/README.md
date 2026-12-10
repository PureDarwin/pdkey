# Licences

## pdkey

Everything in this repository is pdkey's own code, documentation and tooling, licensed
MPL-2.0 OR BSD-2-Clause at your choice, except `firmware/ws2812.pio` (below). Each source
file says so in its `SPDX-License-Identifier` line.

- `MPL-2.0.txt`: Mozilla Public License 2.0
- `BSD-2-Clause.txt`: BSD 2-Clause License, Copyright (c) 2026 The PureDarwin Project

## Third-party code in the firmware

These are fetched at build time, pinned in `flake.nix` and `flake.lock`, and not copied into
this repository. They are linked into the firmware image, so their licences travel with it:

| Component | Version | Licence | File |
|---|---|---|---|
| Monocypher | 4.0.2 | BSD-2-Clause or CC0-1.0 | `third-party/Monocypher-LICENCE.md` |
| Mbed TLS | 3.6.4 | Apache-2.0 (or GPL-2.0-or-later, used here under Apache-2.0) | `third-party/MbedTLS-LICENSE` |
| Raspberry Pi pico-sdk | 2.3.1 | BSD-3-Clause | `third-party/pico-sdk-LICENSE.TXT` |
| TinyUSB | 86ad6e56 (the commit pico-sdk 2.3.1 pins) | MIT | `third-party/TinyUSB-LICENSE` |

`firmware/ws2812.pio` is the WS2812 program from Raspberry Pi's pico-examples,
Copyright (c) 2020 Raspberry Pi (Trading) Ltd., BSD-3-Clause, the same licence and holder as
the pico-sdk text above.

The host tools (`pdkey`, `pdkey-pkcs11.so`) link libusb-1.0 (LGPL-2.1-or-later) dynamically
from the system; it is not part of this repository or of the firmware.
