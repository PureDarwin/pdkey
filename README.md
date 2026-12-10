# pdkey

A USB release-signing key for PureDarwin, built on the Raspberry Pi RP2350. The stick
holds an Ed25519 key (SSH signatures for git tags and SHA256SUMS) and an RSA-2048 key
(UEFI Secure Boot), never exports them, and signs only after a passphrase unlock and a
press of its BOOT button. Host tools reach it through a PKCS#11 module: ssh-agent and
ssh-keygen, OpenSSL 3 with pkcs11-provider, and systemd-sbsign.

- **Button mode is the default and the recommended mode.** Every signature needs a
  BOOT press, so malware on the host cannot sign behind your back.
- **Passphrase mode** has no button and allows one operation per unlock. It is an
  opt-in for headless hosts that the operator audits; a compromised host that sees the
  passphrase can sign at will. See PROVISIONING.md, "Advanced: headless hosts".

## Documents

- PROTOCOL.md: design, storage, USB protocol, OTP map.
- PROVISIONING.md: provisioning a stick (OTP, secure boot), release key setup,
  day-to-day use, known hardware and tool behaviour.

## Build

    nix build .#firmware            # button mode, Pico 2 (also: -ws2812-gpio16/22, -pico2w)
    nix build .#pdkey-host          # pdkey CLI, pdkey-pkcs11.so, libpdkey
    nix flake check                 # core unit tests, host + PKCS#11 tests over the simulator

Firmware is built unsigned. `tools/provision.sh seal` signs it with an offline boot key.

## Licence

pdkey's own code: MPL-2.0 OR BSD-2-Clause. Fetched at build time, under their own
licences:
- Monocypher 4.0.2 (BSD-2-Clause or CC0)
- Mbed TLS 3.6 (Apache-2.0)
- pico-sdk (BSD-3-Clause)
- TinyUSB (MIT)

`firmware/ws2812.pio` comes from pico-examples (BSD-3-Clause).
