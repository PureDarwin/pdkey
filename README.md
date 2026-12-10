# pdkey

The RP2350 firmware behind PureDarwin's hardware security key signing. The RP2350 A4 stepping
is recommended: A2 chips are open to cheap glitch attacks on their OTP, so on A2 the
passphrase is the main protection (see PROVISIONING.md).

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
    nix build .#pdkey-host          # pdkey CLI, pdkey-pkcs11.so, libpdkey (Linux and macOS)
    nix build github:PureDarwin/pdkey#pdkey-host   # the same, straight from GitHub
    nix flake check                 # core unit tests, host + PKCS#11 tests over the simulator

Firmware is built unsigned. `tools/provision.sh seal` signs it with an offline boot key.

## Licence

pdkey's own code is MPL-2.0 OR BSD-2-Clause, at your choice. The firmware also contains
Monocypher, Mbed TLS, the pico-sdk and TinyUSB under their own licences. `LICENSES/` has every
licence text and `LICENSES/README.md` says what applies where.
