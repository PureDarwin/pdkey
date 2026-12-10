# pdkey

PureDarwin's release signing key, on a Raspberry Pi RP2350.

The stick holds two keys and never gives them out:
- an Ed25519 key, for SSH signatures on git tags and SHA256SUMS
- an RSA-2048 key, for UEFI Secure Boot

By default, it signs only after a passphrase unlock and a press of its BOOT button. On the host it
is a PKCS#11 module, so ssh-agent, ssh-keygen, OpenSSL 3 with pkcs11-provider and
systemd-sbsign can use it.

## Why?

PureDarwin needs its release keys somewhere that is not a laptop's home directory.
I wanted something I understand all the way down and that fits PureDarwin, so it isn't pico-hsm.
It's built for PureDarwin, but any project that wants a small hardware signing key it can
audit is welcome to use it and extend it.

### Which chip?

A4 if you can get one, A2 only as a spare. The A2 has cheap glitch attacks on its OTP,
so on an A2 the passphrase is what protects the keys. PROVISIONING.md has the details.

### Which mode?

Button mode, unless you know exactly what your host runs.
- **Button mode** (the default): every signature needs a press of BOOT, so malware on
  the host can't sign anything on its own. It can still slip in its own request at the
  moment you expect yours, and the button can't tell the two apart. The press proves
  someone is there, not what is being signed, so press only when you just asked for a
  signature.
- **Passphrase mode**: no button, one operation per unlock. It exists for headless
  servers. A compromised host that sees the passphrase once can sign whatever it
  likes. It is in PROVISIONING.md, "Advanced: headless hosts".

## Documents

- PROTOCOL.md: the design, storage, the USB protocol, the OTP map.
- SECURITY.md: how to report a problem privately, what matters most, where to start reading.
  Audits are welcome.
- PROVISIONING.md: provisioning a stick (OTP, secure boot), setting up the release
  keys, everyday use, macOS, and the hardware and tool quirks I ran into.

## Build

    nix build .#firmware            # button mode, Pico 2 (also: -ws2812-gpio16/22, -pico2w)
    nix build .#pdkey-host          # pdkey CLI, pdkey-pkcs11.so, libpdkey (Linux and macOS)
    nix build github:PureDarwin/pdkey#pdkey-host   # the same, straight from GitHub
    nix flake check                 # core unit tests, host + PKCS#11 tests over the simulator

The firmware is built unsigned. `tools/provision.sh seal` signs it with a boot key that
stays offline.

## Licence

pdkey's own code is MPL-2.0 OR BSD-2-Clause, your choice. The firmware also contains
Monocypher, Mbed TLS, the pico-sdk and TinyUSB under their own licences. `LICENSES/` has
every licence text, and `LICENSES/README.md` says what applies where.
