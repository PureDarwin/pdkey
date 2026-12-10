# Security

pdkey holds PureDarwin's release keys, so I want people poking at it. Please audit it, break it,
and tell me what you find.

## Reporting

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a
vulnerability"). That reaches me without the details going public. For anything that is not
sensitive, a normal issue is fine.

Please include what you found, how to reproduce it (the simulator in `tests/` is usually enough),
and which firmware version and chip stepping it applies to.

## What I care about most

- Getting a signature without the passphrase, or without the BOOT press in button mode.
- Getting a private key, the master key or the DSK off the stick, by any route: USB, PICOBOOT,
  flash, timing, faults.
- More PIN guesses than the retry counter allows, including by rolling back flash or OTP state.
- `tools/provision.sh` reporting a protection as in place when it is not.
- Host side: the PKCS#11 module or CLI leaking the passphrase, or signing something other than what
  the caller asked for.

Known limits are written down, not hidden: PROVISIONING.md has the A2 glitch caveat, passphrase
mode's weaker host threat model, and what the OTP counter does and does not anchor (restoring an
old flash image can bring back a deleted key or an old passphrase). Findings that go beyond those
are what I'm after, but a better way to close one of them is welcome too.

## Where to start

Roughly 4800 lines of our own code:

| Path | What it is |
|---|---|
| `core/pdkey_core.c` | Command handling, passphrase and retry logic, encrypted records, signing. Start here. |
| `firmware/main.c`, `firmware/platform.c` | USB transport, flash, OTP access, TRNG, button, LED |
| `host/` | libpdkey, the `pdkey` CLI, the PKCS#11 module |
| `tools/provision.sh` | The OTP provisioning steps |
| `PROTOCOL.md` | The design: storage, USB protocol, OTP map and locks, every decision and why |

Third-party code (Monocypher, Mbed TLS, pico-sdk, TinyUSB) is pinned in `flake.nix`. Bugs there are
better reported upstream, but tell me if pdkey uses one of them wrongly.

`nix flake check` builds everything and runs the unit tests and the host tests against the
simulated stick, so you don't need hardware to test most of it.
