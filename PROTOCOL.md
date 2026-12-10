# pdkey: PureDarwin release signing key on an RP2350 USB stick

Protocol and design, current as of 2026-12-10. Licence of all code in this repo:
MPL-2.0 OR BSD-2-Clause (third-party pieces keep their own licences, see README.md).

## Goal

A USB stick on an RP2350 that holds PureDarwin's release signing keys. It never gives
out a private key. It signs only after a passphrase unlock and, by default, a press of
its BOOT button. Host tools reach it through a PKCS#11 module:
- `ssh-keygen -Y sign`, and `git tag -s` with gpg.format=ssh
- OpenSSL 3 with pkcs11-provider
- systemd-sbsign

Supported boards: the "RP2350 USB" stick (WS2812 LED, A4), a Raspberry Pi Pico 2, and a
Pico 2 W. Any RP2350 A2..A4 works. Use an A4 if you can get one, and an A2 only as a
spare: its OTP is weaker, see "Chip stepping".

This file is the spec. The values below are exact; the code follows them.

## Layout

    firmware/        RP2350 firmware, pico-sdk 2.x, CMake
    core/            transport-independent device logic (C99), used by firmware AND host tests
    host/            libpdkey (USB transport via libusb-1.0), pdkey CLI, pdkey-pkcs11.so
    tests/           host tests: core + host linked against a simulated transport
    tools/           provision.sh (OTP provisioning, run by hand)
    flake.nix        builds firmware (UF2), host tools, runs tests

`core/` is the single source of the command handling. The firmware wraps it with USB;
the host test build wraps it with an in-process simulated transport so the PKCS#11
module and CLI can be tested end to end without hardware.

## Crypto

- Ed25519: Monocypher 4.0.2 (`monocypher-ed25519.c`, SHA-512 Ed25519). Signs a message
  (PureEdDSA), not a hash.
- RSA-2048: Mbed TLS 3.6 (Apache-2.0), PKCS#1 v1.5 over a caller-supplied SHA-256
  DigestInfo, with blinding (an RNG is passed to the private operation). GENKEY uses
  e = 65537; IMPORT accepts any valid 2048-bit key.
- Randomness on the device: BLAKE2b over raw TRNG ROSC samples (1536 bits per 32 output
  bytes), pico_rand output and a counter. pico_rand alone (a seeded xoroshiro) is never
  used for key material. The host test build uses the OS RNG.
- Passphrase stretching: Argon2i (Monocypher), 256 blocks (256 KiB, the SRAM limit), one
  lane, 72 passes, 16-byte per-device salt. The block count and pass count are stored in
  the flash record, so a later change applies only to new seals (INIT, CHANGEPIN).
  The constant is `PDKEY_ARGON2_PASSES` in core/pdkey_core.c. UNLOCK takes about 1.6 s on
  the M33 at 150 MHz; this is an estimate from the instruction count, not a measurement.

## Key storage

- **Device storage key (DSK):** 32 random bytes in OTP. In production it sits in 16 ECC
  rows 0xC00..0xC0F (page 48), and the page is locked: Secure read-only, nothing for
  Non-secure or the bootloader. Before provisioning (development) the DSK is kept in
  flash and STATUS reports provisioned = 0. An OTP read error never falls back to the
  flash DSK: the device then answers INTERNAL to everything. The firmware reads OTP
  through the OTP data windows, which apply only the hardware Secure lock.
- **Master key (MK):** 32 random bytes, sealed with XChaCha20-Poly1305 under
  KEK = BLAKE2b-256(DSK || Argon2i(passphrase, salt)). A wrong passphrase fails the AEAD
  check, so no passphrase hash is stored. CHANGEPIN re-wraps the MK under a new salt.
- **Key slots:** sealed under the MK, with AD = "pdkey-slot-" || slot. Public keys are
  stored in clear, so PUBKEY works while locked.
- **Flash record:** the last 64 KiB of flash. Two copies, each with a generation counter,
  written copy-then-switch and read back, so a power cut cannot lose both. Each copy is
  authenticated with BLAKE2b keyed by the DSK. A copy that does not authenticate is
  ignored, and with none valid the device reports initialised = 0. Record version 3,
  unchanged since firmware 1.0.
  - Since firmware 1.1, the previous copy is erased once the new copy is written and
    verified, so no older record stays in flash. A power cut during that erase leaves a
    half-erased copy that fails its MAC.
- **What OTP anchors, and what it does not:** the OTP attempt counter anchors the retry
  accounting only, not the freshness of the rest of the record. Someone who imaged the
  flash earlier and writes that image back can bring back a key deleted since, or the
  old passphrase from before a CHANGEPIN. They still need that passphrase, and every
  try still burns OTP. So DELETE and CHANGEPIN do not guarantee destruction against
  someone who imaged the flash before. If that matters, wipe (5 wrong passphrases) and
  retire the stick.
  - An OTP-anchored record generation for DELETE/CHANGEPIN was considered and not built.
    It needs a new OTP range that 1.0 provisioning left unlocked. A record behind the
    anchor would have to fail closed, which means a wipe. And the write ordering
    (record first, then the anchor, catching up at boot) adds a new power-cut path to
    sticks that hold the only copies of their keys.
- **Counter faults (1.1):** if a burn or a counter read fails, the device locks and
  refuses every PIN check and key operation until it has re-read the counter and folded
  any burnt bit into tries_left. If the counter stays unreadable, the device stays
  refused until a reboot.

## Slots

| slot | algorithm  | use                                       |
|------|------------|-------------------------------------------|
| 0    | Ed25519    | release: git tags, SHA256SUMS (SSHSIG)    |
| 1    | RSA-2048   | UEFI Secure Boot db / MOK (systemd-sbsign) |

Keys are imported (IMPORT) or generated on the device (GENKEY). There is no export
command. A slot must be DELETEd before it is reused (otherwise SLOT_FULL).

## Passphrase (the protocol says PIN)

- **New passphrases** (INIT, the new one in CHANGEPIN) must be 20 to 64 bytes, else
  PIN_TOO_SHORT. This is checked before the button and before any try is spent.
  Recommended: 6 genuinely random words.
- **UNLOCK** (and the old passphrase in CHANGEPIN) accepts 1..64 bytes. A short guess is
  just a wrong passphrase, and the length rule is not revealed. Length 0 gets
  BAD_LENGTH.
- **Retry counter:** 5 tries. The counter is decremented and written to flash BEFORE the
  check and restored after a correct passphrase, so a power cut cannot give free
  guesses. The 5th consecutive wrong passphrase wipes the stick: MK, slots and salt are
  erased, the reply is WIPED, and the stick reports initialised = 0 until a new INIT.
- **OTP attempt counter:** on a provisioned stick, every attempt also burns one OTP bit
  first. The bits are a thermometer code in raw rows 0xC40..0xE3F (pages 49..56), 12288
  attempts over the stick's life. The flash record stores the OTP count its tries_left
  was valid for. Every bit burnt since then counts as a used try, so replaying an old
  flash image gives no tries back, and a power cut after a burn still costs that try.
  A failed burn means no check (INTERNAL). When the bits run out, the stick fails
  closed: it wipes, and INIT answers WIPED forever. Bits set by anyone else only
  consume tries. This counter is the only OTP write the firmware makes.
- **INIT** works only on an uninitialised stick, otherwise BAD_REQUEST. The CLI checks
  STATUS first and says "already initialised". INIT leaves the stick locked.

## Presence modes (fixed at build time)

- **button (default, recommended):** GENKEY, IMPORT, SIGN, DELETE and CHANGEPIN need a
  fresh press of the BOOT button within 10 s. "Fresh" means the button must be seen
  released first. Argument and state checks happen before the press, and no press gives
  CONFIRM_TIMEOUT. An unlock lasts until unplug, LOCK, or the auto-lock: 5 minutes
  without a successful GENKEY/IMPORT/SIGN/DELETE, or 30 minutes after the UNLOCK,
  whichever comes first (`PDKEY_IDLE_LOCK_MS`, `PDKEY_ABS_LOCK_MS`).
- **passphrase (advanced, headless hosts only):** no button. An UNLOCK allows exactly
  one GENKEY, IMPORT, SIGN or DELETE, and the stick locks right after it, whatever the
  outcome. An unused unlock lapses after 5 s (`PDKEY_ONE_OP_UNLOCK_MS`). CHANGEPIN still
  needs the old passphrase.
  - **Threat model:** a compromised host that sees the passphrase once can sign at will.
    The button is what stops that, so use this mode only on a host you audit.
  - The firmware embeds the binary-info feature string "pdkey presence: passphrase",
    which `tools/provision.sh seal` checks for.

The constants live in core/pdkey_core.h. The core gets the mode through the platform
field `presence_mode`, set at build time by `PDKEY_PRESENCE=button|passphrase`.

## USB transport

- **Interface:** vendor-specific class 0xFF, one bulk OUT and one bulk IN endpoint,
  64-byte packets.
- **IDs:** VID:PID 0x2E8A:0x10FD is a placeholder (Raspberry Pi VID, test PID; to be
  replaced with an allocated PID). iProduct is "PureDarwin pdkey". iSerial is the
  RP2350 unique id as 16 hex digits, the same 8 bytes as the STATUS serial.
- Framing (both directions), little-endian:

      u8  magic   = 0x50 ('P')
      u8  version = 1
      u8  cmd     (request) / status (response)
      u8  flags   = 0
      u16 length  of payload, max 2048
      u16 crc     CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection,
                  no xorout; "123456789" -> 0x29B1) over bytes 0..5 and the payload
      payload[length]

- **Packets:**
  - Since 1.1 the device gives the host 2 s to take each reply. After that it drops
    the reply and locks, as for any transport failure.
  - A message spans as many 64-byte packets as needed. One request, one response.
  - No zero-length packet in either direction: the reader takes 64-byte packets until
    it has 8 + length bytes.
  - The device drops a partial request that has been idle for 1 s.
  - RSA GENKEY on the M33 can take a minute; the host's IN timeout is 300 s.
- **Status codes:** 0 OK, 1 BAD_REQUEST, 2 LOCKED, 3 BAD_PIN (payload: u8 tries left),
  4 WIPED, 5 NO_KEY, 6 SLOT_FULL, 7 BAD_LENGTH, 8 INTERNAL, 9 NOT_INITIALISED,
  10 CONFIRM_TIMEOUT, 11 PIN_TOO_SHORT.
- **Error replies:** a bad magic, version, flags or CRC, or an unknown command, gets
  BAD_REQUEST. A length that disagrees with the bytes received gets BAD_LENGTH. Both
  have an empty payload.

## Commands

| cmd  | name      | request payload                    | response payload |
|------|-----------|------------------------------------|------------------|
| 0x01 | STATUS    | none                               | see below (22 bytes) |
| 0x02 | INIT      | u8 len, passphrase                 | none |
| 0x03 | UNLOCK    | u8 len, passphrase                 | none (BAD_PIN: u8 tries left) |
| 0x04 | LOCK      | none                               | none |
| 0x05 | CHANGEPIN | u8 old_len, old, u8 new_len, new   | none |
| 0x10 | GENKEY    | u8 slot                            | public key |
| 0x11 | IMPORT    | u8 slot, private key               | public key |
| 0x12 | PUBKEY    | u8 slot                            | public key (works while locked) |
| 0x13 | SIGN      | u8 slot, data                      | signature (64 or 256 bytes) |
| 0x14 | DELETE    | u8 slot                            | none |

STATUS payload (hosts accept 20 bytes or more and treat missing later fields as unknown):

| byte  | field |
|-------|-------|
| 0     | initialised |
| 1     | provisioned (DSK in OTP) |
| 2     | unlocked |
| 3     | tries_left (0..5) |
| 4, 5  | slot 0 present, slot 1 present |
| 6..13 | serial (RP2350 unique id) |
| 14    | u16 fw_version |
| 16    | u16 lock_in_s: seconds until the auto-lock, 0 when locked |
| 18    | u16 pin_attempts_left_life: OTP attempts left, 0xFFFF without the counter |
| 20    | u8 chip_stepping: 2 = A2, 3 = A3, 4 = A4, 0xFF = simulator |
| 21    | u8 presence_mode: 0 = button, 1 = passphrase |

- **Public key:** slot 0 is 32 raw bytes. Slot 1 is a u16 modulus length (256), the
  modulus big-endian, then a u32 exponent (little-endian, like every protocol integer).
- **IMPORT:** slot 0 takes a 32-byte seed. Slot 1 takes a PKCS#1 RSAPrivateKey DER of
  2048 bits.
- **SIGN:** slot 0 takes the message itself, at most 1000 bytes (SSHSIG signs a
  fixed-size blob). Slot 1 takes exactly the 51-byte SHA-256 DigestInfo, starting with
  3031300d060960864801650304020105000420; anything else is BAD_LENGTH or BAD_REQUEST.

## Chip stepping

STATUS byte 20 comes from the bootrom version byte (`rp2350_rom_version()`, ROM address
0x13). `rp2350_chip_version()` (SYSINFO) only tells A0..A2 apart and reads 3 on an A4,
so it is only a fallback. The A2 is open to cheap glitch attacks on the OTP. On an A2,
assume the DSK can be read, which leaves the passphrase alone against an offline
Argon2i search. The CLI warns on `status` and `init` for any stepping below 4.

## OTP map and locks

| rows | page | content | written by | LOCK1 (S / NS / BL) |
|------|------|---------|------------|---------------------|
| 0x040.., 0x048.., 0x04B.. | 1 | CRIT1, BOOT_FLAGS0/1 | provision.sh secure-boot | unchanged |
| 0x080..0x08F | 2 | BOOTKEY0 (boot key hash) | provision.sh secure-boot | 0x151515 (r / r / r) |
| 0xC00..0xC0F | 48 | DSK (ECC) | provision.sh dsk | 0x3d3d3d (r / none / none) |
| 0xC40..0xE3F | 49..56 | PIN attempt counter (raw thermometer) | firmware | 0x0c0c0c (rw / none / rw) |
| 0xE40..0xE4B | 57 | rollback version, 4 RBIT3 entries | bootrom | 0x0c0c0c (rw / none / rw) |

- **Counter and rollback pages:** the bootloader (PICOBOOT) gets read-write on pages
  49..57. That way the bootloader lock can never block the firmware's counter burns,
  which go through the bootrom OTP API. The cost: someone holding the stick can burn
  counter bits over PICOBOOT. That only uses up tries, which 5 wrong passphrases already
  allow.
- **Secure boot settings:** PICOBOOT stays on for signed updates. The BOOTSEL drive,
  UART boot, OTP boot and debug are off, and key slots 1..3 are invalidated.
  `tools/provision.sh` sets all of this; PROVISIONING.md describes it.

## Host side

- **libpdkey:**
  - It lists every pdkey by VID:PID and reads the serial strings without claiming any
    device.
  - It selects a stick by serial: an explicit one, else `PDKEY_SERIAL`, else the only
    stick present.
  - With several sticks and no serial it fails with PDKEY_E_AMBIGUOUS and lists serial
    and stepping per stick; it never picks one.
  - It opens and claims the device per operation.
- **`pdkey` CLI:** list, status, init, unlock, lock, genkey, import, pubkey, delete,
  changepin, and `--serial`.
  - Passphrases come from /dev/tty with echo off, or one per line from `--pin-fd N`,
    never from argv or the environment.
  - `pubkey 0` prints an OpenSSH line, `pubkey 1` a PEM SubjectPublicKeyInfo.
  - Import formats: slot 0 is a 32-byte raw seed file; slot 1 is PKCS#1 DER or PEM.
    PKCS#8 is refused with a hint.
- **`pdkey-pkcs11.so`:** PKCS#11 2.40 subset.
  - One slot per stick, and the slot ID stays bound to a serial for the life of the
    process.
  - The token label is "pdkey" for every stick and the token serial is the stick's
    serial, so URIs must carry `serial=`.
  - Objects: handles 1/2 are slot 0 public/private, 3/4 are slot 1. Labels are
    "pdkey release ed25519" and "pdkey secure boot rsa2048", CKA_ID 0x01 / 0x02. The
    private objects are CKA_PRIVATE FALSE, sign-only, sensitive and not extractable.
  - Mechanisms: CKM_EDDSA (pure Ed25519, no context) and CKM_RSA_PKCS (input is the
    DigestInfo).
  - C_Login sends UNLOCK; C_Logout and closing the last session send LOCK. In
    passphrase mode the module keeps the login passphrase in mlock'ed, non-dumpable
    memory and unlocks before each C_Sign. It forgets the passphrase at logout, when
    the last session closes, at finalize, and after a wrong-passphrase reply.
  - Return codes: LOCKED gives CKR_USER_NOT_LOGGED_IN, BAD_PIN CKR_PIN_INCORRECT,
    WIPED CKR_PIN_LOCKED, CONFIRM_TIMEOUT CKR_FUNCTION_CANCELED.
  - On C_Sign in button mode the module writes "press the BOOT button" to /dev/tty, and
    to notify-send when one is available.
- **Test build:** the simulated transport is compiled only into the test build. These
  environment variables drive it:
  - `PDKEY_SIM=1` selects it.
  - `PDKEY_SIM_FLASH=a[:b]` gives one or two sticks.
  - `PDKEY_SIM_PRESENCE=0` makes the button never pressed.
  - `PDKEY_SIM_PRESENCE_MODE=passphrase` selects passphrase mode.
  - `PDKEY_SIM_CLOCK=<file>` sets the simulated clock.
  - `PDKEY_SIM_REPLUG=1` simulates unplugging and replugging.

## Status LED (build option)

`PDKEY_LED=gpio|ws2812|none` and `PDKEY_LED_PIN`. A WS2812 is driven by PIO, using the
pico-examples program (BSD-3).
- blinking blue: waiting for BOOT
- green flash: press accepted (in passphrase mode: after each signature)
- red: timeout, wrong passphrase or wipe

The Pico 2 W builds have no LED, because its LED and GPIO 23/24/25/29 belong to the
CYW43 wireless chip.

## Changelog of design decisions

Short history. The sections above hold the current values.

1. Max payload 1024 to 2048 (RSA DER import). See "USB transport".
2. CRC fixed as CRC-16/CCITT-FALSE. See "USB transport".
3. Error replies BAD_REQUEST / BAD_LENGTH with empty payload. See "USB transport".
4. Argon2i 1 MiB to 256 KiB (SRAM). See "Crypto".
5. Passphrase wraps a master key; slots under the MK. See "Key storage".
6. Record MAC keyed by the DSK. See "Key storage".
7. INIT leaves the stick locked. See "Passphrase".
8. PUBKEY works while locked; checks before the button. See "Commands", "Presence modes".
9. 5th wrong passphrase returns WIPED. See "Passphrase".
10. RSA public key layout. See "Commands".
11. SIGN slot 1 must be a SHA-256 DigestInfo. See "Commands".
12. No ZLP, 1 s partial-frame drop, long GENKEY. See "USB transport".
13. OTP DSK rows and no fallback on read errors. See "Key storage".
14. Fresh button press required. See "Presence modes".
15. Device RNG. See "Crypto".
16. to 25. Host framing, sim, CLI and PKCS#11 details. See "Host side".
26. OTP attempt counter against flash replay. See "Passphrase".
27. Auto-lock 5 / 30 min, STATUS bytes 16..19. See "Presence modes", "Commands".
28. Provisioning, secure boot, page locks. See "OTP map and locks", PROVISIONING.md.
29. 20-byte minimum for new passphrases, PIN_TOO_SHORT. See "Passphrase".
30. Argon2i 72 passes, parameters stored in the record (record version 3). See "Crypto".
31. Chip stepping in STATUS, from the bootrom version byte. See "Chip stepping".
32. Status LED build option. See "Status LED".
33. Per-operation device claim in the PKCS#11 module. See "Host side".
34. CLI checks STATUS before INIT. See "Passphrase".
35. Several sticks: selection by serial, one PKCS#11 slot each. See "Host side".
36. Presence modes, STATUS byte 21. See "Presence modes".
37. Passphrase mode is an advanced opt-in; seal asks for explicit confirmation, the
    CLI prints a note. See "Presence modes", PROVISIONING.md.
38. Firmware 1.1 (fw_version 0x0101): counter-fault lockout, the stale record copy is
    erased, a reply the host does not read within 2 s is dropped and the device locks,
    and the rx/tx buffers are wiped after each request. The record format and OTP use
    are the same as 1.0, so 1.0 sticks keep everything on update, and the host tools
    work with 1.0 and 1.1 (no host feature needs 1.1). See "Key storage".
