# pdkey: PureDarwin release signing key on an RP2350 USB stick

Status: design v1, 2026-12-10. Licence of all code in this repo: MPL-2.0 OR BSD-2-Clause.

## Goal

A USB stick (RP2350, A4 stepping, "RP2350 USB" board with USB-A plug, BOOT and RST buttons,
4-pin SWD header) that holds PureDarwin's release signing keys, never exports a private key,
and signs digests after a PIN unlock. Host tools (ssh-keygen -Y sign, git tag -s with
gpg.format=ssh, sbsign / OpenSSL pkcs11 provider) use it through a PKCS#11 module.

## Layout

    firmware/        RP2350 firmware, pico-sdk 2.x, CMake
    core/            transport-independent device logic (C99), used by firmware AND host tests
    host/            libpdkey (USB transport via libusb-1.0), pdkey CLI, pdkey-pkcs11.so
    tests/           host tests: core + host linked against a simulated transport
    flake.nix        builds firmware (UF2), host tools, runs tests
    PROTOCOL.md      this file

`core/` is the single source of the command handling. The firmware wraps it with USB;
the host test build wraps it with an in-process fake transport so the PKCS#11 module and
CLI can be tested end to end without hardware.

## Crypto

- Ed25519: Monocypher 4.x (BSD-2-Clause or CC0). Signs a message (PureEdDSA), not a hash.
- RSA-2048: Mbed TLS 3.x (Apache-2.0), PKCS#1 v1.5 signature over a caller-supplied
  SHA-256 DigestInfo-wrapped digest, with blinding. Public exponent 65537.
- Randomness: RP2350 TRNG (pico_rand), on the host test build the OS RNG.
- PIN key derivation: Argon2i from Monocypher (nb_blocks 1024, nb_passes 3) over the PIN
  with a 16-byte per-device salt.

## Key storage

- A 32-byte device storage key (DSK) lives in an OTP page, locked so only the secure world
  reads it. Before the OTP is provisioned (development), the DSK is in flash and the device
  reports `provisioned = 0` in STATUS.
- Each key slot in flash: XChaCha20-Poly1305 (Monocypher) encrypted with
  KEK = BLAKE2b(DSK || Argon2i(PIN)), so the flash dump alone is useless and the PIN is
  needed too. Wrong PIN -> AEAD fails -> counts as a bad PIN.
- Flash region: the last 64 KiB of flash, two copies with a generation counter, written
  copy-then-switch so power loss cannot lose both.

## Slots

| slot | algorithm  | use                                     |
|------|------------|-----------------------------------------|
| 0    | Ed25519    | release: git tags, SHA256SUMS (SSHSIG)  |
| 1    | RSA-2048   | UEFI Secure Boot db (sbsign)            |

Keys are generated on the device (GENKEY) or imported once (IMPORT) from an offline machine;
the offline copy is the backup. There is no export command.

## PIN

- 6 to 64 bytes. Retry counter in flash, max 5. On the 5th consecutive wrong PIN every slot
  and the salt are erased (the device is "wiped" and must be re-initialised).
- PIN comparison happens through the AEAD check, no separate stored PIN hash.
- The unlock lasts until USB reset/unplug or LOCK.
- The counter is decremented and written to flash BEFORE the check, and restored after a
  correct PIN, so cutting power mid-check cannot give free guesses.

## USB transport

- Vendor-specific interface class 0xFF, one bulk OUT and one bulk IN endpoint, 64-byte
  packets. VID:PID 0x2E8A:0x10FD placeholder (Raspberry Pi VID, test PID; to be replaced
  with an allocated PID before release). iProduct "PureDarwin pdkey", iSerial from the
  RP2350 unique id.
- Message framing (both directions), little-endian:

      u8  magic   = 0x50 ('P')
      u8  version = 1
      u8  cmd     (request) / status (response)
      u8  flags   = 0
      u16 length  of payload, max 1024
      u16 crc16-ccitt over header bytes 0..5 and payload
      payload[length]

  A message spans as many 64-byte packets as needed. One request, one response.
- Status codes: 0 OK, 1 BAD_REQUEST, 2 LOCKED (PIN needed), 3 BAD_PIN (payload: u8 tries
  left), 4 WIPED, 5 NO_KEY, 6 SLOT_FULL, 7 BAD_LENGTH, 8 INTERNAL, 9 NOT_INITIALISED,
  10 CONFIRM_TIMEOUT.

## Commands

| cmd  | name     | request payload                          | response payload |
|------|----------|------------------------------------------|------------------|
| 0x01 | STATUS   | none                                     | u8 initialised, u8 provisioned, u8 unlocked, u8 tries_left, u8 slot0_present, u8 slot1_present, u8[8] serial, u16 fw_version, u16 lock_in_s, u16 pin_attempts_left_life, u8 chip_stepping (decisions 26, 27, 31) |
| 0x02 | INIT     | u8 pin_len, pin                          | none. Only when not initialised: makes salt, sets the PIN |
| 0x03 | UNLOCK   | u8 pin_len, pin                          | none |
| 0x04 | LOCK     | none                                     | none |
| 0x05 | CHANGEPIN| u8 old_len, old, u8 new_len, new         | none |
| 0x10 | GENKEY   | u8 slot                                  | public key (see below) |
| 0x11 | IMPORT   | u8 slot, private key                     | public key |
| 0x12 | PUBKEY   | u8 slot                                  | public key |
| 0x13 | SIGN     | u8 slot, data                            | signature |
| 0x14 | DELETE   | u8 slot                                  | none |

- Public key: slot 0 = 32 raw bytes. Slot 1 = u16 modulus length (256) + modulus big-endian
  + u32 exponent.
- IMPORT private key: slot 0 = 32-byte seed. Slot 1 = PKCS#1 RSAPrivateKey DER.
- SIGN data: slot 0 = the message to sign (<= 1000 bytes; SSHSIG signs a fixed-size blob
  so this fits). Slot 1 = DER DigestInfo for SHA-256 (51 bytes). Response: 64 bytes or 256.
- GENKEY, IMPORT, SIGN, DELETE and CHANGEPIN need a press of the BOOT button within 10 s
  (user presence) on the device; the on-board LED blinks while waiting. Host test build:
  presence is a callback the test controls. Timeout -> CONFIRM_TIMEOUT.

## Host side

- libpdkey: open by VID:PID (libusb), send/receive frames, typed wrappers per command.
- `pdkey` CLI: status, init, unlock (reads PIN from the tty with echo off, or a pinentry
  fd; never from argv or env), genkey, import, pubkey (prints OpenSSH public key line for
  slot 0, PEM for slot 1), delete, changepin.
- `pdkey-pkcs11.so`: a minimal PKCS#11 2.40 module. One slot, one token. Objects: for each
  present key slot a private key object (CKO_PRIVATE_KEY, sign only, not extractable) and a
  public key object. Mechanisms: CKM_EDDSA (slot 0) and CKM_RSA_PKCS (slot 1, input is the
  DigestInfo). C_Login maps to UNLOCK. Enough of the API for OpenSSH's ssh-pkcs11 and for
  OpenSSL 3 with pkcs11-provider to find the key and sign: C_Initialize, C_GetInfo,
  C_GetSlotList, C_GetSlotInfo, C_GetTokenInfo, C_GetMechanismList, C_GetMechanismInfo,
  C_OpenSession, C_CloseSession, C_GetSessionInfo, C_Login, C_Logout, C_FindObjectsInit,
  C_FindObjects, C_FindObjectsFinal, C_GetAttributeValue, C_SignInit, C_Sign. Everything
  else returns CKR_FUNCTION_NOT_SUPPORTED. Use a permissively licensed PKCS#11 header
  (the OASIS headers are under a permissive licence; or write the needed subset).

## Not in v1

- RP2350 secure boot signing of this firmware, OTP lockdown, SWD disable: a separate
  provisioning script, run by hand by the owner, documented in PROVISIONING.md, never run
  by the build.

## Decisions

Recorded by the device-side implementation (core/, firmware/), 2026-12-10.

1. Max payload is 2048, not 1024. A 2048-bit PKCS#1 RSAPrivateKey DER is about
   1190 bytes, so IMPORT slot 1 cannot fit in 1024. `PDKEY_MAX_PAYLOAD` in
   core/pdkey_core.h is the source of truth. Ed25519 SIGN data stays <= 1000.
2. CRC is CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, no
   xorout ("123456789" -> 0x29B1), stored little-endian at bytes 6..7.
3. Error responses (bad magic, version, flags, crc, unknown cmd) carry status
   BAD_REQUEST; a length field that disagrees with the received bytes gives
   BAD_LENGTH. Their payload is empty. Only BAD_PIN carries a payload on error.
4. Argon2i uses nb_blocks 256 (256 KiB), nb_passes 6, one lane, not 1024/3:
   1 MiB does not fit in the RP2350's 520 KiB SRAM. The OTP DSK is the main
   defence against offline guessing; Argon2i only slows it down.
5. The PIN wraps a random 32-byte master key (MK): MK is sealed with
   XChaCha20-Poly1305 under KEK = BLAKE2b-256(DSK || Argon2i(PIN, salt)), and
   the slots are sealed under MK (AD = "pdkey-slot-" || slot). This gives a PIN
   check even with no key present, and CHANGEPIN only re-wraps MK (new salt).
6. The flash record (both copies) is authenticated with BLAKE2b keyed by the
   DSK. A record that does not authenticate (corrupt, or a different DSK) is
   ignored; with no valid copy the device reports initialised = 0.
7. INIT leaves the device locked; the host sends UNLOCK next. INIT on an
   initialised device returns BAD_REQUEST. PIN length outside 6..64 or a
   malformed pin field returns BAD_LENGTH.
8. PUBKEY works while locked (public keys are stored in clear, under the
   record MAC). GENKEY, IMPORT, SIGN and DELETE need the device unlocked
   (LOCKED otherwise) and then a button press. Argument and state checks
   (SLOT_FULL, NO_KEY, bad DER, bad DigestInfo) happen before the press.
   CHANGEPIN does not need UNLOCK (it checks the old PIN, which counts as a
   try) but does need a press. A slot must be DELETEd before re-use.
9. The 5th consecutive wrong PIN returns WIPED (not BAD_PIN). After that the
   device reports initialised = 0, tries_left = 5 and needs INIT.
10. Slot 1 public key: u16 modulus length (256) little-endian, modulus
    big-endian, then the exponent as u32 little-endian, like every other
    protocol integer. IMPORT accepts any valid 2048-bit key; GENKEY uses 65537.
11. SIGN slot 1 must be exactly 51 bytes and start with the SHA-256
    DigestInfo prefix 3031300d060960864801650304020105000420, else
    BAD_LENGTH / BAD_REQUEST.
12. Responses whose length is a multiple of 64 are not followed by a ZLP; the
    host reads 64-byte packets until it has 8 + length bytes. A partial
    request frame idle for 1 s is dropped. GENKEY slot 1 (RSA keygen on the
    M33) can take a minute or more: host timeouts must allow it.
13. OTP DSK: 16 ECC rows starting at row 0xC00 (page 48). All zero = not
    provisioned (flash DSK, provisioned = 0). An OTP read error does NOT fall
    back to the flash DSK: the device answers INTERNAL to everything.
14. User presence needs a fresh press: the BOOT button must be seen released
    during the 10 s window before a press counts.
15. Randomness on the device: BLAKE2b over raw TRNG ROSC samples (1536 bits
    per 32 output bytes) plus pico_rand output and a counter. pico_rand alone
    is a seeded xoroshiro and is not used on its own for key material.

Recorded by the host-side implementation (host/, tests/), 2026-12-10.

16. Host framing follows 1, 2 and 12: payload up to 2048, CRC-16/CCITT-FALSE,
    no ZLP in either direction, the reader takes 64-byte packets until it has
    8 + length bytes and rejects extra bytes. The libusb IN timeout is 300 s
    to cover RSA key generation; OUT is 5 s. The first 0x2E8A:0x10FD device
    with a vendor-class interface holding a bulk IN and a bulk OUT endpoint
    is used.
17. The sim transport (host/transport_sim.c) is compiled only into a test
    build (`make WITH_SIM=1`, flake check `host-tests`) and then selected by
    PDKEY_SIM=1. The shipped `pdkey-host` package has no sim code. In the sim,
    PDKEY_SIM_FLASH=<file> keeps the 64 KiB flash across processes (each
    process start is a fresh plug-in, so the device starts locked; one process
    per file at a time) and PDKEY_SIM_PRESENCE=0 makes the button time out.
18. CLI PINs: read from /dev/tty with echo off, or one PIN per line from
    `--pin-fd N`. `init` and `changepin` ask twice on a tty, once from a fd.
    `changepin` reads the old then the new PIN. genkey, import and delete send
    the command first and, on LOCKED, read a PIN, UNLOCK and retry once. The
    CLI also has `lock`. `unlock` leaves the device unlocked until unplug or
    `lock`, as section PIN says.
19. CLI import formats: slot 0 a file holding exactly the 32-byte raw seed,
    slot 1 a PKCS#1 RSAPrivateKey in DER or PEM ("RSA PRIVATE KEY"); PKCS#8 is
    refused with a hint to convert (`openssl rsa -traditional`).
20. `pdkey pubkey 0` prints "ssh-ed25519 <base64> pdkey"; `pdkey pubkey 1`
    prints a PEM "PUBLIC KEY" (SubjectPublicKeyInfo, rsaEncryption, NULL
    params).
21. PKCS#11 objects: handle 1/2 = slot 0 public/private, 3/4 = slot 1
    public/private, present only when the slot holds a key. CKA_ID is one byte,
    0x01 for slot 0 and 0x02 for slot 1. Labels "pdkey release ed25519" and
    "pdkey secure boot rsa2048"; token label "pdkey", serial = hex of the
    8-byte device serial. The private key objects carry only public attributes
    and are CKA_PRIVATE = FALSE, so tools find them before login; CKA_SENSITIVE
    TRUE, CKA_EXTRACTABLE FALSE, CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE
    FALSE (an imported key existed outside the device), CKA_ALWAYS_AUTHENTICATE
    FALSE. The token is CKF_WRITE_PROTECTED: no object creation, key generation
    or PIN change through PKCS#11, the CLI does those.
22. PKCS#11 Ed25519: CKK_EC_EDWARDS, CKA_EC_PARAMS = DER OID 1.3.101.112
    (06 03 2B 65 70), CKA_EC_POINT = DER OCTET STRING of the 32-byte key.
    CKM_EDDSA accepts no parameter or CK_EDDSA_PARAMS with phFlag FALSE and no
    context (pure Ed25519 only). CKM_RSA_PKCS accepts exactly the 51-byte
    SHA-256 DigestInfo (decision 11), anything else is CKR_DATA_LEN_RANGE.
23. PKCS#11 login: C_Login(CKU_USER or CKU_CONTEXT_SPECIFIC, PIN) sends
    UNLOCK; there is no SO (CKU_SO = CKR_FUNCTION_NOT_SUPPORTED) and no
    protected authentication path (a NULL PIN is refused). C_Logout, and
    closing the last session, send LOCK. Status mapping: LOCKED ->
    CKR_USER_NOT_LOGGED_IN, BAD_PIN -> CKR_PIN_INCORRECT, WIPED ->
    CKR_PIN_LOCKED, CONFIRM_TIMEOUT -> CKR_FUNCTION_CANCELED, NO_KEY ->
    CKR_KEY_HANDLE_INVALID. Token flags report CKF_USER_PIN_COUNT_LOW,
    _FINAL_TRY and _LOCKED from tries_left.
24. OpenSSH 10.6p1 (nixpkgs) handles Ed25519 PKCS#11 keys: `ssh-keygen -D`
    lists slot 0, and `ssh-keygen -Y sign` through ssh-agent (`ssh-add -s`)
    gives SSHSIG signatures that `ssh-keygen -Y verify` accepts (tests/
    run-tools.sh). No ECDSA P-256 fallback for slot 0 is needed.
25. sbsign (sbsigntool 0.9.5) has no OpenSSL 3 provider support, only
    `--engine`. Secure Boot signing goes through pkcs11-provider with OpenSSL
    (tested: `openssl dgst -sign`, `openssl req -x509` with
    "pkcs11:token=pdkey;object=pdkey%20secure%20boot%20rsa2048;type=private"),
    or sbsign with the libp11 pkcs11 engine (not tested here):
        OPENSSL_CONF=engine.cnf sbsign --engine pkcs11 \
          --key "pkcs11:token=pdkey;object=pdkey%20secure%20boot%20rsa2048;type=private" \
          --cert db.pem --output shim.efi.signed shim.efi
    with engine.cnf loading libp11's pkcs11 engine and MODULE_PATH =
    pdkey-pkcs11.so.
26. PIN retry rollback protection (OTP attempt counter). Once the DSK is in
    OTP, the firmware keeps a thermometer counter in raw (non-ECC) OTP rows
    0xC40..0xE3F (pages 49..56, 512 rows x 24 bits = 12288 bits). Every PIN
    attempt (UNLOCK, CHANGEPIN), right or wrong, burns one bit BEFORE the
    check. The flash record stores `otp_base`, the count at which its
    tries_left was valid; effective tries = tries_left - (count - otp_base),
    and a record with otp_base ahead of the OTP counts as 0 tries. So
    replaying an old flash record gives no tries back, and a power cut
    between the burn and the flash write still costs that try (on boot the
    burnt bit is folded in). A failed or unverified burn means no PIN check
    (INTERNAL). Budget: 12288 attempts over the device's life, e.g. 10 per
    day for 3.3 years or 3 per day for 11 years. At exhaustion the device
    fails closed: any attempt, and the next boot, wipes the slots, and INIT
    answers WIPED forever (the stick is retired; keys come from the offline
    backup). Bits set by an attacker only consume tries. This is the only OTP
    write the firmware makes. The provisioning script must leave pages
    49..56 writable by the secure world. Development boards (DSK not in
    OTP, provisioned = 0) and the sim without a counter keep the flash-only
    counter; the sim has an optional RAM counter for tests.
27. Auto-lock: an unlocked device locks after 5 minutes without a
    successful GENKEY/IMPORT/SIGN/DELETE (STATUS, PUBKEY and failures do not
    count), and in any case 30 minutes after the UNLOCK. Constants:
    PDKEY_IDLE_LOCK_MS / PDKEY_ABS_LOCK_MS in core/pdkey_core.h. The
    firmware also checks the timers in its main loop, so the master key is
    erased on time even with no traffic. STATUS grew from 16 to 20 bytes:
    u16 lock_in_s (seconds until auto-lock, 0 when locked) and u16
    pin_attempts_left_life (lifetime OTP attempts left, 0xFFFF = no
    counter). Hosts must accept STATUS payloads of 20 bytes or more. The
    record format went to version 2 (pre-release, no migration).
28. Provisioning (PROVISIONING.md, tools/provision.sh): firmware is sealed
    outside the build with `picotool seal --sign` and a secp256k1 boot key
    kept offline, always with a rollback version (rows 0xE40/E43/E46/E49,
    page 57, max 96). Page locks: 48 = S read-only, NS and bootloader none
    (0x3d3d3d); 49..57 = S read-write, NS none, bootloader read-write
    (0x0c0c0c), so the bootloader lock can never block the firmware's
    counter burns through the bootrom API (no new denial of service:
    holding the stick already allows a wipe by 5 wrong PINs); 2 =
    read-only for all (0x151515). Secure boot keeps PICOBOOT
    for signed updates and disables the BOOTSEL MSD, UART and OTP boot, and
    debug. The firmware reads the DSK and the counter through the OTP data
    windows (OTP_DATA_BASE / OTP_DATA_RAW_BASE), which apply only the
    hardware LOCK_S, so the bootloader-only LOCK_BL lock cannot block it;
    counter bits are written with the bootrom OTP API.
29. Passphrase length: a NEW passphrase (INIT, CHANGEPIN new) must be 20 to
    64 bytes, else the new status 11 PIN_TOO_SHORT (checked before the
    button press and before any try is spent). UNLOCK and the old
    passphrase of CHANGEPIN accept any length 1..64 (0 is BAD_LENGTH), so a
    wrong-length guess just counts as a wrong PIN and the rule is not
    revealed there. The CLI refuses short new passphrases before sending and
    recommends 6 random words. Reason: an A2-stepping backup stick may have
    its OTP DSK read by glitching, leaving only the passphrase against an
    offline Argon2i brute force.
30. Argon2i time cost: 256 blocks (unchanged, RAM limit), 72 passes for new
    seals (PDKEY_ARGON2_PASSES in core/pdkey_core.c, supersedes decision 4's
    6). Estimate, not measured: the M33 build of Monocypher's block function
    is about 8.5k instructions plus about 4.5k cycles of loads/stores and
    block copies, about 13k cycles per 1 KiB block, 3.4M cycles per pass,
    22.7 ms per pass at the firmware's 150 MHz, so about 1.6 s per UNLOCK
    (expect 1.2 to 2.2 s). The blocks and passes are stored in the flash
    record (record version 3), so a later change applies only to new seals
    (INIT, CHANGEPIN) and never locks out existing records. The 10 s button
    window and the auto-lock timers are separate clocks and unaffected; the
    host's 300 s USB timeout covers it.
31. STATUS byte 20, chip_stepping: the bootrom version byte on the device
    (rp2350_rom_version(), ROM address 0x13: 2 = A2, 3 = A3, 4 = A4).
    SYSINFO's rp2350_chip_version() only tells A0..A2 apart and reads 3 on
    an A4, so it is used only if the ROM byte is out of range. 0xFF on the
    simulator. STATUS is 21 bytes or more; hosts accept 20 (chip unknown).
    The CLI warns on `status` and `init` when the stepping is below 4: "A2
    stepping: OTP can be read with a glitch attack, the passphrase is the
    main protection."
32. Status LED is a build option: PDKEY_LED=gpio|ws2812|none, PDKEY_LED_PIN.
    The WS2812 is driven by PIO (program from pico-examples, BSD-3), GRB at
    low brightness. Cues: blinking blue while waiting for BOOT, green flash
    when a press is accepted, red after a timeout, a wrong passphrase or a
    wipe. Flake packages: firmware (board LED), firmware-ws2812-gpio16 and
    firmware-ws2812-gpio22. No CYW43 support: no LED on a Pico 2 W.
33. Host: the PKCS#11 module opens and claims the USB device per operation
    and releases it right after (retrying for up to 2 s while another
    process holds it), so the CLI, ssh-agent and OpenSSL can take turns. The
    login state stays in the module. A LOCKED reply (auto-lock) maps to
    CKR_USER_NOT_LOGGED_IN and clears the module's login. On C_Sign the
    module prints "pdkey: press the BOOT button on the stick" to /dev/tty
    if there is one (never the host's stdout/stderr) and starts notify-send
    if it is on PATH and a display is set. The sim transport mimics the
    claim with a flock on <flash>.lock and keeps the core alive across
    opens in one process; PDKEY_SIM_REPLUG=1 simulates a replug and
    PDKEY_SIM_CLOCK=<file> drives the sim clock.
34. INIT on an initialised device: the device still answers BAD_REQUEST
    (decision 7). The CLI checks STATUS first and prints "already
    initialised, use changepin or wipe it".
35. Several sticks: the host enumerates every pdkey (VID:PID) and selects
    by serial, the 16 hex digits of the RP2350 unique id (iSerial, equal to
    the STATUS serial bytes in hex, compared case-insensitively). Order: an
    explicit serial (CLI --serial), else PDKEY_SERIAL, else the only stick
    present. With two or more and no serial, the host fails with
    PDKEY_E_AMBIGUOUS and lists serial and stepping per stick; it never
    picks one. `pdkey list` shows all sticks. The PKCS#11 module has one slot
    per stick, slot IDs bound to a serial for the life of the process
    (C_GetSlotList rescans, an unplugged stick keeps its slot as "token not
    present"). The token label is "pdkey" for all, so URIs must carry
    serial=. The sim takes PDKEY_SIM_FLASH=a:b for two sticks (serials
    SIMPDKEY, SIMPDK01). Its single core is reloaded on a switch, and an
    unlock is carried over by replaying that stick's last UNLOCK frame.
36. Presence mode, fixed at build time (PDKEY_PRESENCE=button|passphrase,
    platform field presence_mode, STATUS byte 21, STATUS now 22 bytes).
    Button (default): unchanged. Passphrase (headless hosts): no BOOT press
    for GENKEY, IMPORT, SIGN, DELETE or CHANGEPIN. An UNLOCK allows exactly
    one GENKEY, IMPORT, SIGN or DELETE, and the device locks right after it
    whatever its outcome. An unused unlock lapses after
    PDKEY_ONE_OP_UNLOCK_MS (5 s, core/pdkey_core.h). CHANGEPIN still needs
    the old passphrase. The OTP counter and the 5-wrong wipe are unchanged.
    The firmware flashes the LED green after each signature. Flake:
    firmware-passphrase, firmware-passphrase-ws2812-gpio16/-gpio22.
    Host: the PKCS#11 module keeps the C_Login PIN of a passphrase-mode
    stick in mlock'ed, MADV_DONTDUMP memory (C_Login fails with
    CKR_HOST_MEMORY if it cannot lock it). It unlocks before each C_Sign,
    and forgets the PIN at C_Logout, when the last session closes, at
    C_Finalize and after a wrong-PIN reply (no further tries are burnt).
    The CLI asks for the passphrase and unlocks right before genkey,
    import and delete. Trade-off: the button protected against a
    compromised host; in this mode the host's integrity does.
