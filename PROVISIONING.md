# pdkey provisioning (RP2350 A4, "RP2350 USB" board)

This turns a development stick into the release key: DSK in OTP, OTP pages
locked, secure boot on, debug off. It is done once, by hand, by the owner,
with `tools/provision.sh`. Nothing here runs in the nix build or the tests.

Steps marked IRREVERSIBLE burn OTP. OTP bits never clear again. A mistake
there can only be fixed by using a new stick.

## Which firmware to flash (LED)

The firmware shows its state on an LED:
- blinking blue: waiting for the BOOT button
- green flash: button press accepted
- red: refused (wrong passphrase, wipe) or no press within 10 s

Pick the build that matches the board:

| nix package | LED |
|-------------|-----|
| `.#firmware` | plain LED on the board's default pin (Pico 2) |
| `.#firmware-ws2812-gpio16` | WS2812 RGB LED on GPIO16 |
| `.#firmware-ws2812-gpio22` | WS2812 RGB LED on GPIO22 |
| `.#firmware-pico2w` | Raspberry Pi Pico 2 W, no LED |

Passphrase-mode builds have the same names with `passphrase` in them, for
example `.#firmware-passphrase-ws2812-gpio16` and
`.#firmware-passphrase-pico2w` (see "Headless server").

- **Pico 2 W** (the A2 backup stick): use the `-pico2w` builds. On this
  board GPIO 23, 24, 25 and 29 belong to the CYW43 wireless chip; GPIO25 is
  its SPI chip select, not an LED. The plain `.#firmware` would toggle it.
  The `-pico2w` builds use `PICO_BOARD=pico2_w` with no LED. They link no
  wireless driver and leave those pins alone. Flash is 4 MB, so the key
  storage sits at 0x3F0000, the last 64 KiB.
- **"RP2350 USB" stick:** the ws2812 builds.

The "RP2350 USB" stick has a WS2812 on GPIO16 or GPIO22 (the silkscreen
near the LED may say 22). Flash both in development mode and keep the one
that lights up blue while `pdkey genkey` waits for the button. If the
colours look swapped, the LED is RGB-ordered rather than GRB; the cues still
differ by colour. Other boards: `cmake -DPDKEY_LED=ws2812|gpio|none
-DPDKEY_LED_PIN=<n>`. The Pico 2 W's LED hangs off the CYW43 Wi-Fi chip,
which pdkey does not drive, so on a Pico 2 W there is no LED cue at all:
watch for the host prompt instead. Use the `-pico2w` builds there.

## Before you start

- **Have a second stick.** Rehearse the full procedure on it first, including
  the irreversible steps, before you provision the real one. A spare also
  means a lost PIN or a dead stick does not stop a release.
- **Prepare an offline machine** (no network) for the boot key and the
  release keys. It needs `picotool` 2.3.1, `openssl`, `jq` and the `pdkey`
  tools. All of these come from this repo's flake and nixpkgs.
- **Build the firmware:** `nix build .#firmware` gives `pdkey.elf` and
  `pdkey.uf2`, unsigned.
- **Rehearse the release flow in development mode.** On an unprovisioned
  stick, load the unsigned `pdkey.uf2` (hold BOOT, plug in, copy it to the
  drive or use `picotool load -x`). Then, with test keys only:
  `pdkey init`, `pdkey genkey 0`, `pdkey genkey 1`, `pdkey status`
  (it shows `provisioned: no (development)`), and sign something with
  `ssh-keygen -Y sign` and `openssl` through the PKCS#11 module. Keys made
  now die at step 4: when the DSK appears in OTP, the device reads its old
  flash record as foreign and shows itself uninitialised.

Every command accepts `--dry-run`, which prints the exact `picotool` commands
and touches nothing. Read the dry run of each step before running it for real.
For every OTP step the script first prints exactly what it will write and
asks `y/N`.

## The order

| # | command | OTP? | reversible? |
|---|---------|------|-------------|
| 1 | `provision.sh bootkey <keydir>` | no | yes |
| 2 | `provision.sh seal <keydir> pdkey.elf <outdir>` | no | yes |
| 3 | `provision.sh flash-dev <outdir>/pdkey-signed.uf2` | no | yes |
| 4 | `provision.sh dsk` | yes | **IRREVERSIBLE** |
| 5 | `provision.sh lock-pages` | yes | **IRREVERSIBLE** |
| 6 | check with `pdkey status`: provisioned = yes | no | - |
| 7 | `provision.sh secure-boot <outdir>/otp.json` | yes | **IRREVERSIBLE** |
| 8 | `provision.sh verify <outdir>/otp.json` | no | - |
| 9 | release key setup (below) | no | - |

Steps 3 to 8 need the stick in BOOTSEL: hold BOOT while plugging it in. In
step 6, plug it in normally.

### 1. bootkey

Generates `bootkey.pem`, a secp256k1 key, on the offline machine. Keep it
offline, with at least two copies on separate media. The firmware is signed
with this key. The chip's OTP holds only the SHA-256 of the public key.

### 2. seal

Signs the firmware with `picotool seal --sign`, with version 1.0 and
rollback version 1 (see "Updates and rollback"). The command checks that
`picotool info -a` reports `signature: verified` and that `otp.json`
contains the boot key hash. The build never sees the key: it makes the
unsigned ELF, and sealing happens here.

### 3. flash-dev

Loads the sealed image with `picotool load -x`. Nothing in OTP changes. Before
secure boot, the bootrom runs signed and unsigned images alike, so this tests
that the signed build works on this stick. Run `pdkey status` and a test
init/genkey/sign. Do not continue until this works.

### 4. dsk (IRREVERSIBLE)

Writes 32 random bytes (the device storage key) as 16 ECC rows 0xC00..0xC0F
(page 48). It first checks that the rows are blank. It then writes, reads
back and compares, and erases the RAM copy (`/dev/shm`). The DSK is never
shown and never stored, by design: no copy of it exists anywhere. The keys
are backed up as offline copies of the private keys themselves (step 9),
not through the DSK.

From now on `pdkey status` shows `provisioned: yes`. The stick also starts
using the OTP PIN attempt counter (pages 49..56).

### 5. lock-pages (IRREVERSIBLE)

Each page lock byte has three parts. LOCK_S is the Secure-world access,
LOCK_NS the Non-secure access, and LOCK_BL the USB bootloader (picotool)
access.

| page | what | LOCK_S | LOCK_NS | LOCK_BL | LOCK1 row |
|------|------|--------|---------|---------|-----------|
| 48 | DSK | read-only | none | none | 0x3d3d3d |
| 49..56 | PIN attempt counter | read-write | none | read-write | 0x0c0c0c |
| 57 | rollback version rows | read-write | none | read-write | 0x0c0c0c |

- **Page 48:** the firmware runs in the Secure world and only reads the DSK.
  Non-secure code has no business with it. With PICOBOOT kept on, the
  bootloader must not be able to read it: LOCK_BL "inaccessible" makes the
  bootrom refuse `picotool otp get` on it.
- **Pages 49..56:** the firmware (Secure) burns one bit per PIN attempt, so
  it needs read-write. Non-secure needs nothing. The bootloader also gets
  read-write. It is not clear whether the bootrom OTP API, which the firmware
  uses to burn counter bits, applies the bootloader lock to the firmware. If
  it did, a read-only bootloader lock would make every PIN attempt fail and
  brick the stick for good. Read-write costs nothing new: someone holding the
  stick could burn counter bits over PICOBOOT, but they can already wipe it
  with 5 wrong PINs. `picotool otp get` still shows how many lifetime
  attempts are left.
- **Page 57:** the bootrom, running Secure, burns these rows when a firmware
  with a higher rollback version boots, so it needs Secure read-write. The
  bootloader lock is read-write as for the counter pages. Over PICOBOOT,
  someone holding the stick could only raise the rollback version: a denial
  of service at worst, and the stick is already theirs to wipe.

The locks take effect at the next reset. The script refuses to run if page 48
is still blank.

### 6. Check

Plug in normally. `pdkey status` must show `provisioned: yes (OTP)` and
`OTP counter: 12288 PIN attempts left` (or a few fewer if you already tried a
PIN). Then run `pdkey init` (with the real PIN) and `pdkey unlock`. The
unlock must succeed, and the counter must have dropped by exactly 1: this
proves the firmware can still burn counter bits after the page locks. If the
stick answers with INTERNAL errors, it cannot read or write its OTP. Stop
and do not run step 7.

On the rehearsal stick, this check is the most important one: it is the
first time the page locks and the firmware meet on real silicon.

### 7. secure-boot (IRREVERSIBLE)

In this order:

1. Write the boot key hash and KEY_VALID from `otp.json` (with `picotool otp load`).
2. Set KEY_INVALID for key slots 1..3, so nobody can add another boot key later.
3. Lock page 2 (the boot key page) read-only for everyone.
4. Set BOOT_FLAGS0 DISABLE_BOOTSEL_USB_MSD_IFC, DISABLE_BOOTSEL_UART_BOOT and
   DISABLE_OTP_BOOT.
5. Set CRIT1 GLITCH_DETECTOR_ENABLE. The sensitivity stays at the default 0.
   It can be raised later (OTP bits only go up), but too high a sensitivity
   can reset a stick on a noisy USB port, and that could not be undone.
6. Set CRIT1 SECURE_BOOT_ENABLE.
7. Set CRIT1 SECURE_DEBUG_DISABLE and DEBUG_DISABLE.

What this means:
- **Only signed images run.** From the next boot, the bootrom only runs
  images signed with your boot key, and RISC-V is off.
- **SWD is gone for good.** No debugger can ever read RAM or the DSK.
- **The drag-and-drop drive and UART boot are gone.** BOOTSEL still offers
  PICOBOOT, for signed updates only.

Why PICOBOOT stays on (the owner's decision): it is the only way to install
a fixed firmware. With secure boot on, it cannot run unsigned code. With the
page locks, it cannot read the DSK or burn counter bits. It can still read
and erase the external flash. The flash content is encrypted and MACed, so a
read only shows ciphertext, and an erase is a denial of service for someone
who already holds the stick.

### 8. verify

Reads back every field written in steps 5 and 7 with `picotool otp get`, and
compares each with the expected value. It also checks that the DSK row can
no longer be read over PICOBOOT. Every line must say `ok`.

## Updates and rollback

To install a new firmware:

    provision.sh update <keydir> pdkey.elf <outdir> [rollback]

This seals the new ELF with the boot key and loads it over PICOBOOT. Hold
BOOT while plugging in first, then the script reboots the stick. The bootrom
checks the signature at every boot. An image that is unsigned, or signed with
any other key, is refused, and the stick stays in BOOTSEL.

**Rollback version: recommended yes,** and the script always seals with one.
PICOBOOT stays on, so without a rollback version anyone holding the stick
could load an older signed firmware back, including one with a known bug that
leaks keys or PIN attempts. With `--rollback N`, the bootrom burns N into the
OTP rows 0xE40, 0xE43, 0xE46, 0xE49 (page 57) the first time the image boots.
It also sets BOOT_FLAGS0.ROLLBACK_REQUIRED, and after that it refuses any
image with a lower version.

- Start at 1.
- Raise the number only for security fixes, since the rows hold at most 96
  versions. A normal feature update can keep the same rollback version.
- Raising it is permanent: older images can never boot again.

## Recovery

- **Lost boot key:** no recovery. The stick keeps working with its current
  firmware but can never take new firmware. Get a new stick when an update
  is needed.
- **Lost PIN, 5 wrong PINs (wiped), or the 12288 lifetime attempts used
  up:** the stick wipes its slots. Provision a new stick and import the keys
  from the offline backup. A stick whose counter is used up refuses INIT
  forever.
- **Dead or lost stick:** the same, a new stick plus the offline backup.
  Without that backup the release keys are gone, which is why keys are
  imported rather than generated on the stick (below).

## Two sticks: A4 primary, A2 backup

The owner keeps two sticks with the same keys: an RP2350 **A4** as the
primary and an **A2** as the backup.

- **Provision both the same way** (all steps above), with the same boot key.
  The boot key itself (`bootkey.pem`) stays on
  offline encrypted media and can never live on a stick.
- **A2 caveat:** the A2 stepping is vulnerable to cheap glitch attacks (OTP
  supply glitching, shown in the RP2350 hacking challenge). An attacker who
  holds the A2 can likely bypass secure boot and read the OTP DSK. What is
  left then is the passphrase against an offline Argon2i brute force, which is
  why new passphrases must be at least 20 bytes: use 6 random words.
  `pdkey status` and `pdkey init` print a warning on an A2.
- **Import the same keys into both,** from files made on the offline desktop
  in `/dev/shm` (RAM only), with swap off or only zram swap, so the key
  files never reach a disk:

      cd /dev/shm
      head -c 32 /dev/urandom > release-ed25519.seed
      openssl genrsa -traditional -out db-rsa.pem 2048
      openssl rsa -in db-rsa.pem -traditional -outform DER -out db-rsa.der
      # stick 1 (A4), then stick 2 (A2):
      pdkey init; pdkey import 0 release-ed25519.seed; pdkey import 1 db-rsa.der
      pdkey pubkey 0; pdkey pubkey 1            # both sticks must print the same
      rm -f release-ed25519.seed db-rsa.pem db-rsa.der

  Then reboot the offline desktop before it is ever connected to a network
  again, so nothing of the keys survives in RAM.
- **Storage:** the A4 is the stick in use; the A2 lives in a drawer.
- **The A2 is a spare signer, not an archive.** There is no export command:
  once the key files are deleted, the keys exist only inside the two sticks.
  If both are lost, wiped or worn out, the release keys are gone and
  PureDarwin needs a new Secure Boot certificate and a new allowed_signers
  entry. (This replaces the "keep an offline copy" advice below for this
  setup: the owner chose two sticks instead of key files.)

### Working with both sticks plugged in

- **`pdkey list`** shows every stick: serial (the RP2350 unique id, 16 hex
  digits), chip stepping, initialised, provisioned, key slots.
- **Choosing a stick:** with more than one stick plugged in, every `pdkey`
  command needs `--serial <hex>` or `PDKEY_SERIAL=<hex>` in the
  environment. Without one it stops and lists the sticks; it never picks
  one silently. With exactly one stick plugged in, no serial is needed.
- **PKCS#11:** the module shows one slot per stick. All tokens are labelled
  `pdkey`, and the token serial is the stick's serial. A URI with only
  `token=pdkey` matches both sticks, and a tool may then pick either one.
  Always put the serial in the URI:

      pkcs11:token=pdkey;serial=<hex>;object=pdkey%20secure%20boot%20rsa2048;type=private

  PureDarwin's `tools/release/tag-release.sh` must do the same.

### Passphrases and pkcs11-provider

pkcs11-provider caps a PIN typed at its interactive prompt at 32 characters
(MAX_PIN_LENGTH in its session.c). A 6-word passphrase is longer than that.
`pkcs11-module-token-pin = file:<path>` accepts up to 256 characters, so
use a PIN file in RAM and remove it afterwards, as tag-release.sh does:

    read -rs PW; printf '%s' "$PW" > /dev/shm/pdkey.pin; unset PW   # bash
    read -rs "PW?passphrase: "; printf '%s' "$PW" > /dev/shm/pdkey.pin; unset PW   # zsh
    chmod 600 /dev/shm/pdkey.pin
    # ... openssl / systemd-sbsign with pkcs11-module-token-pin = file:/dev/shm/pdkey.pin
    rm -f /dev/shm/pdkey.pin

zsh's `read` has no `-p`. Use `read -rs "PW?prompt: "` there.

## Headless server (passphrase mode)

On a server nobody can press BOOT. For that case there is a firmware build
with no button: an UNLOCK allows exactly one GENKEY, IMPORT, SIGN or DELETE,
then the stick locks itself. An unlock that is not used locks again after
5 s. CHANGEPIN still needs the old passphrase. The OTP attempt counter and
the wipe after 5 wrong passphrases are unchanged. `pdkey status` shows
`presence: passphrase (one operation per unlock)`.

- **Which firmware to seal:** `.#firmware-passphrase`, or
  `.#firmware-passphrase-ws2812-gpio16` / `-gpio22` for the "RP2350 USB"
  stick, the same way as above (`provision.sh seal <keydir> pdkey.elf
  <outdir>`). The mode is fixed in the signed image. Changing it means
  sealing and loading the other build.
- **The trade-off:** the button protected the keys against a compromised
  host: malware could ask for signatures but nobody would press BOOT. In
  this mode nothing on the stick stops a host that knows the passphrase.
  The host's integrity carries that protection now. The stick still limits
  what a stolen stick or a host without the passphrase can do, and it
  limits each unlock to one operation.
- **PKCS#11:** the module keeps the passphrase given at C_Login in mlock'ed
  memory, never on disk, and sends UNLOCK right before each C_Sign. It
  wipes the passphrase at C_Logout, when the last session closes and at
  C_Finalize. So while a process holds a logged-in session it can sign
  again and again. The device mode limits the stick, not a compromised
  host.
- **Keep other users away from the stick:** Hydra builders and nixbld users
  must not reach it. On NixOS:

      services.udev.extraRules = ''
        SUBSYSTEM=="usb", ATTR{idVendor}=="2e8a", ATTR{idProduct}=="10fd", MODE="0600", OWNER="<user>"
      '';

  Use the owner's user name for `<user>`.
- **ssh-agent:** signing through the agent works, because the agent holds
  the login. But the agent process can then sign whenever it likes for as
  long as the module stays loaded. Prefer direct PKCS#11 where the tool
  supports it, such as OpenSSL with pkcs11-provider and a PIN file in
  /dev/shm, which logs in, signs and unloads. SSHSIG signing
  (`ssh-keygen -Y sign`) goes through the agent: load the module with
  `ssh-add -s <module>` just before signing and unload it right after with
  `ssh-add -e <module>`.

## Release key setup

Generate the keys on the offline machine and import them, rather than using
`pdkey genkey`:
- **Backup:** with import, an offline backup exists. `genkey` keys never
  leave the stick, so losing or wiping the stick would mean new keys,
  a new Secure Boot db and MOK enrolment, and new allowed_signers for every
  user.
- **Isolation:** the offline copy lives on an encrypted disk that is never
  connected to a networked machine. It is needed again only to set up a
  replacement stick.

On the offline machine:

    # slot 0: Ed25519 seed (32 raw bytes)
    head -c 32 /dev/urandom > release-ed25519.seed
    # slot 1: RSA-2048 as PKCS#1 DER
    openssl genrsa -traditional -out db-rsa.pem 2048
    openssl rsa -in db-rsa.pem -traditional -outform DER -out db-rsa.der

Keep these files, plus a second copy, on the offline media. Then, with the
provisioned stick:

    pdkey init                       # choose the PIN
    pdkey import 0 release-ed25519.seed
    pdkey import 1 db-rsa.der
    pdkey status                     # slot 0 and slot 1: key

The `pdkey import` command line follows host/pdkey.c (decision 19 in
PROTOCOL.md). Both commands need a press of the BOOT button.

**MOK / db certificate (slot 1)** goes through OpenSSL with pkcs11-provider.
Use an `openssl.cnf` like the one in `tests/run-tools.sh`, with
`pkcs11-module-path` set to `pdkey-pkcs11.so`:

    export OPENSSL_CONF=pdkey-openssl.cnf
    SERIAL=<serial from pdkey list>
    KEY="pkcs11:token=pdkey;serial=$SERIAL;object=pdkey%20secure%20boot%20rsa2048;type=private"
    openssl req -new -x509 -key "$KEY" -sha256 -days 3650 \
        -subj "/CN=PureDarwin Secure Boot" -out PUREDARWIN.pem
    openssl x509 -in PUREDARWIN.pem -outform DER -out PUREDARWIN.cer

Copy `PUREDARWIN.cer` to PureDarwin's `nix/secureboot/PUREDARWIN.cer`.
Releases then sign loaders with:

    systemd-sbsign sign --private-key-source=provider:pkcs11 \
        --private-key="$KEY" --certificate=PUREDARWIN.pem ...

**SSH release key (slot 0):**

    pdkey pubkey 0 > release-key.pub          # "ssh-ed25519 AAAA... pdkey"
    printf 'release@puredarwin.org namespaces="puredarwin-release" %s\n' \
        "$(cut -d' ' -f1,2 release-key.pub)" > allowed_signers

Put these in PureDarwin's `tools/release/release-key.pub` and
`tools/release/allowed_signers`. To sign:
`ssh-keygen -Y sign -n puredarwin-release` through ssh-agent with the PKCS#11
module (`ssh-add -s pdkey-pkcs11.so`). To check a release:
`ssh-keygen -Y verify -f allowed_signers -I release@puredarwin.org -n puredarwin-release`.

## Day-to-day use with ssh-agent and OpenSSL

- **Every signature needs a press of BOOT within 10 s.** The PKCS#11 module
  prints "pdkey: press the BOOT button on the stick" on the terminal
  (`/dev/tty`) when there is one. If `notify-send` is installed and a
  desktop session is visible, it also pops up a notification. ssh-agent
  runs without a terminal, so with ssh-agent watch the LED. A missed press
  fails the signature (CKR_FUNCTION_CANCELED).
- **ssh-agent only loads PKCS#11 modules from /usr/lib\* by default.** On
  NixOS the module is in /nix/store, so start the agent with an allow-list:

      eval "$(ssh-agent -P '/nix/store/*')"
      ssh-add -s "$(nix build --print-out-paths .#pdkey-host)/lib/pdkey-pkcs11.so"

- **The module takes the stick only for each operation.** The `pdkey` CLI,
  ssh-agent and OpenSSL can use it in turn while the agent has the module
  loaded.
- **The stick locks itself** after 5 minutes without a signature, and 30
  minutes after the unlock in any case. ssh-agent cannot ask for the
  passphrase again, so signing then fails. Reload the key:

      ssh-add -e "$(nix build --print-out-paths .#pdkey-host)/lib/pdkey-pkcs11.so"
      ssh-add -s "$(nix build --print-out-paths .#pdkey-host)/lib/pdkey-pkcs11.so"

  OpenSSL with pkcs11-provider logs in again by itself, because the module
  reports the lock as CKR_USER_NOT_LOGGED_IN.
- **`pdkey init` on a stick that is already set up** stops with "already
  initialised". Use `pdkey changepin`, or wipe the stick with 5 wrong
  passphrases.

## OTP map used by pdkey

| rows | page | use | written by |
|------|------|-----|------------|
| 0x080..0x08F | 2 | BOOTKEY0 (boot key hash) | secure-boot |
| 0x040.., 0x048.., 0x04B.. | 1 | CRIT1, BOOT_FLAGS0/1 | secure-boot |
| 0xC00..0xC0F | 48 | DSK (ECC) | dsk |
| 0xC40..0xE3F | 49..56 | PIN attempt counter, raw thermometer | firmware |
| 0xE40..0xE4B | 57 | rollback version (4 RBIT3 entries) | bootrom |
| 0xF83.., 0xF85.., 0xFE1..0xFF3 | 63 | page locks | lock-pages, secure-boot |
