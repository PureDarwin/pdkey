# pdkey provisioning

This turns a development stick into a release key: DSK in OTP, OTP pages locked,
secure boot on, debug off. You do it once per stick, by hand, with
`tools/provision.sh`. None of it runs in the nix build or the tests.

> **Read these three first**
>
> 1. **Use button mode.** It is the default, and it is what I recommend for everyone:
>    every signature needs a press of the stick's BOOT button, so malware on the host
>    cannot sign behind your back. Passphrase mode (no button) is for headless hosts,
>    and only if you know exactly what your host runs. It lives in "Advanced: headless
>    hosts" at the end, and nowhere else.
> 2. **Keep the boot key offline.** `bootkey.pem` signs the stick's firmware and cannot
>    live on a stick. Keep it on offline encrypted media, with a second copy. Lose it
>    and the sticks never take new firmware again.
> 3. **Steps marked IRREVERSIBLE burn OTP.** OTP bits never clear. This is permanent.
>    A mistake there is fixed by buying a new stick.

The setup I recommend is **two provisioned sticks holding the same imported keys**,
with the key files destroyed after the import (see "Release keys").

## Which firmware

Default (button mode) builds:

| nix package | board |
|-------------|-------|
| `.#firmware` | Raspberry Pi Pico 2 (board LED on GPIO25) |
| `.#firmware-ws2812-gpio16` | "RP2350 USB" stick, WS2812 RGB LED on GPIO16 |
| `.#firmware-ws2812-gpio22` | "RP2350 USB" stick, WS2812 RGB LED on GPIO22 |
| `.#firmware-pico2w` | Raspberry Pi Pico 2 W, no LED |

- **"RP2350 USB" stick:** use the ws2812 builds. Its WS2812 sits on GPIO16 or GPIO22,
  and the silkscreen near the LED may say 22. Flash both in development mode and keep
  the one that blinks blue while `pdkey genkey` waits for the button. If the colours
  look swapped, the LED is RGB-ordered. The cues still differ by colour, so it works.
- **Pico 2 W:** use the `-pico2w` builds. GPIO 23, 24, 25 and 29 belong to the CYW43
  wireless chip, and GPIO25 is its SPI chip select, not an LED. The plain build would
  toggle it. The `-pico2w` builds link no wireless driver and leave those pins alone.
  There is no LED cue, so watch the host prompt.
- **Other boards:** `cmake -DPDKEY_LED=ws2812|gpio|none -DPDKEY_LED_PIN=<n>`.

LED cues:
- blinking blue: waiting for the BOOT button
- green flash: press accepted
- red: wrong passphrase, wipe, or no press within 10 s

## Before you start

- **Two sticks.** Rehearse the whole procedure, irreversible steps included, on the
  second stick first. Then provision both the same way.
- **An offline machine** (no network) for the boot key and the release keys.
  - It needs `picotool` 2.3.1, `openssl`, `jq` and the `pdkey` tools, all from this
    repo's flake and nixpkgs.
  - Turn swap off, or use zram swap only, so key material never reaches a disk.
- **Rehearse in development mode.** Load the unsigned `pdkey.uf2` onto an unprovisioned
  stick: hold BOOT while plugging in, then `picotool load -x`.
  - With test keys only, run `pdkey init`, `pdkey genkey 0`, `pdkey genkey 1` and
    `pdkey status`. Status shows `provisioned: no (development)`.
  - Then sign something with `ssh-keygen -Y sign` and `openssl` through the PKCS#11
    module.
  - Keys you make now die at step 4: once the DSK is in OTP, the stick treats its old
    flash record as foreign.
- **Dry runs.** Every `provision.sh` command takes `--dry-run`, anywhere on the line.
  It prints the exact picotool commands and touches nothing. Read the dry run of each
  step before running it for real.
- **What the script checks.** Each OTP step first prints exactly what it will write and
  asks `y/N`. If an OTP read fails, the script stops with picotool's message. It never
  carries on silently.

## The order

| # | command | OTP? | reversible? |
|---|---------|------|-------------|
| 1 | `provision.sh bootkey <keydir>` | no | yes |
| 2 | `provision.sh seal <keydir> pdkey.elf <outdir>` | no | yes |
| 3 | `provision.sh flash-dev <outdir>/pdkey-signed.uf2` | no | yes |
| 4 | `provision.sh dsk` | yes | **IRREVERSIBLE** |
| 5 | `provision.sh lock-pages` | yes | **IRREVERSIBLE** |
| 6 | replug, check with `pdkey status` and an unlock | no | - |
| 7 | `provision.sh secure-boot <outdir>/otp.json` | yes | **IRREVERSIBLE** |
| 8 | `provision.sh verify <outdir>/otp.json` | no | - |
| 9 | release keys (below) | no | - |

Steps 3, 4, 5, 7 and 8 need the stick in BOOTSEL: hold BOOT while plugging it in. For
step 6, plug it in normally.

### 1. bootkey

This makes `bootkey.pem`, a secp256k1 key, on the offline machine. Keep at least two
copies on separate encrypted media, both offline. The chip's OTP only ever holds the
SHA-256 of its public key.

### 2. seal

This signs the firmware with `picotool seal --sign`, with version 1.1 and rollback
version 1 (see "Updates and rollback"). It checks that `picotool info -a` reports
`signature: verified` and that `otp.json` holds the boot key hash. The build never sees
the key.

If the ELF is a passphrase-mode build, `seal` prints a warning and only continues if
you type `passphrase mode`. It spots such a build by the binary-info feature "pdkey
presence: passphrase".

### 3. flash-dev

This loads the sealed image with `picotool load -x`. No OTP changes. Before secure
boot, the bootrom runs signed and unsigned images alike. Run `pdkey status` and a test
init/genkey/sign, and do not go on until that works.

### 4. dsk (IRREVERSIBLE)

This writes 32 random bytes, the device storage key, as 16 ECC rows 0xC00..0xC0F
(page 48).
- It first checks that the rows are blank.
- Then it writes, reads back and compares the 16 data bits of each row, and destroys
  the RAM copy in /dev/shm.
- The DSK is never shown or stored, and there is no backup of it, on purpose. Keys are
  backed up by having them in two sticks (or in an encrypted offline copy), never
  through the DSK.

From now on `pdkey status` shows `provisioned: yes`, and the stick uses the OTP PIN
attempt counter.

### 5. lock-pages (IRREVERSIBLE)

This sets the page locks with `picotool otp permissions`, which runs a small helper on
the chip itself. On an A2, picotool cannot write the lock rows of pages 32..63 directly
(erratum RP2350-E15). The same path works on an A4. The script shows the permissions
file before it writes it.

| page | content | Secure | Non-secure | bootloader (picotool) |
|------|---------|--------|------------|-----------------------|
| 48 | DSK | read-only | none | none |
| 49..56 | PIN attempt counter | read-write | none | read-write |
| 57 | rollback version rows | read-write | none | read-write |

- **Page 48:** only the firmware (Secure) reads the DSK. The bootloader is shut out,
  because PICOBOOT stays on.
- **Pages 49..57:** the firmware burns one counter bit per passphrase attempt through
  the bootrom OTP API, and the bootrom burns the rollback bits. Bootloader read-write
  makes sure the bootloader lock can never block those writes.
  - The cost: someone holding the stick can burn counter bits over PICOBOOT. That only
    uses up tries, and 5 wrong passphrases already allow that.
  - `picotool otp get` still shows how many lifetime attempts are left.

The locks take effect at the next reset, so unplug and replug. The script refuses to
run if page 48 is still blank.

### 6. Check

Plug in normally.
- `pdkey status` must show `provisioned: yes (OTP)` and `OTP counter: 12288 PIN
  attempts left`, or a few fewer.
- Run `pdkey init` with the real passphrase, then `pdkey unlock`. The unlock must
  succeed, and the counter must drop by exactly 1. That proves the firmware can still
  read the DSK and burn counter bits under the new locks.
- If the stick answers with INTERNAL errors, stop here. Do not run step 7.

### 7. secure-boot (IRREVERSIBLE)

First the script makes sure page 48 is locked against the bootloader. Then, in this
order:
1. The boot key hash and KEY_VALID from `otp.json` (`picotool otp load`).
2. KEY_INVALID for key slots 1..3, so nobody can add another boot key later.
3. Page 2 (the boot key page) locked read-only for everyone.
4. BOOT_FLAGS0: DISABLE_BOOTSEL_USB_MSD_IFC, DISABLE_BOOTSEL_UART_BOOT, DISABLE_OTP_BOOT.
5. CRIT1.GLITCH_DETECTOR_ENABLE, sensitivity left at 0. You can raise it later, but too
   high a value can reset a stick on a noisy port, and that cannot be undone.
6. CRIT1.SECURE_BOOT_ENABLE.
7. CRIT1.SECURE_DEBUG_DISABLE and CRIT1.DEBUG_DISABLE.

From the next boot:
- Only images signed with your boot key run, and RISC-V is off.
- SWD is gone for good.
- The BOOTSEL drive and UART boot are gone.
- PICOBOOT stays on, for signed updates.
  - It cannot run unsigned code or read the DSK.
  - It can burn counter bits, which only uses up tries.
  - It can read and erase the external flash. The contents are encrypted and MACed, so
    a reader gets ciphertext at most, and an eraser is someone who already holds the
    stick and could wipe it anyway.
  - One catch: writing back an older flash image can bring back a key you deleted, or
    your old passphrase. See "Known hardware and tool behaviour".

### 8. verify

This reads back every field from steps 5 and 7 and compares it with the expected
value. It also checks that the DSK row can no longer be read over PICOBOOT. Every line
must say `ok`.

On an A4 the bootrom also refuses to read the page 48 lock row itself once page 48 is
locked against the bootloader. `verify` and `secure-boot` accept that refusal as
"locked" (see "Known hardware and tool behaviour").

## Updates and rollback

    provision.sh update <keydir> pdkey.elf <outdir> [rollback]

This seals the new ELF, loads it over PICOBOOT (hold BOOT while plugging in) and
reboots the stick. The bootrom checks the signature at every boot and refuses unsigned
or foreign images.

Rollback: yes, always. The script always seals with a rollback version. With
`--rollback N` the bootrom burns N into rows 0xE40/E43/E46/E49 (page 57) the first time
the image boots, sets BOOT_FLAGS0.ROLLBACK_REQUIRED, and from then on refuses lower
versions. Without it, anyone holding the stick could load an older signed firmware with
a known bug back onto it.
- Start at 1.
- Raise it only for security fixes. The rows hold at most 96 versions.
- Raising it is permanent: older images never boot again.

## Updating to firmware 1.1

Updating is optional. 1.0 sticks keep working, and the current host tools support both
versions.

What 1.1 adds:
- **Counter faults:** if an OTP counter burn or read fails, the stick refuses
  everything until it has re-read and accounted for the counter.
- **No stale record:** the previous flash record copy is erased after each verified
  write.
- **Transport failures:** if the host stops reading a reply, the stick drops it after
  2 s and locks.
- **Buffers:** request and reply buffers are wiped after each command.

The update keeps your keys, passphrase, tries and OTP counter. 1.1 reads the 1.0 record
(version 3) as it is and writes the same format. I tested that: a flash image made by
the 1.0 code boots under 1.1, survives power cuts during its first writes, and signs
with the old keys (tests/run-compat.sh).

    provision.sh update <keydir> pdkey.elf <outdir>

- **Build:** use the one that matches the stick: `-pico2w` for the Pico 2 W, and the
  passphrase builds if the stick runs passphrase mode.
- **Rollback version:** keep it at 1 for this update, so 1.0 stays loadable if 1.1
  misbehaves. Raise it later, once 1.1 has proven itself.
- **Order:** do the A2 first, check `pdkey status` (firmware 1.1) and a signature, then
  do the A4.

## Release keys

### Recommended: two sticks, keys imported, files destroyed

Generate the keys on the offline machine in /dev/shm (RAM only, swap off or zram) and
import them into both provisioned sticks:

    cd /dev/shm
    head -c 32 /dev/urandom > release-ed25519.seed                    # slot 0
    openssl genrsa -traditional -out db-rsa.pem 2048                  # slot 1
    openssl rsa -in db-rsa.pem -traditional -outform DER -out db-rsa.der
    # for each stick (pdkey list shows the serials):
    pdkey --serial <A> init
    pdkey --serial <A> import 0 release-ed25519.seed
    pdkey --serial <A> import 1 db-rsa.der
    # ... the same for <B> ...
    pdkey --serial <A> pubkey 0; pdkey --serial <B> pubkey 0          # must match
    rm -f release-ed25519.seed db-rsa.pem db-rsa.der

Then reboot the offline machine before it ever goes online again.

Why import and not `pdkey genkey`? A generated key exists in one stick only, so the
second stick could never hold the same key. There is no export command. Once the files
are gone, the keys live only in the two sticks:
- **Primary:** one stick, in use.
- **Spare:** the other, in a drawer. It is a spare signer, not an archive.

If both sticks are lost, wiped or worn out, the release keys are gone. PureDarwin then
needs a new Secure Boot certificate and a new allowed_signers entry.

### Alternative: one stick plus an encrypted offline copy

With only one stick, keep `release-ed25519.seed` and `db-rsa.der` on offline encrypted
media (two copies) instead of deleting them, and import from them into a replacement
stick when you need one. That copy is then the most sensitive thing you own. It never
touches a networked machine.

### Passphrase

Use **6 genuinely random words**: diceware with real dice, or

    shuf -n6 --random-source=/dev/urandom <wordlist>

Words you pick yourself are not random. The stick refuses new passphrases under 20
bytes. On an **A2** this matters most: assume the OTP DSK can be read by glitching,
which leaves only the passphrase against an offline Argon2i search. `pdkey status` and
`pdkey init` warn you on an A2.

### Certificate and SSH key

MOK / db certificate (slot 1), through OpenSSL with pkcs11-provider. Use an
`openssl.cnf` like the one in `tests/run-tools.sh`, with `pkcs11-module-path` pointing
at `pdkey-pkcs11.so`:

    export OPENSSL_CONF=pdkey-openssl.cnf
    KEY="pkcs11:token=pdkey;serial=<serial>;object=pdkey%20secure%20boot%20rsa2048;type=private"
    openssl req -new -x509 -key "$KEY" -sha256 -days 3650 \
        -subj "/CN=PureDarwin Secure Boot" -out PUREDARWIN.pem
    openssl x509 -in PUREDARWIN.pem -outform DER -out PUREDARWIN.cer

Copy `PUREDARWIN.cer` to PureDarwin's `nix/secureboot/PUREDARWIN.cer`. Loaders get
signed with:

    systemd-sbsign sign --private-key-source=provider:pkcs11 \
        --private-key="$KEY" --certificate=PUREDARWIN.pem ...

SSH release key (slot 0):

    pdkey pubkey 0 > release-key.pub
    printf 'release@puredarwin.org namespaces="puredarwin-release" %s\n' \
        "$(cut -d' ' -f1,2 release-key.pub)" > allowed_signers

These go to PureDarwin's `tools/release/release-key.pub` and
`tools/release/allowed_signers`.
- Sign with `ssh-keygen -Y sign -n puredarwin-release` through ssh-agent with the
  module.
- Check with `ssh-keygen -Y verify -f allowed_signers -I release@puredarwin.org -n
  puredarwin-release`.

## Day-to-day use

- **Every signature needs a BOOT press within 10 s.** The module writes "pdkey: press
  the BOOT button on the stick" to the terminal, and to `notify-send` when there is a
  desktop session. ssh-agent has no terminal, so watch the LED.
- **ssh-agent:** start it with `eval "$(ssh-agent -P '/nix/store/*')"`. By default the
  agent only loads modules from /usr/lib*. Then run `ssh-add -s <module>`.
  - When the stick auto-locks (5 min idle, 30 min absolute), the agent cannot ask for
    the passphrase again. Run `ssh-add -e <module>`, then `ssh-add -s <module>`.
  - OpenSSL with pkcs11-provider logs in again by itself.
- **Taking turns:** the CLI, ssh-agent and OpenSSL can use the stick in turn. The
  module only claims it for each operation.
- **Two sticks plugged in:** `pdkey list` shows them.
  - Every `pdkey` command then needs `--serial <hex>` or `PDKEY_SERIAL`. It never
    picks one by itself.
  - In PKCS#11 URIs, always add `serial=<hex>`. Both tokens are labelled `pdkey`, so
    `token=pdkey` alone matches both, and a tool may pick either. PureDarwin's
    `tag-release.sh` must do the same.
- **Passphrases in OpenSSL:** use a PIN file. pkcs11-provider cuts a passphrase typed at
  its prompt to 32 characters, while `pkcs11-module-token-pin = file:<path>` accepts up
  to 256. Keep the file in /dev/shm and remove it afterwards:

      read -rs PW; printf '%s' "$PW" > /dev/shm/pdkey.pin; unset PW            # bash
      read -rs "PW?passphrase: "; printf '%s' "$PW" > /dev/shm/pdkey.pin; unset PW  # zsh
      chmod 600 /dev/shm/pdkey.pin
      # ... pkcs11-module-token-pin = file:/dev/shm/pdkey.pin ...
      rm -f /dev/shm/pdkey.pin

- **`pdkey init` on a set-up stick** says "already initialised". Use `pdkey changepin`,
  or wipe the stick with 5 wrong passphrases.

## Recovery

- **Lost boot key:** there is no recovery. The sticks keep working but never take new
  firmware again.
- **One stick lost, wiped after 5 wrong tries, or out of its 12288 lifetime
  attempts:** keep signing with the other stick.
  - With no key files left, that stick is now the only holder of the keys. Plan a key
    rotation before it goes too.
  - In the one-stick alternative, import the offline copy into a new stick instead.
- **Both sticks gone:** so are the release keys. See "Release keys".

## Advanced: headless hosts (passphrase mode)

**Read this whole section before you pick this mode.**

- **Threat model:** in button mode a person has to press BOOT for every signature, so
  malware on the host can ask but cannot sign. In passphrase mode there is no button.
  A compromised host that sees the passphrase once can sign whatever it wants, whenever
  it wants. The host's integrity replaces the button.
- **Who it is for:** people running the stick in a headless server that they audit and
  keep up to date, where nobody can press BOOT. Everyone else: button mode.
- **What the stick still does:**
  - An UNLOCK allows exactly one GENKEY, IMPORT, SIGN or DELETE, then the stick locks.
    An unlock you don't use lapses after 5 s.
  - CHANGEPIN still needs the old passphrase.
  - The OTP counter and the 5-wrong wipe work as always.
  - A stolen stick, or a host without the passphrase, still gets nothing.
- **Firmware:** `.#firmware-passphrase`, `.#firmware-passphrase-ws2812-gpio16` or
  `-gpio22`, or `.#firmware-passphrase-pico2w`.
  - `seal` asks you to type `passphrase mode`.
  - `pdkey status` and `pdkey init` print a short note on such a stick.
  - The mode is baked into the signed image. To change it, seal and load the other
    build.
- **PKCS#11:** the module keeps the C_Login passphrase in mlock'ed memory, never on disk,
  and unlocks right before each C_Sign. So a process that holds a logged-in session can
  sign again and again: the mode limits the stick, not a compromised host.
  - Prefer tools that log in, sign and exit, such as OpenSSL with pkcs11-provider and a
    PIN file in /dev/shm.
  - With ssh-agent, load the module just before signing and unload it right after with
    `ssh-add -e`.
- **Keep other users off the device** (Hydra builders, nixbld users):

      services.udev.extraRules = ''
        SUBSYSTEM=="usb", ATTR{idVendor}=="2e8a", ATTR{idProduct}=="10fd", MODE="0600", OWNER="<user>"
      '';

## macOS

The host tools (`pdkey`, `pdkey-pkcs11.so`, libpdkey) build and run on macOS. The
firmware is the same for every host and is built on Linux.

- **Install:** install Nix with flakes on, then run

      nix build github:PureDarwin/pdkey#pdkey-host

  You get `result/bin/pdkey` and `result/lib/pdkey-pkcs11.so`. The module keeps the
  `.so` name on macOS too; it is a Mach-O dynamic library. OpenSSH and pkcs11-provider
  load it by path, and OpenSC names its macOS module the same way.
- **Platforms:**
  - Intel Macs: tested. They use nixpkgs 26.05, the last release with x86_64-darwin.
  - Apple silicon: builds from the same flake, but no Apple-silicon Mac has run it yet.
- **ssh and ssh-agent:** use OpenSSH from nixpkgs (`nix shell nixpkgs#openssh`) and start
  the agent the same way as on Linux: `eval "$(ssh-agent -P '/nix/store/*')"`. Apple's
  /usr/bin/ssh-agent is not the path I tested.
- **OpenSSL:** use OpenSSL 3 and pkcs11-provider from nixpkgs. The flake exports
  `#pkcs11-provider`; on macOS the provider module is `lib/ossl-modules/pkcs11.dylib`.
  You need pkcs11-provider 1.3.0 or newer: 1.2.0 cuts every PIN, a PIN file included, to
  32 characters. nixpkgs 26.05 (Intel Macs) ships 1.2.0, which is why the flake's
  `#pkcs11-provider` builds 1.3.0 there.
- **PIN files:** macOS has no RAM-only tmpfs like /dev/shm. Put the PIN file in a private
  directory under $TMPDIR and delete it right after:

      d=$(mktemp -d "$TMPDIR/pdkey.XXXXXX"); chmod 700 "$d"
      read -rs "PW?passphrase: "; printf '%s' "$PW" > "$d/pin"; unset PW   # zsh, the macOS default shell
      # ... pkcs11-module-token-pin = file:$d/pin ...
      rm -rf "$d"

  The file briefly touches the (FileVault-encrypted) APFS volume. `provision.sh dsk`
  does the same for the DSK: on macOS it uses a 0700 directory under $TMPDIR, writes,
  reads back, then zeroes and deletes the file.
- **Notifications:** besides the terminal message, the module shows the "press the BOOT
  button" notification through `osascript`.
- **No udev:** macOS needs no device rule. Any user process can open the stick.
- **Secure Boot signing is a Linux job.** systemd-sbsign and sbsigntool do not exist on
  macOS. Signing with the Ed25519 key (git tags, SHA256SUMS) works on macOS.
- **Provisioning:** do it from Linux.
  - `tools/provision.sh` avoids GNU-only tools and makes its temp files the macOS way,
    but it has never been run against a stick from a Mac.
  - I wrote and tested the OTP steps against picotool 2.3.1. nixpkgs 26.05 (Intel Macs)
    has picotool 2.2.0-a4, which builds there but is untested with this script.
  - nixpkgs unstable (Apple silicon) has 2.3.1.

## Known hardware and tool behaviour

Things I ran into, so you don't have to.

- **RP2350 A2, erratum RP2350-E15:** picotool cannot write the lock rows of OTP pages
  32..63 directly. `lock-pages` goes through `picotool otp permissions` instead, which
  runs a helper on the chip. That works on A2 and A4.
- **RP2350 A4, page 48 lock row:** once page 48 is locked against the bootloader, the A4
  bootrom also refuses to read PAGE48_LOCK1 itself ("permission failure"). The script
  treats "the DSK row and the lock row are both refused" as locked. On an A2 the lock
  row stays readable and must show 0x3d3d3d.
- **RP2350 stepping:** read from the bootrom version byte. The SYSINFO revision reads 3
  on an A4, so pdkey only uses it if the ROM byte is out of range.
- **picotool `otp get` output:** the `VALUE 0x...` lines are indented. For an ECC row
  selected by number, picotool prints the whole raw 24-bit row (16 data bits plus ECC
  bits), so the script compares only the low 16 bits.
- **pkcs11-provider:** a PIN typed at its interactive prompt is capped at 32 characters
  (MAX_PIN_LENGTH in its session.c). Use `pkcs11-module-token-pin = file:...`, which
  allows 256 in 1.3.0 and newer.
  - 1.2.0 caps PIN files at 32 too. A long passphrase then fails as a wrong PIN
    (CKR_PIN_INCORRECT, "Could not find private key").
  - The flake's `#pkcs11-provider` is 1.3.0 or newer on every platform.
- **ssh-agent:** it refuses PKCS#11 modules outside /usr/lib* unless you start it with
  `-P '/nix/store/*'`, or another allow-list that matches the module path.
- **zsh:** `read` has no `-p`. Use `read -rs "PW?prompt: "`.
- **Old flash images:** the OTP counter anchors the retry count and nothing else.
  - Someone who imaged the flash before a DELETE or CHANGEPIN and writes that image
    back gets the deleted key, or the old passphrase, back.
  - They still need the passphrase, and every try burns OTP.
  - If that matters to you, wipe and retire the stick instead of relying on DELETE or
    CHANGEPIN.
- **provision.sh checks:** a protection check only passes on picotool's explicit
  "permission failure". A successful read fails it. Anything else (USB error, stick
  unplugged, empty or unknown output) stops the script as inconclusive, with
  picotool's output.

The full OTP map and lock values are in PROTOCOL.md, "OTP map and locks".
