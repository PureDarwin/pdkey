#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
#
# pdkey OTP provisioning for the RP2350 (A4). Run BY HAND by the owner, one
# step at a time, in the order of PROVISIONING.md. Never run by the build.
#
#   provision.sh [--dry-run] <command> [args]
#
#   bootkey <keydir>                     generate the secp256k1 boot key (offline!)
#   seal    <keydir> <pdkey.elf> <outdir> [rollback]
#                                        sign firmware -> outdir/pdkey-signed.{elf,uf2}, otp.json
#   flash-dev <pdkey-signed.uf2>         load firmware, no OTP change (stick in BOOTSEL)
#   dsk                                  IRREVERSIBLE: random DSK into OTP rows 0xC00..0xC0F
#   lock-pages                           IRREVERSIBLE: page 48 and 49..57 locks
#   secure-boot <otp.json>               IRREVERSIBLE: boot key, secure boot, debug off
#   verify  <otp.json>                   read back everything and compare
#   update  <keydir> <pdkey.elf> <outdir> [rollback]
#                                        seal + load over PICOBOOT + reboot
#
# --dry-run prints every picotool/openssl command instead of running it and
# never touches a device. Env: PICOTOOL, OPENSSL, JQ override the tools.
set -euo pipefail

PICOTOOL=${PICOTOOL:-picotool}
OPENSSL=${OPENSSL:-openssl}
JQ=${JQ:-jq}
DRY=0

# ---- layout (keep in sync with firmware/platform.c and PROTOCOL.md) ----
DSK_ROW=0xc00            # 16 ECC rows, page 48
DSK_ROWS=16
CTR_PAGES="49 50 51 52 53 54 55 56"   # PIN attempt counter, raw rows
RB_PAGE=57                          # rollback version rows
RB_ROWS="0xe40 0xe43 0xe46 0xe49"   # RBIT3 entries: up to 96 versions
DEFAULT_ROLLBACK=1

# LOCK1 row values: byte = LOCK_S | LOCK_NS << 2 | LOCK_BL << 4, written 3x
# (majority vote copies R1, R2).
lock1() { printf '0x%02x%02x%02x' "$1" "$1" "$1"; }
LOCK_DSK=$(lock1 $((1 | 3 << 2 | 3 << 4)))   # S read-only, NS none, BL none  = 0x3d3d3d
LOCK_CTR=$(lock1 $((0 | 3 << 2 | 0 << 4)))   # S read-write, NS none, BL read-write = 0x0c0c0c
LOCK_KEY=$(lock1 $((1 | 1 << 2 | 1 << 4)))   # page 2 boot keys: read-only all = 0x151515

die() { echo "provision: $*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

run() {
	if [ "$DRY" = 1 ]; then
		printf '+ %s\n' "$*"
	else
		"$@"
	fi
}

# Show a plan, ask y/N. In dry-run mode the question is shown but not asked.
confirm() {
	say ""
	say "$1"
	if [ "$DRY" = 1 ]; then
		say "(dry run: would ask 'Proceed? [y/N]', continuing)"
		return 0
	fi
	local a
	read -r -p "Proceed? [y/N] " a </dev/tty
	[ "$a" = y ] || [ "$a" = Y ] || die "aborted, nothing written"
}

# Ask for an exact phrase (not just y): for choices that weaken the default protection.
confirm_typed() { # message phrase
	say ""
	say "$1"
	if [ "$DRY" = 1 ]; then
		say "(dry run: would ask to type '$2', continuing)"
		return 0
	fi
	local a
	read -r -p "Type '$2' to continue: " a </dev/tty
	[ "$a" = "$2" ] || die "aborted, nothing sealed"
}

banner_irreversible() {
	say "##########################################################"
	say "#  IRREVERSIBLE: OTP bits can never be cleared again.    #"
	say "##########################################################"
}

# picotool otp get prints "VALUE 0x...." for a row, "field NAME (...) = x".
# every OTP read goes through here: a failed read stops the script with a message, never silently
otp_row_value() {
	local out v
	out=$("$PICOTOOL" otp get -n "$@" 2>&1) || die "picotool could not read OTP ($*): is the stick in BOOTSEL (hold BOOT while plugging in)?
$out"
	v=$(printf '%s\n' "$out" | sed -n 's/^ *VALUE \(0x[0-9a-fA-F]*\).*/\1/p' | head -n 1)
	[ -n "$v" ] || die "picotool gave no value for OTP ($*):
$out"
	printf '%s\n' "$v"
}
otp_field_value() { # ROW FIELD
	local out v
	out=$("$PICOTOOL" otp get -n "$1.$2" 2>&1) || die "picotool could not read OTP $1.$2: is the stick in BOOTSEL?
$out"
	v=$(printf '%s\n' "$out" | sed -n "s/^ *field $2 .* = \([0-9a-fA-F]*\)\$/0x\1/p" | head -n 1)
	[ -n "$v" ] || die "picotool gave no value for OTP $1.$2:
$out"
	printf '%s\n' "$v"
}

# page 48 locked against the bootloader: PAGE48_LOCK1 reads back as LOCK_DSK (RP2350 A2), or, as the A4 bootrom
# does, the read of PAGE48_LOCK1 itself is refused by page 48's bootloader lock. Either way the DSK row must be refused.
#
# Protection checks are three-way, and only positive evidence counts as
# protected: a successful read means NOT protected, picotool's explicit
# "permission failure" means protected, and anything else (USB error, stick
# unplugged, empty or unknown output) is inconclusive and stops the script.
# bl_read sets BL_STATE to readable or refused, and BL_VALUE on a read.
BL_STATE=
BL_VALUE=
bl_read() {
	local out rc
	out=$("$PICOTOOL" otp get -n "$@" 2>&1) && rc=0 || rc=$?
	BL_VALUE=$(printf '%s\n' "$out" | sed -n 's/^ *VALUE \(0x[0-9a-fA-F]*\).*/\1/p' | head -n 1)
	if [ "$rc" = 0 ] && [ -n "$BL_VALUE" ]; then
		BL_STATE=readable
	elif printf '%s\n' "$out" | grep -q 'permission failure'; then
		BL_STATE=refused
	else
		die "inconclusive OTP read ($*), cannot tell whether it is protected:
$out"
	fi
}

dsk_page_locked() {
	bl_read -e "$DSK_ROW"
	[ "$BL_STATE" = refused ] || return 1          # DSK readable: not locked
	bl_read PAGE48_LOCK1
	if [ "$BL_STATE" = readable ]; then              # A2: the lock row stays readable
		[ "$BL_VALUE" = "$LOCK_DSK" ]
	else                                            # A4: refused by page 48's own lock
		return 0
	fi
}

need_file() { [ -f "$1" ] || die "no such file: $1"; }

# ---- bootkey ----
cmd_bootkey() {
	local dir=${1:?usage: bootkey <keydir>}
	[ -e "$dir/bootkey.pem" ] && die "$dir/bootkey.pem exists, refusing to overwrite"
	say "Generating the secp256k1 boot signing key in $dir/bootkey.pem."
	say "Keep it OFFLINE (encrypted USB disk, not this laptop's home) and make a"
	say "second backup copy now. If it is lost after secure-boot, the stick can"
	say "never take new firmware again."
	run mkdir -p -m 700 "$dir"
	run "$OPENSSL" ecparam -name secp256k1 -genkey -noout -out "$dir/bootkey.pem"
	run chmod 400 "$dir/bootkey.pem"
	run "$OPENSSL" ec -in "$dir/bootkey.pem" -pubout -out "$dir/bootkey.pub.pem"
}

# ---- seal ----
seal() { # keydir elf outdir rollback
	local key=$1/bootkey.pem elf=$2 out=$3 rb=${4:-$DEFAULT_ROLLBACK}
	[ "$DRY" = 1 ] || { need_file "$key"; need_file "$elf"; }
	case $rb in ''|*[!0-9]*) die "rollback version must be a number" ;; esac
	[ "$rb" -le 96 ] || die "rollback version > 96 does not fit the 4 RBIT3 rows"
	# Passphrase-mode firmware carries the binary-info feature "pdkey presence: passphrase".
	if [ -f "$elf" ] && grep -a -q 'pdkey presence: passphrase' "$elf"; then
		confirm_typed "WARNING: $elf is a PASSPHRASE-MODE build. It needs no BOOT button press:
an unlock allows one key operation and the stick relocks. That is meant for headless
hosts you audit. A compromised host that sees the passphrase once can then sign
whatever it wants, whenever it wants; in the default button mode a person must press
BOOT for every signature and malware cannot. Seal a button build unless you have
read PROVISIONING.md 'Advanced: headless hosts' and accept that the host's integrity
replaces the button." "passphrase mode"
	elif [ "$DRY" = 1 ] && [ ! -f "$elf" ]; then
		say "(dry run: would check $elf for passphrase mode and ask to type 'passphrase mode' if so)"
	fi
	say "Sealing $elf with $key, rollback version $rb (rows $RB_ROWS)."
	run mkdir -p "$out"
	run rm -f "$out/otp.json"
	# shellcheck disable=SC2086 # RB_ROWS is a word list on purpose
	run "$PICOTOOL" seal --sign "$elf" "$out/pdkey-signed.elf" "$key" "$out/otp.json" \
		--major 1 --minor 0 --rollback "$rb" $RB_ROWS
	run "$PICOTOOL" uf2 convert "$out/pdkey-signed.elf" "$out/pdkey-signed.uf2"
	if [ "$DRY" = 0 ]; then
		"$PICOTOOL" info -a "$out/pdkey-signed.uf2" | tee "$out/info.txt" |
			grep -q 'signature: *verified' || die "sealed image has no verified signature"
		grep -q "rollback version: *$rb" "$out/info.txt" || die "rollback version missing"
		"$JQ" -e '.bootkey0 | length == 32' "$out/otp.json" >/dev/null || die "otp.json has no boot key hash"
		say "OK: $out/pdkey-signed.uf2 signature verified, otp.json has the boot key hash."
	fi
}
cmd_seal() { [ $# -ge 3 ] || die "usage: seal <keydir> <pdkey.elf> <outdir> [rollback]"; seal "$@"; }

# ---- flash-dev ----
cmd_flash_dev() {
	local uf2=${1:?usage: flash-dev <pdkey-signed.uf2>}
	[ "$DRY" = 1 ] || need_file "$uf2"
	say "Loading $uf2 into flash and starting it. No OTP is written."
	say "Put the stick in BOOTSEL first (hold BOOT while plugging it in)."
	run "$PICOTOOL" load -x "$uf2"
}

# ---- dsk ----
cmd_dsk() {
	local r v tmp=
	banner_irreversible
	confirm "Will write 32 random bytes as $DSK_ROWS ECC rows $DSK_ROW..$(printf '0x%x' $((DSK_ROW + DSK_ROWS - 1))) (page 48).
The value is generated in RAM, written, read back, then destroyed. It is never
shown or stored: there is no backup of the DSK by design. Rows must be blank."
	if [ "$DRY" = 0 ]; then
		for ((r = 0; r < DSK_ROWS; r++)); do
			v=$(otp_row_value -e "$(printf '0x%x' $((DSK_ROW + r)))")
			[ -n "$v" ] || die "cannot read OTP row $((DSK_ROW + r)); is the stick in BOOTSEL? page 48 already locked?"
			[ $((v)) -eq 0 ] || die "OTP row $(printf '0x%x' $((DSK_ROW + r))) is not blank ($v): a DSK is already there"
		done
		# Linux: /dev/shm (RAM). macOS has no RAM-only tmpfs: a private 0700
		# directory under $TMPDIR on the (encrypted) APFS volume, wiped right after.
		local shm=/dev/shm
		if [ ! -d "$shm" ]; then
			shm=${XDG_RUNTIME_DIR:-}
			[ -n "$shm" ] && [ -d "$shm" ] || shm=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/pdkey.XXXXXX")
		fi
		tmp=$(umask 077; mktemp "$shm/pdkey-dsk.XXXXXX")
		# shellcheck disable=SC2064
		trap "dd if=/dev/zero of='$tmp' bs=32 count=1 conv=notrunc 2>/dev/null; rm -f '$tmp'" EXIT
		head -c 32 /dev/urandom >"$tmp"
	else
		tmp=/dev/shm/pdkey-dsk.XXXXXX
		say "+ head -c 32 /dev/urandom > $tmp"
	fi
	run "$PICOTOOL" otp load -e -s "$DSK_ROW" "$tmp" -t bin
	if [ "$DRY" = 0 ]; then
		local want got b0 b1
		for ((r = 0; r < DSK_ROWS; r++)); do
			# two bytes, little-endian (portable od: no --endian on macOS)
			read -r b0 b1 < <(od -An -tu1 -j $((2 * r)) -N 2 "$tmp")
			want=$((b0 | b1 << 8))
			got=$(otp_row_value -e "$(printf '0x%x' $((DSK_ROW + r)))")
			# picotool prints the whole 24-bit row (data plus ECC bits) for otp get, compare the 16 data bits
			[ -n "$got" ] && [ $((got & 0xffff)) -eq "$want" ] || die "read-back mismatch at row $(printf '0x%x' $((DSK_ROW + r)))"
		done
		say "OK: DSK written and read back. Destroying the RAM copy."
	else
		say "+ (read back rows and compare, then zero and delete $tmp)"
	fi
}

# ---- lock-pages ----
cmd_lock_pages() {
	local p r v w
	banner_irreversible
	confirm "Will write:
  PAGE48_LOCK1 = $LOCK_DSK  (DSK: Secure read-only, Non-secure none, bootloader/picotool none)
  PAGE${CTR_PAGES// /_LOCK1, PAGE}_LOCK1 = $LOCK_CTR each
                            (attempt counter: Secure read-write, Non-secure none, bootloader read-write)
  PAGE${RB_PAGE}_LOCK1 = $LOCK_CTR  (rollback rows: same, the bootrom burns them as Secure)
Locks take effect at the next reset. After this, picotool can never read the DSK."
	if [ "$DRY" = 0 ]; then
		# the DSK must be in place: rows must not be blank
		v=0
		for ((r = 0; r < DSK_ROWS; r++)); do
			w=$(otp_row_value -e "$(printf '0x%x' $((DSK_ROW + r)))")
			v=$((v | w))
		done
		[ "$v" -ne 0 ] || die "page 48 is blank: run 'dsk' first"
	fi
	# picotool cannot write the lock rows of pages 32..63 directly on RP2350 A2 (erratum RP2350-E15), so the locks
	# go through picotool otp permissions, which runs a small helper on the chip itself. The same path works on A4.
	# lock_s/lock_ns/lock_bl: 0 read-write, 1 read-only, 3 inaccessible (the same bits as LOCK_DSK and LOCK_CTR)
	local json
	json=$(mktemp "${TMPDIR:-/tmp}/pdkey-perms.XXXXXX.json")
	{
		printf '{\n  "48": { "no_key_state": 0, "key_r": 0, "key_w": 0, "lock_bl": 3, "lock_ns": 3, "lock_s": 1 }'
		for p in $CTR_PAGES $RB_PAGE; do
			printf ',\n  "%s": { "no_key_state": 0, "key_r": 0, "key_w": 0, "lock_bl": 0, "lock_ns": 3, "lock_s": 0 }' "$p"
		done
		printf '\n}\n'
	} > "$json"
	say "permissions file:"; cat "$json"
	run "$PICOTOOL" otp permissions "$json"
	rm -f "$json"
	say "Locks written. They take effect at the next reset: unplug and replug the stick."
}

# ---- secure-boot ----
cmd_secure_boot() {
	local otp=${1:?usage: secure-boot <otp.json>} v
	[ "$DRY" = 1 ] || need_file "$otp"
	if [ "$DRY" = 0 ]; then
		"$JQ" -e '.bootkey0 | length == 32' "$otp" >/dev/null || die "$otp has no boot key hash"
		dsk_page_locked || die "page 48 is not locked against the bootloader: run dsk and lock-pages first, and replug"
	fi
	banner_irreversible
	confirm "Will write, in this order:
  1. BOOTKEY0_0..15 = SHA-256 of the boot key from $otp, BOOT_FLAGS1.KEY_VALID = 1
  2. BOOT_FLAGS1.KEY_INVALID = 0xe   (key slots 1..3 can never be used)
  3. PAGE2_LOCK1 = $LOCK_KEY          (boot key page read-only for everyone)
  4. BOOT_FLAGS0.DISABLE_BOOTSEL_USB_MSD_IFC = 1, DISABLE_BOOTSEL_UART_BOOT = 1,
     DISABLE_OTP_BOOT = 1             (PICOBOOT stays on for signed updates)
  5. CRIT1.GLITCH_DETECTOR_ENABLE = 1 (sensitivity left at 0, can only go up later)
  6. CRIT1.SECURE_BOOT_ENABLE = 1     (only images signed with the boot key boot)
  7. CRIT1.SECURE_DEBUG_DISABLE = 1, CRIT1.DEBUG_DISABLE = 1 (SWD off for good)
Make sure the sealed firmware was tested with flash-dev first."
	local bk
	if [ "$DRY" = 0 ]; then
		bk=$(mktemp)
		"$JQ" '{bootkey0: .bootkey0, boot_flags1: {key_valid: 1}}' "$otp" >"$bk"
	else
		bk=/tmp/bootkey-only.json
		say "+ jq '{bootkey0: .bootkey0, boot_flags1: {key_valid: 1}}' $otp > $bk"
	fi
	run "$PICOTOOL" otp load "$bk" -t json
	[ "$DRY" = 1 ] || rm -f "$bk"
	run "$PICOTOOL" otp set -s BOOT_FLAGS1.KEY_INVALID 0xe
	run "$PICOTOOL" otp set -r PAGE2_LOCK1 "$LOCK_KEY"
	run "$PICOTOOL" otp set -s BOOT_FLAGS0.DISABLE_BOOTSEL_USB_MSD_IFC 1
	run "$PICOTOOL" otp set -s BOOT_FLAGS0.DISABLE_BOOTSEL_UART_BOOT 1
	run "$PICOTOOL" otp set -s BOOT_FLAGS0.DISABLE_OTP_BOOT 1
	run "$PICOTOOL" otp set -s CRIT1.GLITCH_DETECTOR_ENABLE 1
	run "$PICOTOOL" otp set -s CRIT1.SECURE_BOOT_ENABLE 1
	run "$PICOTOOL" otp set -s CRIT1.SECURE_DEBUG_DISABLE 1
	run "$PICOTOOL" otp set -s CRIT1.DEBUG_DISABLE 1
	say "Done. Run 'verify $otp' now."
}

# ---- verify ----
FAILS=0
check() { # what expected actual
	if [ "$DRY" = 1 ]; then
		return 0
	fi
	if [ -n "$3" ] && [ $(($3)) -eq $(($2)) ]; then
		printf 'ok    %-45s %s\n' "$1" "$3"
	else
		printf 'FAIL  %-45s want %s got %s\n' "$1" "$2" "${3:-?}"
		FAILS=$((FAILS + 1))
	fi
}
field() { # row field expected
	[ "$DRY" = 1 ] && { run "$PICOTOOL" otp get -n "$1.$2"; return 0; }
	check "$1.$2" "$3" "$(otp_field_value "$1" "$2")"
}
row() { # row expected [-e]
	[ "$DRY" = 1 ] && { run "$PICOTOOL" otp get -n ${3:+"$3"} "$1"; return 0; }
	check "$1" "$2" "$(otp_row_value ${3:+"$3"} "$1")"
}
cmd_verify() {
	local otp=${1:?usage: verify <otp.json>} i lo hi p
	[ "$DRY" = 1 ] || need_file "$otp"
	field CRIT1 SECURE_BOOT_ENABLE 1
	field CRIT1 DEBUG_DISABLE 1
	field CRIT1 SECURE_DEBUG_DISABLE 1
	field CRIT1 GLITCH_DETECTOR_ENABLE 1
	field CRIT1 GLITCH_DETECTOR_SENS 0
	field BOOT_FLAGS0 DISABLE_BOOTSEL_USB_MSD_IFC 1
	field BOOT_FLAGS0 DISABLE_BOOTSEL_UART_BOOT 1
	field BOOT_FLAGS0 DISABLE_OTP_BOOT 1
	field BOOT_FLAGS0 DISABLE_BOOTSEL_USB_PICOBOOT_IFC 0
	field BOOT_FLAGS1 KEY_VALID 1
	field BOOT_FLAGS1 KEY_INVALID 0xe
	for ((i = 0; i < 16; i++)); do
		if [ "$DRY" = 1 ]; then
			row "BOOTKEY0_$i" 0 -e
		else
			lo=$("$JQ" ".bootkey0[$((2 * i))]" "$otp")
			hi=$("$JQ" ".bootkey0[$((2 * i + 1))]" "$otp")
			row "BOOTKEY0_$i" $((lo | hi << 8)) -e
		fi
	done
	row PAGE2_LOCK1 "$LOCK_KEY"
	if [ "$DRY" = 1 ]; then
		run "$PICOTOOL" otp get -n PAGE48_LOCK1
	elif dsk_page_locked; then
		say "ok    PAGE48_LOCK1                                  $LOCK_DSK or refused to the bootloader (A4)"
	else
		say "FAIL  PAGE48_LOCK1                                  not $LOCK_DSK and not refused"
		FAILS=$((FAILS + 1))
	fi
	for p in $CTR_PAGES $RB_PAGE; do
		row "PAGE${p}_LOCK1" "$LOCK_CTR"
	done
	# the DSK must no longer be readable over PICOBOOT
	if [ "$DRY" = 1 ]; then
		run "$PICOTOOL" otp get -n -e "$DSK_ROW"
	else
		bl_read -e "$DSK_ROW" # dies when inconclusive
		if [ "$BL_STATE" = readable ]; then
			say "FAIL  DSK row $DSK_ROW is still readable by the bootloader (reset the stick? locks apply after reset)"
			FAILS=$((FAILS + 1))
		else
			say "ok    DSK row $DSK_ROW refused to the bootloader (permission failure)"
		fi
	fi
	if [ "$DRY" = 0 ]; then
		[ "$FAILS" = 0 ] || die "$FAILS check(s) failed"
		say "All checks passed."
	fi
}

# ---- update ----
cmd_update() {
	[ $# -ge 3 ] || die "usage: update <keydir> <pdkey.elf> <outdir> [rollback]"
	seal "$@"
	say "Put the stick in BOOTSEL (hold BOOT while plugging in). Only PICOBOOT is"
	say "available; the bootrom refuses images not signed with the boot key."
	run "$PICOTOOL" load "$3/pdkey-signed.uf2"
	run "$PICOTOOL" reboot
}

usage() { sed -n '4,21p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

# Tests source this file with PDKEY_PROVISION_LIB=1 to call the checks directly.
if [ "${PDKEY_PROVISION_LIB:-0}" = 1 ]; then
	# shellcheck disable=SC2317 # exit only when executed instead of sourced
	return 0 2>/dev/null || exit 0
fi

# --dry-run is accepted anywhere on the line: a dry run that is silently ignored would write OTP
args=()
for a in "$@"; do
	if [ "$a" = --dry-run ]; then DRY=1; else args+=("$a"); fi
done
set -- "${args[@]}"
[ $# -ge 1 ] || usage
c=$1
shift
case $c in
	bootkey) cmd_bootkey "$@" ;;
	seal) cmd_seal "$@" ;;
	flash-dev) cmd_flash_dev "$@" ;;
	dsk) cmd_dsk "$@" ;;
	lock-pages) cmd_lock_pages "$@" ;;
	secure-boot) cmd_secure_boot "$@" ;;
	verify) cmd_verify "$@" ;;
	update) cmd_update "$@" ;;
	*) usage ;;
esac
