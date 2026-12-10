#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
# shellcheck disable=SC2015 # A && ok || bad is the test idiom here, ok/bad never fail
#
# Compatibility with the firmware the real sticks run (1.0, record version 3):
#  - the current CLI and PKCS#11 module against a sim built from the 1.0 core;
#  - a flash image written by 1.0, then used by the current core (upgrade).
#   run-compat.sh <1.0 sim bindir> <1.0 sim pkcs11> <current sim bindir> <current sim pkcs11> <test_pkcs11> <test_compat>
set -euo pipefail
OLD_BIN=$1 OLD_MOD=$2 NEW_BIN=$3 NEW_MOD=$4 TP11=$5 TCOMPAT=$6
T=$(mktemp -d "${TMPDIR:-/tmp}/pdkey-compat.XXXXXX")
trap 'rm -rf "$T"' EXIT
export HOME=$T PDKEY_SIM=1 PDKEY_SIM_FLASH=$T/flash PDKEY_SIM_CLOCK=$T/clock
export PDKEY_SIM_PRESENCE_MODE=passphrase   # what the real sticks run
P="compat test passphrase, six words"
printf '%s\n' "$P" >"$T/pin"
echo 0 >"$T/clock"
pass=0
fail=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); }

# 1.0 makes the stick: init, two keys
"$OLD_BIN/pdkey" --pin-fd 3 init 3<"$T/pin"
"$OLD_BIN/pdkey" --pin-fd 3 genkey 0 3<"$T/pin" >"$T/ed.pub"
"$OLD_BIN/pdkey" --pin-fd 3 genkey 1 3<"$T/pin" >"$T/rsa.pem"
"$OLD_BIN/pdkey" status | grep -q "firmware:     1.0" && ok "1.0 sim reports firmware 1.0" || bad "1.0 version"
cp "$T/flash" "$T/flash-1.0"

# current host tools against 1.0 firmware
"$NEW_BIN/pdkey" status >"$T/st" 2>&1 && grep -q "presence:     passphrase" "$T/st" &&
	ok "current CLI status on 1.0" || { bad "current CLI status on 1.0"; cat "$T/st"; }
"$NEW_BIN/pdkey" list | grep -q "^53494d50444b4559" && ok "current CLI list on 1.0" || bad "list on 1.0"
"$TP11" "$OLD_MOD" "$OLD_BIN/pdkey" "$T/clock" "$P" passphrase >"$T/p11a" 2>&1 &&
	ok "current PKCS#11 module signs on 1.0 (passphrase mode)" || { bad "pkcs11 on 1.0"; cat "$T/p11a"; }

# upgrade: the current core reads the 1.0 record and keeps the keys
cp "$T/flash-1.0" "$T/flash"
"$NEW_BIN/pdkey" status | grep -q "firmware:     1.1" && ok "after upgrade: firmware 1.1" || bad "1.1 version"
"$NEW_BIN/pdkey" status | grep -q "initialised:  yes" && ok "after upgrade: still initialised" || bad "initialised"
"$NEW_BIN/pdkey" pubkey 0 | cmp -s - "$T/ed.pub" && ok "after upgrade: same Ed25519 key" || bad "ed key"
"$NEW_BIN/pdkey" pubkey 1 | cmp -s - "$T/rsa.pem" && ok "after upgrade: same RSA key" || bad "rsa key"
"$TP11" "$NEW_MOD" "$NEW_BIN/pdkey" "$T/clock" "$P" passphrase >"$T/p11b" 2>&1 &&
	ok "after upgrade: signs with the old passphrase" || { bad "sign after upgrade"; cat "$T/p11b"; }
"$TCOMPAT" "$T/flash-1.0" "$P" 1 && ok "1.0 image under the current core with power cuts" || bad "test_compat"

echo "run-compat: $pass passed, $fail failed"
[ "$fail" = 0 ]
