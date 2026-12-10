#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
#
# Two simulated sticks: selection by serial, the ambiguity error, two PKCS#11
# slots told apart by serial= in the URI.
#   run-multi.sh <bindir with pdkey> <pdkey-pkcs11.so> <pkcs11-provider ossl module>
set -euo pipefail

PDKEY_BIN=$1
MODULE=$(readlink -f "$2")
PROVIDER=$(readlink -f "$3")
T=$(mktemp -d "${TMPDIR:-/tmp}/pdkey-multi.XXXXXX")
trap 'rm -rf "$T"' EXIT
export HOME=$T PDKEY_SIM=1 PDKEY_SIM_FLASH=$T/a:$T/b
unset PDKEY_SERIAL
A=53494d50444b4559   # "SIMPDKEY"
B=53494d50444b3031   # "SIMPDK01"
PA="first stick passphrase, long"
PB="second stick passphrase, long"
printf '%s\n' "$PA" >"$T/pa"
printf '%s\n' "$PB" >"$T/pb"
printf '%s' "$PA" >"$T/pa.raw"
printf '%s' "$PB" >"$T/pb.raw"
pass=0
fail=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); }
pdkey() { "$PDKEY_BIN/pdkey" "$@"; }

if pdkey status >/dev/null 2>"$T/amb.err"; then bad "two sticks without a serial refused"; else
	grep -q "2 pdkey sticks found" "$T/amb.err" && grep -q "$A" "$T/amb.err" && grep -q "$B" "$T/amb.err" &&
		ok "ambiguity error lists both serials" || { bad "ambiguity message"; cat "$T/amb.err" >&2; }
fi
[ "$(pdkey list | grep -c '^53494d50')" = 2 ] && ok "pdkey list shows two sticks" || bad "pdkey list"
pdkey --serial "$A" --pin-fd 3 init 3<"$T/pa" && ok "init stick A by --serial" || bad "init A"
PDKEY_SERIAL=$B pdkey --pin-fd 3 init 3<"$T/pb" && ok "init stick B by PDKEY_SERIAL" || bad "init B"
pdkey --serial "$A" --pin-fd 3 genkey 1 3<"$T/pa" >"$T/a.pem" && ok "genkey 1 on A" || bad "genkey A"
pdkey --serial "$B" --pin-fd 3 genkey 1 3<"$T/pb" >"$T/b.pem" && ok "genkey 1 on B" || bad "genkey B"
cmp -s "$T/a.pem" "$T/b.pem" && bad "keys differ" || ok "the two sticks hold different keys"
if pdkey --serial 0011223344556677 status >/dev/null 2>"$T/no.err"; then bad "unknown serial"; else
	grep -q "no pdkey with serial" "$T/no.err" && ok "unknown serial reported" || bad "unknown serial message"; fi
pdkey list | grep "^$A" | grep -q "1:rsa2048" && ok "pdkey list shows slots" || bad "list slots"

# PKCS#11: two slots, chosen by serial= in the URI
ssh-keygen -D "$MODULE" >"$T/listed" 2>/dev/null || true
[ "$(grep -c '^ssh-rsa ' "$T/listed")" = 2 ] && ok "module exposes both sticks" || bad "two slots"
cnf() {
	cat <<EOF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = $PROVIDER
pkcs11-module-path = $MODULE
pkcs11-module-token-pin = file:$1
activate = 1
EOF
}
cnf "$T/pa.raw" >"$T/a.cnf"
cnf "$T/pb.raw" >"$T/b.cnf"
echo "blob" >"$T/blob"
for s in a b; do
	if [ $s = a ]; then SER=$A; else SER=$B; fi
	KEY="pkcs11:serial=$SER;object=pdkey%20secure%20boot%20rsa2048;type=private"
	if OPENSSL_CONF=$T/$s.cnf openssl dgst -sha256 -sign "$KEY" -out "$T/$s.sig" "$T/blob" 2>"$T/$s.err"; then
		OPENSSL_CONF=/dev/null openssl dgst -sha256 -verify "$T/$s.pem" -signature "$T/$s.sig" "$T/blob" >/dev/null &&
			ok "serial=$SER signs with that stick's key" || bad "verify $s"
	else
		bad "openssl sign serial=$SER"
		cat "$T/$s.err" >&2
	fi
done
if OPENSSL_CONF=/dev/null openssl dgst -sha256 -verify "$T/b.pem" -signature "$T/a.sig" "$T/blob" >/dev/null 2>&1; then
	bad "A's signature must not verify with B's key"
else
	ok "signatures are per stick"
fi

echo "run-multi: $pass passed, $fail failed"
[ "$fail" = 0 ]
