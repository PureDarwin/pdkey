#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
#
# Real-tool tests over the sim transport (PDKEY_SIM=1, test build only).
#   run-tools.sh <bindir with pdkey> <pdkey-pkcs11.so> <pkcs11-provider ossl module> [libp11 engine]
# Needs on PATH: ssh-keygen, ssh-agent, ssh-add, openssl. Optional: sbsign, sbverify.
# Optional env: PDKEY_SBSIGN (systemd-sbsign binary), PDKEY_TEST_EFI (an unsigned PE).
set -euo pipefail

PDKEY_BIN=$1
MODULE=$(readlink -f "$2")
PROVIDER=$(readlink -f "$3")
ENGINE=${4:-}

T=$(mktemp -d "${TMPDIR:-/tmp}/pdkey-tools.XXXXXX")
AGENT_PID=
cleanup() {
	if [ -n "$AGENT_PID" ]; then kill "$AGENT_PID" 2>/dev/null || true; fi
	rm -rf "$T"
}
trap cleanup EXIT

export HOME=$T
export PDKEY_SIM=1
export PDKEY_SIM_FLASH=$T/flash
PIN="tools test passphrase, long enough"
printf '%s\n' "$PIN" >"$T/pin"
printf '%s' "$PIN" >"$T/pin.raw"
pass=0
fail=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); }

pdkey() { "$PDKEY_BIN/pdkey" "$@"; }

# --- CLI ---
printf "short phrase\n" >"$T/shortpin"
if pdkey --pin-fd 3 init 3<"$T/shortpin" 2>"$T/short.err"; then bad "cli refuses a short passphrase"; else
	grep -q "6 random words" "$T/short.err" && ok "cli refuses a short passphrase" || bad "short passphrase message"; fi
pdkey --pin-fd 3 init 3<"$T/pin" && ok "cli init" || bad "cli init"
pdkey status | grep -q "initialised:  yes" && ok "cli status" || bad "cli status"
if pdkey --pin-fd 3 init 3<"$T/pin" 2>"$T/init2.err"; then bad "second init refused"; else
	grep -q "already initialised" "$T/init2.err" && ok "second init says already initialised" || bad "second init message"; fi
# genkey on a locked device asks for the PIN (one line from the fd)
pdkey --pin-fd 3 genkey 0 3<"$T/pin" >"$T/ed.pub" && ok "cli genkey 0" || bad "cli genkey 0"
pdkey --pin-fd 3 genkey 1 3<"$T/pin" >"$T/rsa.pem" && ok "cli genkey 1" || bad "cli genkey 1"
pdkey pubkey 0 >"$T/ed.pub2"
cmp -s "$T/ed.pub" "$T/ed.pub2" && ok "cli pubkey 0 matches genkey" || bad "cli pubkey 0"
grep -q '^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]* pdkey$' "$T/ed.pub" &&
	ssh-keygen -l -f "$T/ed.pub" >/dev/null && ok "ssh-keygen parses pubkey 0" || bad "pubkey 0 format"
openssl pkey -pubin -in "$T/rsa.pem" -noout -text 2>/dev/null | grep -q "Public-Key: (2048 bit)" &&
	ok "openssl parses pubkey 1 PEM" || bad "pubkey 1 PEM"
# PIN never from argv: unknown option rejected
if pdkey --pin "$PIN" status >/dev/null 2>&1; then bad "argv PIN refused"; else ok "argv PIN refused"; fi
# wrong PIN reports tries left
printf 'wrong pin x\n' >"$T/badpin"
pdkey --pin-fd 3 unlock 3<"$T/badpin" 2>"$T/err" && bad "wrong pin" ||
	{ grep -q "4 tries left" "$T/err" && ok "cli wrong PIN counted" || bad "cli wrong PIN msg"; }
pdkey --pin-fd 3 unlock 3<"$T/pin" && ok "cli unlock resets counter" || bad "cli unlock"
pdkey status | grep -q "tries left:   5" && ok "cli tries back to 5" || bad "tries"

# --- OpenSSH: ssh-keygen -D lists keys ---
ssh-keygen -D "$MODULE" >"$T/listed" 2>"$T/D.err" || true
EDB64=$(cut -d' ' -f2 "$T/ed.pub")
if grep -q "$EDB64" "$T/listed"; then
	ok "ssh-keygen -D lists the Ed25519 key"
	SSH_ED=1
else
	bad "ssh-keygen -D Ed25519 (OpenSSH $(ssh -V 2>&1))"
	cat "$T/D.err" >&2
	SSH_ED=0
fi
grep -q '^ssh-rsa ' "$T/listed" && ok "ssh-keygen -D lists the RSA key" || bad "ssh-keygen -D RSA"

# --- OpenSSH: SSHSIG through ssh-agent with the PKCS#11 key ---
if [ "$SSH_ED" = 1 ]; then
	cat >"$T/askpass" <<EOF
#!/bin/sh
cat "$T/pin.raw"
EOF
	chmod 700 "$T/askpass"
	eval "$(ssh-agent -s -a "$T/agent.sock" -P "$MODULE")" >/dev/null
	AGENT_PID=$SSH_AGENT_PID
	SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
		ssh-add -s "$MODULE" </dev/null >"$T/add.out" 2>&1 && ok "ssh-add -s" || { bad "ssh-add -s"; cat "$T/add.out" >&2; }
	# the agent keeps the module loaded but must not hold the device
	pdkey status >/dev/null 2>&1 && ok "cli works while ssh-agent has the module" || bad "cli blocked by ssh-agent"
	echo "PureDarwin release" >"$T/SHA256SUMS"
	if ssh-keygen -Y sign -f "$T/ed.pub" -n file "$T/SHA256SUMS" >"$T/sign.out" 2>&1; then
		ok "ssh-keygen -Y sign via agent"
		echo "release@puredarwin $(cut -d' ' -f1,2 "$T/ed.pub")" >"$T/allowed"
		ssh-keygen -Y verify -f "$T/allowed" -I release@puredarwin -n file \
			-s "$T/SHA256SUMS.sig" <"$T/SHA256SUMS" >/dev/null 2>&1 &&
			ok "ssh-keygen -Y verify accepts" || bad "ssh-keygen -Y verify"
		echo tampered >>"$T/SHA256SUMS"
		if ssh-keygen -Y verify -f "$T/allowed" -I release@puredarwin -n file \
			-s "$T/SHA256SUMS.sig" <"$T/SHA256SUMS" >/dev/null 2>&1; then
			bad "tampered file rejected"
		else
			ok "tampered file rejected"
		fi
	else
		bad "ssh-keygen -Y sign"
		cat "$T/sign.out" >&2
	fi
	kill "$AGENT_PID" 2>/dev/null || true
	wait "$AGENT_PID" 2>/dev/null || true
	AGENT_PID=
fi

# --- OpenSSL 3 + pkcs11-provider: RSA signature ---
cat >"$T/openssl.cnf" <<EOF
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
pkcs11-module-token-pin = file:$T/pin.raw
activate = 1
EOF
export OPENSSL_CONF=$T/openssl.cnf
KEY="pkcs11:token=pdkey;object=pdkey%20secure%20boot%20rsa2048;type=private"
echo "shim.efi stand-in" >"$T/blob"
if openssl dgst -sha256 -sign "$KEY" -out "$T/blob.sig" "$T/blob" 2>"$T/ossl.err"; then
	ok "openssl dgst -sign via pkcs11-provider"
	OPENSSL_CONF=/dev/null openssl dgst -sha256 -verify "$T/rsa.pem" -signature "$T/blob.sig" "$T/blob" >/dev/null &&
		ok "RSA signature verifies with plain OpenSSL" || bad "RSA verify"
else
	bad "openssl dgst -sign"
	cat "$T/ossl.err" >&2
fi
if openssl req -new -x509 -key "$KEY" -subj "/CN=pdkey test db" -days 1 -sha256 -out "$T/db.pem" 2>"$T/req.err"; then
	OPENSSL_CONF=/dev/null openssl verify -CAfile "$T/db.pem" "$T/db.pem" >/dev/null 2>&1 &&
		ok "self-signed db cert via pkcs11-provider verifies" || bad "db cert verify"
else
	bad "openssl req -x509 via provider"
	cat "$T/req.err" >&2
fi
# --- systemd-sbsign (systemd >= 257) through pkcs11-provider, as the release script does ---
if [ -n "${PDKEY_SBSIGN:-}" ] && [ -n "${PDKEY_TEST_EFI:-}" ] && [ -f "$T/db.pem" ]; then
	if "$PDKEY_SBSIGN" sign --private-key-source=provider:pkcs11 --private-key="$KEY" \
		--certificate="$T/db.pem" --output="$T/sd-signed.efi" "$PDKEY_TEST_EFI" >"$T/sdsb.out" 2>&1; then
		ok "systemd-sbsign via pkcs11-provider"
		if command -v sbverify >/dev/null; then
			OPENSSL_CONF=/dev/null sbverify --cert "$T/db.pem" "$T/sd-signed.efi" >"$T/sbv.out" 2>&1 &&
				ok "sbverify accepts the systemd-sbsign signature" || { bad "sbverify"; cat "$T/sbv.out" >&2; }
			if OPENSSL_CONF=/dev/null sbverify --cert "$T/db.pem" "$PDKEY_TEST_EFI" >/dev/null 2>&1; then
				bad "sbverify rejects the unsigned input"
			else
				ok "sbverify rejects the unsigned input"
			fi
		fi
	else
		bad "systemd-sbsign via pkcs11-provider"
		cat "$T/sdsb.out" >&2
	fi
fi
unset OPENSSL_CONF

# --- sbsign (optional): sbsigntool 0.9.5 has no provider support, only --engine ---
if [ -n "$ENGINE" ] && command -v sbsign >/dev/null && [ -f "$T/db.pem" ]; then
	# Smallest useful PE: take sbsign's own test input if given, else skip.
	if [ -n "${PDKEY_TEST_EFI:-}" ]; then
		cat >"$T/engine.cnf" <<EOF
openssl_conf = openssl_init
[openssl_init]
engines = engine_section
[engine_section]
pkcs11 = pkcs11_section
[pkcs11_section]
engine_id = pkcs11
dynamic_path = $ENGINE
MODULE_PATH = $MODULE
PIN = $PIN
init = 0
EOF
		if OPENSSL_CONF=$T/engine.cnf sbsign --engine pkcs11 --key "$KEY" --cert "$T/db.pem" \
			--output "$T/signed.efi" "$PDKEY_TEST_EFI" >"$T/sb.out" 2>&1 &&
			sbverify --cert "$T/db.pem" "$T/signed.efi" >/dev/null 2>&1; then
			ok "sbsign via libp11 engine, sbverify accepts"
		else
			echo "SKIP sbsign via engine failed (optional):"
			cat "$T/sb.out"
		fi
	fi
fi

# --- wipe through the CLI ---
for i in 1 2 3 4 5; do pdkey --pin-fd 3 unlock 3<"$T/badpin" 2>/dev/null || true; done
pdkey status | grep -q "initialised:  no" && ok "5 wrong PINs wipe" || bad "wipe"
pdkey pubkey 0 >/dev/null 2>&1 && bad "key gone after wipe" || ok "key gone after wipe"

echo "run-tools: $pass passed, $fail failed"
[ "$fail" = 0 ]
