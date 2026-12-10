#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
#
# Offline test of tools/provision.sh's OTP protection checks against a fake
# picotool: only an explicit "permission failure" counts as protected, a
# successful read as not protected, anything else must abort.
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/pdkey-prov.XXXXXX")
trap 'rm -rf "$T"' EXIT
pass=0
fail=0
ok() { echo "PASS $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); }

# fake picotool: behaviour per selector from $T/<mode-of-dsk> and $T/<mode-of-lock>
# (no /usr/bin/env in the nix build sandbox: use this bash for the shebang)
printf '#!%s\n' "$BASH" >"$T/picotool"
cat >>"$T/picotool" <<'P'
sel=${!#}
case $sel in PAGE48_LOCK1) mode=$(cat "$FAKE_DIR/lock") ;; *) mode=$(cat "$FAKE_DIR/dsk") ;; esac
case $mode in
	readable) printf 'ROW 0x0c00\n    VALUE 0x%s\n' "${FAKE_VALUE:-1234}" ;;
	lockvalue) printf 'ROW 0x0fe1: OTP_DATA_PAGE48_LOCK1\n    VALUE 0x3d3d3d\n' ;;
	refused) echo "ERROR: The operation failed due to a permission failure" >&2; exit 1 ;;
	error) echo "ERROR: Unable to connect to the device" >&2; exit 1 ;;
	silent) exit 1 ;;
	empty) exit 0 ;;
	odd) echo "Value: 1234"; exit 0 ;;
esac
P
chmod +x "$T/picotool"
export FAKE_DIR=$T PICOTOOL=$T/picotool PDKEY_PROVISION_LIB=1

run_check() { # dsk-mode lock-mode -> prints locked / notlocked / abort
	echo "$1" >"$T/dsk"
	echo "$2" >"$T/lock"
	(
		# shellcheck source=/dev/null
		. "$HERE/tools/provision.sh"
		if dsk_page_locked; then echo locked; else echo notlocked; fi
	) 2>/dev/null || echo abort
}
expect() { # dsk lock want
	local got
	got=$(run_check "$1" "$2" | tail -n 1)
	if [ "$got" = "$3" ]; then ok "dsk=$1 lock=$2 -> $3"; else bad "dsk=$1 lock=$2: want $3, got $got"; fi
}
expect readable lockvalue notlocked
expect refused  refused   locked
expect refused  lockvalue locked
expect refused  readable  notlocked
for m in error silent empty odd; do
	expect "$m" refused abort
	expect refused "$m" abort
done
echo "test-provision: $pass passed, $fail failed"
[ "$fail" = 0 ]
