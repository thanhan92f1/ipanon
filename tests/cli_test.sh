#!/bin/sh
# End-to-end tests for the ipanon command-line tool.
# Usage: cli_test.sh PATH/TO/ipanon PATH/TO/examples/access.log
set -eu

BIN=$1
LOG=$2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# The key of the Crypto-PAn reference implementation's sample program,
# written as decimal bytes like in the original source.
ref_bytes="21 34 23 141 51 164 207 128 19 10 91 22 73 144 125 16 216 152 143 131 121 121 101 39 98 87 76 45 42 132 34 2"
REF=$(for b in $ref_bytes; do printf '%02x' "$b"; done)

# 1. Reference vectors through the CLI, key from the environment.
got=$(printf '128.11.68.132\n4.3.88.225 and 64.39.15.238\n' | IPANON_KEY=$REF "$BIN")
want=$(printf '135.242.180.132\n124.60.155.63 and 0.219.7.41\n')
[ "$got" = "$want" ] || fail "reference vectors: got '$got'"

# 2. Hex key file (with trailing newline) and raw 32-byte key file.
printf '%s\n' "$REF" > "$tmp/key.hex"
got=$(echo 128.11.68.132 | "$BIN" --key-file "$tmp/key.hex")
[ "$got" = "135.242.180.132" ] || fail "hex key file: got '$got'"
fmt=""
for b in $ref_bytes; do fmt="$fmt\\$(printf '%03o' "$b")"; done
# shellcheck disable=SC2059
printf "$fmt" > "$tmp/key.raw"
[ "$(wc -c < "$tmp/key.raw" | tr -d ' ')" = 32 ] || fail "raw key file is not 32 bytes"
got=$(echo 128.11.68.132 | "$BIN" -k "$tmp/key.raw")
[ "$got" = "135.242.180.132" ] || fail "raw key file: got '$got'"
got=$(echo 128.11.68.132 | IPANON_KEY=00 "$BIN" --key-file="$tmp/key.raw")
[ "$got" = "135.242.180.132" ] || fail "--key-file must win over IPANON_KEY"

# 3. Generated keys.
KEY=$("$BIN" --genkey)
echo "$KEY" | grep -Eq '^[0-9a-f]{64}$' || fail "--genkey output '$KEY'"
[ "$KEY" != "$("$BIN" --genkey)" ] || fail "--genkey returned the same key twice"
export IPANON_KEY="$KEY"

# 4. Rewriting a log: same shape, no original address left, reversible.
"$BIN" "$LOG" > "$tmp/anon.log"
[ "$(wc -l < "$tmp/anon.log")" = "$(wc -l < "$LOG")" ] || fail "line count changed"
for ip in 192.0.2.10 192.0.2.11 198.51.100.23 2001:db8::17 2001:db8:0:1::42 \
          203.0.113.200 203.0.113.77 2001:db8:ffff::9 198.51.100.99 2001:db8::80 10.0.0.5; do
    if grep -qF "$ip" "$tmp/anon.log"; then fail "$ip still present"; fi
done
grep -q 'sshd\[2412\]: Failed password for invalid user admin from ' "$tmp/anon.log" || fail "text around addresses changed"
grep -q '" 200 612 "-" "curl/8.5.0"$' "$tmp/anon.log" || fail "text after addresses changed"
"$BIN" --decrypt "$tmp/anon.log" > "$tmp/back.log"
cmp "$LOG" "$tmp/back.log" || fail "decrypt did not restore the original log"

# Standard input and '-' give the same result as a file argument.
"$BIN" - < "$LOG" > "$tmp/anon2.log"
cmp "$tmp/anon.log" "$tmp/anon2.log" || fail "stdin output differs"

# 5. --pairs: one line per distinct address, consistent with the rewrite.
"$BIN" --pairs "$LOG" > "$tmp/pairs.txt"
[ "$(wc -l < "$tmp/pairs.txt" | tr -d ' ')" = 13 ] || { cat "$tmp/pairs.txt"; fail "expected 13 pairs"; }
TAB=$(printf '\t')
anon10=$(echo 192.0.2.10 | "$BIN")
grep -q "^192\\.0\\.2\\.10${TAB}$anon10\$" "$tmp/pairs.txt" || fail "pairs line for 192.0.2.10"
grep -q "^::ffff:192\\.0\\.2\\.10${TAB}::ffff:$anon10\$" "$tmp/pairs.txt" || fail "mapped address not consistent with IPv4"

# 6. Prefix preservation and --keep-v4/--keep-v6.
a=$(echo 198.51.100.1 | "$BIN")
b=$(echo 198.51.100.200 | "$BIN")
[ "${a%.*}" = "${b%.*}" ] || fail "198.51.100.0/24 not preserved: $a $b"
got=$(echo 198.51.100.1 | "$BIN" --keep-v4 16)
case "$got" in 198.51.*) ;; *) fail "--keep-v4 16 gave $got" ;; esac
got=$(echo 2001:db8:aaaa::1 | "$BIN" --keep-v6=32)
case "$got" in 2001:db8:*) ;; *) fail "--keep-v6 32 gave $got" ;; esac
back=$(echo "$got" | "$BIN" --keep-v6=32 -d)
[ "$back" = "2001:db8:aaaa::1" ] || fail "--keep-v6 32 reverse gave $back"

# 7. --skip-private.
got=$(printf '10.1.2.3 192.168.0.1 fe80::1 127.0.0.1 192.0.2.1\n' | "$BIN" --skip-private)
case "$got" in "10.1.2.3 192.168.0.1 fe80::1 127.0.0.1 "*) ;; *) fail "--skip-private gave $got" ;; esac
[ "${got##* }" != "192.0.2.1" ] || fail "--skip-private skipped a public address"

# 8. Errors and informational options.
"$BIN" --version | grep -q '^ipanon [0-9]' || fail "--version"
"$BIN" --help | grep -q -- '--pairs' || fail "--help"
set +e
echo x | env -u IPANON_KEY "$BIN" > /dev/null 2>&1; rc=$?
[ $rc -eq 2 ] || fail "missing key exit code $rc"
echo x | IPANON_KEY=abcd "$BIN" > /dev/null 2>&1; rc=$?
[ $rc -eq 2 ] || fail "short key exit code $rc"
"$BIN" --bogus > /dev/null 2>&1; rc=$?
[ $rc -eq 2 ] || fail "unknown option exit code $rc"
"$BIN" --keep-v4 33 < /dev/null > /dev/null 2>&1; rc=$?
[ $rc -eq 2 ] || fail "--keep-v4 33 exit code $rc"
"$BIN" "$tmp/does-not-exist" > /dev/null 2>&1; rc=$?
[ $rc -eq 1 ] || fail "missing input file exit code $rc"
set -e

echo "cli tests passed"
