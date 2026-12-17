#!/usr/bin/env bash
# Tests add-peer.sh / prune-peers.sh against a fake `wg` (no root, no
# WireGuard needed). Run: app/tool/exit/test/peers_test.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
exitdir="$(dirname "$here")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0
[ -n "${PEERS_TEST_DEBUG:-}" ] && set -x
ok()   { echo "ok   - $1"; }
fail() { echo "FAIL - $1"; fails=$((fails + 1)); }
check() { if eval "$2"; then ok "$1"; else fail "$1"; fi; }

# Fake wg: logs "set" calls; serves allowed-ips / latest-handshakes fixtures.
mkdir -p "$tmp/bin"
cat > "$tmp/bin/wg" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_WG_LOG"
case "$1 $3" in
  "show public-key") echo "SRVPUBKEYSRVPUBKEYSRVPUBKEYSRVPUBKEYSRVPUBK=" ;;
  "show allowed-ips") cat "$FAKE_WG_ALLOWED" 2>/dev/null || true ;;
  "show latest-handshakes") cat "$FAKE_WG_HS" 2>/dev/null || true ;;
esac
SH
chmod +x "$tmp/bin/wg"
export PATH="$tmp/bin:$PATH" FAKE_WG_LOG="$tmp/wg.log" FAKE_WG_ALLOWED="$tmp/allowed" FAKE_WG_HS="$tmp/hs"
: > "$FAKE_WG_LOG"
sed -e "s|^ZEXIT_STATE_DIR=.*|ZEXIT_STATE_DIR=$tmp/state|" \
    -e "s|^WGZ_PEERS_CONF=.*|WGZ_PEERS_CONF=$tmp/wg-z.peers.conf|" \
    -e "s|^EXIT_PUBLIC_HOST=.*|EXIT_PUBLIC_HOST=203.0.113.10|" -e "s|^EGRESS_IF=.*|EGRESS_IF=eth0|" -e "s|^UPSTREAM_DNS=.*|UPSTREAM_DNS=192.0.2.53|" \
    "$exitdir/zexit.env.example" > "$tmp/zexit.env"
export ZEXIT_ENV="$tmp/zexit.env"
add()   { bash ${PEERS_TEST_DEBUG:+-x} "$exitdir/add-peer.sh" "$@"; }
prune() { "$exitdir/prune-peers.sh" "$@"; }
key() { head -c 32 /dev/urandom | base64; }
db="$tmp/state/peers.db"

K1="$(key)"; K2="$(key)"; K3="$(key)"
check "refuses an env with unfilled placeholders" \
  "! ZEXIT_ENV='$exitdir/zexit.env.example' add '$K1' >/dev/null 2>&1 && [ ! -e '$db' ]"
check "rejects a malformed key" "! add 'not-a-key' >/dev/null 2>&1"
check "rejects a 31-byte key" "! add '$(head -c 31 /dev/urandom | base64)' >/dev/null 2>&1"
dry="$(add --dry-run "$K1")"
check "dry run on an empty db writes nothing" \
  "grep -q 'would add peer with 10.77.0.2/32' <<<'$dry' && [ ! -s '$db' ] && ! grep -q '^set' '$FAKE_WG_LOG'"
out="$(add "$K1")"
check "first peer gets 10.77.0.2" "grep -q '\"clientAddresses\": \[\"10.77.0.2/32\"\]' <<<'$out'"
check "client JSON uses relayVia and no DNS" "grep -q '\"relayVia\": \"10.77.0.1:443\"' <<<'$out' && grep -q '\"dns\": \[\]' <<<'$out'"
check "wg set called for the peer" "grep -q 'set wg-z peer $K1 allowed-ips 10.77.0.2/32' '$FAKE_WG_LOG'"
check "persisted to the addconf file" "grep -q 'PublicKey = $K1' '$tmp/wg-z.peers.conf'"
add "$K1" >/dev/null
check "re-adding keeps one entry and the same address" "[ \$(grep -c '$K1' '$db') -eq 1 ]"
echo "x 10.77.0.3/32" > "$FAKE_WG_ALLOWED"
add "$K2" >/dev/null
check "skips an address the live interface already uses" "grep -q '$K2 10.77.0.4 ' '$db'"
check "db holds only key, address, time" "awk 'NF!=3{bad=1} END{exit bad}' '$db'"
check "db and peer file are private (600)" \
  "[ \$(stat -c %a '$db') = 600 ] && [ \$(stat -c %a '$tmp/wg-z.peers.conf') = 600 ]"

# Concurrency: 8 parallel adds must get 8 distinct addresses.
pids=()
for _ in 1 2 3 4 5 6 7 8; do add "$(key)" >/dev/null & pids+=($!); done
for p in "${pids[@]}"; do wait "$p"; done
check "parallel adds: no duplicate addresses" "[ \$(awk '{print \$2}' '$db' | sort | uniq -d | wc -l) -eq 0 ]"
check "parallel adds: all 10 peers recorded" "[ \$(wc -l < '$db') -eq 10 ]"

# Prune: K1 handshake 40 days ago, K2 fresh, K3 never (added 40 days ago).
now=$(date +%s); old=$((now - 40*86400))
add "$K3" >/dev/null
sed -i "s|^$K3 \(\S*\) .*|$K3 \1 $old|" "$db"
printf '%s\t%s\n%s\t%s\n%s\t0\n' "$K1" "$old" "$K2" "$now" "$K3" > "$FAKE_WG_HS"
before=$(wc -l < "$db")
pdry="$(prune --dry-run)"
check "prune dry run removes nothing" \
  "grep -q 'would remove 2' <<<'$pdry' && [ \$(wc -l < '$db') -eq $before ]"
prune >/dev/null
check "prune removes stale and never-seen-old peers" "! grep -q '$K1' '$db' && ! grep -q '$K3' '$db'"
check "prune keeps fresh and recently added peers" "grep -q '$K2' '$db' && [ \$(wc -l < '$db') -eq $((before - 2)) ]"
check "prune removes them from wg and the addconf file" \
  "grep -q 'set wg-z peer $K1 remove' '$FAKE_WG_LOG' && ! grep -q '$K1' '$tmp/wg-z.peers.conf'"
check "prune rejects a bad age" "! prune --max-age-days x >/dev/null 2>&1"

# The root-side helper of anonymous provisioning (reads one key on stdin).
helper="$exitdir/provision/zexit-register-helper"
reg() { printf '%b' "$1" | "$helper" 2>/dev/null; }
KH="$(key)"
hout="$(reg "$KH\n")"
check "helper: a valid key registers and answers with the client JSON" \
  "grep -q '\"clientAddresses\": \[\"10\.77\.0\.' <<<'$hout' && grep -q '$KH' '$db'"
check "helper: the same key gets the same answer" "[ \"\$(reg '$KH\n')\" = '$hout' ]"
before=$(wc -l < "$db")
check "helper: junk is refused as bad_key" "[ \"\$(reg 'not a key\n')\" = '{\"error\": \"bad_key\"}' ]"
check "helper: empty input is refused" "[ \"\$(reg '')\" = '{\"error\": \"bad_key\"}' ]"
check "helper: shell metacharacters are refused" "[ \"\$(reg '\$(touch $tmp/pwned)\n')\" = '{\"error\": \"bad_key\"}' ] && [ ! -e '$tmp/pwned' ]"
check "helper: an over-long line is refused" "[ \"\$(reg '$KH$KH\n')\" = '{\"error\": \"bad_key\"}' ]"
check "helper: refused input changes nothing" "[ \$(wc -l < '$db') -eq $before ]"
check "helper: a failing add-peer.sh gives a generic error" \
  "[ \"\$(ZEXIT_ENV='$exitdir/zexit.env.example' reg '$(key)\n')\" = '{\"error\": \"failed\"}' ]"

echo
if [ "$fails" -ne 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"
