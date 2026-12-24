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

# Unused registrations are freed after hours, long before the idle limit; the
# last handshake time survives a restart because it is kept in the peer list.
now=$(date +%s)
U1="$(key)"; U2="$(key)"; U3="$(key)"; U4="$(key)"
for k in "$U1" "$U2" "$U3" "$U4"; do add "$k" >/dev/null; done
sed -i -e "s|^$U1 \(\S*\) .*|$U1 \1 $((now - 7*3600))|" \
       -e "s|^$U2 \(\S*\) .*|$U2 \1 $((now - 1*3600))|" \
       -e "s|^$U3 \(\S*\) .*|$U3 \1 $((now - 20*3600)) $((now - 600))|" \
       -e "s|^$U4 \(\S*\) .*|$U4 \1 $((now - 40*86400)) $((now - 35*86400))|" "$db"
: > "$FAKE_WG_HS"      # as after a restart: no live handshakes at all
pdry="$(prune --dry-run)"
check "unused dry run: would remove the never-used (7 h) and the long-idle one" "grep -q 'would remove 2' <<<'$pdry'"
prune >/dev/null
check "a registration unused for 7 hours is freed" "! grep -q '$U1' '$db'"
check "a registration unused for 1 hour is kept" "grep -q '$U2' '$db'"
check "a peer seen recently is kept after a restart, with its time recorded" "grep -q '^$U3 [0-9.]* [0-9]* $((now - 600))\$' '$db'"
check "a peer idle for 35 days is freed" "! grep -q '$U4' '$db'"
check "a freed address is handed out again" "[ \"\$(add \"\$(key)\" | grep -c clientAddresses)\" = 1 ]"
check "the peer list has three or four columns" "awk 'NF<3||NF>4{bad=1} END{exit bad}' '$db'"
prune --max-unused-hours 0 >/dev/null
check "--max-unused-hours 0 frees every peer that has not connected" "grep -q '$U3' '$db' && ! grep -q '$U2' '$db'"
check "prune rejects a bad unused-hours value" "! prune --max-unused-hours x >/dev/null 2>&1"
pout="$(prune)"
check "prune reports the pool" "grep -q '^pool: [0-9]* of 65533 addresses in use' <<<'$pout'"

# A /16 holds 65533 peers; finding the last free address in a full-but-one pool
# is quick, and a full pool of recent peers exits 3 without changing anything.
big="$tmp/big"; mkdir -p "$big"
sed -e "s|^ZEXIT_STATE_DIR=.*|ZEXIT_STATE_DIR=$big/state|" -e "s|^WGZ_PEERS_CONF=.*|WGZ_PEERS_CONF=$big/peers.conf|" "$tmp/zexit.env" > "$big/zexit.env"
install -d -m 700 "$big/state"
awk -v now="$(date +%s)" 'BEGIN { for (i = 2; i < 65535; i++) printf "KEY%d 10.77.%d.%d %d\n", i, int(i/256), i%256, now }' > "$big/state/peers.db"
check "the test pool holds exactly 65533 peers" "[ \$(wc -l < '$big/state/peers.db') -eq 65533 ] && [ \$(zexit_cap=\$(bash -c '. \"$exitdir/zexit-lib.sh\"; WGZ_SUBNET=10.77.0.0/16; zexit_pool_capacity'); echo \$zexit_cap) -eq 65533 ]"
# leave exactly one hole
sed -i '/ 10.77.9.9 /d' "$big/state/peers.db"
start=$(date +%s)
ZEXIT_ENV="$big/zexit.env" add "$(key)" > "$big/out" 2> "$big/err0"
took=$(( $(date +%s) - start ))
check "the last free address in a nearly full /16 is found" "grep -q '\"clientAddresses\": \[\"10.77.9.9/32\"\]' '$big/out'"
check "...within a few seconds ($took s)" "[ $took -lt 20 ]"
check "filling the pool prints the near-full warning with counts" "grep -q 'address pool nearly full: 65533 of 65533 in use' '$big/err0'"
ZEXIT_ENV="$big/zexit.env" add "$(key)" >/dev/null 2>"$big/err" && rc=0 || rc=$?
check "a full pool of recent peers exits 3 and says so" "[ $rc -eq 3 ] && grep -q 'address pool full' '$big/err'"
check "a full pool changes nothing" "[ \$(wc -l < '$big/state/peers.db') -eq 65533 ]"
check "the helper reports a full pool by name" "[ \"\$(printf '%s\n' '$(key)' | ZEXIT_ENV='$big/zexit.env' '$exitdir/provision/zexit-register-helper' 2>/dev/null)\" = '{\"error\": \"pool_full\"}' ]"
check "the helper reports the pool as counts" \
  "[ \"\$(printf 'status\n' | ZEXIT_ENV='$big/zexit.env' '$exitdir/provision/zexit-register-helper' 2>/dev/null)\" = '{\"poolUsed\": 65533, \"poolCapacity\": 65533}' ]"
check "the status answer needs no valid key and registers nothing" "[ \$(wc -l < '$big/state/peers.db') -eq 65533 ]"

# Near-full warning: a /29 holds 5 peers; the warning starts at 80% (4 of 5).
: > "$FAKE_WG_ALLOWED"
mk_small() { # $1 = directory; a /29 pool with its own state
  mkdir -p "$1/state"
  sed -e "s|^ZEXIT_STATE_DIR=.*|ZEXIT_STATE_DIR=$1/state|" -e "s|^WGZ_PEERS_CONF=.*|WGZ_PEERS_CONF=$1/peers.conf|" \
      -e "s|^WGZ_SUBNET=.*|WGZ_SUBNET=10.77.0.0/29|" "$tmp/zexit.env" > "$1/zexit.env"
}
# Runs the 4th registration of a /29 with the scripts in $1 and succeeds only if
# it printed the exact near-full line (a real assertion: the text is checked, and
# stderr is read from a file, so nothing can hide a failure).
nearfull_warns() {
  local d; d="$(mktemp -d "$tmp/nf.XXXXXX")"
  mk_small "$d"
  for _ in 1 2 3; do ZEXIT_ENV="$d/zexit.env" bash "$1/add-peer.sh" "$(key)" >/dev/null 2>&1; done
  ZEXIT_ENV="$d/zexit.env" bash "$1/add-peer.sh" "$(key)" >/dev/null 2>"$d/err4" || true
  grep -q 'zexit: WARNING address pool nearly full: 4 of 5 in use (threshold 80%)' "$d/err4"
}
check "a nearly full pool warns with the exact text" "nearfull_warns '$exitdir'"
# The same assertion must fail when the warning is taken out of the scripts.
mut="$tmp/mutant"; cp -a "$exitdir" "$mut"
sed -i '/address pool nearly full/d' "$mut/zexit-lib.sh"
check "the near-full check fails if the warning is removed" "! nearfull_warns '$mut'"
sml="$tmp/sml"; mk_small "$sml"
for n in 1 2 3; do ZEXIT_ENV="$sml/zexit.env" add "$(key)" >/dev/null 2>"$sml/err$n"; done
check "no warning below the threshold" "! grep -q WARNING '$sml/err1' '$sml/err2' '$sml/err3'"
ZEXIT_ENV="$sml/zexit.env" add "$(key)" >/dev/null 2>"$sml/err4"
check "a warning at 80% of the pool (counts only)" "grep -q 'nearly full: 4 of 5 in use' '$sml/err4' && ! grep -q 'KEY\|10.77' '$sml/err4'"
ZEXIT_ENV="$sml/zexit.env" add "$(key)" >/dev/null 2>/dev/null
ZEXIT_ENV="$sml/zexit.env" add "$(key)" >/dev/null 2>"$sml/err6" && rc=0 || rc=$?
check "the sixth, recent peer does not fit in a /29 and nobody is evicted" "[ $rc -eq 3 ] && [ \$(wc -l < '$sml/state/peers.db') -eq 5 ]"

# Full pool: the least recently used peer gives up its address; a recently
# connected peer, and a registration that has not had time to connect, never do.
ev="$tmp/ev"; mk_small "$ev"
now=$(date +%s)
E1="$(key)"; E2="$(key)"; E3="$(key)"; E4="$(key)"; E5="$(key)"
{
  printf '%s 10.77.0.2 %s\n' "$E1" $((now - 7200))             # never connected, oldest
  printf '%s 10.77.0.3 %s\n' "$E2" $((now - 3600))             # never connected
  printf '%s 10.77.0.4 %s %s\n' "$E3" $((now - 86400*5)) $((now - 86400*3))   # last seen three days ago
  printf '%s 10.77.0.5 %s\n' "$E4" $((now - 86400*5))          # connected two minutes ago (live)
  printf '%s 10.77.0.6 %s\n' "$E5" $((now - 300))              # registered five minutes ago
} > "$ev/state/peers.db"
printf '%s\t%s\n' "$E4" $((now - 120)) > "$FAKE_WG_HS"
: > "$FAKE_WG_LOG"
N1="$(key)"
evdry="$(ZEXIT_ENV="$ev/zexit.env" add --dry-run "$N1" 2>/dev/null)"
check "dry run on a full pool evicts nobody" "grep -q 'would add peer with 10.77.0.2/32' <<<'$evdry' && grep -q '$E1' '$ev/state/peers.db' && ! grep -q '^set' '$FAKE_WG_LOG'"
ZEXIT_ENV="$ev/zexit.env" add "$N1" > "$ev/o1" 2> "$ev/e1"
check "a full pool reuses the address of the oldest never-connected peer" \
  "grep -q '\"clientAddresses\": \[\"10.77.0.2/32\"\]' '$ev/o1' && ! grep -q '$E1' '$ev/state/peers.db' && grep -q '$N1 10.77.0.2 ' '$ev/state/peers.db'"
check "the evicted peer is removed from wg and the peer file; the newcomer is added" \
  "grep -q 'set wg-z peer $E1 remove' '$FAKE_WG_LOG' && ! grep -q '$E1' '$ev/peers.conf' && grep -q 'set wg-z peer $N1 allowed-ips 10.77.0.2/32' '$FAKE_WG_LOG'"
check "the eviction is logged without any key or address" "grep -q 'reusing the least recently used address' '$ev/e1' && ! grep -q '$E1\|10.77.0.2' '$ev/e1'"
ZEXIT_ENV="$ev/zexit.env" add "$(key)" > "$ev/o2" 2>/dev/null
check "next, the other never-connected peer goes" "grep -q '\"clientAddresses\": \[\"10.77.0.3/32\"\]' '$ev/o2' && ! grep -q '$E2' '$ev/state/peers.db'"
ZEXIT_ENV="$ev/zexit.env" add "$(key)" > "$ev/o3" 2>/dev/null
check "then the peer whose last handshake is oldest" "grep -q '\"clientAddresses\": \[\"10.77.0.4/32\"\]' '$ev/o3' && ! grep -q '$E3' '$ev/state/peers.db'"
before=$(cat "$ev/state/peers.db")
ZEXIT_ENV="$ev/zexit.env" add "$(key)" >/dev/null 2>"$ev/e4" && rc=0 || rc=$?
check "a peer that connected two minutes ago is never evicted; nor are fresh registrations" \
  "[ $rc -eq 3 ] && grep -q '$E4' '$ev/state/peers.db' && grep -q '$E5' '$ev/state/peers.db' && [ \"\$(cat '$ev/state/peers.db')\" = '$before' ]"
check "the helper reports it by name when nobody can be evicted" \
  "[ \"\$(printf '%s\n' '$(key)' | ZEXIT_ENV='$ev/zexit.env' '$exitdir/provision/zexit-register-helper' 2>/dev/null)\" = '{\"error\": \"pool_full\"}' ]"
# a handshake right now protects whatever its age on the list
printf '%s\t%s\n' "$E4" $((now - 700)) > "$FAKE_WG_HS"
ZEXIT_ENV="$ev/zexit.env" add "$(key)" > "$ev/o5" 2>/dev/null
check "once its handshake is older than the protection window it can go" "grep -q '\"clientAddresses\": \[\"10.77.0.5/32\"\]' '$ev/o5' && ! grep -q '$E4' '$ev/state/peers.db'"
: > "$FAKE_WG_HS"

# Idle retention for peers that did connect is 9 days (the app registers again every 7).
id="$tmp/idle"; mk_small "$id"
I1="$(key)"; I2="$(key)"
{ printf '%s 10.77.0.2 %s %s\n' "$I1" $((now - 86400*20)) $((now - 86400*10))
  printf '%s 10.77.0.3 %s %s\n' "$I2" $((now - 86400*20)) $((now - 86400*8)); } > "$id/state/peers.db"
ZEXIT_ENV="$id/zexit.env" prune >/dev/null
check "idle for 10 days: freed; idle for 8 days: kept (default 9)" "! grep -q '$I1' '$id/state/peers.db' && grep -q '$I2' '$id/state/peers.db'"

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
