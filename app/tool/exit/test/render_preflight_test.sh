#!/usr/bin/env bash
# Tests the Z exit render (MTU default) and the read-only host firewall
# preflight against saved "nft -j list ruleset" output. No root, no nft.
# Run: bash app/tool/exit/test/render_preflight_test.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
exitdir="$(dirname "$here")"
fx="$here/fixtures"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0
ok()   { echo "ok   - $1"; }
fail() { echo "FAIL - $1"; fails=$((fails + 1)); }
check() { if eval "$2"; then ok "$1"; else fail "$1"; fi; }

sed -e "s|^EXIT_PUBLIC_HOST=.*|EXIT_PUBLIC_HOST=203.0.113.10|" -e "s|^EGRESS_IF=.*|EGRESS_IF=eth0|" \
    -e "s|^UPSTREAM_DNS=.*|UPSTREAM_DNS=192.0.2.53|" \
    "$exitdir/zexit.env.example" > "$tmp/zexit.env"
export ZEXIT_ENV="$tmp/zexit.env"
pre() { bash "$exitdir/preflight-host-firewall.sh" "$@"; }

# MTU default: 1280, so wg-z fits inside another WireGuard tunnel.
check "zexit.env.example defaults WGZ_MTU to 1280" "grep -Eq '^WGZ_MTU=1280\b' '$exitdir/zexit.env.example'"
ZEXIT_OUT="$tmp/out" bash "$exitdir/render.sh" >/dev/null
check "render writes MTU = 1280 into wg-z.conf" "grep -Eq '^MTU = 1280$' '$tmp/out/etc/wireguard/wg-z.conf'"

# Preflight: the 24 Dec 2026 outage, before and after the fix.
set +e
out="$(pre "$fx/incident_before.json")"; rc=$?
set -e
check "policy-drop host chain without the rule: exit 1" "[ $rc -eq 1 ]"
check "policy-drop host chain without the rule: names the chain" \
  "grep -q 'table inet scs-swiss chain input has policy drop' <<<\"\$out\""
check "policy-drop host chain without the rule: prints the rule to add" \
  "grep -qF 'nft insert rule inet scs-swiss input iifname \"wg-z\" ip daddr 10.77.0.1 tcp dport 443 accept comment \"zwg\"' <<<\"\$out\""
out="$(pre "$fx/incident_after.json")"; rc=$?
pre "$fx/incident_after.json" >/dev/null; rc=$?
set -e
check "host chain with the zwg accept rule: exit 0" "[ $rc -eq 0 ] && grep -q 'ok: table inet scs-swiss' <<<\"\$out\""

for f in only_zexit policy_accept_only forward_drop_only broad_wg_accept subnet_accept; do
  set +e
  pre "$fx/$f.json" >/dev/null; rc=$?
  set -e
  check "$f: nothing to add (exit 0)" "[ $rc -eq 0 ]"
done
for f in dropped_earlier jump_unsure; do
  set +e
  pre "$fx/$f.json" >/dev/null; rc=$?
  set -e
  check "$f: warns (exit 1)" "[ $rc -eq 1 ]"
done

set +e
sed -i 's|^RELAY_PORT=.*|RELAY_PORT=443|; s|^WGZ_ADDR=.*|WGZ_ADDR=10.77.0.9|' "$tmp/zexit.env"
# shellcheck disable=SC2034 # out is read inside the single-quoted check below
out="$(pre "$fx/incident_after.json")"; rc=$?
set -e
check "a different WGZ_ADDR is not covered by the 10.77.0.1 rule" \
  "[ $rc -eq 1 ] && grep -qF 'ip daddr 10.77.0.9 tcp dport 443' <<<\"\$out\""

set +e
pre "$fx/incident_after.json" extra >/dev/null 2>&1; rc=$?
set -e
check "bad usage: exit 2" "[ $rc -eq 2 ]"
echo 'not json' > "$tmp/bad.json"
set +e
pre "$tmp/bad.json" >/dev/null 2>&1; rc=$?
set -e
check "input that is not nft JSON: exit 2" "[ $rc -eq 2 ]"

# Read-only: every nft invocation only lists the ruleset or checks for nft;
# the "nft insert rule ..." line is printed for the operator, never run.
check "preflight only lists the ruleset, never changes it" \
  "[ \$(grep -v '^[[:space:]]*#' '$exitdir/preflight-host-firewall.sh' | grep -E '(command -v nft|ruleset=\"\$\(nft|nft (-j list ruleset|list|>/dev/null))' | grep -vc 'nft insert') -ge 2 ] && \
   ! grep -v '^[[:space:]]*#' '$exitdir/preflight-host-firewall.sh' | grep -E '(^|[;&|(]|\$\()[[:space:]]*(sudo )?nft (add|insert|delete|flush|replace|-f)'"

echo
if [ "$fails" -ne 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"
