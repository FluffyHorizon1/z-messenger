#!/usr/bin/env bash
# Read-only preflight for the Z exit firewall (nft hosts).
#
# Why: an "accept" in a base chain is not final. The packet goes on to the
# next base chain on the same hook. Table inet zexit runs at priority
# filter - 10 and accepts wg-z -> WGZ_ADDR TCP RELAY_PORT, but if another
# table has an input chain with "policy drop" (at any priority), that chain
# still drops those packets unless it accepts them itself. On 24 Dec 2026
# this silently broke every device connection: tunnels came up, nothing
# came back.
#
# This script lists other tables' input base chains with policy drop and,
# for each one that has no rule accepting the wg-z relay traffic, prints the
# rule to add there. It never changes any ruleset.
#   preflight-host-firewall.sh            checks the live ruleset (nft -j)
#   preflight-host-firewall.sh FILE.json  checks a saved "nft -j list ruleset"
# Exit: 0 = nothing to add (or nft not available), 1 = rule(s) missing,
#       2 = bad usage / unreadable input.
set -euo pipefail

env_file="${ZEXIT_ENV:-/etc/zexit/zexit.env}"
if [ -r "$env_file" ] && ! grep -Eq '^[A-Z_]+="?<' "$env_file"; then
  set -a
  # shellcheck source=/dev/null
  . "$env_file"
  set +a
fi
WGZ_IF="${WGZ_IF:-wg-z}"
WGZ_ADDR="${WGZ_ADDR:-10.77.0.1}"
RELAY_PORT="${RELAY_PORT:-443}"
export WGZ_IF WGZ_ADDR RELAY_PORT

case "$#" in
  0)
    if ! command -v nft >/dev/null 2>&1; then
      echo "preflight-host-firewall: nft not found; skipped (nft hosts only)"
      exit 0
    fi
    if ! ruleset="$(nft -j list ruleset 2>/dev/null)"; then
      echo "preflight-host-firewall: cannot read the ruleset (run as root); skipped" >&2
      exit 0
    fi
    ;;
  1) ruleset="$(cat "$1")" || exit 2 ;;
  *) echo "usage: $0 [RULESET.json]" >&2; exit 2 ;;
esac

printf '%s' "$ruleset" | python3 -c '
import ipaddress, json, os, sys

iface = os.environ["WGZ_IF"]
addr = ipaddress.ip_address(os.environ["WGZ_ADDR"])
port = int(os.environ["RELAY_PORT"])

try:
    doc = json.load(sys.stdin)
except ValueError:
    print("preflight-host-firewall: input is not nft JSON", file=sys.stderr)
    sys.exit(2)

chains = {}   # (family, table, chain) -> chain object, base chains on input
rules = {}    # same key -> list of rules in order
for item in doc.get("nftables", []):
    if "chain" in item:
        c = item["chain"]
        if c.get("hook") == "input" and c.get("family") in ("ip", "inet"):
            k = (c["family"], c["table"], c["name"])
            chains[k] = c
            rules.setdefault(k, [])
    elif "rule" in item:
        r = item["rule"]
        k = (r.get("family"), r.get("table"), r.get("chain"))
        if k in rules:
            rules[k].append(r)

def prefix(v):
    if isinstance(v, dict) and "prefix" in v:
        p = v["prefix"]
        return ipaddress.ip_network("%s/%s" % (p["addr"], p["len"]), strict=False)
    if isinstance(v, str):
        return ipaddress.ip_network(v if "/" in v else v + "/32", strict=False)
    return None

def ports(v):
    if isinstance(v, int):
        return v, v
    if isinstance(v, dict) and "range" in v:
        return v["range"][0], v["range"][1]
    return None

def matches_relay(rule):
    """True / False if we can tell whether the rule matches a new TCP
    connection wg-z -> addr:port. None if the rule uses something we do not
    model and nothing else in it rules the packet out."""
    unknown = False
    for e in rule.get("expr", []):
        if "match" not in e:
            continue
        m = e["match"]
        left, right, op = m.get("left"), m.get("right"), m.get("op", "==")
        is_ct = isinstance(left, dict) and "ct" in left
        if op not in (("==", "!=", "in") if is_ct else ("==", "!=")):
            unknown = True
            continue
        eq = op == "=="
        hit = None
        if isinstance(left, dict) and "meta" in left:
            key = left["meta"].get("key")
            if key == "iifname":
                names = right.get("set", [right]) if isinstance(right, dict) else [right]
                hit = iface in names
            elif key == "nfproto":
                hit = right in ("ipv4", 2)
            elif key == "l4proto":
                hit = right in ("tcp", 6)
        elif isinstance(left, dict) and "payload" in left:
            p = left["payload"]
            proto, field = p.get("protocol"), p.get("field")
            if (proto, field) == ("ip", "daddr"):
                n = prefix(right)
                hit = None if n is None else addr in n
            elif (proto, field) == ("ip", "protocol"):
                hit = right in ("tcp", 6)
            elif (proto, field) == ("tcp", "dport"):
                pr = ports(right)
                hit = None if pr is None else pr[0] <= port <= pr[1]
            elif proto in ("ip6", "udp", "icmp", "icmpv6", "udplite", "sctp", "dccp", "ah", "esp"):
                hit = False  # the relay traffic is TCP over IPv4
        elif is_ct and left["ct"].get("key") == "state" and not isinstance(right, int):
            # Only a new connection from the peer matters here.
            states = right if isinstance(right, list) else [right]
            has_new = "new" in states or "untracked" in states
            if (has_new if op in ("==", "in") else not has_new):
                continue
            return False
        if hit is None:
            unknown = True
        elif hit != eq:
            return False
    return None if unknown else True

def verdict(rule):
    for e in rule.get("expr", []):
        for v in ("accept", "drop", "jump", "goto", "reject", "return"):
            if v in e:
                return v
    return None  # no verdict: continue to the next rule

missing = []
checked = 0
for k in sorted(chains):
    fam, table, chain = k
    if table == "zexit":
        continue
    if chains[k].get("policy", "accept") != "drop":
        continue
    checked += 1
    allowed = False
    unsure = False
    for r in rules[k]:
        m = matches_relay(r)
        v = verdict(r)
        if m is False:
            continue
        if m is None or v in ("jump", "goto"):
            # Could match and could decide the packet: do not guess.
            if v != "return":
                unsure = True
                break
            continue
        if v == "accept":
            allowed = True
            break
        if v in ("drop", "reject"):
            break
    where = "table %s %s chain %s" % (fam, table, chain)
    if allowed:
        print("ok: %s (policy drop) accepts %s -> %s tcp/%d" % (where, iface, addr, port))
    else:
        missing.append(k)
        why = "could not tell whether it lets it through" if unsure else "has no rule accepting it"
        print("WARNING: %s has policy drop and %s: %s -> %s tcp/%d." % (where, why, iface, addr, port))
        print("  An accept in table inet zexit is not final; this chain still drops the packet.")
        print("  Add (and persist in this host\x27s own nftables file):")
        print("    nft insert rule %s %s %s iifname \"%s\" ip daddr %s tcp dport %d accept comment \"zwg\"" % (fam, table, chain, iface, addr, port))

if missing:
    print("preflight-host-firewall: %d chain(s) need the rule above. Nothing was changed." % len(missing))
    sys.exit(1)
print("preflight-host-firewall: ok (%d other input chain(s) with policy drop checked)" % checked)
'
