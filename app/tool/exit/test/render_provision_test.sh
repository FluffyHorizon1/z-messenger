#!/usr/bin/env bash
# Renders the provisioning TLS front end from the example env files (with
# documentation-range addresses) and, when haproxy and openssl are installed,
# checks the result with `haproxy -c`. Nothing is installed or started.
#   app/tool/exit/test/render_provision_test.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
exitdir="$(dirname "$here")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0
ok()   { echo "ok   - $1"; }
fail() { echo "FAIL - $1"; fails=$((fails + 1)); }
check() { if eval "$2"; then ok "$1"; else fail "$1"; fi; }

sed -e "s|^EXIT_PUBLIC_HOST=.*|EXIT_PUBLIC_HOST=192.0.2.10|" -e "s|^EGRESS_IF=.*|EGRESS_IF=eth0|" \
    -e "s|^UPSTREAM_DNS=.*|UPSTREAM_DNS=192.0.2.53|" "$exitdir/zexit.env.example" > "$tmp/zexit.env"
sed -e "s|^ZPROV_PUBLIC_HOSTNAME=.*|ZPROV_PUBLIC_HOSTNAME=prov.example.test|" \
    -e "s|^ZPROV_TLS_PEM=.*|ZPROV_TLS_PEM=$tmp/provision.pem|" \
    "$exitdir/provision/provision.env.example" > "$tmp/provision.env"

check "refuses unfilled placeholders" \
  "! ZEXIT_ENV='$exitdir/zexit.env.example' ZPROV_ENV='$tmp/provision.env' ZEXIT_OUT='$tmp/x' '$exitdir/provision/render-haproxy.sh' >/dev/null 2>&1"
ZEXIT_ENV="$tmp/zexit.env" ZPROV_ENV="$tmp/provision.env" ZEXIT_OUT="$tmp/out" "$exitdir/provision/render-haproxy.sh" >/dev/null
cfg="$tmp/out/etc/zexit/haproxy-zprov.cfg"
check "binds only the exit's public address and port" "grep -q '^[[:space:]]*bind 192.0.2.10:8443 ssl crt ' '$cfg'"
check "leaves no unsubstituted variable" "! grep -q '\${' '$cfg'"
check "has no log line and no stats socket" "! grep -Eq '^[[:space:]]*(log|stats)[[:space:]]' '$cfg'"
check "the rendered file is private (600)" "[ \$(stat -c %a '$cfg') = 600 ]"

if command -v haproxy >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=prov.example.test" \
    -keyout "$tmp/k.pem" -out "$tmp/c.pem" >/dev/null 2>&1
  cat "$tmp/c.pem" "$tmp/k.pem" > "$tmp/provision.pem"
  # The service's own user does not exist on a CI runner; check the rest.
  sed -e '/^[[:space:]]*user haproxy/d' -e '/^[[:space:]]*group haproxy/d' "$cfg" > "$tmp/check.cfg"
  check "haproxy accepts the rendered config" "haproxy -c -q -f '$tmp/check.cfg'"
else
  echo "skip - haproxy or openssl not installed"
fi
if [ "$fails" -ne 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"
