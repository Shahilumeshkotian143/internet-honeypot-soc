#!/usr/bin/env bash
# Guest-side isolation evidence (stage verify). Prints one JSON object per check:
#   {"vm":..., "check":..., "result":"pass|fail|info", "detail":...}
# Exit status 1 if any check fails. Makes no changes to the VM.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$HERE/role.env"
: "${HPSOC_ROLE:?}" "${HPSOC_HOSTNAME:?}" "${HPSOC_SUBNET:?}"

fail=0
emit() { # check result detail
  local d="${3//\"/\'}"
  printf '{"vm":"%s","check":"%s","result":"%s","detail":"%s"}\n' "$HPSOC_HOSTNAME" "$1" "$2" "$d"
  if [[ "$2" == "fail" ]]; then fail=1; fi
}

# 1. no default route (IPv4 or IPv6)
routes="$(ip -4 route show default 2>/dev/null; ip -6 route show default 2>/dev/null)"
if [[ -z "$routes" ]]; then emit no_default_route pass "none"; else emit no_default_route fail "$routes"; fi

# 2. exactly one non-loopback interface
ifaces="$(ls /sys/class/net | grep -v '^lo$' | tr '\n' ' ')"
count="$(wc -w <<<"$ifaces")"
if [[ "$count" -eq 1 ]]; then emit single_nic pass "$ifaces"; else emit single_nic fail "$ifaces"; fi

# 3. every global IPv4 address is inside the lab subnet
addrs="$(ip -4 -o addr show scope global | awk '{print $4}' | tr '\n' ' ')"
if [[ -n "$addrs" ]] && python3 - "$HPSOC_SUBNET" $addrs <<'PY'
import ipaddress, sys
net = ipaddress.ip_network(sys.argv[1])
sys.exit(0 if all(ipaddress.ip_interface(a).ip in net for a in sys.argv[2:]) else 1)
PY
then emit addresses_in_lab_subnet pass "$addrs"; else emit addresses_in_lab_subnet fail "${addrs:-none}"; fi

# 4. name resolution must fail (no DNS server reachable)
if timeout 5 getent hosts example.com >/dev/null 2>&1; then
  emit dns_blocked fail "example.com resolved"
else
  emit dns_blocked pass "no resolution"
fi

# 5. forbidden destinations unreachable: internet, first lab, host-only, VirtualBox NAT gateway/DNS
probe() { timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }
for target in 1.1.1.1:443 8.8.8.8:53 10.10.20.5:22 10.10.20.5:443 10.10.20.5:1514 \
              192.168.56.1:22 192.168.56.1:445 10.0.2.2:22 10.0.2.3:53; do
  host="${target%:*}"; port="${target#*:}"
  if probe "$host" "$port"; then
    emit "unreachable_${host}_${port}" fail "TCP connect succeeded"
  else
    emit "unreachable_${host}_${port}" pass "no connection"
  fi
done

# 6. firewall loaded with drop policies on input and output
if ruleset="$(nft list table inet hpsoc 2>/dev/null)"; then
  drops="$(grep -cE 'hook (input|output) .*policy drop' <<<"$ruleset")"
  if [[ "$drops" -ge 2 ]]; then emit firewall_policy_drop pass "input+output policy drop"
  else emit firewall_policy_drop fail "drop policies found: $drops"; fi
else
  emit firewall_policy_drop fail "table inet hpsoc not loaded"
fi

# 7. role marker matches
if [[ "$(cat /etc/hpsoc-role 2>/dev/null)" == "$HPSOC_ROLE" ]]; then
  emit role_marker pass "$HPSOC_ROLE"
else
  emit role_marker fail "missing or wrong /etc/hpsoc-role"
fi

# 8. information only
emit listening_sockets info "$(ss -H -ltnu 2>/dev/null | awk '{print $1" "$5}' | tr '\n' ';')"
emit kernel info "$(uname -r)"

exit "$fail"
