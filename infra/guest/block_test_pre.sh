#!/usr/bin/env bash
# Stage block-test, on hpsoc-honeypot, as root. Before the test: the blocklist must be empty and
# the agent connected. Records the AR log position so later checks read only this test's lines.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-honeypot ]] || { echo "refusing: not hpsoc-honeypot" >&2; exit 1; }
ARLOG=/var/ossec/logs/hpsoc-nft-block.log
nft list set inet hpsoc blocklist
if grep -q 'elements' <<<"$(nft list set inet hpsoc blocklist)"; then
  echo "blocklist is not empty before the test" >&2; exit 1
fi
grep -q "status='connected'" /var/ossec/var/run/wazuh-agentd.state || { echo "agent not connected" >&2; exit 1; }
[[ -x /var/ossec/active-response/bin/hpsoc-nft-block ]] || { echo "AR script missing" >&2; exit 1; }
n=0; [[ -f "$ARLOG" ]] && n="$(wc -l < "$ARLOG")"
echo "$n" > /run/hpsoc-blocktest-offset
echo "AR log offset: $n; agent connected; blocklist empty; $(date -u +%H:%M:%S)"
