#!/usr/bin/env bash
# Stage deploy-response, on hpsoc-honeypot, as root. Installs the active-response script
# hpsoc-nft-block (response/nft_block.py) and its own config (subnet, allow-list, timeout).
# Before finishing it runs the script locally on allow-listed and outside addresses: each must
# be refused WITHOUT touching nftables. No address is blocked by this stage.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-honeypot ]] || { echo "refusing: not hpsoc-honeypot" >&2; exit 1; }
log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
BIN=/var/ossec/active-response/bin/hpsoc-nft-block
CONF=/var/ossec/etc/hpsoc-response.json
ARLOG=/var/ossec/logs/hpsoc-nft-block.log

nft list set inet hpsoc blocklist >/dev/null || { echo "nft set inet hpsoc blocklist missing" >&2; exit 1; }
install -o root -g wazuh -m 0750 "$HERE/nft_block.py" "$BIN"
install -o root -g wazuh -m 0640 "$HERE/hpsoc-response.json" "$CONF"
python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$BIN"
[[ "$(head -1 "$BIN")" == '#!/usr/bin/python3' ]] || { echo "unexpected interpreter line" >&2; exit 1; }
log "installed $BIN ($(sha256sum "$BIN" | cut -c1-16)) and $CONF"

# Local refusal self-test: allow-listed + outside addresses. nft must not change.
before="$(nft list set inet hpsoc blocklist | tr -s ' \n\t' ' ')"
for ip in $(python3 -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["allowlisted"]))' "$HERE/block_test.json") 192.0.2.10; do
  set +e
  printf '{"version":1,"command":"add","parameters":{"alert":{"data":{"srcip":"%s"}}}}\n' "$ip" | "$BIN"
  rc=$?
  set -e
  [[ $rc -eq 1 ]] || { echo "self-test: $ip was NOT refused (exit $rc)" >&2; exit 1; }
  log "self-test refused $ip: $(tail -1 "$ARLOG" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); print(d["action"], "-", d["reason"])')"
done
after="$(nft list set inet hpsoc blocklist | tr -s ' \n\t' ' ')"
[[ "$before" == "$after" ]] || { echo "nft set changed during the refusal self-test" >&2; exit 1; }
log "nft set unchanged: $after"

# The agent must know the new command (ar.conf comes from the manager).
SH=/var/ossec/etc/shared/ar.conf
for _ in $(seq 1 60); do grep -q '^hpsoc-nft-block0 ' "$SH" 2>/dev/null && break; sleep 5; done
if ! grep -q '^hpsoc-nft-block0 ' "$SH"; then
  log "ar.conf not synced after 300 s; restarting wazuh-agent once to fetch it"
  systemctl restart wazuh-agent
  for _ in $(seq 1 36); do grep -q '^hpsoc-nft-block0 ' "$SH" 2>/dev/null && break; sleep 5; done
fi
grep '^hpsoc-nft-block0 ' "$SH" || { echo "agent ar.conf lacks hpsoc-nft-block0" >&2; exit 1; }
for _ in $(seq 1 30); do grep -q "status='connected'" /var/ossec/var/run/wazuh-agentd.state && break; sleep 2; done
grep "^status" /var/ossec/var/run/wazuh-agentd.state
grep -q "status='connected'" /var/ossec/var/run/wazuh-agentd.state || { echo "agent not connected" >&2; exit 1; }
log done
