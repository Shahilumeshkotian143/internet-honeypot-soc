#!/usr/bin/env bash
# Stage deploy-response, on hpsoc-wazuh, as root. Installs the responder and wires ONE Wazuh
# active response (hpsoc-nft-block) that never fires on its own: its <rules_group> matches no
# rule, so only the responder (agent_control -b ... -u <honeypot agent>) can trigger it.
# Idempotent: the ossec.conf block sits between BEGIN/END markers and is replaced, not added.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-wazuh ]] || { echo "refusing: not hpsoc-wazuh" >&2; exit 1; }
log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
OSSEC=/var/ossec/etc/ossec.conf
D=/opt/hpsoc-response
BEGIN='<!-- hpsoc-response BEGIN: managed by internet-honeypot-soc -->'
END='<!-- hpsoc-response END -->'
HP_NAME="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["honeypot_name"])' "$HERE/block_test.json")"

# 1. The honeypot agent: exactly one agent with that name, and it is active.
mapfile -t ids < <(/var/ossec/bin/agent_control -l | sed -n "s/^ *ID: \([0-9]\+\), Name: ${HP_NAME}, .*Active.*/\1/p")
[[ ${#ids[@]} -eq 1 ]] || { echo "expected one active agent named ${HP_NAME}, got ${#ids[@]}" >&2; exit 1; }
AGENT="${ids[0]}"
[[ "$AGENT" != 000 ]] || { echo "refusing: agent 000 is the manager itself" >&2; exit 1; }
log "honeypot agent: ${AGENT} (${HP_NAME})"

# 2. Responder files (root only), config with the checked agent id.
install -d -o root -g root -m 0750 "$D"
install -o root -g root -m 0750 "$HERE/responder.py" "$D/responder.py"
python3 - "$HERE/responder_config.json" "$D/responder_config.json" "$AGENT" <<'PY'
import json, sys
src, dst, agent = sys.argv[1:4]
c = json.load(open(src))
c["honeypot_agent_id"] = agent
with open(dst, "w") as fh:
    json.dump(c, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
chmod 0640 "$D/responder_config.json"
python3 -m py_compile "$D/responder.py"
log "responder installed: $(sha256sum "$D/responder.py" | cut -c1-16)"

# 3. ossec.conf: back up once, replace the managed block, test, then restart.
[[ -f "$OSSEC.hpsoc-pre-response" ]] || cp -p "$OSSEC" "$OSSEC.hpsoc-pre-response"
tmp="$(mktemp)"
awk -v b="$BEGIN" -v e="$END" '$0==b{skip=1} !skip{print} $0==e{skip=0}' "$OSSEC" > "$tmp"
cat "$HERE/ossec_ar.xml" >> "$tmp"
[[ "$(grep -c 'hpsoc-response BEGIN' "$tmp")" == 1 ]] || { echo "managed block count != 1" >&2; exit 1; }
cat "$tmp" > "$OSSEC"  # in place: keeps the file's owner and mode
rm -f "$tmp"
if ! /var/ossec/bin/wazuh-analysisd -t >/tmp/hpsoc-analysisd-t.txt 2>&1; then
  cat /tmp/hpsoc-analysisd-t.txt
  cp -p "$OSSEC.hpsoc-pre-response" "$OSSEC"
  echo "wazuh-analysisd -t failed; ossec.conf restored from backup, manager NOT restarted" >&2
  exit 1
fi
log "wazuh-analysisd -t OK"
systemctl restart wazuh-manager
for _ in $(seq 1 60); do grep -q ':1514 ' <<<"$(ss -ltn)" && break; sleep 2; done
grep -q ':1514 ' <<<"$(ss -ltn)" || { echo "manager not listening on 1514 after restart" >&2; exit 1; }

# 4. ar.conf must list our command as <name>0; the agent must come back.
grep -qx 'hpsoc-nft-block0 - hpsoc-nft-block - 0' /var/ossec/etc/shared/ar.conf \
  || { cat /var/ossec/etc/shared/ar.conf; echo "hpsoc-nft-block0 missing from ar.conf" >&2; exit 1; }
log "ar.conf: $(grep hpsoc /var/ossec/etc/shared/ar.conf)"
for _ in $(seq 1 60); do grep -q 'Status:.*Active' <<<"$(/var/ossec/bin/agent_control -i "$AGENT")" && break; sleep 5; done
/var/ossec/bin/agent_control -i "$AGENT" | grep -E 'Name|Status'
grep -q 'Status:.*Active' <<<"$(/var/ossec/bin/agent_control -i "$AGENT")" || { echo "agent not active" >&2; exit 1; }
log "active responses known to the manager:"
/var/ossec/bin/agent_control -L 2>&1 | sed -n '1,20p'
log done
