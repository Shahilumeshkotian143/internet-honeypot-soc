#!/usr/bin/env bash
# Stage block-test, on hpsoc-wazuh, as root. After expiry: the honeypot agent is still active,
# and the manager's own log shows no automatic (rule-triggered) run of the command. Read-only.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-wazuh ]] || { echo "refusing: not hpsoc-wazuh" >&2; exit 1; }
AGENT="$(python3 -c 'import json; print(json.load(open("/opt/hpsoc-response/responder_config.json"))["honeypot_agent_id"])')"
/var/ossec/bin/agent_control -i "$AGENT" | grep -E 'ID|Name|Status'
grep -q 'Status:.*Active' <<<"$(/var/ossec/bin/agent_control -i "$AGENT")" || { echo "FAIL agent not active" >&2; exit 1; }
echo "PASS honeypot agent active after the test"
last="$(ls -1d /opt/hpsoc-response/blocktest-* | tail -1)"
echo "audit kept on the manager: $last/audit.jsonl ($(wc -l < "$last/audit.jsonl") lines)"
echo "manager ossec.log lines mentioning hpsoc-nft-block or active response errors (last 20):"
grep -iE 'hpsoc-nft-block|active.response.*(error|warn)' /var/ossec/logs/ossec.log | tail -20 || echo "(none)"
