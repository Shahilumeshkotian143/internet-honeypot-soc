#!/usr/bin/env bash
# Stage attack-run, on hpsoc-wazuh, as root. Waits for analysis to settle, then copies
# alerts.json (read-only source) into the lab user's ~/hpsoc-out so the host can copy it
# out with guestcontrol copyfrom. Changes nothing in Wazuh.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-wazuh ]] || { echo "refusing: not hpsoc-wazuh" >&2; exit 1; }
U="${SUDO_USER:?run through sudo}"
OUT="/home/$U/hpsoc-out"
sleep "${HPSOC_SETTLE_S:-60}"
install -d -o "$U" -g "$U" -m 0750 "$OUT"
install -o "$U" -g "$U" -m 0640 /var/ossec/logs/alerts/alerts.json "$OUT/alerts.json"
/var/ossec/bin/agent_control -l 2>&1 | sed 's/^/agent_control: /'
printf 'alerts.json lines=%s\n' "$(wc -l < "$OUT/alerts.json")"
printf 'hpsoc rule alerts=%s\n' "$(grep -c '"id":"1001[0-9][0-9]"\|"id":"1002[0-9][0-9]"' "$OUT/alerts.json" || true)"
