#!/usr/bin/env bash
# Stage deploy-honeypot, on hpsoc-honeypot, as root via guestcontrol.
# Installs, from the OFFLINE cache only:
#   - wazuh-agent (enrols with the manager at HPSOC_MANAGER_IP over 1515, reports over 1514)
#   - Cowrie 3.1.13 in a venv, unprivileged user `cowrie`, SSH :2222 / Telnet :2223
#   - the stdlib HTTP honeypot, systemd DynamicUser, :8080
#   - rsyslog rule that writes nftables HPSOC-SCAN lines as JSON
# nftables already redirects 22/23/80 to these ports (first_boot.sh). Safe to re-run.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
# shellcheck source=/dev/null
source "$HERE/role.env"
[[ "$HPSOC_ROLE" == honeypot && "$(hostname)" == hpsoc-honeypot ]] || { echo "refusing: not hpsoc-honeypot" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
OFF=/opt/hpsoc-offline
log() { local d="${2//\"/\'}"; printf '{"step":"%s","detail":"%s"}\n' "$1" "$d"; }
sha_ok() { # file -> manifest entry must match
  local rel="./${1#"$OFF"/}" want have
  want="$(grep -F "  $rel" "$OFF/MANIFEST.txt" | awk '{print $1}')"
  have="$(sha256sum "$1" | awk '{print $1}')"
  [[ -n "$want" && "$want" == "$have" ]] || { echo "sha256 mismatch for $1" >&2; exit 1; }
}

# 1. Wazuh agent
deb="$(ls "$OFF"/debs/agent/wazuh-agent_*_amd64.deb)"
sha_ok "$deb"
if ! dpkg-query -W -f='${Status}' wazuh-agent 2>/dev/null | grep -q 'install ok installed'; then
  WAZUH_MANAGER="$HPSOC_MANAGER_IP" WAZUH_AGENT_NAME="$HPSOC_HOSTNAME" dpkg -i "$deb" >/dev/null
fi
log agent_installed "$(dpkg-query -W -f='${Package} ${Version}' wazuh-agent)"
grep -q "<address>$HPSOC_MANAGER_IP</address>" /var/ossec/etc/ossec.conf || { echo "agent manager address not set" >&2; exit 1; }
if ! grep -q 'hpsoc-localfiles' /var/ossec/etc/ossec.conf; then
  { echo "<!-- hpsoc-localfiles -->"; cat "$HERE/agent_localfiles.xml"; } >> /var/ossec/etc/ossec.conf
fi
log agent_localfiles "cowrie.json, http.json, hpsoc-scan.json"

# 2. Cowrie (venv from the offline wheels only)
for w in "$OFF"/wheels/cowrie/*.whl; do sha_ok "$w"; done
id cowrie >/dev/null 2>&1 || useradd --system --home-dir /opt/cowrie --no-create-home --shell /usr/sbin/nologin cowrie
install -d -o root -g root -m 0755 /opt/cowrie /opt/cowrie/etc
for d in var var/log var/log/cowrie var/lib var/lib/cowrie var/lib/cowrie/downloads var/lib/cowrie/tty; do
  install -d -o cowrie -g cowrie -m 0755 "/opt/cowrie/$d"
done
if [[ ! -x /opt/cowrie/venv/bin/twistd ]]; then
  python3 -m venv /opt/cowrie/venv
  /opt/cowrie/venv/bin/pip install --quiet --no-index --find-links "$OFF/wheels/cowrie" cowrie==3.1.13
fi
log cowrie_installed "$(/opt/cowrie/venv/bin/pip show cowrie 2>/dev/null | awk '/^Version/{print $2}')"
install -m 0644 "$HERE/cowrie.cfg" /opt/cowrie/etc/cowrie.cfg
install -m 0640 -o root -g cowrie "$HERE/userdb.txt" /opt/cowrie/etc/userdb.txt
install -m 0644 "$HERE/cowrie.service" /etc/systemd/system/cowrie.service

# 3. HTTP honeypot
install -d -m 0755 /opt/hpsoc-httppot
install -m 0644 "$HERE/httppot.py" /opt/hpsoc-httppot/httppot.py
install -m 0644 "$HERE/httppot.service" /etc/systemd/system/httppot.service

# 4. nftables scan log -> JSON
install -m 0644 "$HERE/30-hpsoc-scan.conf" /etc/rsyslog.d/30-hpsoc-scan.conf
rsyslogd -N1 >/dev/null 2>&1 || { rsyslogd -N1; echo "rsyslog config invalid" >&2; exit 1; }
touch /var/log/hpsoc-scan.json && chown syslog:adm /var/log/hpsoc-scan.json && chmod 0640 /var/log/hpsoc-scan.json
systemctl restart rsyslog

# 5. start everything
systemctl daemon-reload
systemctl enable --now cowrie.service httppot.service >/dev/null 2>&1
# Restart only the HTTP honeypot so a re-run loads the current httppot.py (Cowrie is left running).
systemctl restart httppot.service
# The agent must find every log file at start-up: wait until httppot has created its log.
for _ in $(seq 1 30); do [[ -f /var/log/hpsoc-httppot/http.json ]] && break; sleep 1; done
systemctl enable wazuh-agent >/dev/null 2>&1
systemctl restart wazuh-agent
for _ in $(seq 1 45); do
  if ss -ltn | grep -q ':2222 ' && ss -ltn | grep -q ':2223 ' && ss -ltn | grep -q ':8080 '; then break; fi
  sleep 2
done
for p in 2222 2223 8080; do
  ss -ltn | grep -q ":$p " || { systemctl --no-pager status cowrie httppot | tail -n 30; echo "nothing listening on $p" >&2; exit 1; }
done
log listening "$(ss -ltn | awk 'NR>1{print $4}' | tr '\n' ' ')"
[[ -f /var/log/hpsoc-httppot/http.json ]] || { echo "httppot log file missing after start" >&2; exit 1; }
log httppot_log "$(stat -c '%n %U %s bytes' "$(readlink -f /var/log/hpsoc-httppot/http.json)")"

state=""
for _ in $(seq 1 60); do
  state="$(grep -o "status='[a-z]*'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null || true)"
  [[ "$state" == "status='connected'" ]] && break
  sleep 3
done
[[ "$state" == "status='connected'" ]] || { tail -n 30 /var/ossec/logs/ossec.log; echo "agent not connected: $state" >&2; exit 1; }
log agent "$state"
sleep 5
log logcollector_http "$(grep 'hpsoc-httppot' /var/ossec/logs/ossec.log | tail -n 2 | tr '\n' ' ')"
log done honeypot
