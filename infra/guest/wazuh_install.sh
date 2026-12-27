#!/usr/bin/env bash
# Stage deploy-wazuh, on hpsoc-wazuh, as root via guestcontrol.
# Installs wazuh-manager from the OFFLINE cache only (no network exists), installs this
# project's rules, disables components that need an indexer or the internet, starts the
# manager and checks that the agent ports listen. Safe to re-run.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
# shellcheck source=/dev/null
source "$HERE/role.env"
[[ "$HPSOC_ROLE" == wazuh && "$(hostname)" == hpsoc-wazuh ]] || { echo "refusing: not hpsoc-wazuh" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
OFF=/opt/hpsoc-offline
OSSEC=/var/ossec
log() { local d="${2//\"/\'}"; printf '{"step":"%s","detail":"%s"}\n' "$1" "$d"; }

# 1. package (offline .deb, checked against the cache manifest)
deb="$(ls "$OFF"/debs/manager/wazuh-manager_*_amd64.deb)"
want="$(grep -F "./debs/manager/$(basename "$deb")" "$OFF/MANIFEST.txt" | awk '{print $1}')"
have="$(sha256sum "$deb" | awk '{print $1}')"
[[ -n "$want" && "$want" == "$have" ]] || { echo "manager .deb sha256 mismatch" >&2; exit 1; }
log deb_sha256 "$have"
if ! dpkg-query -W -f='${Status}' wazuh-manager 2>/dev/null | grep -q 'install ok installed'; then
  dpkg -i "$deb" >/dev/null
fi
log installed "$(dpkg-query -W -f='${Package} ${Version}' wazuh-manager)"

# 2. no indexer and no internet in this lab: switch those modules off
conf="$OSSEC/etc/ossec.conf"
[[ -f "$conf.hpsoc-orig" ]] || cp -p "$conf" "$conf.hpsoc-orig"
sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' "$conf"
sed -i '/<indexer>/,/<\/indexer>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' "$conf"
log modules_off "vulnerability-detection and indexer disabled"

# 3. rules
install -m 0660 -o root -g wazuh "$HERE/hpsoc_rules.xml" "$OSSEC/etc/rules/hpsoc_rules.xml"
"$OSSEC/bin/wazuh-analysisd" -t >/dev/null 2>&1 || { "$OSSEC/bin/wazuh-analysisd" -t; echo "ruleset test failed" >&2; exit 1; }
log rules "hpsoc_rules.xml installed, wazuh-analysisd -t ok"

# 4. start
systemctl daemon-reload
systemctl enable wazuh-manager >/dev/null 2>&1
systemctl restart wazuh-manager
for _ in $(seq 1 60); do
  if ss -ltn | grep -q ':1514 ' && ss -ltn | grep -q ':1515 '; then break; fi
  sleep 2
done
ss -ltn | grep -q ':1514 ' || { echo "remoted not listening on 1514" >&2; exit 1; }
ss -ltn | grep -q ':1515 ' || { echo "authd not listening on 1515" >&2; exit 1; }
log listening "$(ss -ltn | awk 'NR>1{print $4}' | tr '\n' ' ')"
log daemons "$("$OSSEC/bin/wazuh-control" status | tr '\n' ';')"
log done wazuh
