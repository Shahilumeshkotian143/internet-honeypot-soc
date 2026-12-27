#!/usr/bin/env bash
# Runs once inside a fresh linked clone (stage clone-network), as root via guestcontrol.
# Order matters: identity -> firewall -> network. The firewall is loaded BEFORE the VM
# gets any address on the lab network.
# Expects next to it: role.env, nftables.conf, 60-hpsoc.yaml (rendered from lab.toml).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
# shellcheck source=/dev/null
source "$HERE/role.env"
: "${HPSOC_ROLE:?}" "${HPSOC_HOSTNAME:?}" "${HPSOC_IP:?}"
case "$HPSOC_HOSTNAME" in hpsoc-*) ;; *) echo "bad hostname" >&2; exit 1 ;; esac

log() { local d="${2//\"/\'}"; printf '{"step":"%s","detail":"%s"}\n' "$1" "$d"; }

# 1. identity
if [[ ! -s /etc/machine-id ]]; then
  systemd-machine-id-setup >/dev/null
fi
hostnamectl set-hostname "$HPSOC_HOSTNAME"
if grep -q '^127\.0\.1\.1' /etc/hosts; then
  sed -i "s/^127\.0\.1\.1.*/127.0.1.1 ${HPSOC_HOSTNAME}/" /etc/hosts
else
  echo "127.0.1.1 ${HPSOC_HOSTNAME}" >> /etc/hosts
fi
sysctl --system >/dev/null 2>&1 || true
log identity "hostname=${HPSOC_HOSTNAME} machine-id=$(cat /etc/machine-id)"

# 2. firewall (syntax-checked first; policy drop in/out)
nft -c -f "$HERE/nftables.conf"
install -m 0644 "$HERE/nftables.conf" /etc/nftables.conf
nft -f /etc/nftables.conf
systemctl enable nftables >/dev/null 2>&1
log firewall "$(nft list tables | tr '\n' ' ')"

# 3. network: only the rendered static config; nothing else may configure interfaces
find /etc/netplan -maxdepth 1 -type f -name '*.yaml' ! -name '60-hpsoc.yaml' -print -delete
install -m 0600 "$HERE/60-hpsoc.yaml" /etc/netplan/60-hpsoc.yaml
netplan generate
netplan apply
sleep 2
log network "$(ip -brief -4 addr show scope global | tr -s ' ' | tr '\n' ';')"
log routes "$(ip -4 route show | tr '\n' ';')"

echo "$HPSOC_ROLE" > /etc/hpsoc-role
log done "$HPSOC_ROLE"
