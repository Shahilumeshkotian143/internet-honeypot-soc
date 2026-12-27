#!/usr/bin/env bash
# Runs on hpsoc-template after the offline cache is built (stage template-seal).
# Removes everything a clone must not inherit, then powers off.
# The host then removes the NAT adapter BEFORE the snapshot that clones are made from.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
case "$(hostname)" in
  hpsoc-template*) ;;
  *) echo "refusing: this script only runs on hpsoc-template" >&2; exit 1 ;;
esac
[[ -s /opt/hpsoc-offline/MANIFEST.txt ]] || { echo "offline cache missing; run template_build_cache.sh first" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive

echo "== no real SSH server anywhere in the lab (admin access is VBoxManage guestcontrol only)"
apt-get purge -y openssh-server 2>/dev/null || true
rm -f /etc/ssh/ssh_host_*

echo "== clear apt download cache (the /opt/hpsoc-offline cache is kept)"
apt-get clean

echo "== clones must not inherit the template's NAT/DHCP network config"
find /etc/netplan -maxdepth 1 -type f -name '*.yaml' -print -delete
if [[ -d /etc/cloud ]]; then
  touch /etc/cloud/cloud-init.disabled
fi

echo "== disable IPv6 (lab is IPv4 only)"
cat > /etc/sysctl.d/60-hpsoc.conf <<'EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF

echo "== reset identity so every clone generates its own machine-id on first boot"
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id

echo "== remove payload and logs"
rm -rf /home/*/hpsoc-payload
journalctl --rotate >/dev/null 2>&1 || true
journalctl --vacuum-time=1s >/dev/null 2>&1 || true

echo "== sealed; powering off in 5 s"
systemd-run --on-active=5 /usr/bin/systemctl poweroff
