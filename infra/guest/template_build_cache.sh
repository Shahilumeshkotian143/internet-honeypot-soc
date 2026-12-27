#!/usr/bin/env bash
# Runs ONLY on hpsoc-template, ONLY while it has its temporary NAT adapter (stage template-cache).
# 1. Installs base tools the clones need (they will never have internet).
# 2. DOWNLOADS (does not install) role packages into /opt/hpsoc-offline:
#      debs/manager  wazuh-manager       debs/agent  wazuh-agent
#      debs/attacker python3-paramiko    wheels/cowrie  Cowrie + dependencies as wheels
# 3. Writes /opt/hpsoc-offline/MANIFEST.txt with versions and sha256 of every file.
# No honeypot or Wazuh service is installed or started on the template.
#
# Optional pins (environment): WAZUH_VERSION (e.g. 4.x.y), COWRIE_VERSION (e.g. 2.x.y).
# Empty = newest available at download time; the version used is recorded in MANIFEST.txt.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
case "$(hostname)" in
  hpsoc-template*) ;;
  *) echo "refusing: this script only runs on hpsoc-template" >&2; exit 1 ;;
esac

OFFLINE=/opt/hpsoc-offline
WAZUH_VERSION="${WAZUH_VERSION:-}"
COWRIE_VERSION="${COWRIE_VERSION:-}"
WAZUH_REPO="https://packages.wazuh.com/4.x/apt/"
WAZUH_KEY_URL="https://packages.wazuh.com/key/GPG-KEY-WAZUH"
export DEBIAN_FRONTEND=noninteractive

echo "== stop background apt jobs (clones are offline; these would only fail or hold locks)"
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
systemctl disable --now unattended-upgrades.service motd-news.timer 2>/dev/null || true

echo "== base packages (installed on template, inherited by every clone)"
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg jq nftables iproute2 \
  python3 python3-venv python3-pip python3-dev build-essential libssl-dev libffi-dev

echo "== Wazuh apt repository (signed)"
install -d -m 0755 /usr/share/keyrings
curl -fsSL "$WAZUH_KEY_URL" | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] ${WAZUH_REPO} stable main" \
  > /etc/apt/sources.list.d/wazuh.list
apt-get update

if [[ -z "$WAZUH_VERSION" ]]; then
  WAZUH_VERSION="$(apt-cache policy wazuh-manager | awk '/Candidate:/ {print $2}')"
fi
[[ -n "$WAZUH_VERSION" && "$WAZUH_VERSION" != "(none)" ]] || { echo "no wazuh-manager candidate" >&2; exit 1; }
[[ "$WAZUH_VERSION" == *-* ]] || WAZUH_VERSION="${WAZUH_VERSION}-1"

download_debs() { # $1 = cache subdir, rest = package specs
  local dir="$OFFLINE/debs/$1"; shift
  install -d "$dir/partial"
  apt-get install -y --download-only --no-install-recommends \
    -o Dir::Cache::archives="$dir" "$@"
  rm -f "$dir/lock"
  rmdir "$dir/partial" 2>/dev/null || true
}

echo "== download-only: wazuh-manager, wazuh-agent ($WAZUH_VERSION), python3-paramiko"
download_debs manager "wazuh-manager=${WAZUH_VERSION}"
download_debs agent "wazuh-agent=${WAZUH_VERSION}"
download_debs attacker python3-paramiko

for pkg in wazuh-manager wazuh-agent python3-paramiko; do
  if dpkg -s "$pkg" >/dev/null 2>&1; then
    echo "ERROR: $pkg got installed on the template; it must only be downloaded" >&2
    exit 1
  fi
done

echo "== Cowrie wheels (built here so clones install with --no-index)"
BUILD_VENV="$(mktemp -d)/venv"
python3 -m venv "$BUILD_VENV"
"$BUILD_VENV/bin/pip" install --quiet wheel
spec="cowrie"; [[ -n "$COWRIE_VERSION" ]] && spec="cowrie==${COWRIE_VERSION}"
install -d "$OFFLINE/wheels/cowrie"
"$BUILD_VENV/bin/pip" wheel --wheel-dir "$OFFLINE/wheels/cowrie" "$spec"
rm -rf "$(dirname "$BUILD_VENV")"

echo "== manifest"
{
  echo "# hpsoc offline cache manifest"
  echo "built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "ubuntu=$(. /etc/os-release && echo "$VERSION")"
  echo "kernel=$(uname -r)"
  echo "wazuh_repo=${WAZUH_REPO}"
  echo "wazuh_version=${WAZUH_VERSION}"
  echo "wazuh_key_fingerprint=$(gpg --show-keys --with-colons /usr/share/keyrings/wazuh.gpg 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')"
  echo "cowrie_wheel=$(find "$OFFLINE/wheels/cowrie" -maxdepth 1 -iname 'cowrie-*.whl' -printf '%f\n')"
  echo "# sha256  path"
  (cd "$OFFLINE" && find . -type f ! -name MANIFEST.txt -print0 | sort -z | xargs -0 sha256sum)
} > "$OFFLINE/MANIFEST.txt"
chmod -R a+rX "$OFFLINE"

echo "== done: $(grep -c '  \./' "$OFFLINE/MANIFEST.txt") files cached"
