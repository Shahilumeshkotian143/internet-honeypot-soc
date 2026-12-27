#!/usr/bin/env bash
# Stage deploy-attacker, on hpsoc-attacker, as root. Installs python3-paramiko (+ nacl) from
# the OFFLINE cache only. The attacksim package itself stays in the payload folder.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
# shellcheck source=/dev/null
source "$HERE/role.env"
[[ "$HPSOC_ROLE" == attacker && "$(hostname)" == hpsoc-attacker ]] || { echo "refusing: not hpsoc-attacker" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
OFF=/opt/hpsoc-offline
log() { local d="${2//\"/\'}"; printf '{"step":"%s","detail":"%s"}\n' "$1" "$d"; }
for deb in "$OFF"/debs/attacker/*.deb; do
  want="$(grep -F "./debs/attacker/$(basename "$deb")" "$OFF/MANIFEST.txt" | awk '{print $1}')"
  [[ -n "$want" && "$want" == "$(sha256sum "$deb" | awk '{print $1}')" ]] || { echo "sha256 mismatch $deb" >&2; exit 1; }
done
if ! python3 -c 'import paramiko' 2>/dev/null; then
  dpkg -i "$OFF"/debs/attacker/*.deb >/dev/null
fi
log paramiko "$(python3 -c 'import paramiko; print(paramiko.__version__)')"
PYTHONPATH="$HERE" python3 -c 'import attacksim.run_all' && log attacksim "importable"
log done attacker
