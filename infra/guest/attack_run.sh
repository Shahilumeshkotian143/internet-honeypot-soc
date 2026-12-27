#!/usr/bin/env bash
# Stage attack-run, on hpsoc-attacker, as root only to drop to the lab user. Runs this
# project's benign scenarios against the honeypot ONLY (attacksim.guard enforces it; the
# attacker firewall also allows traffic to the honeypot only). Writes ~/hpsoc-out/manifest.jsonl.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-attacker ]] || { echo "refusing: not hpsoc-attacker" >&2; exit 1; }
U="${SUDO_USER:?run through sudo}"
OUT="/home/$U/hpsoc-out"
install -d -o "$U" -g "$U" -m 0750 "$OUT"
cd "$HERE"
runuser -u "$U" -- env PYTHONPATH="$HERE" python3 -m attacksim.run_all \
  --config "$HERE/attack_config.json" --out "$OUT"
