#!/usr/bin/env bash
# Stage block-test, on hpsoc-attacker, as root only to drop to the lab user. Probe (while blocked: the block-test identity is dropped, the control identity is not).
# One TCP connect per identity to the honeypot's SSH port, through attacksim.guard.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-attacker ]] || { echo "refusing: not hpsoc-attacker" >&2; exit 1; }
U="${SUDO_USER:?run through sudo}"
cd "$HERE"
runuser -u "$U" -- env PYTHONPATH="$HERE" python3 -m attacksim.probe \
  --config "$HERE/attack_config.json" --block-test "$HERE/block_test.json" --expect target=blocked control=open
