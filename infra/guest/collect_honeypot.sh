#!/usr/bin/env bash
# Stage attack-run, on hpsoc-honeypot, as root. Copies the honeypot's raw logs (read-only
# sources) into the lab user's ~/hpsoc-out for guestcontrol copyfrom. Changes nothing else.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-honeypot ]] || { echo "refusing: not hpsoc-honeypot" >&2; exit 1; }
U="${SUDO_USER:?run through sudo}"
OUT="/home/$U/hpsoc-out"
install -d -o "$U" -g "$U" -m 0750 "$OUT"
for f in /opt/cowrie/var/log/cowrie/cowrie.json /var/log/hpsoc-httppot/http.json /var/log/hpsoc-scan.json; do
  if [[ -f "$f" ]]; then
    install -o "$U" -g "$U" -m 0640 "$f" "$OUT/$(basename "$f")"
  else
    install -o "$U" -g "$U" -m 0640 /dev/null "$OUT/$(basename "$f")"
  fi
  printf '%s lines=%s\n' "$(basename "$f")" "$(wc -l < "$OUT/$(basename "$f")")"
done
printf 'nft blocklist: %s\n' "$(nft list set inet hpsoc blocklist 2>/dev/null | tr -s ' \n' ' ')"
