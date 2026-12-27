#!/usr/bin/env bash
# Stage block-test, on hpsoc-honeypot, as root. Waits (read-only) for the block to expire on its
# own through the nftables timeout. Nothing is deleted by hand. Fails if it is still there after
# block_seconds + 90 s.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-honeypot ]] || { echo "refusing: not hpsoc-honeypot" >&2; exit 1; }
read -r IP SECS < <(python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); print(b["target_ip"], b["block_seconds"])' "$HERE/block_test.json")
BLOCKED_AT="$(tail -n +"$(( $(cat /run/hpsoc-blocktest-offset) + 1 ))" /var/ossec/logs/hpsoc-nft-block.log \
  | python3 -c 'import json,sys
for l in sys.stdin:
    d=json.loads(l)
    if d.get("action")=="blocked": print(d["ts"]); break')"
echo "blocked at (AR log): $BLOCKED_AT; timeout ${SECS}s"
start=$(date +%s)
while grep -q "$IP " <<<"$(nft list set inet hpsoc blocklist)"; do
  (( $(date +%s) - start > SECS + 90 )) && { nft list set inet hpsoc blocklist; echo "block did not expire" >&2; exit 1; }
  sleep 2
done
gone="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "entry for $IP gone at $gone"
python3 - "$BLOCKED_AT" "$gone" "$SECS" <<'PY'
import sys
from datetime import datetime
a, b, secs = datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")), datetime.fromisoformat(sys.argv[2].replace("Z", "+00:00")), int(sys.argv[3])
d = (b - a).total_seconds()
ok = secs - 5 <= d <= secs + 10
print(("PASS" if ok else "FAIL") + f" block lasted ~{d:.0f} s (timeout {secs} s, 2 s polling)")
sys.exit(0 if ok else 1)
PY
nft list set inet hpsoc blocklist
