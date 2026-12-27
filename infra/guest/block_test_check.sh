#!/usr/bin/env bash
# Stage block-test, on hpsoc-honeypot, as root. After the manager's part: the AR log must show
# the block-test identity BLOCKED and every allow-listed address REFUSED; the nft set must hold
# exactly the block-test identity, with a timeout. Read-only.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-honeypot ]] || { echo "refusing: not hpsoc-honeypot" >&2; exit 1; }
ARLOG=/var/ossec/logs/hpsoc-nft-block.log
OFF="$(cat /run/hpsoc-blocktest-offset)"
NEED="$(python3 -c 'import json,sys; print(1+len(json.load(open(sys.argv[1]))["allowlisted"]))' "$HERE/block_test.json")"
for _ in $(seq 1 45); do
  have=0; [[ -f "$ARLOG" ]] && have=$(( $(wc -l < "$ARLOG") - OFF ))
  (( have >= NEED )) && break; sleep 2
done
echo "--- AR log lines from this test"
tail -n +"$((OFF + 1))" "$ARLOG" | tee /run/hpsoc-blocktest-arlog.jsonl
echo "--- nft blocklist"
nft list set inet hpsoc blocklist | tee /run/hpsoc-blocktest-nft.txt
python3 - "$HERE/block_test.json" /run/hpsoc-blocktest-arlog.jsonl /run/hpsoc-blocktest-nft.txt <<'PY'
import json, re, sys
bt = json.load(open(sys.argv[1]))
recs = [json.loads(x) for x in open(sys.argv[2]) if x.strip()]
nft = open(sys.argv[3]).read()
ok = True
def check(name, cond, detail=""):
    global ok
    ok &= bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (f": {detail}" if detail else ""))
blocked = [r for r in recs if r.get("action") == "blocked"]
check("exactly one blocked entry, for the block-test identity",
      [r["src_ip"] for r in blocked] == [bt["target_ip"]], [r.get("src_ip") for r in blocked])
for ip in bt["allowlisted"]:
    rs = [r for r in recs if r.get("src_ip") == ip]
    check(f"allow-listed {ip} refused by the honeypot",
          rs and all(r["action"] == "refused" and r["reason"] == "allow-listed" for r in rs),
          [(r["action"], r["reason"]) for r in rs])
elems = re.findall(r"(\d+\.\d+\.\d+\.\d+)", nft.split("elements", 1)[1]) if "elements" in nft else []
check("nft set holds exactly the block-test identity", elems == [bt["target_ip"]], elems)
m = re.search(re.escape(bt["target_ip"]) + r" timeout (\S+) expires (\S+)", nft)
check("the entry has a timeout and an expiry", m, m.group(0) if m else nft.strip())
sys.exit(0 if ok else 1)
PY
grep -q "status='connected'" /var/ossec/var/run/wazuh-agentd.state && echo "PASS agent still connected to the manager" || { echo "FAIL agent not connected" >&2; exit 1; }
date -u +%s > /run/hpsoc-blocktest-checked-at
