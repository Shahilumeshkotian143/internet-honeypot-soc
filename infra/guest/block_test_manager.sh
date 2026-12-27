#!/usr/bin/env bash
# Stage block-test, on hpsoc-wazuh, as root. The live block test's manager side.
#  A. responder.py --apply on SYNTHETIC test alerts (labelled as such, current time): one from
#     the block-test identity (must be blocked), one repeat (must be skipped: already blocked),
#     one from each allow-listed address (must be skipped), one from an outside address (must
#     be refused). Only the honeypot agent can receive a block.
#  B. Bypass check: send agent_control -b for every allow-listed address DIRECTLY (not via the
#     responder). The honeypot's own script must refuse each one; block_test_check.sh verifies.
#     Safety net: every block has a 120 s nftables timeout, so even a wrong block undoes itself.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-wazuh ]] || { echo "refusing: not hpsoc-wazuh" >&2; exit 1; }
log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
D=/opt/hpsoc-response
BT="$HERE/block_test.json"
j() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1]))[sys.argv[2]]; print(" ".join(v) if isinstance(v,list) else v)' "$BT" "$1"; }
AGENT="$(python3 -c 'import json; print(json.load(open("/opt/hpsoc-response/responder_config.json"))["honeypot_agent_id"])')"
AR="$(j ar_name)"
grep -q "^${AR} " /var/ossec/etc/shared/ar.conf || { echo "$AR not in ar.conf" >&2; exit 1; }
grep -q "Name:.*$(j honeypot_name)" <<<"$(/var/ossec/bin/agent_control -i "$AGENT")" || { echo "agent $AGENT is not the honeypot" >&2; exit 1; }
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
W="$D/blocktest-$STAMP"
install -d -m 0750 "$W"

# A. synthetic alerts -> responder --apply
python3 - "$BT" "$W/alerts.json" <<'PY'
import json, sys
from datetime import datetime, timezone
bt = json.load(open(sys.argv[1]))
now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
def alert(n, ip, why):
    return {"timestamp": now, "id": f"blocktest-{n}", "hpsoc_test": "SYNTHETIC block-test input",
            "rule": {"id": "100101", "level": 10, "description": f"synthetic: {why}"},
            "data": {"src_ip": ip}}
rows = [alert(1, bt["target_ip"], "block-test identity"),
        alert(2, bt["target_ip"], "repeat while blocked")]
for i, ip in enumerate(bt["allowlisted"]):
    rows.append(alert(10 + i, ip, "allow-listed address"))
rows.append(alert(30, bt["outside_ip"], "outside the lab"))
with open(sys.argv[2], "w") as fh:
    for r in rows:
        fh.write(json.dumps(r) + "\n")
PY
log "A. responder --apply on $(wc -l < "$W/alerts.json") synthetic alerts (agent $AGENT, command $AR)"
python3 "$D/responder.py" --config "$D/responder_config.json" --alerts "$W/alerts.json" \
  --audit "$W/audit.jsonl" --apply
echo "--- audit.jsonl"
cat "$W/audit.jsonl"
python3 - "$BT" "$W/audit.jsonl" <<'PY'
import json, sys
bt = json.load(open(sys.argv[1]))
recs = [json.loads(x) for x in open(sys.argv[2])]
want = [("blocked", bt["target_ip"]), ("skip_already_blocked", bt["target_ip"])]
want += [("skip_allowlisted", ip) for ip in bt["allowlisted"]]
want += [("refuse_outside_lab", bt["outside_ip"])]
got = [(r["action"], r["src_ip"]) for r in recs]
assert all(r["mode"] == "apply" for r in recs), "not apply mode"
print("A. responder decisions as expected:", got == want)
if got != want:
    print("expected", want, "\ngot", got)
    sys.exit(1)
PY

# B. bypass: direct block requests for every allow-listed address
log "B. direct agent_control -b for each allow-listed address (the honeypot must refuse)"
for ip in $(j allowlisted); do
  set +e
  out="$(/var/ossec/bin/agent_control -b "$ip" -f "$AR" -u "$AGENT" 2>&1)"; rc=$?
  set -e
  printf '  %s -> agent_control exit %s: %s\n' "$ip" "$rc" "$(echo "$out" | tr -s '\n' ' ' | cut -c1-120)"
done
log done
