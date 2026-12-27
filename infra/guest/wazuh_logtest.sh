#!/usr/bin/env bash
# Stage deploy-wazuh, on hpsoc-wazuh, as root. Feeds the build's generated sample events
# (logtest_samples.jsonl, one JSON event per line in field "log") through the REAL
# wazuh-logtest of the installed manager, in one session, and prints its raw output.
# The host judges the output (hostverify.check_logtest). Makes no configuration change.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ "$(hostname)" == hpsoc-wazuh ]] || { echo "refusing: not hpsoc-wazuh" >&2; exit 1; }
python3 -c 'import json,sys
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.strip()
    if line:
        print(json.loads(line)["log"])' "$HERE/logtest_samples.jsonl" \
  | timeout 300 /var/ossec/bin/wazuh-logtest 2>&1
