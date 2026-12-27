"""Reachability probe for the live block test: one TCP connect to the honeypot's SSH port from
each named attacker identity. Through attacksim.guard like every other connection.

"open" = the connect succeeded; "blocked" = it timed out (the honeypot drops packets from an
address in its blocklist). Exit 1 if any result differs from what is expected.

Usage (on hpsoc-attacker):
    python3 -m attacksim.probe --config attack_config.json --block-test block_test.json \\
        --expect target=open control=open
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import net
from .run_all import build_scope, load_config


def probe(scope, src: str, dst: str, port: int, timeout: float = 5.0) -> str:
    try:
        s = net.bound_socket(scope, src, dst, port, timeout)
    except TimeoutError:
        return "blocked"
    except ConnectionRefusedError:
        return "refused"
    except OSError as e:
        return f"error: {e}"
    s.close()
    return "open"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--block-test", required=True, type=Path)
    ap.add_argument("--expect", nargs="+", required=True, help="target=open|blocked control=...")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    scope = build_scope(cfg)
    bt = json.loads(a.block_test.read_text(encoding="utf-8"))
    who = {"target": bt["target_ip"], "control": bt["control_ip"]}
    ok = True
    for item in a.expect:
        role, want = item.split("=", 1)
        if role not in who or want not in ("open", "blocked"):
            raise SystemExit(f"bad --expect {item!r}")
        got = probe(scope, who[role], cfg["target"], int(bt["ssh_port"]))
        good = got == want
        ok &= good
        print(json.dumps({"ts": datetime.now(UTC).isoformat(), "role": role, "src": who[role],
                          "dst": f"{cfg['target']}:{bt['ssh_port']}", "expected": want,
                          "got": got, "pass": good}))  # fmt: skip
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
