#!/usr/bin/python3
"""Wazuh active-response script for hpsoc-honeypot: add/remove one IPv4 address in the
nftables set `inet hpsoc blocklist` (the set has `flags timeout`; entries expire on their own).

It trusts nothing it is sent. Before any nft call it re-checks, from its own config file
(written at deploy time, not by the manager):
  - the address is a host address inside the lab subnet,
  - the address is not on the allow-list,
  - the timeout is within 60..86400 s.
nft is called with an argument list (no shell). Every outcome is one JSON line in the log.

Input (Wazuh 4.x active response): one JSON message on stdin, e.g.
  {"version":1,"command":"add","parameters":{"alert":{"data":{"srcip":"10.66.10.101"}}}}

NOT TESTED on the honeypot VM: Phase 4 ran the responder in dry-run only; this script is
unit-tested on the host with a fake nft runner.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

CONFIG = Path("/var/ossec/etc/hpsoc-response.json")
LOG = Path("/var/ossec/logs/hpsoc-nft-block.log")
NFT = "/usr/sbin/nft"
TABLE = ("inet", "hpsoc", "blocklist")


def load_config(path: Path) -> dict:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    net = ipaddress.IPv4Network(cfg["subnet"])
    if not net.is_private:
        raise ValueError("subnet is not private")
    secs = int(cfg["block_seconds"])
    if not 60 <= secs <= 86400:
        raise ValueError("block_seconds out of range")
    allow = {str(ipaddress.IPv4Address(x)) for x in cfg.get("allowlist", []) if x}
    return {"subnet": str(net), "block_seconds": secs, "allowlist": allow}


def extract_ip(msg: dict) -> str:
    """parameters.alert.data.srcip (Wazuh), or .src_ip, or the same keys on the alert."""
    alert = (msg.get("parameters") or {}).get("alert") or {}
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    for d in (data, alert):
        v = d.get("srcip") or d.get("src_ip")
        if v:
            return str(v).strip()
    return ""


def nft_argv(command: str, ip: str, block_seconds: int) -> list[str]:
    """Only reached after validation. `ip` is a canonical IPv4 string."""
    elem = f"{{ {ip} timeout {block_seconds}s }}" if command == "add" else f"{{ {ip} }}"
    verb = "add" if command == "add" else "delete"
    return [NFT, verb, "element", *TABLE, elem]


def handle(
    msg: dict, cfg: dict, runner: Callable[[list[str]], int]
) -> dict:  # returns the log record
    command = str(msg.get("command", ""))
    raw = extract_ip(msg)
    rec = {"command": command, "src_ip": raw}
    if command not in ("add", "delete"):
        return {**rec, "action": "ignored", "reason": "not add/delete"}
    try:
        a = ipaddress.IPv4Address(raw)
    except ValueError:
        # keep the (size-limited) message so the cause of a refusal can be seen
        raw_msg = json.dumps(msg, sort_keys=True)[:2000]
        return {**rec, "action": "refused", "reason": "not an IPv4 address", "input": raw_msg}
    ip = str(a)
    net = ipaddress.IPv4Network(cfg["subnet"])
    if a not in net or a in (net.network_address, net.broadcast_address):
        return {**rec, "action": "refused", "reason": f"not a host address in {net}"}
    if ip in cfg["allowlist"]:
        return {**rec, "action": "refused", "reason": "allow-listed"}
    argv = nft_argv(command, ip, cfg["block_seconds"])
    rc = runner(argv)
    return {
        **rec,
        "action": ("blocked" if command == "add" else "unblocked") if rc == 0 else "nft_failed",
        "reason": f"nft exit {rc}",
        "argv": argv,
    }


def _run(argv: list[str]) -> int:
    return subprocess.run(argv, capture_output=True, timeout=30, check=False).returncode  # noqa: S603


def main(
    stdin=None,
    config: Path = CONFIG,
    log: Path = LOG,
    runner: Callable[[list[str]], int] = _run,
) -> int:
    stdin = stdin or sys.stdin
    line = stdin.readline()
    try:
        msg = json.loads(line)
        if not isinstance(msg, dict):
            raise ValueError("message is not an object")
    except ValueError as e:
        rec = {"action": "refused", "reason": f"bad input: {e}"}
    else:
        try:
            cfg = load_config(config)
        except (OSError, ValueError, KeyError) as e:
            rec = {"command": msg.get("command"), "action": "refused", "reason": f"config: {e}"}
        else:
            rec = handle(msg, cfg, runner)
    rec = {"ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), **rec}
    with log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return 0 if rec["action"] in ("blocked", "unblocked", "ignored") else 1


if __name__ == "__main__":
    raise SystemExit(main())
