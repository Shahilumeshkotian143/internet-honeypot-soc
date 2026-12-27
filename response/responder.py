"""Response automation: decide, per Wazuh alert, whether the source IP should be blocked on the
honeypot. DRY-RUN BY DEFAULT: nothing is sent anywhere unless --apply is given.

Runs on the Wazuh manager (stdlib only). Every decision is written to a JSONL audit log.

Decision order for one alert (the first that applies wins):
  skip_no_source        no usable IPv4 source address in the alert
  skip_below_level      rule level < min_level
  refuse_outside_lab    source not a host address inside the lab subnet
  skip_allowlisted      source on the allow-list (manager, honeypot, MGMT_IP, test identity)
  skip_already_blocked  a block for this source is still active at the alert's time
  skip_block_cap        max_blocks blocks already decided in this invocation
  would_block           dry-run: the block that --apply would send
  blocked / block_failed   --apply only: result of the Wazuh active-response command

Time: decisions use the alert's own timestamp, so a replay of recorded alerts gives the same
result as live processing. A block expires block_seconds after the alert that caused it.

--apply sends `agent_control -b <ip> -f <command> -u <agent>` to the honeypot agent only; the
honeypot's nft_block.py re-checks the allow-list and adds the IP to an nftables set with a
timeout. --apply is NOT TESTED on the lab VMs (Phase 4 ran dry-run only).

Usage:
    python3 responder.py --config responder_config.json --alerts alerts.json --audit audit.jsonl
        [--since ISO] [--until ISO] [--state state.json] [--apply]
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

AGENT_CONTROL = "/var/ossec/bin/agent_control"
AGENT_ID_RE = re.compile(r"^\d{3,5}$")
AR_COMMAND_RE = re.compile(r"^[a-z][a-z0-9-]{0,40}$")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    subnet: str
    allowlist: frozenset[str]
    min_level: int = 10
    block_seconds: int = 3600
    max_blocks: int = 50
    honeypot_agent_id: str = ""  # needed only for --apply
    ar_command: str = "hpsoc-nft-block0"  # Wazuh ar.conf name: <command>0

    def __post_init__(self) -> None:
        net = ipaddress.IPv4Network(self.subnet)
        if not net.is_private:
            raise ConfigError(f"subnet {self.subnet} is not private")
        for ip in self.allowlist:
            ipaddress.IPv4Address(ip)  # raises on junk
        if not 1 <= self.min_level <= 16:
            raise ConfigError("min_level must be 1..16")
        if not 60 <= self.block_seconds <= 86400:
            raise ConfigError("block_seconds must be 60..86400")
        if not 1 <= self.max_blocks <= 1000:
            raise ConfigError("max_blocks must be 1..1000")
        if self.honeypot_agent_id and not AGENT_ID_RE.match(self.honeypot_agent_id):
            raise ConfigError("honeypot_agent_id must be a Wazuh agent number such as 001")
        if not AR_COMMAND_RE.match(self.ar_command):
            raise ConfigError("ar_command must be a plain lower-case name")

    @classmethod
    def from_dict(cls, d: dict) -> Config:
        return cls(
            subnet=d["subnet"],
            allowlist=frozenset(x for x in d.get("allowlist", []) if x),
            min_level=int(d.get("min_level", 10)),
            block_seconds=int(d.get("block_seconds", 3600)),
            max_blocks=int(d.get("max_blocks", 50)),
            honeypot_agent_id=str(d.get("honeypot_agent_id", "")),
            ar_command=str(d.get("ar_command", "hpsoc-nft-block0")),
        )


def parse_ts(s: str) -> datetime:
    """Wazuh 2026-12-27T11:30:00.123+0000 or ISO 8601 (Z or +00:00)."""
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if len(s) >= 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    t = datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def source_ip(alert: dict) -> str:
    data = alert.get("data") or {}
    return str(data.get("src_ip") or data.get("srcip") or "").strip()


def is_blockable_host(ip: str, subnet: str) -> bool:
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    net = ipaddress.IPv4Network(subnet)
    return a in net and a not in (net.network_address, net.broadcast_address)


def agent_control_argv(cfg: Config, ip: str) -> list[str]:
    """The one command --apply may run. Re-validates everything it is given."""
    if not cfg.honeypot_agent_id:
        raise ConfigError("--apply needs honeypot_agent_id in the config")
    if not is_blockable_host(ip, cfg.subnet) or ip in cfg.allowlist:
        raise ConfigError(f"refusing to build a block command for {ip!r}")
    return [AGENT_CONTROL, "-b", ip, "-f", cfg.ar_command, "-u", cfg.honeypot_agent_id]


def run_command(argv: list[str]) -> tuple[int, str]:
    p = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
    return p.returncode, (p.stdout + p.stderr).strip()[:500]


@dataclass
class Responder:
    cfg: Config
    apply: bool = False
    executor: Callable[[list[str]], tuple[int, str]] = run_command
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    active: dict[str, datetime] = field(default_factory=dict)  # ip -> block expiry
    blocks_decided: int = 0

    @property
    def mode(self) -> str:
        return "apply" if self.apply else "dry_run"

    def decide(self, alert: dict) -> dict:
        rule = alert.get("rule") or {}
        ip = source_ip(alert)
        try:
            level = int(rule.get("level", 0))
        except (TypeError, ValueError):
            level = 0
        try:
            ats = parse_ts(str(alert.get("timestamp", "")))
        except ValueError:
            ats = self.clock()
        rec = {
            "decided_at": iso(self.clock()),
            "mode": self.mode,
            "alert_ts": iso(ats),
            "alert_id": alert.get("id"),
            "rule_id": str(rule.get("id", "")),
            "level": level,
            "src_ip": ip,
        }

        def out(action: str, reason: str, **extra) -> dict:
            return {**rec, "action": action, "reason": reason, **extra}

        if not ip:
            return out("skip_no_source", "alert has no data.src_ip / data.srcip")
        if level < self.cfg.min_level:
            return out("skip_below_level", f"level {level} < {self.cfg.min_level}")
        if not is_blockable_host(ip, self.cfg.subnet):
            return out("refuse_outside_lab", f"not a host address in {self.cfg.subnet}")
        if ip in self.cfg.allowlist:
            return out("skip_allowlisted", "source is on the allow-list")
        until = self.active.get(ip)
        if until is not None and ats < until:
            return out("skip_already_blocked", "block still active", expires=iso(until))
        if self.blocks_decided >= self.cfg.max_blocks:
            return out("skip_block_cap", f"{self.cfg.max_blocks} blocks already decided")
        expires = ats + timedelta(seconds=self.cfg.block_seconds)
        self.blocks_decided += 1
        self.active[ip] = expires
        if not self.apply:
            return out(
                "would_block",
                f"dry-run: would block for {self.cfg.block_seconds} s",
                expires=iso(expires),
            )
        argv = agent_control_argv(self.cfg, ip)
        rc, msg = self.executor(argv)
        if rc != 0:
            self.active.pop(ip, None)
            return out("block_failed", f"exit {rc}: {msg}", command=argv)
        return out("blocked", f"active response sent ({self.cfg.ar_command})", command=argv,
                   expires=iso(expires))  # fmt: skip

    def process(self, alerts: Iterable[dict], audit_path: Path) -> list[dict]:
        decisions = []
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        with audit_path.open("a", encoding="utf-8", newline="\n") as fh:
            for a in alerts:
                d = self.decide(a)
                decisions.append(d)
                fh.write(json.dumps(d, sort_keys=True) + "\n")
        return decisions

    # ---- state between invocations (active blocks only; expired ones are dropped)
    def load_state(self, path: Path, now: datetime) -> None:
        if not path.is_file():
            return
        raw = json.loads(path.read_text(encoding="utf-8"))
        for ip, until in raw.get("active", {}).items():
            t = parse_ts(until)
            if t > now and is_blockable_host(ip, self.cfg.subnet):
                self.active[ip] = t

    def save_state(self, path: Path, now: datetime) -> None:
        keep = {ip: iso(t) for ip, t in sorted(self.active.items()) if t > now}
        path.write_text(json.dumps({"active": keep}, indent=2) + "\n", encoding="utf-8")


def read_alerts(path: Path, since: datetime | None, until: datetime | None) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError:
            continue
        if since or until:
            try:
                t = parse_ts(str(a.get("timestamp", "")))
            except ValueError:
                continue
            if (since and t < since) or (until and t > until):
                continue
        out.append(a)
    return out


def summarize(decisions: list[dict]) -> dict:
    by_action: dict[str, int] = {}
    per_ip: dict[str, dict[str, int]] = {}
    for d in decisions:
        by_action[d["action"]] = by_action.get(d["action"], 0) + 1
        if d["src_ip"]:
            per_ip.setdefault(d["src_ip"], {})
            per_ip[d["src_ip"]][d["action"]] = per_ip[d["src_ip"]].get(d["action"], 0) + 1
    return {"decisions": len(decisions), "by_action": by_action, "per_source": per_ip}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--alerts", required=True, type=Path)
    ap.add_argument("--audit", required=True, type=Path)
    ap.add_argument("--since")
    ap.add_argument("--until")
    ap.add_argument("--state", type=Path)
    ap.add_argument("--apply", action="store_true", help="send blocks (default: dry-run)")
    a = ap.parse_args(argv)
    try:
        cfg = Config.from_dict(json.loads(a.config.read_text(encoding="utf-8")))
    except (ConfigError, ValueError, KeyError) as e:
        print(f"bad config: {e}", file=sys.stderr)
        return 2
    if a.apply and not cfg.honeypot_agent_id:
        print("--apply needs honeypot_agent_id in the config", file=sys.stderr)
        return 2
    r = Responder(cfg, apply=a.apply)
    now = r.clock()
    if a.state:
        r.load_state(a.state, now)
    alerts = read_alerts(
        a.alerts, parse_ts(a.since) if a.since else None, parse_ts(a.until) if a.until else None
    )
    decisions = r.process(alerts, a.audit)
    if a.state:
        r.save_state(a.state, now)
    print(json.dumps({"mode": r.mode, **summarize(decisions)}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
