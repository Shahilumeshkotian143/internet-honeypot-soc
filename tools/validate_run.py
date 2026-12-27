"""Join an attack run's manifest with the Wazuh alerts recorded during it.

A rule is VALIDATED only if, for at least one manifest step that expects it, an alert with
that rule ID and data.src_ip == the step's source IP has a timestamp inside
[step.start - SLACK_BEFORE, step.end + SLACK_AFTER]. Every other catalog rule is NOT TESTED
(or NOT TRIGGERED if a step expected it but no matching alert was recorded).

The manager's alerts.json is cumulative across runs. Counts ("Alerts in run") and the list of
rules alerting without an expecting step use only alerts inside THIS run's span:
[first step start - SLACK_BEFORE, last step end + SLACK_AFTER]. The whole file's total is
reported separately.

Usage:
    python tools/validate_run.py runs/<stamp>-attack-run
Writes validation.json and validation.md into that folder. Exit 0 always for a complete
report; exit 2 if inputs are missing.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "detections" / "catalog.toml"
SLACK_BEFORE = timedelta(seconds=5)
SLACK_AFTER = timedelta(seconds=120)


@dataclass(frozen=True)
class Alert:
    rule_id: int
    level: int
    src_ip: str
    ts: datetime


def parse_ts(s: str) -> datetime:
    """Wazuh: 2026-12-27T11:30:00.123+0000; manifest: 2026-12-27T11:30:00.123456Z."""
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if len(s) >= 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    return datetime.fromisoformat(s)


def load_catalog(path: Path = CATALOG) -> list[dict]:
    return tomllib.loads(path.read_text(encoding="utf-8"))["rule"]


def load_manifest(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def load_alerts(path: Path) -> list[Alert]:
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError:
            continue
        rule = a.get("rule", {})
        data = a.get("data", {}) or {}
        try:
            rid = int(rule.get("id", 0))
        except (TypeError, ValueError):
            continue
        out.append(
            Alert(
                rule_id=rid,
                level=int(rule.get("level", 0)),
                src_ip=str(data.get("src_ip") or data.get("srcip") or ""),
                ts=parse_ts(a["timestamp"]),
            )
        )
    return out


def run_span(manifest: list[dict]) -> tuple[datetime, datetime] | None:
    """[first step start - SLACK_BEFORE, last step end + SLACK_AFTER], or None if no steps."""
    if not manifest:
        return None
    lo = min(parse_ts(st["start"]) for st in manifest) - SLACK_BEFORE
    hi = max(parse_ts(st["end"]) for st in manifest) + SLACK_AFTER
    return lo, hi


def alerts_in_span(alerts: list[Alert], span: tuple[datetime, datetime] | None) -> list[Alert]:
    if span is None:
        return []
    lo, hi = span
    return [a for a in alerts if lo <= a.ts <= hi]


def validate(catalog: list[dict], manifest: list[dict], alerts: list[Alert]) -> dict:
    span = run_span(manifest)
    in_run = alerts_in_span(alerts, span)
    by_rule: dict[int, list[Alert]] = defaultdict(list)
    for al in in_run:
        by_rule[al.rule_id].append(al)
    steps_out = []
    hits: dict[int, list[str]] = defaultdict(list)
    expected_any: set[int] = set()
    for st in manifest:
        start, end = parse_ts(st["start"]), parse_ts(st["end"])
        lo, hi = start - SLACK_BEFORE, end + SLACK_AFTER
        found = {}
        for rid in st["expected_rules"]:
            expected_any.add(rid)
            n = sum(
                1 for al in by_rule.get(rid, []) if al.src_ip == st["src_ip"] and lo <= al.ts <= hi
            )
            found[str(rid)] = n
            if n:
                hits[rid].append(f"{st['scenario']}/{st['step']}")
        steps_out.append(
            {
                "scenario": st["scenario"],
                "step": st["step"],
                "src_ip": st["src_ip"],
                "result": st.get("result"),
                "matched_alerts": found,
            }
        )
    rules_out = []
    for r in catalog:
        rid = int(r["id"])
        if hits.get(rid):
            status = "VALIDATED"
        elif rid in expected_any:
            status = "NOT TRIGGERED"
        else:
            status = "NOT TESTED"
        rules_out.append(
            {
                "id": rid,
                "kind": r["kind"],
                "title": r["title"],
                "attack": r["attack"],
                "status": status,
                "evidence_steps": sorted(set(hits.get(rid, [])))[:5],
                "alerts_in_run": len(by_rule.get(rid, [])),
            }
        )
    unexpected = sorted({a.rule_id for a in in_run if 100100 <= a.rule_id <= 100299} - expected_any)
    return {
        "rules": rules_out,
        "steps": steps_out,
        "run_span": [span[0].isoformat(), span[1].isoformat()] if span else None,
        "alerts_in_file": len(alerts),
        "alerts_in_run": len(in_run),
        "hpsoc_alerts_in_run": sum(1 for a in in_run if 100100 <= a.rule_id <= 100299),
        "hpsoc_rules_alerting_without_expectation": unexpected,
        "slack_seconds": [SLACK_BEFORE.total_seconds(), SLACK_AFTER.total_seconds()],
    }


def to_markdown(res: dict, run_name: str) -> str:
    lines = [
        f"# Detection validation: {run_name}",
        "",
        "VALIDATED = an alert with this rule ID, from the step's source IP, inside the step's",
        f"time window (-{res['slack_seconds'][0]:.0f} s / +{res['slack_seconds'][1]:.0f} s), "
        "in this recorded run.",
        "",
        "Alerts in run = alerts inside this run's span only"
        + (f" ({res['run_span'][0]} to {res['run_span'][1]})" if res["run_span"] else "")
        + f": {res['alerts_in_run']} of the {res['alerts_in_file']} alerts in the manager's "
        "cumulative alerts.json.",
        "",
        "| ID | Kind | Detection | ATT&CK | Status | Alerts in run |",
        "|---|---|---|---|---|---|",
    ]
    for r in res["rules"]:
        lines.append(
            f"| {r['id']} | {r['kind']} | {r['title']} | {', '.join(r['attack']) or '-'} | "
            f"**{r['status']}** | {r['alerts_in_run']} |"
        )
    det = [r for r in res["rules"] if r["kind"] == "detection"]
    ok = sum(1 for r in det if r["status"] == "VALIDATED")
    lines += ["", f"Detections validated: **{ok} of {len(det)}**.", ""]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir", type=Path)
    a = ap.parse_args(argv)
    m, al = a.run_dir / "manifest.jsonl", a.run_dir / "alerts.json"
    if not (m.is_file() and al.is_file()):
        print(f"missing {m} or {al}", file=sys.stderr)
        return 2
    res = validate(load_catalog(), load_manifest(m), load_alerts(al))
    (a.run_dir / "validation.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    md = to_markdown(res, a.run_dir.name)
    (a.run_dir / "validation.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
