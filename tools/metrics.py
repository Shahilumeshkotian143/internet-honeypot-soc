"""Phase 5 metrics: computed only from recorded evidence folders under runs/.

Inputs (each optional except the attack run):
  --attack-run  runs/<stamp>-attack-run       manifest.jsonl + alerts.json (+ catalog)
  --dry-run     runs/<stamp>-responder-dry-run summary.json, audit.jsonl
  --block-test  runs/<stamp>-block-test       the guest scripts' captured output

Metrics:
  coverage      detections VALIDATED / NOT TRIGGERED / NOT TESTED; ATT&CK techniques covered
  latency       per validated rule: alert time minus the start of the step that caused it
  volume        alerts inside the run's span (the manager's alerts.json is cumulative):
                by level, by rule, how many come from the run's own attacker identities
  response      dry-run: attack sources that would be blocked vs. those reaching the level;
                block test: checks, probes, refusals, measured block duration
  clock offset  the manager's clock against the attacker/honeypot clocks, bounded from the
                block test's strict step order (no NTP on the isolated network)

Latency uses two clocks (manager for alerts, attacker for steps). Raw values are shown; if a
block test is given, values corrected by the bounded offset are shown too, as a range.

Usage:
    python tools/metrics.py --attack-run runs/A [--dry-run runs/B] [--block-test runs/C]
        [--out runs/<stamp>-metrics]
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.validate_run import (  # noqa: E402
    SLACK_AFTER,
    Alert,
    alerts_in_span,
    load_alerts,
    load_catalog,
    load_manifest,
    parse_ts,
    run_span,
    validate,
)

HPSOC = range(100100, 100300)


def _summary(xs: list[float]) -> dict:
    if not xs:
        return {"n": 0}
    return {
        "n": len(xs),
        "min": round(min(xs), 2),
        "median": round(statistics.median(xs), 2),
        "max": round(max(xs), 2),
    }


# ------------------------------------------------------------------ attack run
def coverage(res: dict) -> dict:
    det = [r for r in res["rules"] if r["kind"] == "detection"]
    by = defaultdict(list)
    for r in det:
        by[r["status"]].append(r["id"])
    tech_all = sorted({t for r in det for t in r["attack"]})
    tech_ok = sorted({t for r in det if r["status"] == "VALIDATED" for t in r["attack"]})
    base = {r["id"]: r["status"] for r in res["rules"] if r["kind"] != "detection"}
    return {
        "detections_total": len(det),
        "validated": sorted(by["VALIDATED"]),
        "not_triggered": sorted(by["NOT TRIGGERED"]),
        "not_tested": sorted(by["NOT TESTED"]),
        "validated_fraction": round(len(by["VALIDATED"]) / len(det), 3) if det else 0.0,
        "attack_techniques_total": tech_all,
        "attack_techniques_validated": tech_ok,
        "base_rules": base,
    }


def latencies(manifest: list[dict], alerts: list[Alert], offset_s: float = 0.0) -> dict:
    """Per rule: seconds from the start of the step that produced an alert to the alert.

    The producing step is the LATEST step from the alert's source that began at or before the
    alert; it counts only if that step expects the rule and the alert falls inside its window
    (as in validate_run). So a frequency rule is timed from the attempt that crossed the
    threshold, and an alert for something no step expects (e.g. a closing `exit`) is ignored.
    `offset_s` = manager clock minus attacker clock; it is removed from the alert time first.
    """
    by_src: dict[str, list[tuple[datetime, datetime, set[int]]]] = defaultdict(list)
    for st in manifest:
        by_src[st["src_ip"]].append(
            (parse_ts(st["start"]), parse_ts(st["end"]), set(st["expected_rules"]))
        )
    out: dict[int, list[float]] = defaultdict(list)
    shift = timedelta(seconds=offset_s)
    for a in alerts:
        t = a.ts - shift
        prior = [x for x in by_src.get(a.src_ip, []) if x[0] <= t]
        if not prior:
            continue
        start, end, expected = max(prior, key=lambda x: x[0])
        if a.rule_id in expected and t <= end + SLACK_AFTER:
            out[a.rule_id].append((t - start).total_seconds())
    return {str(r): _summary(v) for r, v in sorted(out.items())}


def volume(manifest: list[dict], in_run: list[Alert]) -> dict:
    sources = {st["src_ip"] for st in manifest}
    hp = [a for a in in_run if a.rule_id in HPSOC]
    other = [a for a in in_run if a.rule_id not in HPSOC]
    unattributed = Counter(f"{a.rule_id}@{a.src_ip or '-'}" for a in hp if a.src_ip not in sources)
    return {
        "alerts_in_run": len(in_run),
        "hpsoc_alerts": len(hp),
        "other_alerts": len(other),
        "other_alerts_by_rule": dict(sorted(Counter(str(a.rule_id) for a in other).items())),
        "hpsoc_by_level": dict(
            sorted(Counter(str(a.level) for a in hp).items(), key=lambda x: int(x[0]))
        ),
        "hpsoc_by_rule": dict(sorted(Counter(str(a.rule_id) for a in hp).items())),
        "hpsoc_from_run_sources": len(hp) - sum(unattributed.values()),
        "hpsoc_unattributed": dict(unattributed),
    }


def per_scenario(manifest: list[dict], in_run: list[Alert]) -> list[dict]:
    rows = []
    by_src = defaultdict(list)
    for a in in_run:
        by_src[a.src_ip].append(a)
    seen = []
    for st in manifest:
        if st["scenario"] not in seen:
            seen.append(st["scenario"])
    for sc in seen:
        steps = [s for s in manifest if s["scenario"] == sc]
        src = steps[0]["src_ip"]
        al = [a for a in by_src.get(src, []) if a.rule_id in HPSOC]
        rows.append(
            {
                "scenario": sc,
                "src_ip": src,
                "steps": len(steps),
                "errors": sum(1 for s in steps if str(s.get("result", "")).startswith("error")),
                "hpsoc_alerts": len(al),
                "max_level": max((a.level for a in al), default=0),
            }
        )
    return rows


def attack_run_metrics(run_dir: Path, catalog: list[dict], offset_s: float | None = None) -> dict:
    manifest = load_manifest(run_dir / "manifest.jsonl")
    alerts = load_alerts(run_dir / "alerts.json")
    res = validate(catalog, manifest, alerts)
    span = run_span(manifest)
    in_run = alerts_in_span(alerts, span)
    out = {
        "run": run_dir.name,
        "span": res["run_span"],
        "steps": len(manifest),
        "coverage": coverage(res),
        "latency_raw_s": latencies(manifest, in_run, 0.0),
        "volume": volume(manifest, in_run),
        "scenarios": per_scenario(manifest, in_run),
    }
    if offset_s is not None:
        out["latency_corrected_s"] = latencies(manifest, in_run, offset_s)
    return out


# ------------------------------------------------------------------ response
def dry_run_metrics(d: Path, attack: dict | None, min_level: int = 10) -> dict:
    s = json.loads((d / "summary.json").read_text(encoding="utf-8"))
    cfg = json.loads((d / "responder_config.json").read_text(encoding="utf-8"))
    would = sorted(ip for ip, acts in s["per_source"].items() if acts.get("would_block"))
    out = {
        "run": d.name,
        "source_run": s.get("source_run"),
        "checks_passed": sum(1 for c in s["checks"] if c["pass"]),
        "checks_total": len(s["checks"]),
        "by_action": s["by_action"],
        "would_block": would,
        "allowlist_hits": sorted(set(would) & set(cfg["allowlist"])),
    }
    if attack:
        srcs = [r for r in attack["scenarios"] if r["src_ip"] not in cfg["allowlist"]]
        reach = sorted(
            r["src_ip"] for r in srcs if r["max_level"] >= cfg.get("min_level", min_level)
        )
        below = sorted(
            (r["src_ip"], r["scenario"], r["max_level"]) for r in srcs if r["src_ip"] not in reach
        )
        out["attack_sources"] = len(srcs)
        out["sources_reaching_min_level"] = reach
        out["sources_below_min_level"] = [list(x) for x in below]
        out["would_block_recall_of_reaching"] = (
            round(len(set(would) & set(reach)) / len(reach), 3) if reach else None
        )
    return out


def _jsonl(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def block_test_metrics(d: Path) -> dict:
    rd = lambda n: (d / n).read_text(encoding="utf-8") if (d / n).is_file() else ""  # noqa: E731
    probes = {k: _jsonl(rd(f"probe-{k}.out")) for k in ("before", "blocked", "after")}
    check = rd("block-test-check.out")
    expiry = rd("block-test-expiry.out")
    mgr = rd("block-test-manager.out")
    audit = [r for r in _jsonl(mgr) if "action" in r and "mode" in r]
    hp_log = [r for r in _jsonl(check) if "action" in r and "ts" in r]
    passes = re.findall(
        r"^PASS (.+)$", check + "\n" + expiry + "\n" + rd("block-test-manager-post.out"), re.M
    )
    fails = re.findall(
        r"^FAIL (.+)$", check + "\n" + expiry + "\n" + rd("block-test-manager-post.out"), re.M
    )
    m = re.search(r"block lasted ~(\d+) s \(timeout (\d+) s", expiry)
    return {
        "run": d.name,
        "probes": {
            k: [(p["role"], p["expected"], p["got"], p["pass"]) for p in v]
            for k, v in probes.items()
        },
        "probes_all_pass": all(p["pass"] for v in probes.values() for p in v)
        and all(probes.values()),
        "responder_actions": dict(Counter(r["action"] for r in audit)),
        "honeypot_actions": dict(Counter(f"{r['action']}:{r.get('reason', '')}" for r in hp_log)),
        "honeypot_refused_allowlisted": sorted(
            r["src_ip"]
            for r in hp_log
            if r["action"] == "refused" and r.get("reason") == "allow-listed"
        ),
        "blocked": sorted(r["src_ip"] for r in hp_log if r["action"] == "blocked"),
        "block_seconds_measured": int(m.group(1)) if m else None,
        "block_seconds_configured": int(m.group(2)) if m else None,
        "checks_pass": passes,
        "checks_fail": fails,
    }


def estimate_manager_offset(d: Path) -> tuple[float, float] | None:
    """manager clock minus attacker clock, bounded by the block test's strict order:
    probe-before (attacker) < responder decision (manager) <= honeypot AR log entry
    (honeypot, whole seconds; the honeypot and attacker clocks are taken as equal)."""
    try:
        probes = _jsonl((d / "probe-before.out").read_text(encoding="utf-8"))
        mgr = _jsonl((d / "block-test-manager.out").read_text(encoding="utf-8"))
        hp = _jsonl((d / "block-test-check.out").read_text(encoding="utf-8"))
    except OSError:
        return None
    blocked = [r for r in mgr if r.get("action") == "blocked"]
    hp_blocked = [r for r in hp if r.get("action") == "blocked" and "ts" in r]
    if not (probes and blocked and hp_blocked):
        return None
    t_probe = max(parse_ts(p["ts"]) for p in probes)
    t_dec = parse_ts(blocked[0]["decided_at"])
    t_hp = parse_ts(hp_blocked[0]["ts"]) + timedelta(seconds=1)  # 1 s resolution
    lo, hi = (t_dec - t_hp).total_seconds(), (t_dec - t_probe).total_seconds()
    return (round(lo, 2), round(hi, 2)) if lo <= hi else None


# ------------------------------------------------------------------ report
def to_markdown(m: dict) -> str:
    a = m["attack_run"]
    cov = a["coverage"]
    L = [
        "# Metrics report",
        "",
        f"Generated {m['generated']} from recorded evidence only. Attack run: `{a['run']}` "
        f"({a['steps']} steps; span {a['span'][0]} to {a['span'][1]}).",
        "",
        "## Detection coverage",
        "",
        f"- Detections VALIDATED: **{len(cov['validated'])} of {cov['detections_total']}** "
        f"({cov['validated_fraction']:.0%}). NOT TRIGGERED: {cov['not_triggered'] or 'none'}. "
        f"NOT TESTED: {cov['not_tested'] or 'none'}.",
        f"- Base rules: {', '.join(f'{k} {v}' for k, v in sorted(cov['base_rules'].items()))}.",
        f"- ATT&CK techniques with a validated detection: "
        f"**{len(cov['attack_techniques_validated'])} of {len(cov['attack_techniques_total'])}** "
        f"({', '.join(cov['attack_techniques_validated'])}).",
        "",
        "## Alert volume in this run",
        "",
    ]
    v = a["volume"]
    L += [
        f"- Alerts inside the run's span: {v['alerts_in_run']} ({v['hpsoc_alerts']} from this "
        f"project's rules, {v['other_alerts']} from Wazuh's own rules: "
        f"{v['other_alerts_by_rule']}).",
        f"- Project alerts from the run's own attacker identities: "
        f"{v['hpsoc_from_run_sources']} of {v['hpsoc_alerts']}; "
        f"unattributed: {v['hpsoc_unattributed'] or 'none'}.",
        f"- By level: {v['hpsoc_by_level']}.",
        "",
        "| Scenario | Source | Steps | Errors | Project alerts | Max level |",
        "|---|---|---|---|---|---|",
    ]
    L += [
        f"| {r['scenario']} | {r['src_ip']} | {r['steps']} | {r['errors']} | "
        f"{r['hpsoc_alerts']} | {r['max_level']} |"
        for r in a["scenarios"]
    ]
    L += ["", "## Detection latency (seconds)", ""]
    off = m.get("manager_clock_offset_s")
    if off:
        L.append(
            f"Alert times are on the manager's clock, step times on the attacker's. From the block "
            f"test the manager's clock is **{-off[1]:.1f} to {-off[0]:.1f} s behind**; corrected "
            f"values use the midpoint ({-(off[0] + off[1]) / 2:.1f} s) and carry +/- "
            f"{(off[1] - off[0]) / 2:.1f} s of uncertainty. Values include Wazuh's analysis time "
            "and the log shipping interval."
        )
    else:
        L.append("Raw values only: no clock offset estimate (no block test given). They include an "
                 "unmeasured clock offset between the manager and the attacker.")  # fmt: skip
    lat = a.get("latency_corrected_s") or a["latency_raw_s"]
    kind = "corrected" if a.get("latency_corrected_s") else "raw"
    L += ["", f"| Rule | n | min / median / max ({kind}) |", "|---|---|---|"]
    for rid, x in lat.items():
        L.append(f"| {rid} | {x['n']} | {x['min']} / {x['median']} / {x['max']} |")
    validated = {str(r) for r in cov["validated"]} | {
        str(k) for k, v in cov["base_rules"].items() if v == "VALIDATED"
    }
    missing = sorted(validated - set(lat))
    if missing:
        L += ["", f"No latency sample on this clock correction: {missing}."]
    if "dry_run" in m:
        d = m["dry_run"]
        L += [
            "",
            "## Response (dry-run on the attack run)",
            "",
            f"- Self-checks passed: {d['checks_passed']} of {d['checks_total']}. "
            f"Decisions: {d['by_action']}.",
            f"- Would block: {', '.join(d['would_block'])}. Allow-listed addresses that would be "
            f"blocked: {d['allowlist_hits'] or 'none'}.",
        ]
        if "sources_reaching_min_level" in d:
            L.append(
                f"- Attack sources: {d['attack_sources']}; reaching the block level: "
                f"{len(d['sources_reaching_min_level'])}; would-block recall of those: "
                f"{d['would_block_recall_of_reaching']:.0%}. Below the level (never blocked): "
                f"{d['sources_below_min_level'] or 'none'}."
            )
    if "block_test" in m:
        b = m["block_test"]
        L += [
            "",
            "## Live block test",
            "",
            f"- Run `{b['run']}`. Checks PASS: {len(b['checks_pass'])}; "
            f"FAIL: {len(b['checks_fail'])}.",
            f"- Responder (--apply, synthetic alerts): {b['responder_actions']}.",
            f"- Honeypot active-response script: blocked {b['blocked']}; refused as allow-listed "
            f"{b['honeypot_refused_allowlisted']}.",
            f"- Probes all as expected: {b['probes_all_pass']} ({b['probes']}).",
            f"- Block lasted ~{b['block_seconds_measured']} s against "
            f"{b['block_seconds_configured']} s configured (nftables timeout; 2 s polling).",
        ]
    L += ["", "Limits: one recorded run per scenario; a small isolated lab; synthetic inputs where "
          "stated. These numbers describe this lab, not a production deployment.", ""]  # fmt: skip
    return "\n".join(L)


def build(attack_run: Path, dry_run: Path | None, block_test: Path | None) -> dict:
    off = estimate_manager_offset(block_test) if block_test else None
    mid = (off[0] + off[1]) / 2 if off else None
    m = {
        "generated": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "attack_run": attack_run_metrics(attack_run, load_catalog(), mid),
    }
    if off:
        m["manager_clock_offset_s"] = list(off)
    if dry_run:
        m["dry_run"] = dry_run_metrics(dry_run, m["attack_run"])
    if block_test:
        m["block_test"] = block_test_metrics(block_test)
    return m


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack-run", required=True, type=Path)
    ap.add_argument("--dry-run", type=Path)
    ap.add_argument("--block-test", type=Path)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    for p in (a.attack_run, a.dry_run, a.block_test):
        if p is not None and not p.is_dir():
            print(f"missing folder {p}", file=sys.stderr)
            return 2
    m = build(a.attack_run, a.dry_run, a.block_test)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = a.out or ROOT / "runs" / f"{stamp}-metrics"
    out.mkdir(parents=True, exist_ok=False)
    (out / "metrics.json").write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
    md = to_markdown(m)
    (out / "metrics.md").write_text(md, encoding="utf-8")
    print(md)
    print(f"written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
