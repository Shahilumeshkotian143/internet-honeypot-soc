"""Replay one recorded attack run's alerts through response/responder.py in DRY-RUN mode.

This tool has no apply path: the responder is built with apply=False and an executor that
raises, so a bug cannot send anything. Only alerts inside the run's own span (from its
manifest, as in validate_run.py) are used: the manager's alerts.json is cumulative.

Usage:
    python tools/responder_dry_run.py runs/<stamp>-attack-run [--out runs/<stamp>-responder-dry-run]
Writes responder_config.json, audit.jsonl, summary.json and summary.md into the out folder.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "infra"), str(ROOT)]

from hpsoc_infra.config import load_lab  # noqa: E402
from hpsoc_infra.envfile import load_env  # noqa: E402

from response.responder import (  # noqa: E402
    Config,
    Responder,
    is_blockable_host,
    read_alerts,
    summarize,
)
from tools.validate_run import load_manifest, run_span  # noqa: E402

DEFAULT_MIN_LEVEL = 10
DEFAULT_BLOCK_SECONDS = 3600


def build_config(lab, env: dict[str, str]) -> Config:
    """Allow-list (PLAN.md section 8): the manager, the honeypot, MGMT_IP, the test identity."""
    allow = {lab.manager_ip, lab.honeypot_ip, lab.allowlist_test_ip}
    if env.get("MGMT_IP"):
        allow.add(env["MGMT_IP"].strip())
    return Config(
        subnet=str(lab.subnet),
        allowlist=frozenset(allow),
        min_level=int(env.get("RESPONDER_MIN_LEVEL") or DEFAULT_MIN_LEVEL),
        block_seconds=int(env.get("RESPONDER_BLOCK_SECONDS") or DEFAULT_BLOCK_SECONDS),
    )


def config_dict(cfg: Config) -> dict:
    return {
        "subnet": cfg.subnet,
        "allowlist": sorted(cfg.allowlist),
        "min_level": cfg.min_level,
        "block_seconds": cfg.block_seconds,
        "max_blocks": cfg.max_blocks,
        "honeypot_agent_id": cfg.honeypot_agent_id,
        "ar_command": cfg.ar_command,
    }


def _never_execute(argv: list[str]) -> tuple[int, str]:
    raise AssertionError(f"dry-run tried to execute {argv[:1]}")


def checks(cfg: Config, decisions: list[dict], manifest: list[dict]) -> list[tuple[str, bool, str]]:
    """Self-checks on the dry-run result, reported as PASS/FAIL lines."""
    out = []
    modes = {d["mode"] for d in decisions}
    out.append(("every decision is dry-run", modes <= {"dry_run"}, f"modes={sorted(modes)}"))
    acted = {d["src_ip"] for d in decisions if d["action"] in ("would_block", "blocked")}
    bad = sorted(acted & cfg.allowlist)
    out.append(("no allow-listed source would be blocked", not bad, f"offending={bad}"))
    outside = sorted(ip for ip in acted if not is_blockable_host(ip, cfg.subnet))
    out.append(("no source outside the lab subnet would be blocked", not outside, f"{outside}"))
    attackers = {st["src_ip"] for st in manifest} - cfg.allowlist
    high = {d["src_ip"] for d in decisions if d["level"] >= cfg.min_level and d["src_ip"]}
    want = sorted(attackers & high)
    missing = sorted(set(want) - acted)
    out.append(
        (
            "every attack source with a level >= min alert gets a would_block",
            not missing,
            f"expected={want} missing={missing}",
        )
    )
    per_ip: dict[str, int] = {}
    for d in decisions:
        if d["action"] == "would_block":
            per_ip[d["src_ip"]] = per_ip.get(d["src_ip"], 0) + 1
    multi = {ip: n for ip, n in per_ip.items() if n > 1}
    out.append(
        (
            "at most one would_block per source within the block time",
            not multi,
            f"{multi}",
        )
    )
    return out


def _ip_key(ip: str) -> tuple:
    parts = ip.split(".")
    return (0, *map(int, parts)) if all(p.isdigit() for p in parts) else (1, ip)


def to_markdown(name: str, cfg: Config, summary: dict, chk, span, manifest) -> str:
    allow_src = {st["src_ip"] for st in manifest} & cfg.allowlist
    lines = [
        f"# Responder dry-run: {name}",
        "",
        "Mode: **dry-run** (nothing was sent to any VM). Alerts used: the run's span only "
        f"({span[0].isoformat()} to {span[1].isoformat()}).",
        f"Config: min_level {cfg.min_level}, block {cfg.block_seconds} s, "
        f"allow-list {', '.join(sorted(cfg.allowlist))}.",
        "",
        "## Self-checks",
        "",
        "| Check | Result | Detail |",
        "|---|---|---|",
    ]
    lines += [f"| {c} | **{'PASS' if ok else 'FAIL'}** | {d} |" for c, ok, d in chk]
    lines += ["", "## Decisions by source", "", "| Source | Decisions |", "|---|---|"]
    for ip, acts in sorted(summary["per_source"].items(), key=lambda x: _ip_key(x[0])):
        tag = " (allow-listed)" if ip in cfg.allowlist else ""
        lines.append(f"| {ip}{tag} | {', '.join(f'{k} {v}' for k, v in sorted(acts.items()))} |")
    lines += ["", f"Totals: {json.dumps(summary['by_action'], sort_keys=True)}", ""]
    for ip in sorted(allow_src):
        acts = summary["per_source"].get(ip, {})
        lvl_hit = any(k not in ("skip_below_level",) for k in acts)
        if not lvl_hit:
            lines.append(
                f"Note: allow-listed test identity {ip} produced only alerts below level "
                f"{cfg.min_level} in this run, so the allow-list check itself was NOT exercised by "
                "recorded data (it is covered by host unit tests only)."
            )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    mpath, apath = a.run_dir / "manifest.jsonl", a.run_dir / "alerts.json"
    if not (mpath.is_file() and apath.is_file()):
        print(f"missing {mpath} or {apath}", file=sys.stderr)
        return 2
    manifest = load_manifest(mpath)
    span = run_span(manifest)
    if span is None:
        print("empty manifest", file=sys.stderr)
        return 2
    cfg = build_config(load_lab(), load_env(ROOT / ".env"))
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = a.out or (ROOT / "runs" / f"{stamp}-responder-dry-run")
    out.mkdir(parents=True, exist_ok=False)
    r = Responder(cfg, apply=False, executor=_never_execute)
    decisions = r.process(read_alerts(apath, *span), out / "audit.jsonl")
    summary = summarize(decisions)
    chk = checks(cfg, decisions, manifest)
    (out / "responder_config.json").write_text(
        json.dumps(config_dict(cfg), indent=2) + "\n", encoding="utf-8"
    )
    result = {
        "source_run": a.run_dir.name,
        "run_span": [span[0].isoformat(), span[1].isoformat()],
        **summary,
        "checks": [{"check": c, "pass": ok, "detail": d} for c, ok, d in chk],
    }
    (out / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    md = to_markdown(a.run_dir.name, cfg, summary, chk, span, manifest)
    (out / "summary.md").write_text(md, encoding="utf-8")
    print(md)
    print(f"written to {out}")
    return 0 if all(ok for _, ok, _ in chk) else 1


if __name__ == "__main__":
    raise SystemExit(main())
