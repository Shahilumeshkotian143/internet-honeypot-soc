"""Run every scenario once, in order, and write runs/<run_id>/manifest.jsonl.

Usage (on hpsoc-attacker, as the unprivileged lab user):
    python3 -m attacksim.run_all --config attack_config.json --out /home/<user>/hpsoc-out
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from .guard import Scope, TargetError
from .manifest import Manifest
from .scenarios import SCENARIOS, Ctx


def load_config(path: Path) -> dict:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    sources = cfg["sources"]
    missing = [name for name, _ in SCENARIOS if name not in sources]
    if missing:
        raise SystemExit(f"config has no source address for: {missing}")
    return cfg


def build_scope(cfg: dict) -> Scope:
    return Scope(
        target=cfg["target"],
        subnet=cfg["subnet"],
        sources=tuple(sorted(set(cfg["sources"].values()))),
        ports=tuple(sorted(set(cfg["ports"].values()) | set(range(1, 1025)))),
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--only", nargs="*", help="run only these scenarios")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    scope = build_scope(cfg)
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    a.out.mkdir(parents=True, exist_ok=True)
    mpath = a.out / "manifest.jsonl"
    if mpath.exists():
        mpath.unlink()
    m = Manifest(mpath, run_id)
    ctx = Ctx(
        scope=scope,
        manifest=m,
        target=cfg["target"],
        ports=cfg["ports"],
        fake_user=cfg["fake_user"],
        fake_password=cfg["fake_password"],
        pace=float(cfg.get("pace_s", 1.0)),
    )
    gap = float(cfg.get("gap_s", 10.0))
    failures = 0
    for name, fn in SCENARIOS:
        if a.only and name not in a.only:
            continue
        src = cfg["sources"][name]
        print(f"[{datetime.now(UTC):%H:%M:%S}] scenario {name} from {src}", flush=True)
        try:
            fn(ctx, src)
        except TargetError as e:  # scope violation: stop everything
            print(f"ABORT: {e}", file=sys.stderr, flush=True)
            return 3
        except Exception as e:  # noqa: BLE001 - recorded in the manifest, run continues
            failures += 1
            print(f"scenario {name} error: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        time.sleep(gap)
    print(f"run {run_id}: {len(m.records)} steps, {failures} scenario errors -> {mpath}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
