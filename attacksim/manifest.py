"""Run manifest: one JSON line per step, with the source IP, expected rule IDs and times."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Manifest:
    def __init__(self, path: Path, run_id: str, clock: Callable[[], datetime] = utcnow) -> None:
        self.path = Path(path)
        self.run_id = run_id
        self.clock = clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.records: list[dict] = []

    def write(self, rec: dict) -> None:
        rec = {"run_id": self.run_id, **rec}
        self.records.append(rec)
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    @contextmanager
    def step(
        self, scenario: str, step: str, src_ip: str, target: str, expected: list[int], detail: str
    ) -> Iterator[dict]:
        """Time a step. The body may set out['result']; exceptions are recorded, then re-raised."""
        out: dict = {"result": "done"}
        start = self.clock()
        try:
            yield out
        except Exception as e:
            out["result"] = f"error: {type(e).__name__}: {e}"
            raise
        finally:
            self.write(
                {
                    "scenario": scenario,
                    "step": step,
                    "src_ip": src_ip,
                    "target": target,
                    "expected_rules": sorted(expected),
                    "detail": detail,
                    "start": iso(start),
                    "end": iso(self.clock()),
                    "result": out["result"],
                }
            )
