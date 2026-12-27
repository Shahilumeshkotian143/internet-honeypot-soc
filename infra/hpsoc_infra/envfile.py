"""Minimal .env reader (stdlib only). Values are never logged by this module."""

from __future__ import annotations

from pathlib import Path


class EnvError(ValueError):
    pass


def parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            raise EnvError(f".env line {n} is not KEY=VALUE")
        key, value = s.split("=", 1)
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        out[key] = value
    return out


def load_env(path: Path) -> dict[str, str]:
    p = Path(path)
    return parse_env(p.read_text(encoding="utf-8")) if p.is_file() else {}


def require(env: dict[str, str], keys: list[str]) -> None:
    missing = [k for k in keys if not env.get(k)]
    if missing:
        raise EnvError(f"missing or empty in .env: {', '.join(missing)}")
