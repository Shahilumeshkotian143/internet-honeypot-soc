#!/usr/bin/env python3
"""Minimal HTTP honeypot (stdlib only). Runs on hpsoc-honeypot as an unprivileged systemd
DynamicUser, listening on :8080 (nftables redirects :80 there).

It never executes, fetches or evaluates anything it receives. It only:
- answers with a fake admin login page, a fixed 401 for login POSTs, or 404,
- writes one JSON line per request to the log file (read by the Wazuh agent).

Logged fields (stable names, used by wazuh/rules/hpsoc_rules.xml):
  hpsoc_sensor="httppot", timestamp, src_ip, src_port, method, path, query, url,
  ua, body, inspect, status
`inspect` is the URL-decoded path + query + User-Agent + other header values + body,
so one rule can look for a pattern wherever the client put it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus, urlsplit

MAX_BODY = 4096
MAX_FIELD = 2048
LOGIN_PATHS = {"/admin/login", "/login", "/wp-login.php"}
LOGIN_PAGE = (
    b"<!doctype html><html><head><title>Admin Console</title></head><body>"
    b"<h1>Admin Console</h1><form method='post' action='/admin/login'>"
    b"<input name='user'><input name='pass' type='password'><button>Sign in</button>"
    b"</form></body></html>"
)
SKIP_HEADERS = {"host", "content-length", "content-type", "accept", "accept-encoding", "connection"}

_lock = threading.Lock()


def _clip(s: str, n: int = MAX_FIELD) -> str:
    return s if len(s) <= n else s[:n] + "...[truncated]"


def build_record(
    client: tuple[str, int],
    method: str,
    raw_path: str,
    headers: dict[str, str],
    body: bytes,
    status: int,
    now: datetime | None = None,
) -> dict:
    """Pure function: one log record. Tested on the host."""
    parts = urlsplit(raw_path)
    path = unquote_plus(parts.path)
    query = unquote_plus(parts.query)
    ua = headers.get("user-agent", "")
    body_txt = unquote_plus(body.decode("utf-8", "replace"))
    other = " ".join(f"{k}={v}" for k, v in headers.items() if k not in SKIP_HEADERS)
    url = path + (f"?{query}" if query else "")
    return {
        "hpsoc_sensor": "httppot",
        "timestamp": (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "src_ip": client[0],
        "src_port": client[1],
        "method": method,
        "path": _clip(path),
        "query": _clip(query),
        "url": _clip(url),
        "ua": _clip(ua),
        "body": _clip(body_txt),
        "inspect": _clip(f"{url} {other} {body_txt}".strip(), MAX_FIELD * 2),
        "status": status,
    }


def choose_status(method: str, raw_path: str) -> int:
    path = urlsplit(raw_path).path
    if method == "POST" and path in LOGIN_PATHS:
        return 401
    if method in {"GET", "HEAD"} and path in {"/", "/admin", "/admin/", "/admin/login"}:
        return 200
    return 404


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.41"
    sys_version = ""
    log_path = "http.json"

    def _handle(self) -> None:
        length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
        body = self.rfile.read(length) if length > 0 else b""
        status = choose_status(self.command, self.path)
        headers = {k.lower(): v for k, v in self.headers.items()}
        rec = build_record(self.client_address, self.command, self.path, headers, body, status)
        line = json.dumps(rec, separators=(",", ":"), ensure_ascii=True)
        with _lock, open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        payload = (
            LOGIN_PAGE
            if status == 200
            else (b"Invalid credentials" if status == 401 else b"Not Found")
        )
        self.send_response(status)
        self.send_header("Content-Type", "text/html" if status == 200 else "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = _handle  # noqa: N815

    def log_message(self, fmt: str, *args) -> None:  # silence stderr access log
        return


def ensure_log_file(path: str) -> None:
    """Create the log file (empty) if missing, so the Wazuh agent can open it at start-up.

    Without this the file appeared only on the first request, and the agent's logcollector,
    started earlier, never picked it up (runs/20261227T114824Z-attack-run).
    """
    with open(path, "a", encoding="utf-8"):
        pass


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")  # noqa: S104 - honeypot listens on its lab NIC
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument(
        "--log", default=os.path.join(os.environ.get("LOGS_DIRECTORY", "."), "http.json")
    )
    a = ap.parse_args(argv)
    Handler.log_path = a.log
    ensure_log_file(a.log)  # before the socket exists: no request can arrive first
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    print(f"httppot listening on {a.bind}:{a.port}, log {a.log}", file=sys.stderr)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
