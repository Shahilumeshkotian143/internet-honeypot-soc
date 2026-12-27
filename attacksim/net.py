"""Low-level clients: every function calls guard.check() before opening a connection.

paramiko is imported lazily (it exists only on hpsoc-attacker, from the offline cache).
"""

from __future__ import annotations

import socket
import time
from http.client import HTTPConnection

from .guard import Scope, check

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


def bound_socket(scope: Scope, src: str, dst: str, port: int, timeout: float) -> socket.socket:
    check(scope, src, dst, port)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.bind((src, 0))
    s.connect((dst, port))
    return s


# --------------------------------------------------------------------------- SSH
def ssh_try_password(scope: Scope, src: str, dst: str, port: int, user: str, pw: str) -> str:
    """One password attempt on a fresh connection. Returns 'auth_failed' or 'auth_ok'."""
    import paramiko  # noqa: PLC0415 - only available on the attacker VM

    sock = bound_socket(scope, src, dst, port, 15)
    t = paramiko.Transport(sock)
    try:
        t.start_client(timeout=15)
        try:
            t.auth_password(user, pw)
        except paramiko.AuthenticationException:
            return "auth_failed"
        return "auth_ok" if t.is_authenticated() else "auth_failed"
    finally:
        t.close()
        sock.close()


class _AcceptLabHostKey:
    """The only server this client ever talks to is the lab honeypot (guard-checked)."""

    def missing_host_key(self, client, hostname, key) -> None:  # paramiko policy interface
        return


def ssh_shell(scope: Scope, src: str, dst: str, port: int, user: str, pw: str, delay: float = 2.0):
    """Log in and return (client, channel) for an interactive shell."""
    import paramiko  # noqa: PLC0415

    sock = bound_socket(scope, src, dst, port, 15)
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(_AcceptLabHostKey())
    c.connect(
        dst,
        port=port,
        username=user,
        password=pw,
        sock=sock,
        allow_agent=False,
        look_for_keys=False,
        timeout=15,
        banner_timeout=15,
        auth_timeout=15,
    )
    ch = c.invoke_shell()
    time.sleep(delay)
    _drain(ch)
    return c, ch


def shell_run(ch, command: str, delay: float = 2.0) -> str:
    ch.send(command + "\n")
    time.sleep(delay)
    return _drain(ch)


def _drain(ch) -> str:
    out = b""
    while ch.recv_ready():
        out += ch.recv(65536)
    return out.decode("utf-8", "replace")


# --------------------------------------------------------------------------- Telnet
def telnet_negotiate(data: bytes) -> tuple[bytes, bytes]:
    """Strip telnet commands from data. Return (text, replies).

    Refuse every DO (WONT), accept every WILL (DO), and acknowledge every WONT (DONT) and
    DONT (WONT), as RFC 854/1143 require. Cowrie's telnet login sends WONT ECHO after the
    password and checks the login only once the client acknowledges it; without the DONT
    each attempt stalled until the client's read timeout (~12 s per attempt).
    """
    text, replies, i = bytearray(), bytearray(), 0
    while i < len(data):
        b = data[i]
        if b == IAC and i + 1 < len(data):
            cmd = data[i + 1]
            if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(data):
                opt = data[i + 2]
                if cmd == DO:
                    replies += bytes([IAC, WONT, opt])
                elif cmd == WILL:
                    replies += bytes([IAC, DO, opt])
                elif cmd == WONT:
                    replies += bytes([IAC, DONT, opt])
                else:  # DONT
                    replies += bytes([IAC, WONT, opt])
                i += 3
                continue
            if cmd == SB:
                end = data.find(bytes([IAC, SE]), i)
                i = len(data) if end < 0 else end + 2
                continue
            if cmd == IAC:
                text.append(IAC)
            i += 2
            continue
        text.append(b)
        i += 1
    return bytes(text), bytes(replies)


def _telnet_read_until(sock: socket.socket, markers: tuple[bytes, ...], timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    seen = b""
    while time.monotonic() < deadline:
        try:
            chunk = sock.recv(4096)
        except TimeoutError:
            continue
        if not chunk:
            break
        text, replies = telnet_negotiate(chunk)
        if replies:
            sock.sendall(replies)
        seen += text
        if any(m in seen.lower() for m in markers):
            return seen
    return seen


def telnet_try_password(scope: Scope, src: str, dst: str, port: int, user: str, pw: str) -> str:
    sock = bound_socket(scope, src, dst, port, 3)
    try:
        _telnet_read_until(sock, (b"login:",), 15)
        sock.sendall(user.encode() + b"\r\n")
        _telnet_read_until(sock, (b"password:",), 15)
        sock.sendall(pw.encode() + b"\r\n")
        reply = _telnet_read_until(sock, (b"incorrect", b"$ ", b"# ", b"login:"), 10)
        return (
            "auth_failed"
            if b"incorrect" in reply.lower() or b"login:" in reply.lower()
            else ("auth_unknown")
        )
    finally:
        sock.close()


# --------------------------------------------------------------------------- scan
def syn_burst(scope: Scope, src: str, dst: str, ports: list[int], rate_per_s: int) -> int:
    """Non-blocking TCP connects (SYNs) at <= rate_per_s. Returns how many were sent."""
    rate = max(1, min(int(rate_per_s), 200))
    for p in ports:  # check the WHOLE list first: nothing is sent if any port is out of scope
        check(scope, src, dst, p)
    socks, sent = [], 0
    try:
        for p in ports:
            check(scope, src, dst, p)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            s.bind((src, 0))
            s.connect_ex((dst, p))
            socks.append(s)
            sent += 1
            time.sleep(1.0 / rate)
        time.sleep(1.0)
    finally:
        for s in socks:
            s.close()
    return sent


# --------------------------------------------------------------------------- HTTP
def http_request(
    scope: Scope,
    src: str,
    dst: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> int:
    check(scope, src, dst, port)
    conn = HTTPConnection(dst, port, timeout=10, source_address=(src, 0))
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()
