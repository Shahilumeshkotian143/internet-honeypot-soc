"""Telnet brute-force pace (attack-run #2 finding 1).

Rule 100101 needs 8 failed logins from one source within 60 s. In attack-run #2 each Telnet
attempt took ~12 s: Cowrie 3.1.13 (cowrie/telnet/userauth.py) sends IAC WONT ECHO after the
password and checks the login only when the client answers IAC DONT ECHO; our client never
answered, so each attempt waited for its own read timeout.

The pace test below talks ONLY to a fake server on the loopback interface, inside this test
process. It imitates that one Cowrie behaviour; it is not Cowrie. Whether the real honeypot
now raises 100101 for Telnet is shown only by a recorded attack run.
"""

from __future__ import annotations

import socket
import threading
import time

import pytest

from attacksim import guard, net, scenarios
from attacksim.manifest import Manifest

IAC, DONT, DO, WONT, WILL = 255, 254, 253, 252, 251
ECHO, NAWS = 1, 31
LOOP_TARGET, LOOP_SRC = "127.0.0.1", "127.0.0.2"
FAKE_VALUE = "unused-in-telnet-test"


def test_negotiate_acknowledges_wont_and_dont():
    _, replies = net.telnet_negotiate(bytes([IAC, WONT, ECHO, IAC, DONT, NAWS]))
    assert replies == bytes([IAC, DONT, ECHO, IAC, WONT, NAWS])


def test_negotiate_still_refuses_do_and_accepts_will():
    _, replies = net.telnet_negotiate(bytes([IAC, DO, NAWS, IAC, WILL, ECHO]))
    assert replies == bytes([IAC, WONT, NAWS, IAC, DO, ECHO])


class FakeCowrieTelnet:
    """Loopback-only imitation of Cowrie's telnet login: after the password it sends
    WONT ECHO and answers 'Login incorrect' only once DONT ECHO arrives (or after
    `ack_wait` seconds, then it just closes, as the stalled runs showed)."""

    def __init__(self, ack_wait: float = 8.0) -> None:
        self.ack_wait = ack_wait
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind((LOOP_TARGET, 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self.acked = 0
        self.failures = 0
        self._stop = False
        self.t = threading.Thread(target=self._serve, daemon=True)
        self.t.start()

    def _read_line(self, c: socket.socket) -> bytes:
        buf = b""
        while b"\n" not in buf:
            chunk = c.recv(1024)
            if not chunk:
                break
            buf += chunk
        return buf

    def _serve(self) -> None:
        self.srv.settimeout(0.5)
        while not self._stop:
            try:
                c, _ = self.srv.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with c:
                c.settimeout(self.ack_wait)
                try:
                    c.sendall(bytes([IAC, DO, NAWS]) + b"\r\nlogin: ")
                    self._read_line(c)
                    c.sendall(bytes([IAC, WILL, ECHO]) + b"Password: ")
                    self._read_line(c)
                    c.sendall(bytes([IAC, WONT, ECHO]))
                    deadline = time.monotonic() + self.ack_wait
                    seen = b""
                    while time.monotonic() < deadline:
                        chunk = c.recv(1024)
                        if not chunk:
                            break
                        seen += chunk
                        if bytes([IAC, DONT, ECHO]) in seen:
                            self.acked += 1
                            break
                    self.failures += 1
                    if bytes([IAC, DONT, ECHO]) in seen:
                        c.sendall(b"\nLogin incorrect\nlogin: ")
                except (TimeoutError, OSError):
                    self.failures += 1

    def close(self) -> None:
        self._stop = True
        self.t.join(2)
        self.srv.close()


@pytest.fixture()
def fake_server():
    s = FakeCowrieTelnet()
    yield s
    s.close()


def _loop_scope(port: int) -> guard.Scope:
    return guard.Scope(LOOP_TARGET, "127.0.0.0/8", (LOOP_SRC,), (port,))


def test_one_attempt_is_answered_without_waiting_for_a_timeout(fake_server):
    sc = _loop_scope(fake_server.port)
    t0 = time.monotonic()
    r = net.telnet_try_password(sc, LOOP_SRC, LOOP_TARGET, fake_server.port, "root", "x")
    assert r == "auth_failed"
    assert fake_server.acked == 1
    assert time.monotonic() - t0 < 3


def test_ten_telnet_attempts_fit_inside_the_100101_window(fake_server, tmp_path):
    """The scenario's 10 attempts (pace 1 s) must put >= 8 failures inside 60 s."""
    ctx = scenarios.Ctx(
        scope=_loop_scope(fake_server.port),
        manifest=Manifest(tmp_path / "m.jsonl", "pace-test"),
        target=LOOP_TARGET,
        ports={"telnet": fake_server.port},
        fake_user="u",
        fake_password=FAKE_VALUE,
        pace=1.0,
    )
    t0 = time.monotonic()
    scenarios.telnet_bruteforce(ctx, LOOP_SRC)
    took = time.monotonic() - t0
    assert fake_server.acked == 10
    assert [r["result"] for r in ctx.manifest.records] == ["auth_failed"] * 10
    assert took < 40, f"10 attempts took {took:.1f} s; 8 must fit in 60 s"
