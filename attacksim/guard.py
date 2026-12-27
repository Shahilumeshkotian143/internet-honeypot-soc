"""Target and source guard. Called before EVERY connection the simulation opens."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass


class TargetError(RuntimeError):
    """Raised when a connection would leave the allowed lab scope. The run must abort."""


@dataclass(frozen=True)
class Scope:
    target: str  # the honeypot, and nothing else
    subnet: str  # the isolated lab subnet
    sources: tuple[str, ...]  # the attacker VM's own lab addresses
    ports: tuple[int, ...]  # destination ports the simulation may use

    def __post_init__(self) -> None:
        net = ipaddress.IPv4Network(self.subnet)
        if not net.is_private:
            raise TargetError(f"lab subnet {self.subnet} is not private")
        if ipaddress.IPv4Address(self.target) not in net:
            raise TargetError(f"target {self.target} outside lab subnet {self.subnet}")
        for s in self.sources:
            if ipaddress.IPv4Address(s) not in net:
                raise TargetError(f"source {s} outside lab subnet {self.subnet}")
            if s == self.target:
                raise TargetError("source and target must differ")


def check(scope: Scope, src: str, dst: str, port: int) -> None:
    """Abort unless src -> dst:port stays inside the allowed scope."""
    try:
        d = ipaddress.IPv4Address(dst)
        s = ipaddress.IPv4Address(src)
    except ValueError as e:
        raise TargetError(f"not an IPv4 address: {e}") from None
    if str(d) != scope.target:
        raise TargetError(f"refusing target {dst}: only {scope.target} is allowed")
    if d not in ipaddress.IPv4Network(scope.subnet):
        raise TargetError(f"refusing target {dst}: outside {scope.subnet}")
    if str(s) not in scope.sources:
        raise TargetError(f"refusing source {src}: not one of this VM's lab addresses")
    if not isinstance(port, int) or not 0 < port < 65536 or port not in scope.ports:
        raise TargetError(f"refusing port {port}: not in the allowed list")
