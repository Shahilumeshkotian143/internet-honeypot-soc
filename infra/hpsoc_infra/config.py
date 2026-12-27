"""Load and validate infra/lab.toml."""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

PREFIX = "hpsoc-"
INFRA_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = INFRA_DIR.parent
DEFAULT_LAB_FILE = INFRA_DIR / "lab.toml"
ROLES = ("wazuh", "honeypot", "attacker")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class VmSpec:
    role: str
    name: str
    cpus: int
    memory_mb: int
    ip: str = ""
    aliases: tuple[str, ...] = ()

    @property
    def hostname(self) -> str:
        return self.name


@dataclass(frozen=True)
class Lab:
    intnet: str
    subnet: ipaddress.IPv4Network
    forbidden_cidrs: tuple[ipaddress.IPv4Network, ...]
    forbidden_intnets: tuple[str, ...]
    protected_vms: tuple[str, ...]
    ports: dict[str, int]
    template: VmSpec
    template_ostype: str
    template_disk_mb: int
    snapshot: str
    clones: tuple[VmSpec, ...]
    allowlist_test_ip: str
    fake_hostname: str = "srv-files01"
    fake_account_user: str = "deploy"
    attack_pace_s: float = 1.0
    attack_gap_s: float = 15.0
    response: dict = field(default_factory=dict)  # [response] in lab.toml (Phase 4)

    def clone(self, role: str) -> VmSpec:
        for c in self.clones:
            if c.role == role:
                return c
        raise KeyError(role)

    @property
    def clone_names(self) -> tuple[str, ...]:
        return tuple(c.name for c in self.clones)

    @property
    def manager_ip(self) -> str:
        return self.clone("wazuh").ip

    @property
    def honeypot_ip(self) -> str:
        return self.clone("honeypot").ip


def _alias_range(first: str, last: str) -> tuple[str, ...]:
    a, b = ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
    if b < a:
        raise ConfigError(f"alias range reversed: {first}..{last}")
    return tuple(str(ipaddress.IPv4Address(i)) for i in range(int(a), int(b) + 1))


def load_lab(path: Path = DEFAULT_LAB_FILE) -> Lab:
    raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    net = raw["network"]
    t = raw["template"]
    clones = []
    allowlist_ip = ""
    for role in ROLES:
        c = raw["clones"][role]
        aliases: tuple[str, ...] = ()
        if role == "attacker":
            allowlist_ip = c["allowlist_test_ip"]
            aliases = (allowlist_ip, *_alias_range(c["alias_first"], c["alias_last"]))
        clones.append(VmSpec(role, c["name"], c["cpus"], c["memory_mb"], c["ip"], aliases))
    lab = Lab(
        intnet=net["intnet"],
        subnet=ipaddress.IPv4Network(net["subnet"]),
        forbidden_cidrs=tuple(ipaddress.IPv4Network(x) for x in net["forbidden_cidrs"]),
        forbidden_intnets=tuple(net["forbidden_intnets"]),
        protected_vms=tuple(net["protected_vms"]),
        ports=dict(raw["ports"]),
        template=VmSpec("template", t["name"], t["cpus"], t["memory_mb"]),
        template_ostype=t["ostype"],
        template_disk_mb=t["disk_mb"],
        snapshot=t["snapshot"],
        clones=tuple(clones),
        allowlist_test_ip=allowlist_ip,
        fake_hostname=raw.get("honeypot", {}).get("fake_hostname", "srv-files01"),
        fake_account_user=raw.get("honeypot", {}).get("fake_account_user", "deploy"),
        attack_pace_s=float(raw.get("attacksim", {}).get("pace_s", 1.0)),
        attack_gap_s=float(raw.get("attacksim", {}).get("gap_s", 15.0)),
        response=dict(raw.get("response", {})),
    )
    validate(lab)
    return lab


def validate(lab: Lab) -> None:
    problems: list[str] = []
    names = [lab.template.name, *lab.clone_names]
    for n in names:
        if not n.startswith(PREFIX):
            problems.append(f"VM name {n!r} lacks prefix {PREFIX!r}")
        if n in lab.protected_vms:
            problems.append(f"VM name {n!r} is a protected first-lab VM")
    if len(set(names)) != len(names):
        problems.append("duplicate VM names")
    if lab.intnet in lab.forbidden_intnets:
        problems.append(f"intnet {lab.intnet!r} belongs to the first lab")
    for bad in lab.forbidden_cidrs:
        if lab.subnet.overlaps(bad):
            problems.append(f"subnet {lab.subnet} overlaps forbidden {bad}")
    seen: dict[str, str] = {}
    for c in lab.clones:
        for ip in (c.ip, *c.aliases):
            addr = ipaddress.IPv4Address(ip)
            if addr not in lab.subnet:
                problems.append(f"{c.name}: {ip} outside {lab.subnet}")
            if addr in (lab.subnet.network_address, lab.subnet.broadcast_address):
                problems.append(f"{c.name}: {ip} is network/broadcast address")
            if ip in seen:
                problems.append(f"{ip} used by both {seen[ip]} and {c.name}")
            seen[ip] = c.name
    r = lab.response
    if r:
        attacker = lab.clone("attacker")
        allow = {lab.manager_ip, lab.honeypot_ip, lab.allowlist_test_ip, r["mgmt_standin_ip"]}
        if r["mgmt_standin_ip"] in seen:
            problems.append(
                f"mgmt_standin_ip {r['mgmt_standin_ip']} is used by {seen[r['mgmt_standin_ip']]}"
            )
        if ipaddress.IPv4Address(r["mgmt_standin_ip"]) not in lab.subnet:
            problems.append("mgmt_standin_ip outside the lab subnet")
        for k in ("block_test_ip", "control_ip"):
            if r[k] not in attacker.aliases or r[k] in allow:
                problems.append(f"{k} must be a non-allow-listed attacker identity")
        if r["block_test_ip"] == r["control_ip"]:
            problems.append("block_test_ip and control_ip must differ")
        if not 60 <= int(r["block_seconds"]) <= 86400:
            problems.append("block_seconds must be 60..86400")
    if problems:
        raise ConfigError("; ".join(problems))
