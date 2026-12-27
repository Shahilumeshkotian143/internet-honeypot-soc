"""Render per-VM payloads (netplan, nftables, role.env, guest scripts, Phase 3 app files)."""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import shutil
import string
from pathlib import Path

from .config import INFRA_DIR, PROJECT_ROOT, Lab
from .samples import render_samples_jsonl

TEMPLATES = INFRA_DIR / "templates"
GUEST_DIR = INFRA_DIR / "guest"
PLACEHOLDER = re.compile(r"@@[A-Z_]+@@")
CLONE_SCRIPTS = ("first_boot.sh", "verify_isolation.sh")
TEMPLATE_SCRIPTS = ("template_build_cache.sh", "template_seal.sh")
ROLE_SCRIPTS = {
    "wazuh": (
        "wazuh_install.sh", "wazuh_logtest.sh", "collect_manager.sh",
        "response_install_manager.sh", "block_test_manager.sh", "block_test_manager_post.sh",
    ),
    "honeypot": (
        "honeypot_install.sh", "collect_honeypot.sh",
        "response_install_honeypot.sh", "block_test_pre.sh", "block_test_check.sh",
        "block_test_expiry.sh",
    ),
    "attacker": (
        "attacker_install.sh", "attack_run.sh",
        "probe_before.sh", "probe_blocked.sh", "probe_after.sh",
    ),
}  # fmt: skip
RESPONSE_DIR = PROJECT_ROOT / "response"
OSSEC_AR_BEGIN = "<!-- hpsoc-response BEGIN: managed by internet-honeypot-soc -->"
OSSEC_AR_END = "<!-- hpsoc-response END -->"
# Matches no rule's group, so the active response never fires on its own: only the
# responder (agent_control -b) triggers it.
AR_NEVER_GROUP = "hpsoc_manual_only_never_set"
HONEYPOT_DIR = PROJECT_ROOT / "honeypot"
RULES_FILE = PROJECT_ROOT / "wazuh" / "rules" / "hpsoc_rules.xml"
ATTACKSIM_DIR = PROJECT_ROOT / "attacksim"
FAKE_ACCOUNT_FILE = PROJECT_ROOT / "state" / "honeypot_fake_account.txt"
# Used only by host unit tests; the build always passes the generated password.
TEST_FAKE_ACCOUNT_VALUE = "hpsoc-unit-test-only"  # not a credential of any real system


class RenderError(ValueError):
    pass


def _fill(template: str, values: dict[str, str]) -> str:
    out = template
    for k, v in values.items():
        out = out.replace(f"@@{k}@@", v)
    left = PLACEHOLDER.findall(out)
    if left:
        raise RenderError(f"unfilled placeholders: {sorted(set(left))}")
    return out


def _values(lab: Lab) -> dict[str, str]:
    p = lab.ports
    return {
        "SUBNET": str(lab.subnet),
        "MANAGER_IP": lab.manager_ip,
        "HONEYPOT_IP": lab.honeypot_ip,
        "SSH_PUBLIC": str(p["ssh_public"]),
        "TELNET_PUBLIC": str(p["telnet_public"]),
        "HTTP_PUBLIC": str(p["http_public"]),
        "COWRIE_SSH": str(p["cowrie_ssh"]),
        "COWRIE_TELNET": str(p["cowrie_telnet"]),
        "HTTP_HONEYPOT": str(p["http_honeypot"]),
        "WAZUH_AGENT": str(p["wazuh_agent"]),
        "WAZUH_ENROLL": str(p["wazuh_enroll"]),
    }


def render_netplan(lab: Lab, role: str) -> str:
    c = lab.clone(role)
    plen = lab.subnet.prefixlen
    addrs = "\n".join(f"        - {ip}/{plen}" for ip in (c.ip, *c.aliases))
    tmpl = (TEMPLATES / "netplan.yaml.tmpl").read_text(encoding="utf-8")
    return _fill(tmpl, {"HOSTNAME": c.hostname, "ADDRESSES": addrs})


def render_nft(lab: Lab, role: str) -> str:
    tmpl = (TEMPLATES / f"{role}.nft.tmpl").read_text(encoding="utf-8")
    return _fill(tmpl, _values(lab))


def render_role_env(lab: Lab, role: str) -> str:
    c = lab.clone(role)
    lines = [
        "# Rendered by infra/hpsoc_infra/render.py. Non-secret.",
        f"HPSOC_ROLE={role}",
        f"HPSOC_HOSTNAME={c.hostname}",
        f"HPSOC_IP={c.ip}",
        f"HPSOC_SUBNET={lab.subnet}",
        f"HPSOC_MANAGER_IP={lab.manager_ip}",
        f"HPSOC_HONEYPOT_IP={lab.honeypot_ip}",
    ]
    return "\n".join(lines) + "\n"


def ensure_fake_password(path: Path = FAKE_ACCOUNT_FILE) -> str:
    """Generate the fake Cowrie account password once (git-ignored state/), then reuse it."""
    path = Path(path)
    if path.is_file():
        pw = path.read_text(encoding="utf-8").strip()
        if pw:
            return pw
    alphabet = string.ascii_letters + string.digits
    pw = "".join(secrets.choice(alphabet) for _ in range(16))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(pw + "\n", encoding="utf-8")
    return pw


def render_cowrie_cfg(lab: Lab) -> str:
    tmpl = (HONEYPOT_DIR / "cowrie.cfg.tmpl").read_text(encoding="utf-8")
    return _fill(tmpl, {**_values(lab), "FAKE_HOSTNAME": lab.fake_hostname})


def render_userdb(lab: Lab, fake_password: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9-]{8,64}", fake_password):
        raise RenderError("fake account password must be 8-64 chars of [A-Za-z0-9-]")
    return (
        "# Cowrie UserDB, rendered by the build. Only the fake account below can log in;\n"
        "# every other username (root included) is refused, so brute force always fails.\n"
        f"{lab.fake_account_user}:x:{fake_password}\n"
    )


def render_attack_config(lab: Lab, fake_password: str) -> str:
    a = lab.clone("attacker")
    al = list(a.aliases)  # [allowlist_test_ip, .101, .102, ...]
    order = (
        "ssh_bruteforce", "telnet_bruteforce", "password_spray", "fake_account_login",
        "post_login_commands", "conn_scan_burst", "web_admin_bruteforce", "web_probe",
        "web_scanner_ua",
    )  # fmt: skip
    sim = [x for x in al if x != lab.allowlist_test_ip]
    if len(sim) < len(order):
        raise RenderError("not enough attacker alias addresses for the scenarios")
    sources = dict(zip(order, sim, strict=False))
    sources["allowlist_check"] = lab.allowlist_test_ip
    cfg = {
        "target": lab.honeypot_ip,
        "subnet": str(lab.subnet),
        "ports": {
            "ssh": lab.ports["ssh_public"],
            "telnet": lab.ports["telnet_public"],
            "http": lab.ports["http_public"],
        },
        "sources": sources,
        "fake_user": lab.fake_account_user,
        "fake_password": fake_password,
        "pace_s": lab.attack_pace_s,
        "gap_s": lab.attack_gap_s,
    }
    return json.dumps(cfg, indent=2, sort_keys=True) + "\n"


def response_allowlist(lab: Lab, mgmt_ip: str = "") -> list[str]:
    """Never blocked: the manager, the honeypot, the allow-list test identity, and MGMT_IP
    (or, when MGMT_IP is empty, the lab's stand-in management address)."""
    mgmt = mgmt_ip.strip() or lab.response["mgmt_standin_ip"]
    ipaddress.IPv4Address(mgmt)  # junk in .env fails here, not on a VM
    return sorted({lab.manager_ip, lab.honeypot_ip, lab.allowlist_test_ip, mgmt})


def render_response_configs(lab: Lab, mgmt_ip: str = "") -> dict[str, dict]:
    r = lab.response
    allow = response_allowlist(lab, mgmt_ip)
    ar_name = r["ar_command"] + "0"  # Wazuh's ar.conf name for timeout_allowed=no
    return {
        "responder": {
            "subnet": str(lab.subnet),
            "allowlist": allow,
            "min_level": int(r["min_level"]),
            "block_seconds": int(r["block_seconds"]),
            "max_blocks": int(r["max_blocks"]),
            "honeypot_agent_id": "",  # filled on the manager after checking the agent's name
            "ar_command": ar_name,
        },
        "honeypot": {
            "subnet": str(lab.subnet),
            "block_seconds": int(r["block_seconds"]),
            "allowlist": allow,
        },
        "block_test": {
            "honeypot_ip": lab.honeypot_ip,
            "honeypot_name": lab.clone("honeypot").name,
            "ssh_port": lab.ports["ssh_public"],
            "target_ip": r["block_test_ip"],
            "control_ip": r["control_ip"],
            "allowlisted": allow,
            "mgmt_ip": mgmt_ip.strip() or r["mgmt_standin_ip"],
            "mgmt_is_standin": not mgmt_ip.strip(),
            "outside_ip": "192.0.2.10",  # TEST-NET-1: given to the responder only, never sent
            "ar_command": r["ar_command"],
            "ar_name": ar_name,
            "block_seconds": int(r["block_seconds"]),
        },
    }


def render_ossec_ar(lab: Lab) -> str:
    name = lab.response["ar_command"]
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,40}", name):
        raise RenderError(f"bad ar_command {name!r}")
    return "\n".join(
        [
            OSSEC_AR_BEGIN,
            "<ossec_config>",
            "  <command>",
            f"    <name>{name}</name>",
            f"    <executable>{name}</executable>",
            "    <timeout_allowed>no</timeout_allowed>",
            "  </command>",
            "  <active-response>",
            "    <disabled>no</disabled>",
            f"    <command>{name}</command>",
            "    <location>local</location>",
            f"    <rules_group>{AR_NEVER_GROUP}</rules_group>",
            "  </active-response>",
            "</ossec_config>",
            OSSEC_AR_END,
            "",
        ]
    )


def render_payload(
    lab: Lab, fake_password: str = TEST_FAKE_ACCOUNT_VALUE, mgmt_ip: str = ""
) -> dict[str, str]:
    """Return {relative_path: content} for every payload file (LF line endings)."""
    files: dict[str, str] = {}
    for s in TEMPLATE_SCRIPTS:
        files[f"template/{s}"] = (GUEST_DIR / s).read_text(encoding="utf-8")
    for c in lab.clones:
        files[f"{c.role}/60-hpsoc.yaml"] = render_netplan(lab, c.role)
        files[f"{c.role}/nftables.conf"] = render_nft(lab, c.role)
        files[f"{c.role}/role.env"] = render_role_env(lab, c.role)
        for s in CLONE_SCRIPTS + ROLE_SCRIPTS[c.role]:
            files[f"{c.role}/{s}"] = (GUEST_DIR / s).read_text(encoding="utf-8")
    # Phase 3: manager
    files["wazuh/hpsoc_rules.xml"] = RULES_FILE.read_text(encoding="utf-8")
    files["wazuh/logtest_samples.jsonl"] = render_samples_jsonl()
    # Phase 3: honeypot
    files["honeypot/cowrie.cfg"] = render_cowrie_cfg(lab)
    files["honeypot/userdb.txt"] = render_userdb(lab, fake_password)
    files["honeypot/httppot.service"] = _fill(
        (HONEYPOT_DIR / "httppot.service").read_text(encoding="utf-8"), _values(lab)
    )
    for name in ("httppot.py", "cowrie.service", "30-hpsoc-scan.conf", "agent_localfiles.xml"):
        files[f"honeypot/{name}"] = (HONEYPOT_DIR / name).read_text(encoding="utf-8")
    # Phase 3: attacker
    files["attacker/attack_config.json"] = render_attack_config(lab, fake_password)
    for py in sorted(ATTACKSIM_DIR.glob("*.py")):
        files[f"attacker/attacksim/{py.name}"] = py.read_text(encoding="utf-8")
    # Phase 4: response automation
    if lab.response:
        rc = render_response_configs(lab, mgmt_ip)
        dump = lambda d: json.dumps(d, indent=2, sort_keys=True) + "\n"  # noqa: E731
        files["wazuh/responder.py"] = (RESPONSE_DIR / "responder.py").read_text(encoding="utf-8")
        files["wazuh/responder_config.json"] = dump(rc["responder"])
        files["wazuh/block_test.json"] = dump(rc["block_test"])
        files["wazuh/ossec_ar.xml"] = render_ossec_ar(lab)
        files["honeypot/nft_block.py"] = (RESPONSE_DIR / "nft_block.py").read_text(encoding="utf-8")
        files["honeypot/hpsoc-response.json"] = dump(rc["honeypot"])
        files["honeypot/block_test.json"] = dump(rc["block_test"])
        files["attacker/block_test.json"] = dump(rc["block_test"])
    for name, content in files.items():
        if "\r" in content:
            raise RenderError(f"{name} contains CR characters; guest files must be LF only")
    return files


def write_payload(
    lab: Lab, out_dir: Path, fake_password: str = TEST_FAKE_ACCOUNT_VALUE, mgmt_ip: str = ""
) -> list[Path]:
    out_dir = Path(out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    written = []
    for rel, content in render_payload(lab, fake_password, mgmt_ip).items():
        p = out_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        written.append(p)
    return written
