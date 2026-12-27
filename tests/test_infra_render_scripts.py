"""Rendered netplan/nftables payloads and static checks on the guest scripts."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from hpsoc_infra.config import INFRA_DIR
from hpsoc_infra.render import render_netplan, render_nft, render_payload, write_payload

GUEST = INFRA_DIR / "guest"
SCRIPTS = sorted(GUEST.glob("*.sh"))


def chain(ruleset: str, name: str) -> list[str]:
    m = re.search(rf"chain {name} \{{(.*?)\n    \}}", ruleset, flags=re.S)
    assert m, f"chain {name} missing"
    return [
        ln.strip()
        for ln in m.group(1).splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]


def accepts(lines: list[str]) -> list[str]:
    return [ln for ln in lines if re.search(r"\baccept\b", ln) and "policy" not in ln]


# ---------------------------------------------------------------- payload
def test_payload_complete_lf_and_filled(lab):
    files = render_payload(lab)
    expected = {"template/template_build_cache.sh", "template/template_seal.sh"}
    for role in ("wazuh", "honeypot", "attacker"):
        expected |= {
            f"{role}/{f}"
            for f in (
                "60-hpsoc.yaml",
                "nftables.conf",
                "role.env",
                "first_boot.sh",
                "verify_isolation.sh",
            )
        }
    expected |= {
        "wazuh/wazuh_install.sh",
        "wazuh/wazuh_logtest.sh",
        "wazuh/collect_manager.sh",
        "wazuh/hpsoc_rules.xml",
        "wazuh/logtest_samples.jsonl",
        "honeypot/honeypot_install.sh",
        "honeypot/collect_honeypot.sh",
        "honeypot/cowrie.cfg",
        "honeypot/userdb.txt",
        "honeypot/httppot.py",
        "honeypot/httppot.service",
        "honeypot/cowrie.service",
        "honeypot/30-hpsoc-scan.conf",
        "honeypot/agent_localfiles.xml",
        "attacker/attacker_install.sh",
        "attacker/attack_run.sh",
        "attacker/attack_config.json",
        # Phase 4
        "wazuh/response_install_manager.sh",
        "wazuh/block_test_manager.sh",
        "wazuh/block_test_manager_post.sh",
        "wazuh/responder.py",
        "wazuh/responder_config.json",
        "wazuh/block_test.json",
        "wazuh/ossec_ar.xml",
        "honeypot/response_install_honeypot.sh",
        "honeypot/block_test_pre.sh",
        "honeypot/block_test_check.sh",
        "honeypot/block_test_expiry.sh",
        "honeypot/nft_block.py",
        "honeypot/hpsoc-response.json",
        "honeypot/block_test.json",
        "attacker/probe_before.sh",
        "attacker/probe_blocked.sh",
        "attacker/probe_after.sh",
        "attacker/block_test.json",
    }
    expected |= {
        f"attacker/attacksim/{p.name}" for p in (INFRA_DIR.parent / "attacksim").glob("*.py")
    }
    assert set(files) == expected
    for name, content in files.items():
        assert "\r" not in content, name
        assert "@@" not in content, name


def test_write_payload_writes_lf_files(lab, tmp_path):
    written = write_payload(lab, tmp_path / "payload")
    assert len(written) == len(render_payload(lab))
    for p in written:
        assert b"\r" not in p.read_bytes(), p


@pytest.mark.parametrize("role", ["wazuh", "honeypot", "attacker"])
def test_netplan_static_isolated(lab, role):
    text = render_netplan(lab, role)
    c = lab.clone(role)
    assert f"- {c.ip}/24" in text
    config = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    for forbidden in ("gateway", "routes:", "nameservers", "dhcp4: true", "via:"):
        assert forbidden not in config
    assert "dhcp4: false" in text and "accept-ra: false" in text
    listed = re.findall(r"- (\d+\.\d+\.\d+\.\d+)/24", text)
    assert listed == [c.ip, *c.aliases]


def test_honeypot_firewall(lab):
    rs = render_nft(lab, "honeypot")
    assert "define MANAGER = 10.66.10.10" in rs
    assert "flags timeout" in rs and "set blocklist" in rs
    for pub, priv in ((22, 2222), (23, 2223), (80, 8080)):
        assert f"tcp dport {pub} redirect to :{priv}" in rs
    inp, out = chain(rs, "input"), chain(rs, "output")
    assert "policy drop" in inp[0] and "policy drop" in out[0]
    assert "policy drop" in chain(rs, "forward")[0]
    # Egress: the ONLY new-connection accept is the manager on agent/enrollment ports.
    assert accepts(out) == [
        'oifname "lo" accept',
        "ct state established,related accept",
        "ip daddr $MANAGER tcp dport { 1514, 1515 } accept",
    ]
    assert out[-1] == "drop"
    # Blocklist is dropped before established traffic is accepted.
    assert inp.index("ip saddr @blocklist drop") < inp.index("ct state established,related accept")
    assert "ip saddr != $LAB_NET drop" in inp
    assert any('log prefix "HPSOC-SCAN "' in ln for ln in inp)


def test_attacker_can_only_reach_honeypot(lab):
    rs = render_nft(lab, "attacker")
    assert "define HONEYPOT = 10.66.10.20" in rs
    assert accepts(chain(rs, "output")) == [
        'oifname "lo" accept',
        "ct state established,related accept",
        "ip daddr $HONEYPOT accept",
    ]
    assert accepts(chain(rs, "input")) == [
        'iifname "lo" accept',
        "ct state established,related accept",
    ]


def test_manager_accepts_only_honeypot_agent(lab):
    rs = render_nft(lab, "wazuh")
    assert "define HONEYPOT = 10.66.10.20" in rs
    assert accepts(chain(rs, "output")) == [
        'oifname "lo" accept',
        "ct state established,related accept",
        "ip daddr $LAB_NET icmp type echo-request accept",
    ]
    inp = accepts(chain(rs, "input"))
    assert "ip saddr $HONEYPOT tcp dport { 1514, 1515 } accept" in inp
    assert len(inp) == 4  # lo, established, agent, ping


@pytest.mark.parametrize("role", ["wazuh", "honeypot", "attacker"])
def test_rulesets_never_mention_outside_networks(lab, role):
    rs = render_nft(lab, role)
    for bad in ("0.0.0.0/0", "10.10.20.", "192.168.56.", "10.0.2."):
        assert bad not in rs


# ---------------------------------------------------------------- guest scripts
def _git_bash() -> str | None:
    for cand in (r"C:\Program Files\Git\bin\bash.exe", shutil.which("bash")):
        if cand and Path(cand).is_file() and "system32" not in cand.lower():
            return cand
    return None


@pytest.mark.allow_processes
@pytest.mark.parametrize("script", SCRIPTS, ids=[s.name for s in SCRIPTS])
def test_guest_script_bash_syntax(script):
    """`bash -n` parses without executing. Uses Git Bash on the Windows host."""
    bash = _git_bash()
    if bash is None:
        pytest.skip("Git Bash not found; bash -n NOT TESTED")
    r = subprocess.run(
        [bash, "-n", script.as_posix()],
        capture_output=True,
        text=True,
        env={**os.environ, "MSYS_NO_PATHCONV": "1"},
    )
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("script", SCRIPTS, ids=[s.name for s in SCRIPTS])
def test_guest_script_header_and_lf(script):
    raw = script.read_bytes()
    assert b"\r" not in raw
    lines = raw.decode().splitlines()
    assert lines[0] == "#!/usr/bin/env bash"
    expected = "set -uo pipefail" if script.name == "verify_isolation.sh" else "set -euo pipefail"
    assert expected in lines


def test_template_scripts_refuse_other_hosts():
    for name in ("template_build_cache.sh", "template_seal.sh"):
        text = (GUEST / name).read_text()
        assert "hpsoc-template*) ;;" in text and "refusing" in text


def test_cache_script_downloads_but_never_installs_role_packages():
    text = (GUEST / "template_build_cache.sh").read_text()
    for line in text.splitlines():
        if "apt-get install" in line:
            assert "wazuh" not in line and "paramiko" not in line, line
    body = text.split("download_debs() {", 1)[1].split("\n}", 1)[0]
    assert "--download-only" in body
    assert "for pkg in wazuh-manager wazuh-agent python3-paramiko" in text  # post-check
    assert "dpkg -s" in text
    assert "MANIFEST.txt" in text and "sha256sum" in text


def test_seal_script_removes_identity_network_and_sshd():
    text = (GUEST / "template_seal.sh").read_text()
    for needle in (
        "purge -y openssh-server",
        "truncate -s 0 /etc/machine-id",
        "/etc/netplan",
        "cloud-init.disabled",
        "disable_ipv6",
        "poweroff",
    ):
        assert needle in text


def test_first_boot_loads_firewall_before_network():
    lines = (GUEST / "first_boot.sh").read_text().splitlines()
    fw = next(i for i, ln in enumerate(lines) if ln.startswith("nft -f"))
    net = next(i for i, ln in enumerate(lines) if ln.startswith("netplan apply"))
    check = next(i for i, ln in enumerate(lines) if ln.startswith("nft -c -f"))
    assert check < fw < net


def test_verify_script_probes_forbidden_destinations():
    text = (GUEST / "verify_isolation.sh").read_text()
    for target in (
        "1.1.1.1:443",
        "8.8.8.8:53",
        "10.10.20.5:22",
        "10.10.20.5:1514",
        "192.168.56.1:22",
        "10.0.2.2:22",
        "10.0.2.3:53",
    ):
        assert target in text
    for check in (
        "no_default_route",
        "single_nic",
        "addresses_in_lab_subnet",
        "dns_blocked",
        "firewall_policy_drop",
        "role_marker",
    ):
        assert f"emit {check}" in text


def test_only_executor_imports_subprocess():
    pkg = INFRA_DIR / "hpsoc_infra"
    users = sorted(p.name for p in pkg.glob("*.py") if "import subprocess" in p.read_text())
    assert users == ["executor.py"]
    assert "import subprocess" not in (INFRA_DIR / "build.py").read_text()
