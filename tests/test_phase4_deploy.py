"""Phase 4 deployment pieces on the host: rendered response configs, the ossec.conf block,
lab.toml [response] validation, the deploy-response and block-test stages, the guest scripts'
safety properties, and the attacker probe. No process or VM is used.

What happens on the VMs is shown only by the recorded deploy-response and block-test runs.
"""

from __future__ import annotations

import dataclasses
import json
import re
import xml.etree.ElementTree as ET

import pytest
from hpsoc_infra.config import INFRA_DIR, PROJECT_ROOT, ConfigError, validate
from hpsoc_infra.guards import GUEST_SCRIPTS
from hpsoc_infra.plan import Cmd, build_stage
from hpsoc_infra.render import (
    AR_NEVER_GROUP,
    render_ossec_ar,
    render_payload,
    render_response_configs,
    response_allowlist,
)

from attacksim import probe as probe_mod
from response import nft_block
from response.responder import Config

GUEST = INFRA_DIR / "guest"
RULES_XML = PROJECT_ROOT / "wazuh" / "rules" / "hpsoc_rules.xml"


# ------------------------------------------------------------------ configs
def test_allowlist_without_mgmt_ip_uses_the_standin(lab):
    allow = response_allowlist(lab, "")
    assert allow == sorted(
        {lab.manager_ip, lab.honeypot_ip, lab.allowlist_test_ip, lab.response["mgmt_standin_ip"]}
    )


def test_allowlist_uses_mgmt_ip_when_set(lab):
    allow = response_allowlist(lab, " 10.66.10.7 ")
    assert "10.66.10.7" in allow and lab.response["mgmt_standin_ip"] not in allow


def test_junk_mgmt_ip_fails_on_the_host(lab):
    with pytest.raises(ValueError):
        response_allowlist(lab, "10.66.10.7; nft flush ruleset")


def test_responder_and_honeypot_share_one_allowlist_and_the_target_is_not_on_it(lab):
    rc = render_response_configs(lab)
    assert (
        rc["responder"]["allowlist"]
        == rc["honeypot"]["allowlist"]
        == rc["block_test"]["allowlisted"]
    )
    bt = rc["block_test"]
    for ip in (bt["target_ip"], bt["control_ip"]):
        assert ip not in bt["allowlisted"] and ip in lab.clone("attacker").aliases
    assert bt["mgmt_is_standin"] is True and bt["mgmt_ip"] in bt["allowlisted"]
    assert rc["responder"]["ar_command"] == "hpsoc-nft-block0"
    assert rc["responder"]["honeypot_agent_id"] == ""  # set on the manager after a name check
    Config.from_dict(rc["responder"])  # the responder accepts it
    assert rc["responder"]["block_seconds"] == rc["honeypot"]["block_seconds"] == 120


def test_honeypot_config_is_accepted_by_nft_block(lab, tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(render_response_configs(lab)["honeypot"]), encoding="utf-8")
    cfg = nft_block.load_config(p)
    assert lab.manager_ip in cfg["allowlist"] and cfg["block_seconds"] == 120


def test_payload_configs_match_the_renderer(lab):
    files = render_payload(lab)
    rc = render_response_configs(lab)
    assert json.loads(files["wazuh/responder_config.json"]) == rc["responder"]
    assert json.loads(files["honeypot/hpsoc-response.json"]) == rc["honeypot"]
    for role in ("wazuh", "honeypot", "attacker"):
        assert json.loads(files[f"{role}/block_test.json"]) == rc["block_test"]
    assert files["honeypot/nft_block.py"].startswith("#!/usr/bin/python3\n")


@pytest.mark.parametrize(
    "over",
    [
        {"mgmt_standin_ip": "10.66.10.10"},  # the manager's address
        {"mgmt_standin_ip": "10.66.11.5"},  # outside the subnet
        {"block_test_ip": "10.66.10.100"},  # allow-listed test identity
        {"block_test_ip": "10.66.10.20"},  # the honeypot
        {"control_ip": "10.66.10.101"},  # same as the target
        {"block_seconds": 5},
    ],
)
def test_lab_rejects_unsafe_response_settings(lab, over):
    bad = dataclasses.replace(lab, response={**lab.response, **over})
    with pytest.raises(ConfigError):
        validate(bad)


# ------------------------------------------------------------------ ossec.conf block
def test_ossec_ar_block_never_fires_on_its_own(lab):
    xml = render_ossec_ar(lab)
    lines = xml.strip().splitlines()
    root = ET.fromstring("\n".join(lines[1:-1]))  # noqa: S314 - our own rendered text
    ar = root.find("active-response")
    assert ar.findtext("command") == "hpsoc-nft-block"
    assert ar.findtext("rules_group") == AR_NEVER_GROUP
    assert ar.find("level") is None and ar.find("rules_id") is None
    assert root.find("command").findtext("timeout_allowed") == "no"
    rules = ET.parse(RULES_XML).getroot()  # noqa: S314 - the project's own rules file
    groups = " ".join(g.text or "" for g in rules.iter("group"))
    groups += " " + " ".join(g.get("name", "") for g in rules.iter("group"))
    assert AR_NEVER_GROUP not in groups


# ------------------------------------------------------------------ stages
def test_deploy_response_stage(ctx):
    steps = [s for s in build_stage("deploy-response", ctx) if isinstance(s, Cmd)]
    runs = [s.argv[-1].rsplit("/", 1)[-1] for s in steps if s.argv[3] == "run"]
    assert runs == ["response_install_manager.sh", "response_install_honeypot.sh"]
    assert {s.argv[2] for s in steps} == {"hpsoc-wazuh", "hpsoc-honeypot"}


def test_block_test_stage_order_and_targets(ctx):
    steps = [s for s in build_stage("block-test", ctx) if isinstance(s, Cmd)]
    runs = [(s.argv[2], s.argv[-1].rsplit("/", 1)[-1]) for s in steps if s.argv[3] == "run"]
    assert runs == [
        ("hpsoc-honeypot", "block_test_pre.sh"),
        ("hpsoc-attacker", "probe_before.sh"),
        ("hpsoc-wazuh", "block_test_manager.sh"),
        ("hpsoc-honeypot", "block_test_check.sh"),
        ("hpsoc-attacker", "probe_blocked.sh"),
        ("hpsoc-honeypot", "block_test_expiry.sh"),
        ("hpsoc-attacker", "probe_after.sh"),
        ("hpsoc-wazuh", "block_test_manager_post.sh"),
    ]
    assert not any(s.argv[3] == "copyfrom" for s in steps)
    assert all(s.capture for s in steps if s.argv[3] == "run")


def test_new_scripts_are_allowed_and_exist():
    for name in (
        "response_install_manager.sh", "response_install_honeypot.sh", "block_test_manager.sh",
        "block_test_manager_post.sh", "block_test_pre.sh", "block_test_check.sh",
        "block_test_expiry.sh", "probe_before.sh", "probe_blocked.sh", "probe_after.sh",
    ):  # fmt: skip
        assert name in GUEST_SCRIPTS and (GUEST / name).is_file()


# ------------------------------------------------------------------ guest script safety
def _src(name: str) -> str:
    return (GUEST / name).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "name, host",
    [
        ("response_install_manager.sh", "hpsoc-wazuh"),
        ("block_test_manager.sh", "hpsoc-wazuh"),
        ("block_test_manager_post.sh", "hpsoc-wazuh"),
        ("response_install_honeypot.sh", "hpsoc-honeypot"),
        ("block_test_pre.sh", "hpsoc-honeypot"),
        ("block_test_check.sh", "hpsoc-honeypot"),
        ("block_test_expiry.sh", "hpsoc-honeypot"),
        ("probe_before.sh", "hpsoc-attacker"),
        ("probe_blocked.sh", "hpsoc-attacker"),
        ("probe_after.sh", "hpsoc-attacker"),
    ],
)
def test_each_script_refuses_the_wrong_host(name, host):
    assert f'[[ "$(hostname)" == {host} ]] ||' in _src(name)


def test_manager_install_tests_config_before_restart_and_restores_on_failure():
    s = _src("response_install_manager.sh")
    assert s.index("wazuh-analysisd -t") < s.index("systemctl restart wazuh-manager")
    assert 'cp -p "$OSSEC.hpsoc-pre-response" "$OSSEC"' in s
    assert "awk -v b=" in s  # the managed block is replaced, never appended twice
    assert '[[ "$AGENT" != 000 ]]' in s  # never the manager itself


def test_no_script_writes_to_nftables_directly():
    """Only nft_block.py (run by Wazuh) may add to the set; the scripts only list it."""
    for name in (p.name for p in GUEST.glob("*.sh")):
        s = _src(name)
        assert not re.search(r"nft (add|delete|flush|insert|replace)", s), name


def test_block_requests_only_go_to_the_checked_honeypot_agent():
    s = _src("block_test_manager.sh")
    assert s.count("/var/ossec/bin/agent_control -b") == 1
    assert '/var/ossec/bin/agent_control -b "$ip" -f "$AR" -u "$AGENT"' in s
    assert (
        'grep -q "Name:.*$(j honeypot_name)" <<<"$(/var/ossec/bin/agent_control -i "$AGENT")"' in s
    )
    assert "SYNTHETIC block-test input" in s


def test_new_scripts_never_pipe_into_grep_q():
    """With pipefail, `cmd | grep -q` can fail when grep exits early (SIGPIPE): a false
    'block gone' in the expiry loop. The new scripts grep captured output instead."""
    for name in (
        "response_install_manager.sh", "response_install_honeypot.sh", "block_test_manager.sh",
        "block_test_manager_post.sh", "block_test_pre.sh", "block_test_check.sh",
        "block_test_expiry.sh",
    ):  # fmt: skip
        assert not re.search(r"\|\s*grep -q", _src(name)), name


def test_honeypot_install_self_test_requires_refusal_and_unchanged_nft():
    s = _src("response_install_honeypot.sh")
    assert "[[ $rc -eq 1 ]]" in s and '[[ "$before" == "$after" ]]' in s


# ------------------------------------------------------------------ nft_block input shapes
@pytest.mark.parametrize(
    "msg",
    [
        {"parameters": {"alert": {"data": {"srcip": "10.66.10.101"}}}},
        {"parameters": {"alert": {"data": {"src_ip": "10.66.10.101"}}}},
        {"parameters": {"alert": {"srcip": "10.66.10.101"}}},
    ],
)
def test_nft_block_extracts_the_ip_from_known_shapes(msg):
    assert nft_block.extract_ip(msg) == "10.66.10.101"


def test_nft_block_refusal_keeps_the_raw_message(tmp_path):
    rec = nft_block.handle(
        {"command": "add", "parameters": {"alert": {}}},
        {"subnet": "10.66.10.0/24", "block_seconds": 120, "allowlist": set()},
        lambda argv: 0,
    )
    assert rec["action"] == "refused" and '"command": "add"' in rec["input"]


# ------------------------------------------------------------------ probe
def _bt(tmp_path, lab):
    p = tmp_path / "bt.json"
    p.write_text(json.dumps(render_response_configs(lab)["block_test"]), encoding="utf-8")
    c = tmp_path / "attack_config.json"
    from hpsoc_infra.render import render_attack_config

    c.write_text(render_attack_config(lab, "Abcdefgh1234"), encoding="utf-8")
    return c, p


def test_probe_reports_blocked_on_timeout_and_open_on_connect(monkeypatch, lab):
    class S:
        def close(self):
            pass

    def fake(scope, src, dst, port, timeout):
        if src == "10.66.10.101":
            raise TimeoutError
        return S()

    monkeypatch.setattr(probe_mod.net, "bound_socket", fake)
    assert probe_mod.probe(None, "10.66.10.101", lab.honeypot_ip, 22) == "blocked"
    assert probe_mod.probe(None, "10.66.10.102", lab.honeypot_ip, 22) == "open"


def test_probe_main_exit_code_follows_expectations(monkeypatch, tmp_path, lab, capsys):
    c, p = _bt(tmp_path, lab)
    monkeypatch.setattr(
        probe_mod,
        "probe",
        lambda scope, src, dst, port: "blocked" if src.endswith(".101") else "open",
    )
    args = ["--config", str(c), "--block-test", str(p), "--expect"]
    assert probe_mod.main([*args, "target=blocked", "control=open"]) == 0
    assert probe_mod.main([*args, "target=open", "control=open"]) == 1
    out = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert {o["dst"] for o in out} == {f"{lab.honeypot_ip}:22"}


def test_probe_goes_through_the_guard(lab, tmp_path):
    """A probe to anything but the honeypot is refused before a socket is opened."""
    from attacksim.guard import TargetError
    from attacksim.run_all import build_scope, load_config

    c, _ = _bt(tmp_path, lab)
    scope = build_scope(load_config(c))
    with pytest.raises(TargetError):
        probe_mod.probe(scope, "10.66.10.101", lab.manager_ip, 22)
