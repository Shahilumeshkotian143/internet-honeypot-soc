"""Phase 4 on the host: responder.py (dry-run default, allow-list, level, subnet, expiry, cap,
audit log, apply command shape) and nft_block.py (re-checks, nft argv, no shell).

All alerts here are synthetic, written for these tests. No process is started: --apply is
exercised only with a fake executor, and nft only with a fake runner. Behaviour on the lab VMs
is NOT TESTED by this file.
"""

from __future__ import annotations

import io
import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from hpsoc_infra.config import PROJECT_ROOT

from response import nft_block, responder
from response.responder import Config, ConfigError, Responder
from tools import responder_dry_run

T0 = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
SUBNET = "10.66.10.0/24"
ALLOW = frozenset({"10.66.10.10", "10.66.10.20", "10.66.10.100"})
ATTACKER = "10.66.10.101"


def alert(src: str | None, level: int = 10, rule: int = 100101, dt: float = 0.0, key="src_ip"):
    ts = (T0 + timedelta(seconds=dt)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"
    data = {key: src} if src is not None else {}
    return {"timestamp": ts, "id": f"{dt}", "rule": {"id": str(rule), "level": level}, "data": data}


def cfg(**over) -> Config:
    base = {"subnet": SUBNET, "allowlist": ALLOW, "min_level": 10, "block_seconds": 600}
    base.update(over)
    return Config(**base)


def fail_exec(argv):
    raise AssertionError(f"executor called in dry-run: {argv}")


# ------------------------------------------------------------------ responder decisions
def test_dry_run_is_the_default_and_never_executes(tmp_path):
    r = Responder(cfg(), executor=fail_exec)
    assert r.apply is False and r.mode == "dry_run"
    d = r.process([alert(ATTACKER)], tmp_path / "audit.jsonl")
    assert d[0]["action"] == "would_block" and d[0]["mode"] == "dry_run"


def test_cli_without_apply_is_dry_run(tmp_path, monkeypatch):
    monkeypatch.setattr(responder, "run_command", fail_exec)
    c = tmp_path / "c.json"
    c.write_text(json.dumps(responder_dry_run.config_dict(cfg())), encoding="utf-8")
    a = tmp_path / "alerts.json"
    a.write_text(json.dumps(alert(ATTACKER)) + "\n", encoding="utf-8")
    assert (
        responder.main(["--config", str(c), "--alerts", str(a), "--audit", str(tmp_path / "x")])
        == 0
    )
    rec = json.loads((tmp_path / "x").read_text(encoding="utf-8"))
    assert rec["mode"] == "dry_run" and rec["action"] == "would_block"


def test_cli_apply_without_agent_id_is_refused(tmp_path):
    c = tmp_path / "c.json"
    c.write_text(json.dumps(responder_dry_run.config_dict(cfg())), encoding="utf-8")
    a = tmp_path / "alerts.json"
    a.write_text("", encoding="utf-8")
    rc = responder.main(
        ["--config", str(c), "--alerts", str(a), "--audit", str(tmp_path / "x"), "--apply"]
    )
    assert rc == 2 and not (tmp_path / "x").exists()


@pytest.mark.parametrize(
    "a, action",
    [
        (alert(None), "skip_no_source"),
        (alert("not-an-ip"), "refuse_outside_lab"),
        (alert(ATTACKER, level=9), "skip_below_level"),
        (alert("192.168.1.50"), "refuse_outside_lab"),
        (alert("8.8.8.8", level=15), "refuse_outside_lab"),
        (alert("10.66.10.0"), "refuse_outside_lab"),  # network address
        (alert("10.66.10.255"), "refuse_outside_lab"),  # broadcast
        (alert("10.66.10.10"), "skip_allowlisted"),  # manager
        (alert("10.66.10.20"), "skip_allowlisted"),  # honeypot
        (alert("10.66.10.100", level=12), "skip_allowlisted"),  # test identity
        (alert(ATTACKER, key="srcip"), "would_block"),  # agent_control / AR field name
        (alert("10.66.10.101; rm -rf /"), "refuse_outside_lab"),
    ],
)
def test_decision_table(a, action, tmp_path):
    d = Responder(cfg(), executor=fail_exec).decide(a)
    assert d["action"] == action, d


def test_level_threshold_is_inclusive():
    r = Responder(cfg(min_level=10), executor=fail_exec)
    assert r.decide(alert(ATTACKER, level=10))["action"] == "would_block"


def test_one_block_per_source_until_it_expires_then_again():
    r = Responder(cfg(block_seconds=600), executor=fail_exec)
    acts = [r.decide(alert(ATTACKER, dt=t))["action"] for t in (0, 10, 599.9, 600.0, 650)]
    assert acts == [
        "would_block",
        "skip_already_blocked",
        "skip_already_blocked",
        "would_block",  # the first block expired at exactly 600 s
        "skip_already_blocked",
    ]


def test_expiry_is_recorded_on_the_decision():
    d = Responder(cfg(block_seconds=600), executor=fail_exec).decide(alert(ATTACKER))
    assert d["expires"] == "2026-12-27T12:10:00.000000Z"


def test_block_cap_limits_blocks_per_invocation():
    r = Responder(cfg(max_blocks=2), executor=fail_exec)
    acts = [r.decide(alert(f"10.66.10.{n}"))["action"] for n in (101, 102, 103)]
    assert acts == ["would_block", "would_block", "skip_block_cap"]


def test_audit_log_has_one_json_line_per_alert_and_appends(tmp_path):
    p = tmp_path / "audit" / "a.jsonl"
    alerts = [alert(ATTACKER), alert("10.66.10.100"), alert(ATTACKER, level=3)]
    Responder(cfg(), executor=fail_exec).process(alerts, p)
    Responder(cfg(), executor=fail_exec).process(alerts[:1], p)
    recs = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]
    assert [r["action"] for r in recs] == [
        "would_block",
        "skip_allowlisted",
        "skip_below_level",
        "would_block",
    ]
    for r in recs:
        assert {
            "decided_at",
            "mode",
            "alert_ts",
            "rule_id",
            "level",
            "src_ip",
            "action",
            "reason",
        } <= set(r)


def test_apply_sends_only_the_agent_control_command_to_the_honeypot_agent():
    calls = []

    def fake(argv):
        calls.append(argv)
        return 0, "ok"

    r = Responder(cfg(honeypot_agent_id="001"), apply=True, executor=fake)
    d = r.decide(alert(ATTACKER))
    assert d["action"] == "blocked" and d["mode"] == "apply"
    assert calls == [
        [responder.AGENT_CONTROL, "-b", ATTACKER, "-f", "hpsoc-nft-block0", "-u", "001"]
    ]
    # allow-listed and outside-lab sources never reach the executor, even in apply mode
    r.decide(alert("10.66.10.100"))
    r.decide(alert("8.8.8.8"))
    assert len(calls) == 1


def test_apply_failure_is_audited_and_does_not_count_as_active():
    r = Responder(cfg(honeypot_agent_id="001"), apply=True, executor=lambda argv: (1, "no agent"))
    assert r.decide(alert(ATTACKER))["action"] == "block_failed"
    assert ATTACKER not in r.active


def test_agent_control_argv_rechecks_its_input():
    c = cfg(honeypot_agent_id="001")
    for bad in ("10.66.10.100", "8.8.8.8", "10.66.10.101 -u 002", ""):
        with pytest.raises(ConfigError):
            responder.agent_control_argv(c, bad)
    with pytest.raises(ConfigError):
        responder.agent_control_argv(cfg(), ATTACKER)  # no agent id


@pytest.mark.parametrize(
    "over",
    [
        {"subnet": "8.8.8.0/24"},
        {"min_level": 0},
        {"block_seconds": 5},
        {"block_seconds": 10**6},
        {"max_blocks": 0},
        {"honeypot_agent_id": "001; id"},
        {"ar_command": "../bin/x"},
        {"allowlist": frozenset({"bogus"})},
    ],
)
def test_config_rejects_unsafe_values(over):
    with pytest.raises(ValueError):
        cfg(**over)


def test_state_keeps_only_active_blocks(tmp_path):
    r = Responder(cfg(block_seconds=600), executor=fail_exec)
    r.decide(alert(ATTACKER))
    r.decide(alert("10.66.10.102", dt=500))
    st = tmp_path / "state.json"
    r.save_state(st, T0 + timedelta(seconds=700))  # 101 expired at 600, 102 active until 1100
    assert json.loads(st.read_text(encoding="utf-8"))["active"] == {
        "10.66.10.102": "2026-12-27T12:18:20.000000Z"
    }
    r2 = Responder(cfg(block_seconds=600), executor=fail_exec)
    r2.load_state(st, T0 + timedelta(seconds=700))
    assert r2.decide(alert("10.66.10.102", dt=800))["action"] == "skip_already_blocked"
    assert r2.decide(alert(ATTACKER, dt=800))["action"] == "would_block"


def test_read_alerts_window_and_junk(tmp_path):
    p = tmp_path / "a.json"
    lines = [json.dumps(alert(ATTACKER, dt=t)) for t in (-100, 0, 50, 200)] + ["{not json", ""]
    p.write_text("\n".join(lines), encoding="utf-8")
    got = responder.read_alerts(p, T0, T0 + timedelta(seconds=60))
    assert [a["id"] for a in got] == ["0", "50"]
    assert len(responder.read_alerts(p, None, None)) == 4


# ------------------------------------------------------------------ host dry-run tool
def test_dry_run_tool_builds_the_plan_allowlist(lab):
    c = responder_dry_run.build_config(lab, {"MGMT_IP": "10.66.10.5"})
    assert c.allowlist == {lab.manager_ip, lab.honeypot_ip, lab.allowlist_test_ip, "10.66.10.5"}
    assert c.subnet == str(lab.subnet) and c.min_level == 10
    assert not c.honeypot_agent_id  # the dry-run config cannot be used for --apply


def test_dry_run_tool_replays_only_the_runs_span_and_passes_its_checks(tmp_path, lab, monkeypatch):
    monkeypatch.setattr(responder, "run_command", fail_exec)
    run = tmp_path / "20261227T120000Z-attack-run"
    run.mkdir()
    steps = [
        {"scenario": "s", "step": "1", "src_ip": ATTACKER, "expected_rules": [100101],
         "start": "2026-12-27T12:00:00.000000Z", "end": "2026-12-27T12:00:30.000000Z"},
        {"scenario": "a", "step": "1", "src_ip": lab.allowlist_test_ip, "expected_rules": [100100],
         "start": "2026-12-27T12:01:00.000000Z", "end": "2026-12-27T12:01:05.000000Z"},
    ]  # fmt: skip
    (run / "manifest.jsonl").write_text("\n".join(json.dumps(s) for s in steps), encoding="utf-8")
    alerts = [
        alert("10.66.10.103", dt=-3600),  # an earlier run: outside the span, ignored
        alert(ATTACKER, dt=10),
        alert(ATTACKER, dt=20),
        alert(lab.allowlist_test_ip, level=12, dt=62),
    ]
    (run / "alerts.json").write_text("\n".join(json.dumps(a) for a in alerts), encoding="utf-8")
    out = tmp_path / "out"
    assert responder_dry_run.main([str(run), "--out", str(out)]) == 0
    s = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert s["by_action"] == {"would_block": 1, "skip_already_blocked": 1, "skip_allowlisted": 1}
    assert "10.66.10.103" not in s["per_source"]
    assert all(c["pass"] for c in s["checks"])
    assert {json.loads(x)["mode"] for x in (out / "audit.jsonl").read_text().splitlines()} == {
        "dry_run"
    }


def test_dry_run_checks_fail_if_an_allowlisted_source_would_be_blocked(lab):
    c = responder_dry_run.build_config(lab, {})
    bad = [{"mode": "dry_run", "action": "would_block", "src_ip": lab.honeypot_ip, "level": 12}]
    res = {name: ok for name, ok, _ in responder_dry_run.checks(c, bad, [])}
    assert res["no allow-listed source would be blocked"] is False


# ------------------------------------------------------------------ nft_block.py (honeypot)
NFT_CFG = {"subnet": SUBNET, "block_seconds": 3600, "allowlist": sorted(ALLOW)}


def ar(command: str, ip: str, key: str = "srcip") -> dict:
    return {"version": 1, "command": command, "parameters": {"alert": {"data": {key: ip}}}}


def run_nft(tmp_path: Path, msg, cfg_obj=NFT_CFG):
    calls = []
    conf = tmp_path / "conf.json"
    conf.write_text(json.dumps(cfg_obj), encoding="utf-8")
    log = tmp_path / "ar.log"
    line = msg if isinstance(msg, str) else json.dumps(msg)
    rc = nft_block.main(io.StringIO(line + "\n"), conf, log, lambda argv: calls.append(argv) or 0)
    recs = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    return rc, calls, recs[-1]


def test_nft_block_adds_with_timeout_as_an_argument_list(tmp_path):
    rc, calls, rec = run_nft(tmp_path, ar("add", ATTACKER))
    assert rc == 0 and rec["action"] == "blocked"
    assert calls == [
        [
            "/usr/sbin/nft",
            "add",
            "element",
            "inet",
            "hpsoc",
            "blocklist",
            "{ 10.66.10.101 timeout 3600s }",
        ]
    ]


def test_nft_block_delete(tmp_path):
    rc, calls, rec = run_nft(tmp_path, ar("delete", ATTACKER, key="src_ip"))
    assert rc == 0 and rec["action"] == "unblocked"
    assert calls[0][1] == "delete" and calls[0][-1] == "{ 10.66.10.101 }"


@pytest.mark.parametrize(
    "msg, reason",
    [
        (ar("add", "10.66.10.20"), "allow-listed"),
        (ar("add", "10.66.10.100"), "allow-listed"),
        (ar("add", "8.8.8.8"), "not a host address"),
        (ar("add", "10.66.10.255"), "not a host address"),
        (ar("add", "10.66.10.101 }; flush ruleset; {"), "not an IPv4 address"),
        (ar("add", ""), "not an IPv4 address"),
        ("not json", "bad input"),
        ("[1, 2]", "bad input"),
    ],
)
def test_nft_block_refuses_without_calling_nft(tmp_path, msg, reason):
    rc, calls, rec = run_nft(tmp_path, msg)
    assert rc == 1 and calls == [] and rec["action"] == "refused" and reason in rec["reason"]


def test_nft_block_ignores_other_commands(tmp_path):
    rc, calls, rec = run_nft(tmp_path, ar("check_keys", ATTACKER))
    assert rc == 0 and calls == [] and rec["action"] == "ignored"


@pytest.mark.parametrize(
    "bad_cfg",
    [
        {"subnet": "8.8.8.0/24", "block_seconds": 3600},
        {"subnet": SUBNET, "block_seconds": 1},
        {"subnet": SUBNET},
    ],
)
def test_nft_block_refuses_with_a_bad_config(tmp_path, bad_cfg):
    rc, calls, rec = run_nft(tmp_path, ar("add", ATTACKER), bad_cfg)
    assert rc == 1 and calls == [] and rec["reason"].startswith("config")


def test_nft_block_set_exists_in_the_honeypot_firewall_template():
    nft = (PROJECT_ROOT / "infra" / "templates" / "honeypot.nft.tmpl").read_text(encoding="utf-8")
    assert "set blocklist" in nft and "flags timeout" in nft
    assert "ip saddr @blocklist drop" in nft
    # the drop comes before established traffic is accepted, so a block cuts live sessions too
    assert nft.index("ip saddr @blocklist drop") < nft.index("ct state established,related accept")


def test_response_code_never_uses_a_shell():
    for f in ("responder.py", "nft_block.py"):
        src = (PROJECT_ROOT / "response" / f).read_text(encoding="utf-8")
        assert "shell=True" not in src and "os.system" not in src
    assert subprocess.run is not None  # processes are refused by conftest in this module
