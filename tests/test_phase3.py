"""Phase 3 on the host: rules <-> catalog <-> scenarios, attacksim safety, honeypot logging,
validation logic, logtest judging, and the new build stages. No process or network is used.

Everything here is a host-side test. Real behaviour on the VMs is NOT TESTED by this file:
only the deploy stages (real wazuh-logtest) and recorded attack runs show that.
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta

import pytest
from hpsoc_infra import hostverify, samples
from hpsoc_infra.config import PROJECT_ROOT
from hpsoc_infra.guards import GuardError, check_argv, check_copyfrom_destination
from hpsoc_infra.plan import Check, Cmd, build_stage
from hpsoc_infra.render import (
    RenderError,
    ensure_fake_password,
    render_attack_config,
    render_cowrie_cfg,
    render_payload,
    render_userdb,
)

from attacksim import guard, net, scenarios
from attacksim.manifest import Manifest
from attacksim.run_all import build_scope, load_config
from honeypot import httppot
from tools import validate_run

RULES_XML = PROJECT_ROOT / "wazuh" / "rules" / "hpsoc_rules.xml"
CATALOG = PROJECT_ROOT / "detections" / "catalog.toml"
ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def xml_rules() -> dict[int, ET.Element]:
    # A Wazuh rules file has several top-level <group> elements: wrap it to parse.
    # Our own file, in the repo (not untrusted input).
    root = ET.fromstring("<root>" + RULES_XML.read_text(encoding="utf-8") + "</root>")  # noqa: S314
    return {int(r.get("id")): r for r in root.iter("rule")}


def catalog() -> list[dict]:
    return tomllib.loads(CATALOG.read_text(encoding="utf-8"))["rule"]


# ---------------------------------------------------------------- rules <-> catalog
def test_rules_xml_parses_and_ids_unique_in_custom_range():
    text = RULES_XML.read_text(encoding="utf-8")
    ids = [int(x) for x in re.findall(r'<rule id="(\d+)"', text)]
    assert len(ids) == len(set(ids))
    assert all(100000 <= i <= 120000 for i in ids)  # Wazuh custom rule range
    assert set(ids) == set(xml_rules())


def test_catalog_matches_rules_xml_one_to_one():
    assert sorted(int(r["id"]) for r in catalog()) == sorted(xml_rules())


def test_at_least_ten_detections_each_with_attack_ids_matching_xml():
    rules = xml_rules()
    det = [r for r in catalog() if r["kind"] == "detection"]
    assert len(det) >= 10
    for r in catalog():
        assert r["kind"] in {"base", "detection"}
        assert all(ATTACK_RE.match(t) for t in r["attack"]), r
        if r["kind"] == "detection":
            assert r["attack"], r  # raw telemetry base rules may carry no technique
        xml_ids = [m.text for m in rules[int(r["id"])].iter("id")]
        assert sorted(xml_ids) == sorted(r["attack"]), r["id"]


def test_rule_references_point_at_defined_rules():
    rules = xml_rules()
    for rid, el in rules.items():
        for tag in ("if_sid", "if_matched_sid"):
            for ref in el.iter(tag):
                assert int(ref.text) in rules, (rid, tag, ref.text)
                assert int(ref.text) < rid, "a parent must be defined before its child"


def test_frequency_rules_have_timeframe_and_same_source():
    for rid, el in xml_rules().items():
        if el.get("frequency"):
            assert el.get("timeframe"), rid
            assert any(f.text == "src_ip" for f in el.iter("same_field")), rid


# ---------------------------------------------------------------- scenarios <-> catalog
def test_every_catalog_scenario_exists():
    names = {n for n, _ in scenarios.SCENARIOS}
    for r in catalog():
        assert r["scenario"] in names, r


def test_scenario_expectations_use_only_catalog_rules():
    ids = {int(r["id"]) for r in catalog()}
    for name, exp in scenarios.expected_rules_by_scenario().items():
        assert exp <= ids, name


def test_each_detection_is_expected_by_its_own_scenario():
    exp = scenarios.expected_rules_by_scenario()
    for r in catalog():
        if int(r["id"]) == 100119:
            continue  # level 2: never in alerts.json (documented in the catalog note)
        assert int(r["id"]) in exp[r["scenario"]], r


def test_steps_expect_the_child_rule_not_its_parent():
    # Wazuh writes one alert per event (the deepest match): a step listing a parent and
    # one of its children would always report the parent NOT TRIGGERED.
    parents = {}
    for rid, el in xml_rules().items():
        for ref in el.iter("if_sid"):
            parents[rid] = int(ref.text)
    for _, _, exp in scenarios.POST_LOGIN_COMMANDS:
        assert not any(parents.get(e) in exp for e in exp), exp
    for *_, exp in scenarios.WEB_PROBES:
        assert not any(parents.get(e) in exp for e in exp), exp


# ---------------------------------------------------------------- attacksim guard
@pytest.fixture()
def scope():
    return guard.Scope("10.66.10.20", "10.66.10.0/24", ("10.66.10.101", "10.66.10.100"), (22, 80))


@pytest.mark.parametrize(
    "src, dst, port",
    [
        ("10.66.10.101", "10.66.10.10", 22),  # the manager is not a target
        ("10.66.10.101", "192.168.0.1", 22),  # home LAN
        ("10.66.10.101", "8.8.8.8", 80),  # internet
        ("10.66.10.101", "10.66.10.20", 443),  # port not allowed
        ("10.66.10.150", "10.66.10.20", 22),  # source not ours
        ("10.66.10.101", "not-an-ip", 22),
    ],
)
def test_guard_refuses_everything_but_the_honeypot(scope, src, dst, port):
    with pytest.raises(guard.TargetError):
        guard.check(scope, src, dst, port)


def test_guard_allows_honeypot(scope):
    guard.check(scope, "10.66.10.101", "10.66.10.20", 22)


@pytest.mark.parametrize(
    "target, subnet, sources",
    [
        ("8.8.8.8", "8.8.8.0/24", ("8.8.8.9",)),  # public subnet
        ("10.66.11.20", "10.66.10.0/24", ("10.66.10.101",)),  # target outside
        ("10.66.10.20", "10.66.10.0/24", ("192.168.0.110",)),  # source outside
        ("10.66.10.20", "10.66.10.0/24", ("10.66.10.20",)),  # source == target
    ],
)
def test_scope_rejects_bad_configuration(target, subnet, sources):
    with pytest.raises(guard.TargetError):
        guard.Scope(target, subnet, sources, (22,))


def test_network_helpers_check_before_connecting(scope, monkeypatch):
    import socket

    def boom(*a, **k):
        raise AssertionError("socket opened before the guard refused")

    monkeypatch.setattr(socket, "socket", boom)
    with pytest.raises(guard.TargetError):
        net.bound_socket(scope, "10.66.10.101", "10.66.10.10", 22, 1)
    with pytest.raises(guard.TargetError):
        net.http_request(scope, "10.66.10.101", "1.1.1.1", 80, "GET", "/")
    with pytest.raises(guard.TargetError):
        net.syn_burst(scope, "10.66.10.101", "10.66.10.20", [22, 443], 100)


def test_telnet_negotiate_refuses_do_accepts_will_strips_sb():
    data = bytes([255, 253, 24, 255, 251, 1]) + b"lo" + bytes([255, 250, 24, 1, 255, 240]) + b"gin:"
    text, replies = net.telnet_negotiate(data)
    assert text == b"login:"
    assert replies == bytes([255, 252, 24, 255, 253, 1])


def test_rendered_attack_config_builds_a_scope_limited_to_the_honeypot(lab, tmp_path):
    p = tmp_path / "attack_config.json"
    p.write_text(render_attack_config(lab, "Abcdefgh1234"), encoding="utf-8")
    cfg = load_config(p)
    sc = build_scope(cfg)
    assert sc.target == lab.honeypot_ip
    assert set(sc.sources) <= set(lab.clone("attacker").aliases)
    assert cfg["sources"]["allowlist_check"] == lab.allowlist_test_ip
    srcs = [v for k, v in cfg["sources"].items() if k != "allowlist_check"]
    assert len(srcs) == len(set(srcs))  # one identity per scenario
    assert lab.allowlist_test_ip not in srcs
    assert {n for n, _ in scenarios.SCENARIOS} == set(cfg["sources"])


# ---------------------------------------------------------------- manifest
def test_manifest_records_step_with_times_and_errors(tmp_path):
    t = iter(datetime(2026, 12, 27, 12, 0, s, tzinfo=UTC) for s in range(10))
    m = Manifest(tmp_path / "manifest.jsonl", "r1", clock=lambda: next(t))
    with m.step("s", "ok", "10.66.10.101", "10.66.10.20", [100101, 100100], "d") as out:
        out["result"] = "auth_failed"
    with pytest.raises(ValueError), m.step("s", "bad", "10.66.10.101", "10.66.10.20", [1], "d"):
        raise ValueError("x")
    lines = [json.loads(x) for x in (tmp_path / "manifest.jsonl").read_text().splitlines()]
    assert lines[0]["expected_rules"] == [100100, 100101]
    assert lines[0]["start"] == "2026-12-27T12:00:00.000000Z"
    assert lines[0]["end"] == "2026-12-27T12:00:01.000000Z"
    assert lines[1]["result"].startswith("error: ValueError")


# ---------------------------------------------------------------- HTTP honeypot
def test_httppot_record_decodes_and_builds_inspect():
    rec = httppot.build_record(
        ("10.66.10.108", 40000),
        "GET",
        "/cgi-bin/x?q=%24%7Bjndi%3Aldap%3A%2F%2Fa%7D",
        {"host": "h", "user-agent": "() { :; }; /bin/id"},
        b"",
        404,
        datetime(2026, 12, 27, tzinfo=UTC),
    )
    assert rec["hpsoc_sensor"] == "httppot" and rec["src_ip"] == "10.66.10.108"
    assert rec["query"] == "q=${jndi:ldap://a}"
    assert "user-agent=() { :; }; /bin/id" in rec["inspect"]
    assert "host=" not in rec["inspect"]
    assert rec["timestamp"] == "2026-12-27T00:00:00.000000Z"


def test_httppot_record_clips_long_fields():
    rec = httppot.build_record(("10.66.10.1", 1), "POST", "/", {}, b"a" * 10000, 404)
    assert len(rec["body"]) < 2100 and rec["body"].endswith("[truncated]")


@pytest.mark.parametrize(
    "method, path, status",
    [
        ("POST", "/admin/login", 401),
        ("POST", "/wp-login.php", 401),
        ("GET", "/", 200),
        ("GET", "/admin/login?x=1", 200),
        ("GET", "/.env", 404),
        ("POST", "/upload", 404),
    ],
)
def test_httppot_status(method, path, status):
    assert httppot.choose_status(method, path) == status


def test_httppot_sample_field_names_match_real_records():
    real = httppot.build_record(("10.66.10.1", 1), "GET", "/", {}, b"", 200)
    for s in samples.build_samples():
        rec = json.loads(s["log"])
        if rec.get("hpsoc_sensor") == "httppot":
            assert set(rec) == set(real), s["group"]


# ---------------------------------------------------------------- samples + logtest judge
def test_samples_expect_only_defined_rules_and_cover_all():
    rules = set(xml_rules())
    seen = set()
    for s in samples.build_samples():
        assert set(s["expect"]) <= rules
        seen |= set(s["expect"])
        json.loads(s["log"])
    assert seen == rules  # every rule has at least one logtest sample


def test_sample_sources_never_overlap_attacksim_identities(lab):
    sim = set(lab.clone("attacker").aliases) | {lab.clone("attacker").ip}
    for s in samples.build_samples():
        assert json.loads(s["log"])["src_ip"] not in sim


def _logtest_output(ids: list[int | None]) -> str:
    """Synthetic wazuh-logtest output in the documented 4.x layout, written for this test.
    Matching the real 4.14.12 output is checked only when deploy-wazuh runs."""
    out = ["Type one log per line\n"]
    for rid in ids:
        out.append("**Phase 1: Completed pre-decoding.\n\tfull event: '{...}'\n\n")
        out.append("**Phase 2: Completed decoding.\n\tname: 'json'\n\n")
        if rid is not None:
            out.append(f"**Phase 3: Completed filtering (rules).\n\tid: '{rid}'\n\tlevel: '5'\n")
            out.append("**Alert to be generated.\n\n")
    return "".join(out)


def _ideal_ids(sm: list[dict]) -> list[int]:
    ids, last = [], {}
    for s in sm:
        g = s["group"]
        exp = s["expect"]
        k = last.get(g, 0)
        ids.append(exp[min(k, len(exp) - 1)])
        last[g] = k + 1
    return ids


def test_check_logtest_passes_when_every_group_sees_its_rules():
    sm = samples.build_samples()
    findings = hostverify.check_logtest(_logtest_output(_ideal_ids(sm)), sm)
    assert hostverify.all_ok(findings), [f for f in findings if not f.ok]


def test_check_logtest_fails_on_missing_rule_and_on_count_mismatch():
    sm = samples.build_samples()
    ids = _ideal_ids(sm)
    i = next(k for k, s in enumerate(sm) if s["group"] == "cmd_miner")
    ids[i] = 100105  # miner command only matched the base rule
    f = hostverify.check_logtest(_logtest_output(ids), sm)
    bad = [x for x in f if not x.ok]
    assert [x.check for x in bad] == ["logtest_cmd_miner"]
    assert "MISSING [100111]" in bad[0].detail
    f = hostverify.check_logtest(_logtest_output(ids[:-1]), sm)
    assert not hostverify.all_ok(f) and f[0].check == "logtest_event_count"


def test_parse_logtest_no_rule_is_none():
    assert hostverify.parse_logtest(_logtest_output([None, 100100])) == [None, 100100]


# ---------------------------------------------------------------- validate_run
def _alert(rid: int, src: str, ts: datetime) -> str:
    return json.dumps(
        {
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
            "rule": {"id": str(rid), "level": 10},
            "data": {"src_ip": src},
        }
    )


def test_validate_marks_validated_not_triggered_not_tested():
    t0 = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
    manifest = [
        {
            "scenario": "ssh_bruteforce",
            "step": "a1",
            "src_ip": "10.66.10.101",
            "expected_rules": [100100, 100101],
            "start": "2026-12-27T12:00:00.000000Z",
            "end": "2026-12-27T12:00:01.000000Z",
            "result": "auth_failed",
        }
    ]
    alerts_text = "\n".join(
        [
            _alert(100100, "10.66.10.101", t0 + timedelta(seconds=1)),
            _alert(100101, "10.66.10.999", t0 + timedelta(seconds=1)),  # wrong source
            _alert(100208, "10.66.10.109", t0 + timedelta(seconds=2)),  # nobody expected it
        ]
    )
    alerts = []
    for line in alerts_text.splitlines():
        a = json.loads(line)
        alerts.append(
            validate_run.Alert(
                int(a["rule"]["id"]), 10, a["data"]["src_ip"], validate_run.parse_ts(a["timestamp"])
            )
        )
    res = validate_run.validate(catalog(), manifest, alerts)
    st = {r["id"]: r["status"] for r in res["rules"]}
    assert st[100100] == "VALIDATED"
    assert st[100101] == "NOT TRIGGERED"
    assert st[100208] == "NOT TESTED"
    assert res["hpsoc_rules_alerting_without_expectation"] == [100208]


def test_validate_time_window_excludes_late_alerts():
    t0 = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
    manifest = [
        {
            "scenario": "web_probe",
            "step": "secret_env",
            "src_ip": "10.66.10.108",
            "expected_rules": [100204],
            "start": "2026-12-27T12:00:00.000000Z",
            "end": "2026-12-27T12:00:00.500000Z",
        }
    ]
    late = validate_run.Alert(100204, 8, "10.66.10.108", t0 + timedelta(seconds=300))
    res = validate_run.validate(catalog(), manifest, [late])
    assert {r["id"]: r["status"] for r in res["rules"]}[100204] == "NOT TRIGGERED"


def test_validate_counts_only_alerts_inside_this_runs_span():
    """alerts.json is cumulative: an earlier run's alerts must not be counted (finding 2)."""
    t0 = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
    manifest = [
        {
            "scenario": "ssh_bruteforce",
            "step": f"a{i}",
            "src_ip": "10.66.10.101",
            "expected_rules": [100100, 100101],
            "start": (t0 + timedelta(seconds=10 * i)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "end": (t0 + timedelta(seconds=10 * i + 1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        }
        for i in range(3)
    ]
    A = validate_run.Alert
    earlier_run = [
        A(100100, 5, "10.66.10.101", t0 - timedelta(hours=1, seconds=i)) for i in range(42)
    ]
    earlier_run.append(A(100208, 8, "10.66.10.109", t0 - timedelta(hours=1)))  # unexpected, old
    this_run = [A(100100, 5, "10.66.10.101", t0 + timedelta(seconds=10 * i + 1)) for i in range(3)]
    this_run.append(A(100101, 10, "10.66.10.101", t0 + timedelta(seconds=21)))
    # edges: last step ends at t0+21s, so the span is [t0-5s, t0+141s]
    edge_in = A(100100, 5, "10.66.10.101", t0 + timedelta(seconds=141))
    edge_out = A(100100, 5, "10.66.10.101", t0 + timedelta(seconds=142))
    before = A(100100, 5, "10.66.10.101", t0 - timedelta(seconds=6))
    res = validate_run.validate(
        catalog(), manifest, earlier_run + this_run + [edge_in, edge_out, before]
    )
    rules = {r["id"]: r for r in res["rules"]}
    assert rules[100100]["alerts_in_run"] == 4  # 3 + edge_in; not the 42 old, edge_out, before
    assert rules[100101]["alerts_in_run"] == 1
    assert rules[100208]["alerts_in_run"] == 0
    assert rules[100208]["status"] == "NOT TESTED"
    assert res["hpsoc_rules_alerting_without_expectation"] == []  # the old 100208 is ignored
    assert res["alerts_in_run"] == 5
    assert res["alerts_in_file"] == 43 + 4 + 3
    md = validate_run.to_markdown(res, "x")
    assert "| 100100 | " in md and "| **VALIDATED** | 4 |" in md
    assert "5 of the 50 alerts" in md


def test_validate_with_empty_manifest_counts_nothing():
    t0 = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
    res = validate_run.validate(catalog(), [], [validate_run.Alert(100100, 5, "10.66.10.101", t0)])
    assert res["alerts_in_run"] == 0 and res["run_span"] is None
    assert all(r["status"] == "NOT TESTED" for r in res["rules"])


def test_parse_ts_handles_wazuh_and_manifest_forms():
    a = validate_run.parse_ts("2026-12-27T11:30:00.123+0000")
    b = validate_run.parse_ts("2026-12-27T11:30:00.123000Z")
    assert a == b


# ---------------------------------------------------------------- render
def test_userdb_holds_only_the_fake_account(lab):
    text = render_userdb(lab, "Abcdefgh1234")
    entries = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    assert entries == [f"{lab.fake_account_user}:x:Abcdefgh1234"]


@pytest.mark.parametrize("bad", ["short", "has space here", "colon:inside1", "*wildcard*12"])
def test_userdb_rejects_unsafe_passwords(lab, bad):
    with pytest.raises(RenderError):
        render_userdb(lab, bad)


def test_cowrie_cfg_uses_fake_hostname_and_private_ports(lab):
    cfg = render_cowrie_cfg(lab)
    assert f"hostname = {lab.fake_hostname}" in cfg
    assert "2222" in cfg and "2223" in cfg
    assert "@@" not in cfg


def test_fake_password_generated_once_and_reused(tmp_path):
    p = tmp_path / "state" / "fake.txt"
    a = ensure_fake_password(p)
    assert re.fullmatch(r"[A-Za-z0-9]{16}", a)
    assert ensure_fake_password(p) == a


def test_payload_never_contains_env_password(lab):
    env = PROJECT_ROOT / ".env"
    if not env.is_file():
        pytest.skip("no .env on this host")
    vals = [
        ln.split("=", 1)[1].strip()
        for ln in env.read_text(encoding="utf-8").splitlines()
        if "PASSWORD" in ln.split("=", 1)[0] and "=" in ln
    ]
    files = render_payload(lab)
    leaks = sum(1 for v in vals if v for c in files.values() if v in c)
    assert leaks == 0  # count only: the value itself is never shown


# ---------------------------------------------------------------- guards + plan
GC = ["--username", "labadmin", "--passwordfile", "<PASSWORD_FILE>"]
OUT = "/home/labadmin/hpsoc-out"


@pytest.mark.parametrize("name", ["alerts.json", "manifest.jsonl", "cowrie.json", "http.json"])
def test_copyfrom_evidence_files_accepted(lab, name):
    check_argv(["VBoxManage", "guestcontrol", "hpsoc-wazuh", "copyfrom", *GC,
                f"{OUT}/{name}", f"<RUN_DIR>\\{name}"], lab)  # fmt: skip
    runs = PROJECT_ROOT / "runs"
    check_copyfrom_destination(str(runs / "x-attack-run" / name), runs, f"{OUT}/{name}")


@pytest.mark.parametrize(
    "src, dest",
    [
        ("/etc/shadow", "<RUN_DIR>\\shadow"),
        ("/var/ossec/etc/client.keys", "<RUN_DIR>\\client.keys"),
        (f"{OUT}/../.ssh/id_rsa", "<RUN_DIR>\\id_rsa"),
        (f"{OUT}/alerts.json", "<RUN_DIR>\\other.json"),  # renamed
        (f"{OUT}/alerts.json", str(PROJECT_ROOT / "runs" / "x-verify" / "alerts.json")),
        (f"{OUT}/alerts.json", str(PROJECT_ROOT / "runs" / "x-template-cache" / "alerts.json")),
        (f"{OUT}/alerts.json", r"C:\Users\Public\x-attack-run\alerts.json"),
        ("/opt/hpsoc-offline/MANIFEST.txt",
         str(PROJECT_ROOT / "runs" / "x-attack-run" / "MANIFEST.txt")),
    ],
)  # fmt: skip
def test_copyfrom_other_sources_or_destinations_rejected(lab, src, dest):
    with pytest.raises(GuardError):
        check_argv(["VBoxManage", "guestcontrol", "hpsoc-wazuh", "copyfrom", *GC, src, dest], lab)


@pytest.mark.parametrize("script", ["wazuh_install.sh", "attack_run.sh", "collect_honeypot.sh"])
def test_new_guest_scripts_allowed_only_from_payload(lab, script):
    base = ["VBoxManage", "guestcontrol", "hpsoc-wazuh", "run", *GC, "--exe", "/usr/bin/sudo"]
    check_argv([*base, "--", "/bin/bash", f"/home/labadmin/hpsoc-payload/wazuh/{script}"], lab)
    with pytest.raises(GuardError):
        check_argv([*base, "--", "/bin/bash", f"/tmp/{script}"], lab)  # noqa: S108


def test_deploy_wazuh_runs_logtest_and_checks_it(ctx):
    steps = build_stage("deploy-wazuh", ctx)
    caps = [s.capture for s in steps if isinstance(s, Cmd)]
    assert "wazuh-install.out" in caps and "logtest.out" in caps
    assert isinstance(steps[-1], Check) and steps[-1].kind == "logtest"


def test_new_stages_touch_only_their_vms_and_never_change_hardware(ctx, lab):
    allowed = {
        "deploy-wazuh": {"hpsoc-wazuh"},
        "deploy-honeypot": {"hpsoc-honeypot"},
        "deploy-attacker": {"hpsoc-attacker"},
        "attack-run": {"hpsoc-wazuh", "hpsoc-honeypot", "hpsoc-attacker"},
    }
    for stage, vms in allowed.items():
        for s in build_stage(stage, ctx):
            if isinstance(s, Cmd):
                assert s.argv[1] == "guestcontrol", (stage, s.argv)
                assert s.argv[2] in vms, (stage, s.argv)


def test_attack_run_copies_every_evidence_file(ctx):
    cf = [
        s.argv
        for s in build_stage("attack-run", ctx)
        if isinstance(s, Cmd) and "copyfrom" in s.argv
    ]
    names = sorted(a[-1].split("\\")[-1] for a in cf)
    assert names == sorted(
        ["alerts.json", "manifest.jsonl", "cowrie.json", "http.json", "hpsoc-scan.json"]
    )


# ---------------------------------------------------------------- httppot start-up log file
def test_httppot_creates_log_file_before_serving(tmp_path, monkeypatch):
    log = tmp_path / "hpsoc-httppot" / "http.json"
    log.parent.mkdir()
    seen = {}

    class FakeServer:
        def __init__(self, addr, handler):
            seen["log_exists_when_socket_created"] = log.exists()

        def serve_forever(self):
            seen["served"] = True

    monkeypatch.setattr(httppot, "ThreadingHTTPServer", FakeServer)
    assert httppot.main(["--bind", "127.0.0.1", "--port", "0", "--log", str(log)]) == 0
    assert seen == {"log_exists_when_socket_created": True, "served": True}
    assert log.read_bytes() == b""  # created empty


def test_httppot_ensure_log_file_keeps_existing_records(tmp_path):
    log = tmp_path / "http.json"
    log.write_text('{"a":1}\n', encoding="utf-8")
    httppot.ensure_log_file(str(log))
    assert log.read_text(encoding="utf-8") == '{"a":1}\n'


def test_honeypot_install_restarts_httppot_and_waits_for_log_before_agent():
    text = (PROJECT_ROOT / "infra" / "guest" / "honeypot_install.sh").read_text(encoding="utf-8")
    restart_http = text.index("systemctl restart httppot.service")
    wait_log = text.index("[[ -f /var/log/hpsoc-httppot/http.json ]] && break")
    restart_agent = text.index("systemctl restart wazuh-agent")
    assert restart_http < wait_log < restart_agent
    assert "systemctl restart cowrie" not in text  # Cowrie is left running
