"""Phase 5: tools/metrics.py on GENERATED data (written by these tests, not recorded runs).

The report from the real recorded runs is produced by running the tool on runs/ folders;
runs/ is git-ignored, so these tests never depend on it.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tools import metrics
from tools.validate_run import Alert, load_catalog

T0 = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def step(scenario, name, src, rules, start_s, end_s, result="auth_failed"):
    return {
        "scenario": scenario,
        "step": name,
        "src_ip": src,
        "expected_rules": rules,
        "start": iso(T0 + timedelta(seconds=start_s)),
        "end": iso(T0 + timedelta(seconds=end_s)),
        "result": result,
    }


def A(rule, src, s, level=5):
    return Alert(rule, level, src, T0 + timedelta(seconds=s))


BRUTE = [
    step("ssh_bruteforce", f"a{i}", "10.66.10.101", [100100, 100101], 2 * i, 2 * i + 1)
    for i in range(8)
]


# ------------------------------------------------------------------ latency
def test_frequency_rule_is_timed_from_the_step_that_crossed_the_threshold():
    alerts = [A(100100, "10.66.10.101", 2 * i + 0.5) for i in range(7)]
    alerts.append(A(100101, "10.66.10.101", 14.75, 10))  # after a7 started at 14 s
    lat = metrics.latencies(BRUTE, alerts)
    assert lat["100101"] == {"n": 1, "min": 0.75, "median": 0.75, "max": 0.75}
    assert lat["100100"]["n"] == 7 and lat["100100"]["max"] == 0.5


def test_alert_no_step_expects_is_ignored():
    steps = [
        step("post", "login", "10.66.10.105", [100103], 0, 1),
        step("post", "miner", "10.66.10.105", [100111], 10, 11),
    ]
    lat = metrics.latencies(steps, [A(100105, "10.66.10.105", 12)])  # e.g. the closing `exit`
    assert lat == {}


def test_alert_before_any_step_or_from_another_source_is_ignored():
    lat = metrics.latencies(BRUTE, [A(100100, "10.66.10.101", -1), A(100100, "10.66.10.199", 1)])
    assert lat == {}


def test_offset_correction_moves_alerts_onto_the_attacker_clock():
    # manager clock 4 s behind: the alert's raw time is before its step even started
    alert = A(100100, "10.66.10.101", 10.5 - 4)
    assert metrics.latencies(BRUTE, [alert], 0.0)["100100"]["min"] == 0.5  # wrongly a4
    assert metrics.latencies(BRUTE, [alert], -4.0)["100100"]["min"] == 0.5  # a5 at 10 s
    raw = metrics.latencies(BRUTE[5:6], [alert], 0.0)
    assert raw == {}  # without correction the alert looks earlier than its step


def test_alert_after_the_step_window_is_ignored():
    lat = metrics.latencies(BRUTE[:1], [A(100100, "10.66.10.101", 1 + 121)])
    assert lat == {}


# ------------------------------------------------------------------ volume / scenarios / coverage
def test_volume_separates_project_wazuh_and_unattributed_alerts():
    in_run = [
        A(100100, "10.66.10.101", 1),
        A(100101, "10.66.10.101", 2, 10),
        A(100100, "10.66.10.150", 3),  # not a source of this run
        A(5501, "", 4, 3),  # Wazuh's own rule (PAM)
    ]
    v = metrics.volume(BRUTE, in_run)
    assert v["alerts_in_run"] == 4 and v["hpsoc_alerts"] == 3 and v["other_alerts"] == 1
    assert v["hpsoc_from_run_sources"] == 2
    assert v["hpsoc_unattributed"] == {"100100@10.66.10.150": 1}
    assert v["hpsoc_by_level"] == {"5": 2, "10": 1}


def test_per_scenario_counts_steps_errors_alerts_and_max_level():
    steps = BRUTE + [step("web", "x", "10.66.10.108", [100204], 30, 31, "error: timeout")]
    rows = metrics.per_scenario(
        steps, [A(100101, "10.66.10.101", 15, 10), A(100204, "10.66.10.108", 31, 8)]
    )
    assert rows == [
        {
            "scenario": "ssh_bruteforce",
            "src_ip": "10.66.10.101",
            "steps": 8,
            "errors": 0,
            "hpsoc_alerts": 1,
            "max_level": 10,
        },
        {
            "scenario": "web",
            "src_ip": "10.66.10.108",
            "steps": 1,
            "errors": 1,
            "hpsoc_alerts": 1,
            "max_level": 8,
        },
    ]


def test_coverage_counts_detections_and_techniques():
    res = {
        "rules": [
            {"id": 1, "kind": "detection", "status": "VALIDATED", "attack": ["T1110.001"]},
            {"id": 2, "kind": "detection", "status": "NOT TRIGGERED", "attack": ["T1046"]},
            {
                "id": 3,
                "kind": "detection",
                "status": "NOT TESTED",
                "attack": ["T1110.001", "T1078"],
            },
            {"id": 4, "kind": "base", "status": "NOT TESTED", "attack": []},
        ]
    }
    c = metrics.coverage(res)
    assert (c["validated"], c["not_triggered"], c["not_tested"]) == ([1], [2], [3])
    assert c["validated_fraction"] == 0.333
    assert c["attack_techniques_validated"] == ["T1110.001"]
    assert c["attack_techniques_total"] == ["T1046", "T1078", "T1110.001"]
    assert c["base_rules"] == {4: "NOT TESTED"}


# ------------------------------------------------------------------ generated evidence folders
def _alert_line(rule, level, src, s):
    ts = (T0 + timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"
    return json.dumps(
        {"timestamp": ts, "rule": {"id": str(rule), "level": level}, "data": {"src_ip": src}}
    )


def make_attack_run(tmp: Path) -> Path:
    d = tmp / "20261227T120000Z-attack-run"
    d.mkdir()
    steps = BRUTE + [step("web_scanner_ua", "ua_1", "10.66.10.109", [100208], 20, 21)]
    (d / "manifest.jsonl").write_text("\n".join(json.dumps(s) for s in steps), encoding="utf-8")
    lines = [_alert_line(100100, 5, "10.66.10.101", 2 * i + 0.5) for i in range(7)]
    lines += [
        _alert_line(100101, 10, "10.66.10.101", 14.5),
        _alert_line(100208, 6, "10.66.10.109", 20.5),
    ]
    lines += [_alert_line(100100, 5, "10.66.10.101", -3600)]  # an earlier run: not counted
    (d / "alerts.json").write_text("\n".join(lines), encoding="utf-8")
    return d


def make_dry_run(tmp: Path) -> Path:
    d = tmp / "20261227T120500Z-responder-dry-run"
    d.mkdir()
    cfg = {
        "subnet": "10.66.10.0/24",
        "allowlist": ["10.66.10.10", "10.66.10.100", "10.66.10.20"],
        "min_level": 10,
    }
    (d / "responder_config.json").write_text(json.dumps(cfg), encoding="utf-8")
    summary = {
        "source_run": "x",
        "by_action": {"would_block": 1, "skip_below_level": 8},
        "per_source": {
            "10.66.10.101": {"would_block": 1, "skip_below_level": 7},
            "10.66.10.109": {"skip_below_level": 1},
        },
        "checks": [
            {"check": "a", "pass": True, "detail": ""},
            {"check": "b", "pass": True, "detail": ""},
        ],
    }
    (d / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    return d


def make_block_test(tmp: Path) -> Path:
    d = tmp / "20261227T121000Z-block-test"
    d.mkdir()

    def probe(role, exp, got, ts):
        return json.dumps(
            {
                "ts": ts,
                "role": role,
                "src": "x",
                "dst": "y",
                "expected": exp,
                "got": got,
                "pass": exp == got,
            }
        )

    before = [
        probe("target", "open", "open", "2026-12-27T12:10:00.200000+00:00"),
        probe("control", "open", "open", "2026-12-27T12:10:00.300000+00:00"),
    ]
    (d / "probe-before.out").write_text("\n".join(before) + "\n", encoding="utf-8")
    (d / "probe-blocked.out").write_text(
        probe("target", "blocked", "blocked", "t")
        + "\n"
        + probe("control", "open", "open", "t")
        + "\n",
        encoding="utf-8",
    )
    (d / "probe-after.out").write_text(
        probe("target", "open", "open", "t") + "\n", encoding="utf-8"
    )
    audit = {
        "action": "blocked",
        "mode": "apply",
        "decided_at": "2026-12-27T12:09:55.800000Z",
        "src_ip": "10.66.10.101",
    }
    skip = {
        "action": "skip_allowlisted",
        "mode": "apply",
        "decided_at": "2026-12-27T12:09:55.810000Z",
        "src_ip": "10.66.10.10",
    }
    (d / "block-test-manager.out").write_text(
        f"[12:09:55] A.\n{json.dumps(audit)}\n{json.dumps(skip)}\n", encoding="utf-8"
    )
    hp = [
        {
            "action": "blocked",
            "src_ip": "10.66.10.101",
            "reason": "nft exit 0",
            "ts": "2026-12-27T12:10:01Z",
        },
        {
            "action": "refused",
            "src_ip": "10.66.10.10",
            "reason": "allow-listed",
            "ts": "2026-12-27T12:10:01Z",
        },
    ]
    (d / "block-test-check.out").write_text(
        "--- AR log\n" + "\n".join(json.dumps(x) for x in hp) + "\nPASS one\nPASS two\n",
        encoding="utf-8",
    )
    (d / "block-test-expiry.out").write_text(
        "PASS block lasted ~121 s (timeout 120 s, 2 s polling)\n", encoding="utf-8"
    )
    (d / "block-test-manager-post.out").write_text(
        "PASS honeypot agent active after the test\n", encoding="utf-8"
    )
    return d


def test_manager_offset_is_bounded_by_the_block_test_order(tmp_path):
    off = metrics.estimate_manager_offset(make_block_test(tmp_path))
    # decided 12:09:55.8 (manager) after the probe 12:10:00.3 and before 12:10:02 (honeypot, +1 s)
    assert off == (-6.2, -4.5)


def test_manager_offset_is_none_without_evidence(tmp_path):
    assert metrics.estimate_manager_offset(tmp_path) is None


def test_block_test_metrics(tmp_path):
    b = metrics.block_test_metrics(make_block_test(tmp_path))
    assert b["probes_all_pass"] is True
    assert b["responder_actions"] == {"blocked": 1, "skip_allowlisted": 1}
    assert b["blocked"] == ["10.66.10.101"] and b["honeypot_refused_allowlisted"] == ["10.66.10.10"]
    assert (b["block_seconds_measured"], b["block_seconds_configured"]) == (121, 120)
    assert len(b["checks_pass"]) == 4 and b["checks_fail"] == []


def test_block_test_metrics_reports_a_failed_probe(tmp_path):
    d = make_block_test(tmp_path)
    (d / "probe-blocked.out").write_text(
        json.dumps(
            {"ts": "t", "role": "target", "expected": "blocked", "got": "open", "pass": False}
        )
        + "\n",
        encoding="utf-8",
    )
    assert metrics.block_test_metrics(d)["probes_all_pass"] is False


def test_dry_run_metrics_recall_and_sources_below_the_level(tmp_path):
    attack = metrics.attack_run_metrics(make_attack_run(tmp_path), load_catalog())
    d = metrics.dry_run_metrics(make_dry_run(tmp_path), attack)
    assert d["would_block"] == ["10.66.10.101"] and d["allowlist_hits"] == []
    assert d["sources_reaching_min_level"] == ["10.66.10.101"]
    assert d["sources_below_min_level"] == [["10.66.10.109", "web_scanner_ua", 6]]
    assert d["would_block_recall_of_reaching"] == 1.0


def test_attack_run_metrics_ignore_earlier_runs_alerts(tmp_path):
    a = metrics.attack_run_metrics(make_attack_run(tmp_path), load_catalog())
    assert a["volume"]["alerts_in_run"] == 9  # the -3600 s alert is outside the span
    assert 100101 in a["coverage"]["validated"] and 100208 in a["coverage"]["validated"]
    assert a["latency_raw_s"]["100101"]["min"] == 0.5


def test_main_writes_json_and_markdown_and_refuses_to_overwrite(tmp_path, capsys):
    ar, dr, bt = make_attack_run(tmp_path), make_dry_run(tmp_path), make_block_test(tmp_path)
    out = tmp_path / "out"
    args = [
        "--attack-run",
        str(ar),
        "--dry-run",
        str(dr),
        "--block-test",
        str(bt),
        "--out",
        str(out),
    ]
    assert metrics.main(args) == 0
    m = json.loads((out / "metrics.json").read_text(encoding="utf-8"))
    assert m["manager_clock_offset_s"] == [-6.2, -4.5]
    assert "latency_corrected_s" in m["attack_run"]
    md = (out / "metrics.md").read_text(encoding="utf-8")
    for heading in (
        "## Detection coverage",
        "## Detection latency",
        "## Response",
        "## Live block test",
        "Limits:",
    ):
        assert heading in md
    assert "4.5 to 6.2 s behind" in md
    with pytest.raises(FileExistsError):
        metrics.main(args)


def test_main_reports_missing_folders(tmp_path):
    assert metrics.main(["--attack-run", str(tmp_path / "nope")]) == 2


def test_report_without_block_test_says_latency_is_raw(tmp_path):
    m = metrics.build(make_attack_run(tmp_path), None, None)
    md = metrics.to_markdown(m)
    assert "(raw)" in md and "unmeasured clock offset" in md
