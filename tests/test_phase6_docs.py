"""Phase 6: the runbook, final report, metrics copy and README agree with the code, the
catalog and (when the git-ignored runs/ folders exist locally) the recorded evidence.

Tests that need runs/ skip on a fresh clone; they say so in the skip reason.
"""

from __future__ import annotations

import json
import re
import tomllib

import pytest
from hpsoc_infra.config import PROJECT_ROOT, load_lab
from hpsoc_infra.plan import STAGES

DOCS = PROJECT_ROOT / "docs"
RUNBOOK = (DOCS / "RUNBOOK.md").read_text(encoding="utf-8")
REPORT = (DOCS / "FINAL_REPORT.md").read_text(encoding="utf-8")
METRICS_MD = (DOCS / "METRICS.md").read_text(encoding="utf-8")
README = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
CATALOG = tomllib.loads((PROJECT_ROOT / "detections" / "catalog.toml").read_text(encoding="utf-8"))[
    "rule"
]
RUNS = PROJECT_ROOT / "runs"
STATUSES = {"VALIDATED", "NOT TRIGGERED", "NOT TESTED"}


def report_table() -> dict[int, dict]:
    rows = {}
    for line in REPORT.splitlines():
        m = re.match(
            r"^\| (1001\d\d|1002\d\d) \| (\w+) \| (.+?) \| (.+?) \| \*\*(.+?)\*\* \| (\d+) \|$",
            line,
        )
        if m:
            rows[int(m.group(1))] = {
                "kind": m.group(2),
                "title": m.group(3),
                "attack": [] if m.group(4) == "-" else m.group(4).split(", "),
                "status": m.group(5),
                "alerts": int(m.group(6)),
            }
    return rows


# ------------------------------------------------------------------ runbook
def test_runbook_lists_every_stage_in_build_order():
    rows = re.findall(r"^\| (\d+) \| `([a-z-]+)` \|", RUNBOOK, re.M)
    assert [int(n) for n, _ in rows] == list(range(1, len(STAGES) + 1))
    assert tuple(name for _, name in rows) == STAGES


def test_runbook_commands_match_the_cli():
    assert r"infra\build.py plan <stage>" in RUNBOOK
    assert r"infra\build.py run <stage> --execute --confirm <stage>" in RUNBOOK
    for tool in ("validate_run.py", "responder_dry_run.py", "metrics.py"):
        assert f"tools\\{tool}" in RUNBOOK and (PROJECT_ROOT / "tools" / tool).is_file()


def test_runbook_env_keys_exist_in_env_example():
    example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    keys = set(re.findall(r"^\| `([A-Z_]+)`(?:, `([A-Z_]+)`)? \|", RUNBOOK, re.M))
    flat = {k for pair in keys for k in pair if k}
    assert flat and all(f"\n{k}=" in "\n" + example for k in flat), flat


def test_runbook_teardown_names_only_lab_vms_and_is_marked_not_tested():
    lab = load_lab()
    section = RUNBOOK[RUNBOOK.index("## 7. Undo and teardown") :]
    assert "NOT TESTED" in section.splitlines()[0]
    loop = re.search(r"foreach \(\$vm in (.+?)\)", section).group(1)
    names = re.findall(r'"([^"]+)"', loop)
    assert names == ["hpsoc-attacker", "hpsoc-honeypot", "hpsoc-wazuh", "hpsoc-template"]
    code = "\n".join(re.findall(r"```(?:powershell|bash)\n(.*?)```", section, re.S))
    for vm in lab.protected_vms:
        assert not re.search(rf"\b(controlvm|unregistervm|modifyvm)\b[^\n]*{vm}", code), vm


def test_build_help_lists_every_stage():
    import build  # infra/build.py (pythonpath includes infra)

    for s in STAGES:
        assert s in build.__doc__, s


# ------------------------------------------------------------------ final report vs catalog
def test_report_table_covers_the_whole_catalog_with_matching_titles_and_attack_ids():
    rows = report_table()
    assert set(rows) == {int(r["id"]) for r in CATALOG}
    for r in CATALOG:
        row = rows[int(r["id"])]
        assert row["title"] == r["title"]
        assert row["kind"] == r["kind"]
        assert row["attack"] == list(r["attack"])
        assert row["status"] in STATUSES


def test_report_counts_agree_with_its_table():
    rows = report_table()
    det = [r for r in rows.values() if r["kind"] == "detection"]
    ok = sum(1 for r in det if r["status"] == "VALIDATED")
    assert f"Detections VALIDATED: {ok} of {len(det)}" in REPORT
    techs = {t for r in det for t in r["attack"]}
    techs_ok = {t for r in det if r["status"] == "VALIDATED" for t in r["attack"]}
    assert (
        f"ATT&CK techniques with a validated detection: {len(techs_ok)} of {len(techs)}" in REPORT
    )


def test_every_not_tested_rule_is_explained_in_the_not_tested_section():
    rows = report_table()
    section = REPORT[REPORT.index("## 6. NOT TESTED") : REPORT.index("## 7.")]
    for rid, r in rows.items():
        if r["status"] != "VALIDATED":
            assert str(rid) in section, rid


def test_report_links_and_evidence_folder_names_are_well_formed():
    for target in re.findall(r"\]\(([^)#]+)", REPORT):
        assert (DOCS / target).is_file(), target
    for name in re.findall(r"`(\d{8}T\d{6}Z-[a-z0-9-]+)`", REPORT):
        kinds = (
            "verify|deploy-wazuh|deploy-honeypot|deploy-attacker|attack-run|"
            "responder-dry-run|deploy-response|block-test|metrics"
        )
        assert re.fullmatch(rf"\d{{8}}T\d{{6}}Z-({kinds})", name), name


def test_report_discloses_ai_assistance():
    assert "## 9. AI assistance" in REPORT and "Claude" in REPORT


# ------------------------------------------------------------------ against local evidence
def _validation_json() -> dict:
    p = RUNS / "20261227T134758Z-attack-run" / "validation.json"
    if not p.is_file():
        pytest.skip("runs/ evidence not present (git-ignored): report-vs-evidence check NOT RUN")
    return json.loads(p.read_text(encoding="utf-8"))


def test_report_table_equals_the_recorded_validation():
    v = _validation_json()
    rows = report_table()
    for r in v["rules"]:
        assert rows[r["id"]]["status"] == r["status"], r["id"]
        assert rows[r["id"]]["alerts"] == r["alerts_in_run"], r["id"]


def test_metrics_copy_equals_the_generated_report():
    src = RUNS / "20261227T142047Z-metrics" / "metrics.md"
    if not src.is_file():
        pytest.skip("runs/ evidence not present (git-ignored): metrics copy check NOT RUN")
    body = METRICS_MD.split("-->\n\n", 1)[1]
    assert body == src.read_text(encoding="utf-8")


def test_block_test_claims_match_the_recorded_output():
    d = RUNS / "20261227T141430Z-block-test"
    if not d.is_dir():
        pytest.skip("runs/ evidence not present (git-ignored): block-test check NOT RUN")
    names = ("block-test-check.out", "block-test-expiry.out", "block-test-manager-post.out")
    text = "".join((d / f).read_text(encoding="utf-8") for f in names)
    assert len(re.findall(r"^PASS ", text, re.M)) == 10 and "FAIL" not in text
    assert "10 PASS, 0 FAIL" in REPORT


# ------------------------------------------------------------------ README
def test_readme_status_links_and_disclosure():
    assert "Status: Phase 2" not in README
    for target in re.findall(r"\]\(([^)#]+)", README):
        assert (PROJECT_ROOT / target).exists(), target
    for doc in ("docs/FINAL_REPORT.md", "docs/RUNBOOK.md", "docs/METRICS.md"):
        assert f"]({doc})" in README
    assert "Built with AI assistance. Design, testing and validation by me." in README
    assert "NOT TESTED" in README and "VALIDATED" in README


def test_readme_layout_lists_only_existing_paths():
    section = README[README.index("## Layout") : README.index("## Developing")]
    for path in re.findall(r"^\| `([^`]+)`", section, re.M):
        assert (PROJECT_ROOT / path.rstrip("/")).exists(), path


def test_committed_docs_never_point_to_git_ignored_local_files():
    """PROGRESS.md, CLAUDE.md, .claude and .labstate stay local (git-ignored)."""
    docs = [
        README,
        RUNBOOK,
        REPORT,
        METRICS_MD,
        (PROJECT_ROOT / "PLAN.md").read_text(encoding="utf-8"),
    ]
    for text in docs:
        for name in ("PROGRESS.md", "CLAUDE.md", ".claude/", ".labstate"):
            assert name not in text, name
