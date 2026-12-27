"""Stage plans (pure) and the executor (fake runner only; no real process is ever started)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import build
import pytest
from conftest import TEST_ISO, TEST_USER, vminfo
from hpsoc_infra.executor import Executor, StageFailed
from hpsoc_infra.plan import STAGES, Check, Cmd, Wait, build_stage, describe

FAKE_PW = "S3cret-for-tests-only"


def cmds(steps):
    return [s.argv for s in steps if isinstance(s, Cmd)]


def find(steps, pred):
    return next(i for i, s in enumerate(steps) if pred(s))


# ---------------------------------------------------------------- plan
@pytest.mark.parametrize("stage", [*STAGES, "all"])
def test_every_stage_builds_and_passes_guards(ctx, stage):
    steps = build_stage(stage, ctx)
    assert steps


def test_nat_only_on_template_nic1_and_only_in_template_create(ctx, lab):
    for stage in STAGES:
        for argv in cmds(build_stage(stage, ctx)):
            if "nat" in argv:
                i = argv.index("nat")
                assert argv[i - 1] == "--nic1" and argv[2] == lab.template.name, argv
                assert stage == "template-create", stage


def test_nat_removed_and_checked_before_snapshot_and_clones(ctx, lab):
    steps = build_stage("all", ctx)
    t = lab.template.name
    off = find(steps, lambda s: isinstance(s, Wait) and s.vm == t and s.until == "poweroff")
    nat_off = find(
        steps, lambda s: isinstance(s, Cmd) and s.argv[1:5] == ("modifyvm", t, "--nic1", "none")
    )
    sealed = find(steps, lambda s: isinstance(s, Check) and s.kind == "template-sealed")
    snap = find(steps, lambda s: isinstance(s, Cmd) and s.argv[1] == "snapshot")
    first_clone = find(steps, lambda s: isinstance(s, Cmd) and s.argv[1] == "clonevm")
    assert off < nat_off < sealed < snap < first_clone


def test_every_clone_gets_exactly_one_intnet_nic(ctx, lab):
    steps = build_stage("clones", ctx)
    for c in lab.clones:
        mods = [a for a in cmds(steps) if a[1] == "modifyvm" and a[2] == c.name]
        assert len(mods) == 1
        a = mods[0]
        assert a[a.index("--nic1") + 1] == "intnet"
        assert a[a.index("--intnet1") + 1] == lab.intnet
        for n in range(2, 9):
            assert a[a.index(f"--nic{n}") + 1] == "none"
        assert a[a.index("--clipboard-mode") + 1] == "disabled"
        assert a[a.index("--drag-and-drop") + 1] == "disabled"
    checks = [s for s in steps if isinstance(s, Check) and s.kind == "clone-isolated"]
    assert {s.vm for s in checks} == set(lab.clone_names)


def test_clone_firstboot_after_start_and_verify_covers_all(ctx, lab):
    net = build_stage("clone-network", ctx)
    for c in lab.clones:
        start = find(net, lambda s, c=c: isinstance(s, Cmd) and s.argv[1:3] == ("startvm", c.name))
        boot = find(
            net,
            lambda s, c=c: (
                isinstance(s, Cmd) and s.argv[2] == c.name and s.argv[-1].endswith("/first_boot.sh")
            ),
        )
        assert start < boot
    ver = build_stage("verify", ctx)
    assert any(isinstance(s, Check) and s.kind == "foreign-intnet" for s in ver)
    assert {s.vm for s in ver if isinstance(s, Check) and s.kind == "guest-report"} == set(
        lab.clone_names
    )


def test_iso_used_in_place_and_no_secret_in_plan(ctx):
    text = "\n".join(describe(s) for s in build_stage("all", ctx))
    assert TEST_ISO in text
    assert FAKE_PW not in text
    assert "--password " not in text and "--password=" not in text
    assert "<PASSWORD_FILE>" in text


def test_cli_plan_runs_nothing(capsys):
    # conftest's autouse fixture makes any subprocess call fail the test
    assert build.main(["plan", "all"]) == 0
    out = capsys.readouterr().out
    assert "NOTHING IS EXECUTED" in out and "clonevm" in out


@pytest.mark.parametrize(
    "argv",
    [
        ["run", "template-create"],
        ["run", "template-create", "--execute"],
        ["run", "template-create", "--execute", "--confirm", "clones"],
        ["run", "template-create", "--confirm", "template-create"],
    ],
)
def test_cli_run_refuses_without_explicit_confirmation(argv, capsys):
    assert build.main(argv) == 2
    assert "refusing" in capsys.readouterr().out


# ---------------------------------------------------------------- executor (fake runner)
class FakeRunner:
    def __init__(self, vminfo_by_vm: dict[str, str] | None = None, fail_on: str | None = None):
        self.calls: list[list[str]] = []
        self.vminfo_by_vm = vminfo_by_vm or {}
        self.fail_on = fail_on
        self.pw_seen: list[str] = []

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        for a in argv:
            if ".pw-" in a:
                self.pw_seen.append(Path(a.split("=", 1)[-1]).read_text(encoding="utf-8"))
        out, rc = "", 0
        if argv[1] == "showvminfo":
            out = self.vminfo_by_vm.get(argv[2], "")
        if self.fail_on and self.fail_on in argv:
            rc = 1
        return subprocess.CompletedProcess(argv, rc, out, "")


def make_exec(ctx, tmp_path, runner):
    return Executor(
        ctx,
        r"C:\VBox\VBoxManage.exe",
        FAKE_PW,
        tmp_path / "run",
        runner=runner,
        sleep=lambda s: None,
        state_dir=tmp_path / "state",
    )


def sealed_template(lab, **over):
    return vminfo(lab.template.name, **{"nic1": "none", **over})


def test_executor_stops_before_snapshot_if_nat_still_attached(ctx, lab, tmp_path):
    runner = FakeRunner({lab.template.name: sealed_template(lab, nic1="nat")})
    ex = make_exec(ctx, tmp_path, runner)
    with pytest.raises(StageFailed, match="all_nics_none"):
        ex.run(build_stage("template-seal", ctx))
    assert not any(c[1] == "snapshot" for c in runner.calls)
    assert "FAIL" in (tmp_path / "run" / "check-template-sealed-hpsoc-template.txt").read_text()


def test_executor_snapshots_when_sealed(ctx, lab, tmp_path):
    runner = FakeRunner({lab.template.name: sealed_template(lab)})
    make_exec(ctx, tmp_path, runner).run(build_stage("template-seal", ctx))
    assert runner.calls[-1][1] == "snapshot"
    assert runner.calls[0][0] == r"C:\VBox\VBoxManage.exe"


def test_executor_stops_at_first_non_isolated_clone(ctx, lab, tmp_path):
    infos = {c.name: vminfo(c.name, cpus=str(c.cpus), memory=str(c.memory_mb)) for c in lab.clones}
    first = lab.clones[0]
    infos[first.name] = vminfo(
        first.name, cpus=str(first.cpus), memory=str(first.memory_mb), nic2="bridged"
    )
    runner = FakeRunner(infos)
    with pytest.raises(StageFailed, match="no_other_nics"):
        make_exec(ctx, tmp_path, runner).run(build_stage("clones", ctx))
    cloned = [c[c.index("--name") + 1] for c in runner.calls if c[1] == "clonevm"]
    assert cloned == [first.name]


def cache_exec(ctx, tmp_path, runner, run_name="20261227T000000Z-template-cache"):
    """Executor whose run folder looks like build.py's: <runs>/<stamp>-template-cache."""
    return Executor(
        ctx,
        r"C:\VBox\VBoxManage.exe",
        FAKE_PW,
        tmp_path / "runs" / run_name,
        runner=runner,
        sleep=lambda s: None,
        state_dir=tmp_path / "state",
        runs_dir=tmp_path / "runs",
    )


def test_executor_password_only_in_temp_file_which_is_deleted(ctx, lab, tmp_path):
    runner = FakeRunner()
    cache_exec(ctx, tmp_path, runner).run(build_stage("template-cache", ctx))
    assert runner.pw_seen and set(runner.pw_seen) == {FAKE_PW}
    assert not any(FAKE_PW in a for c in runner.calls for a in c)
    assert not list((tmp_path / "state").glob(".pw-*"))
    run = tmp_path / "runs" / "20261227T000000Z-template-cache"
    log = (run / "commands.txt").read_text()
    assert FAKE_PW not in log and "<PASSWORD_FILE>" in log


def test_executor_copyfrom_names_destination_file_in_template_cache_run(ctx, tmp_path):
    runner = FakeRunner()
    cache_exec(ctx, tmp_path, runner).run(build_stage("template-cache", ctx))
    copyfrom = next(c for c in runner.calls if "copyfrom" in c)
    assert "--target-directory" not in copyfrom
    assert copyfrom[-2:] == [
        "/opt/hpsoc-offline/MANIFEST.txt",
        str(tmp_path / "runs" / "20261227T000000Z-template-cache" / "MANIFEST.txt"),
    ]


@pytest.mark.parametrize("run_name", ["20261227T000000Z-template-seal", "20261227T000000Z-other"])
def test_executor_refuses_copyfrom_into_other_run_folder(ctx, tmp_path, run_name):
    from hpsoc_infra.guards import GuardError

    runner = FakeRunner()
    with pytest.raises(GuardError, match="template-cache"):
        cache_exec(ctx, tmp_path, runner, run_name).run(build_stage("template-cache", ctx))
    assert not any("copyfrom" in c for c in runner.calls)  # refused before it ran
    assert not list((tmp_path / "state").glob(".pw-*"))


def test_executor_password_file_deleted_even_on_failure(ctx, lab, tmp_path):
    runner = FakeRunner(fail_on="copyto")
    with pytest.raises(StageFailed):
        cache_exec(ctx, tmp_path, runner).run(build_stage("template-cache", ctx))
    assert not list((tmp_path / "state").glob(".pw-*"))


def test_executor_wait_times_out(ctx, lab, tmp_path):
    runner = FakeRunner({lab.template.name: vminfo(lab.template.name, VMState="running")})
    t = iter(range(0, 100000, 100))
    ex = Executor(
        ctx,
        "VBoxManage.exe",
        FAKE_PW,
        tmp_path / "run",
        runner=runner,
        sleep=lambda s: None,
        clock=lambda: next(t),
        state_dir=tmp_path / "state",
    )
    with pytest.raises(StageFailed, match="timeout"):
        ex.run([Wait(lab.template.name, "poweroff", 1000)])


def test_executor_foreign_intnet_check(ctx, lab, tmp_path):
    (tmp_path / "run").mkdir()
    vms = (
        '"soc-siem01" {8d0dfcc4-f961-41a1-9db7-0038a384670e}\n'
        '"hpsoc-wazuh" {11111111-2222-3333-4444-555555555555}\n'
    )
    (tmp_path / "run" / "vms.txt").write_text(vms)
    bad = FakeRunner(
        {
            "soc-siem01": vminfo("soc-siem01", intnet1="hpsoc-isolated"),
            "hpsoc-wazuh": vminfo("hpsoc-wazuh"),
        }
    )
    with pytest.raises(StageFailed, match="foreign_vm_not_on_lab_intnet"):
        make_exec(ctx, tmp_path, bad).run([Check("foreign-intnet", "*", "vms.txt")])
    good = FakeRunner(
        {
            "soc-siem01": vminfo("soc-siem01", intnet1="soclab-lan"),
            "hpsoc-wazuh": vminfo("hpsoc-wazuh"),
        }
    )
    make_exec(ctx, tmp_path, good).run([Check("foreign-intnet", "*", "vms.txt")])
    assert all(c[1] == "showvminfo" for c in good.calls)  # read-only on first-lab VMs


def test_plan_user_is_placeholder_free_in_context(ctx):
    assert ctx.vm_user == TEST_USER
