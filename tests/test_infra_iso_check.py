"""ISO check (`VBoxManage unattended detect`) verdict, and the executor path that uses it.

REAL_STDOUT / REAL_STDERR are the exact text VBoxManage 7.1.4r165100 printed for
ubuntu-24.04.5-live-server-amd64.iso in the preflight of 2026-12-27
(runs/20261227T081018Z-preflight/iso-detect.rerun.*.txt): exit code 1, CRLF line endings.
V72_STDOUT / V72_STDERR are the exact text VBoxManage 7.2.24r175303 printed for the same ISO
(runs/20261227T110821Z-preflight/iso-detect*.txt): exit code 1, LF line endings.
"""

from __future__ import annotations

import subprocess

import pytest
from hpsoc_infra import hostverify as hv
from hpsoc_infra.executor import Executor, StageFailed
from hpsoc_infra.plan import STAGES, Cmd, build_stage

REAL_STDOUT = (
    'OSTypeId="Ubuntu_64"\r\n'
    'OSVersion="24.04.5 LTS \\"Noble Numbat\\""\r\n'
    'OSFlavor="Ubuntu-Server "\r\n'
    'OSLanguages="en-US"\r\n'
    'OSHints=""\r\n'
    'IsInstallSupported="on"\r\n'
)
LINE1 = "VBoxManage.exe: error: Code E_NOTIMPL (0x80004001) (extended info not available)"
LINE2 = 'VBoxManage.exe: error: Context: "DetectIsoOS()" at line 2216 of file VBoxManageMisc.cpp'
REAL_STDERR = f"{LINE1}\r\n{LINE2}\r\n"
# What the executor actually receives: subprocess.run(text=True) turns CRLF into LF.
LF_STDOUT = REAL_STDOUT.replace("\r\n", "\n")
LF_STDERR = REAL_STDERR.replace("\r\n", "\n")

# VirtualBox 7.2.24r175303, same ISO, preflight of 2026-12-27
# (runs/20261227T110821Z-preflight/iso-detect*.txt, captured with text=True, so LF): exit 1.
V72_RUN = "20261227T110821Z-preflight"
V72_STDOUT = (
    'OSTypeId="Ubuntu24_64"\n'
    'OSVersion="24.04.5 LTS \\"Noble Numbat\\""\n'
    'OSFlavor="Ubuntu-Server "\n'
    'OSLanguages="en-US"\n'
    'OSHints=""\n'
    'IsInstallSupported="on"\n'
)
V72_LINE2 = (
    'VBoxManage.exe: error: Context: "DetectIsoOS()" at line 2235 of file VBoxManageMisc.cpp'
)
V72_STDERR = f"{LINE1}\n{V72_LINE2}\n"


def verdict(lab, stdout=REAL_STDOUT, stderr=REAL_STDERR, rc=1):
    return hv.check_iso_detect(stdout, stderr, rc, lab)


def failed(findings):
    return {f.check for f in findings if not f.ok}


def test_real_files_match_the_constants():
    """Guards against the constants drifting from the recorded evidence (skips if absent)."""
    from hpsoc_infra.config import PROJECT_ROOT

    run = PROJECT_ROOT / "runs" / "20261227T081018Z-preflight"
    out, err = run / "iso-detect.rerun.stdout.txt", run / "iso-detect.rerun.stderr.txt"
    if not (out.is_file() and err.is_file()):
        pytest.skip("preflight evidence not present (runs/ is git-ignored)")
    assert out.read_bytes().decode("utf-8") == REAL_STDOUT
    assert err.read_bytes().decode("utf-8") == REAL_STDERR


# ---------------------------------------------------------------- passes
@pytest.mark.parametrize("newline", ["\r\n", "\n"])
def test_real_preflight_output_passes(lab, newline):
    f = verdict(lab, REAL_STDOUT.replace("\r\n", newline), REAL_STDERR.replace("\r\n", newline))
    assert hv.all_ok(f), failed(f)


def test_v72_real_files_match_the_constants():
    """The 7.2.24 constants are the recorded evidence, byte for byte (skips if absent)."""
    from hpsoc_infra.config import PROJECT_ROOT

    run = PROJECT_ROOT / "runs" / V72_RUN
    out, err, rc = (run / f"iso-detect{s}.txt" for s in ("", ".stderr", ".exitcode"))
    if not (out.is_file() and err.is_file() and rc.is_file()):
        pytest.skip("7.2.24 preflight evidence not present (runs/ is git-ignored)")
    assert out.read_bytes().decode("utf-8") == V72_STDOUT
    assert err.read_bytes().decode("utf-8") == V72_STDERR
    assert int(rc.read_text(encoding="utf-8").strip()) == 1


def test_v72_real_recorded_files_pass(lab):
    """Verdict computed straight from the saved 7.2.24 files (skips if absent)."""
    from hpsoc_infra.config import PROJECT_ROOT

    run = PROJECT_ROOT / "runs" / V72_RUN
    out, err, rc = (run / f"iso-detect{s}.txt" for s in ("", ".stderr", ".exitcode"))
    if not (out.is_file() and err.is_file() and rc.is_file()):
        pytest.skip("7.2.24 preflight evidence not present (runs/ is git-ignored)")
    rd = lambda p: p.read_bytes().decode("utf-8")  # noqa: E731
    f = hv.check_iso_detect(rd(out), rd(err), int(rd(rc).strip()), lab)
    assert hv.all_ok(f), failed(f)
    os_type = next(x for x in f if x.check == "os_type")
    assert "'Ubuntu24_64' -> 'Ubuntu_64'" in os_type.detail


@pytest.mark.parametrize("newline", ["\r\n", "\n"])
def test_v72_output_passes(lab, newline):
    f = verdict(lab, V72_STDOUT.replace("\n", newline), V72_STDERR.replace("\n", newline))
    assert hv.all_ok(f), failed(f)


def test_v71_stderr_with_v72_stdout_passes_and_vice_versa(lab):
    """The stderr rule and the OS-type rule are independent: each known form is accepted."""
    assert hv.all_ok(verdict(lab, V72_STDOUT, REAL_STDERR))
    assert hv.all_ok(verdict(lab, REAL_STDOUT, V72_STDERR))


def test_exit_zero_with_clean_stderr_passes(lab):
    assert hv.all_ok(verdict(lab, stderr="", rc=0))


# ---------------------------------------------------------------- stdout content
def test_empty_stdout_fails_even_with_exit_zero(lab):
    f = verdict(lab, stdout="", stderr="", rc=0)
    assert not hv.all_ok(f)
    assert {"stdout_present", "install_supported", "os_type", "os_version"} <= failed(f)


def test_whitespace_only_stdout_fails(lab):
    assert "stdout_present" in failed(verdict(lab, stdout="\r\n \r\n", stderr="", rc=0))


def test_empty_stdout_fails_with_known_stderr(lab):
    assert "stdout_present" in failed(verdict(lab, stdout=""))


@pytest.mark.parametrize(
    "old, new, check",
    [
        ('IsInstallSupported="on"', 'IsInstallSupported="off"', "install_supported"),
        ('IsInstallSupported="on"', 'IsInstallSupported=""', "install_supported"),
        ('IsInstallSupported="on"', 'IsInstallSupported="On"', "install_supported"),
        ('IsInstallSupported="on"\r\n', "", "install_supported"),
        ('OSTypeId="Ubuntu_64"', 'OSTypeId="Debian_64"', "os_type"),
        ('OSTypeId="Ubuntu_64"', 'OSTypeId="Ubuntu"', "os_type"),
        ('OSTypeId="Ubuntu_64"', 'OSTypeId="Ubuntu_64 "', "os_type"),
        ('OSTypeId="Ubuntu_64"\r\n', "", "os_type"),
        ("24.04.5 LTS", "22.04.4 LTS", "os_version"),
        ("24.04.5 LTS", "24.10 LTS", "os_version"),
        ("24.04.5 LTS", "25.04 LTS", "os_version"),
        ("24.04.5 LTS", " 24.04.5 LTS", "os_version"),
        ('OSVersion="24.04.5 LTS \\"Noble Numbat\\""\r\n', "", "os_version"),
    ],
)
def test_stdout_mismatch_fails(lab, old, new, check):
    assert old in REAL_STDOUT
    f = verdict(lab, stdout=REAL_STDOUT.replace(old, new))
    assert check in failed(f)
    assert not hv.all_ok(f)


@pytest.mark.parametrize(
    "ostype",
    [
        "Ubuntu24_64 ",  # trailing space
        "ubuntu24_64",  # case
        "Ubuntu24",  # 32-bit / no arch
        "Ubuntu24_arm64",  # other arch
        "Ubuntu22_64",  # other release alias: not mapped
        "Ubuntu24.04_64",
        "Ubuntu_64_Ubuntu24_64",
        "Debian12_64",
        "",
    ],
)
def test_only_the_exact_ubuntu24_alias_is_mapped(lab, ostype):
    f = verdict(lab, stdout=V72_STDOUT.replace("Ubuntu24_64", ostype), stderr=V72_STDERR)
    assert "os_type" in failed(f)
    assert not hv.all_ok(f)


def test_v72_stdout_still_needs_install_supported_and_version(lab):
    off = verdict(lab, V72_STDOUT.replace('="on"', '="off"'), V72_STDERR)
    assert failed(off) == {"install_supported"}
    old = verdict(lab, V72_STDOUT.replace("24.04.5", "22.04.4"), V72_STDERR)
    assert failed(old) == {"os_version"}
    assert "stdout_present" in failed(verdict(lab, "", V72_STDERR))


def test_duplicate_key_fails(lab):
    f = verdict(lab, stdout=REAL_STDOUT + 'IsInstallSupported="off"\r\n')
    assert "keys_exactly_once" in failed(f)


# ---------------------------------------------------------------- exit code and stderr
@pytest.mark.parametrize(
    "stderr",
    [
        "",  # exit 1 must come with the known lines
        f"{LINE1}\r\n",  # only one of the two lines
        f"{LINE2}\r\n",
        f"{LINE2}\r\n{LINE1}\r\n",  # wrong order
        f"{LINE1}\r\n{LINE2}\r\n{LINE2}\r\n",  # repeated line
        f"{LINE1}\r\n{LINE2}\r\nVBoxManage.exe: warning: something else\r\n",  # extra line
        f"{LINE1}\r\n\r\n{LINE2}\r\n",  # extra blank line
        f"{LINE1} \r\n{LINE2}\r\n",  # trailing space: not an exact match
        f" {LINE1}\r\n{LINE2}\r\n",  # leading space
        f"WARNING: {LINE1}\r\n{LINE2}\r\n",  # substring of a longer line
        f"{LINE1}\r\n{LINE2.replace('2216', '2217')}\r\n",  # other VirtualBox build
        f"{LINE1}\r\n{LINE2.replace('2216', '2234')}\r\n",
        f"{LINE1}\r\n{LINE2.replace('2216', '2236')}\r\n",
        f"{LINE1[:-1]}\r\n{LINE2}\r\n",  # prefix of the allowed line
        "VBoxManage.exe: error: Could not find file\r\n",
        # 7.2.24 line: same strictness as the 7.1.4 one
        f"{V72_LINE2}\r\n",  # only the context line
        f"{V72_LINE2}\r\n{LINE1}\r\n",  # wrong order
        f"{LINE1}\r\n{V72_LINE2} \r\n",  # trailing space
        f"{LINE1}\r\n{V72_LINE2}\r\n{V72_LINE2}\r\n",  # repeated
        f"{LINE1}\r\n{LINE2}\r\n{V72_LINE2}\r\n",  # both context lines at once
        f"{LINE1}\r\n{V72_LINE2}\r\n{LINE2}\r\n",
        f"{LINE1}\r\n{LINE1}\r\n{V72_LINE2}\r\n",
        f"{LINE1}\r\n{V72_LINE2}\r\nVBoxManage.exe: warning: something else\r\n",
    ],
)
def test_exit_one_with_other_stderr_fails(lab, stderr):
    f = verdict(lab, stderr=stderr, rc=1)
    assert "exit_and_stderr" in failed(f)


@pytest.mark.parametrize("rc", [2, 126, 127, 255, -1])
def test_other_exit_codes_fail_even_with_known_stderr(lab, rc):
    assert "exit_and_stderr" in failed(verdict(lab, rc=rc))


def test_exit_zero_with_any_stderr_fails(lab):
    assert "exit_and_stderr" in failed(verdict(lab, stderr=REAL_STDERR, rc=0))
    assert "exit_and_stderr" in failed(verdict(lab, stderr="note\r\n", rc=0))


# ---------------------------------------------------------------- plan + executor
def test_only_the_iso_detect_command_has_a_special_rule(ctx):
    special = [
        s for stage in STAGES for s in build_stage(stage, ctx) if isinstance(s, Cmd) and s.verify
    ]
    assert len(special) == 1
    assert special[0].verify == "iso-detect"
    assert special[0].argv[1:3] == ("unattended", "detect")


class Fake:
    """Fake runner: VBoxManage is never started."""

    def __init__(self, detect=(1, LF_STDOUT, LF_STDERR), fail_on=None):
        self.detect, self.fail_on, self.calls = detect, fail_on, []

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[1:3] == ["unattended", "detect"]:
            rc, out, err = self.detect
            return subprocess.CompletedProcess(argv, rc, out, err)
        if self.fail_on and self.fail_on in argv:
            return subprocess.CompletedProcess(argv, 1, "", "VBoxManage.exe: error: boom\n")
        return subprocess.CompletedProcess(argv, 0, "ok\n", "")


def run_preflight(ctx, tmp_path, fake):
    ex = Executor(
        ctx,
        "VBoxManage.exe",
        "unused",
        tmp_path / "run",
        runner=fake,
        sleep=lambda s: None,
        state_dir=tmp_path / "state",
    )
    ex.run(build_stage("preflight", ctx))


def test_executor_preflight_passes_on_real_output_and_writes_evidence(ctx, tmp_path):
    run_preflight(ctx, tmp_path, Fake())
    run = tmp_path / "run"
    assert (run / "iso-detect.txt").read_text() == LF_STDOUT
    assert (run / "iso-detect.stderr.txt").read_text() == LF_STDERR
    assert (run / "iso-detect.exitcode.txt").read_text() == "1\n"
    v = (run / "check-iso-detect.txt").read_text()
    assert v.splitlines()[-1] == "RESULT: PASS"
    assert "PASS iso install_supported: IsInstallSupported='on'" in v


def test_executor_preflight_passes_on_real_v72_output(ctx, tmp_path):
    run_preflight(ctx, tmp_path, Fake(detect=(1, V72_STDOUT, V72_STDERR)))
    v = (tmp_path / "run" / "check-iso-detect.txt").read_text()
    assert v.splitlines()[-1] == "RESULT: PASS"
    assert "OSTypeId='Ubuntu24_64' -> 'Ubuntu_64'" in v


@pytest.mark.parametrize(
    "detect, check",
    [
        ((1, V72_STDOUT.replace("Ubuntu24_64", "Ubuntu22_64"), V72_STDERR), "os_type"),
        ((1, V72_STDOUT, V72_STDERR.replace("2235", "2236")), "exit_and_stderr"),
        ((1, LF_STDOUT.replace('="on"', '="off"'), LF_STDERR), "install_supported"),
        ((1, LF_STDOUT.replace("Ubuntu_64", "Debian_64"), LF_STDERR), "os_type"),
        ((1, LF_STDOUT.replace("24.04.5", "22.04.4"), LF_STDERR), "os_version"),
        ((0, "", ""), "stdout_present"),
        ((1, LF_STDOUT, LF_STDERR + "extra\n"), "exit_and_stderr"),
        ((2, LF_STDOUT, LF_STDERR), "exit_and_stderr"),
    ],
)
def test_executor_preflight_fails_and_records_verdict(ctx, tmp_path, detect, check):
    with pytest.raises(StageFailed, match=check):
        run_preflight(ctx, tmp_path, Fake(detect=detect))
    v = (tmp_path / "run" / "check-iso-detect.txt").read_text()
    assert f"FAIL iso {check}:" in v and v.splitlines()[-1] == "RESULT: FAIL"


@pytest.mark.parametrize("sub", ["--version", "vms", "intnets"])
def test_other_preflight_commands_still_fail_on_any_nonzero_exit(ctx, tmp_path, sub):
    fake = Fake(fail_on=sub)
    with pytest.raises(StageFailed, match="command failed"):
        run_preflight(ctx, tmp_path, fake)
    assert not any(c[1:3] == ["unattended", "detect"] for c in fake.calls)
