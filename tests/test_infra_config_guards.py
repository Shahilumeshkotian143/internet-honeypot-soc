"""lab.toml validation and the VBoxManage command guard."""

from __future__ import annotations

import ipaddress
from dataclasses import replace

import pytest
from hpsoc_infra.config import PROJECT_ROOT, ConfigError, validate
from hpsoc_infra.guards import PASSWORD_FILE, GuardError, check_argv

V = "VBoxManage"


# ---------------------------------------------------------------- config
def test_lab_names_ips_and_isolation_constants(lab):
    assert lab.intnet == "hpsoc-isolated"
    assert lab.intnet not in lab.forbidden_intnets
    assert {"intnet", "soclab-lan"} <= set(lab.forbidden_intnets)
    assert {"soc-siem01", "corp-lnx01", "corp-ws01"} <= set(lab.protected_vms)
    assert all(n.startswith("hpsoc-") for n in (lab.template.name, *lab.clone_names))
    assert lab.manager_ip == "10.66.10.10" and lab.honeypot_ip == "10.66.10.20"
    for bad in ("10.10.20.0/24", "192.168.56.0/24", "10.0.2.0/24"):
        assert not lab.subnet.overlaps(ipaddress.IPv4Network(bad))


def test_attacker_aliases(lab):
    atk = lab.clone("attacker")
    assert len(atk.aliases) == 21  # .100 allow-list identity + .101-.120
    assert lab.allowlist_test_ip in atk.aliases
    assert lab.manager_ip not in atk.aliases and lab.honeypot_ip not in atk.aliases


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda lab: replace(lab, intnet="soclab-lan"), "belongs to the first lab"),
        (lambda lab: replace(lab, subnet=ipaddress.IPv4Network("10.10.20.0/24")), "overlaps"),
        (
            lambda lab: replace(lab, template=replace(lab.template, name="soc-siem01")),
            "protected",
        ),
        (lambda lab: replace(lab, template=replace(lab.template, name="tmpl")), "prefix"),
        (
            lambda lab: replace(
                lab, clones=(replace(lab.clones[0], ip="192.168.1.5"), *lab.clones[1:])
            ),
            "outside",
        ),
        (
            lambda lab: replace(
                lab, clones=(replace(lab.clones[0], ip=lab.honeypot_ip), *lab.clones[1:])
            ),
            "used by both",
        ),
    ],
)
def test_validate_rejects_unsafe_topology(lab, mutate, message):
    with pytest.raises(ConfigError, match=message):
        validate(mutate(lab))


# ---------------------------------------------------------------- guards: rejects
GC = ["--username", "u", "--passwordfile", PASSWORD_FILE]
PAYLOAD = str(PROJECT_ROOT / "state" / "payload" / "honeypot")

REJECT = [
    ([V, "modifyvm", "soc-siem01", "--cpus", "2"], "protected"),
    ([V, "modifyvm", "corp-lnx01", "--nic1", "intnet"], "protected"),
    ([V, "startvm", "corp-ws01"], "protected"),
    ([V, "modifyvm", "kali", "--cpus", "2"], "must start with"),
    ([V, "modifyvm", "hpsoc-honeypot", "--nic1", "nat"], "not allowed"),
    ([V, "modifyvm", "hpsoc-template", "--nic2", "nat"], "not allowed"),
    ([V, "modifyvm", "hpsoc-wazuh", "--nic1", "bridged"], "not allowed"),
    ([V, "modifyvm", "hpsoc-wazuh", "--nic1", "hostonly"], "not allowed"),
    ([V, "modifyvm", "hpsoc-wazuh", "--nic1", "natnetwork"], "not allowed"),
    ([V, "modifyvm", "hpsoc-wazuh", "--nic1=bridged"], "not allowed"),
    ([V, "modifyvm", "hpsoc-wazuh", "--bridgeadapter1", "eth0"], "forbidden option"),
    ([V, "modifyvm", "hpsoc-wazuh", "--hostonlyadapter1", "vboxnet0"], "forbidden option"),
    ([V, "modifyvm", "hpsoc-template", "--natpf1", "ssh,tcp,,2222,,22"], "forbidden option"),
    ([V, "modifyvm", "hpsoc-wazuh", "--intnet1", "soclab-lan"], "must be"),
    ([V, "modifyvm", "hpsoc-wazuh", "--intnet1", "intnet"], "must be"),
    ([V, "modifyvm", "hpsoc-wazuh", "--clipboard-mode", "bidirectional"], "clipboard"),
    ([V, "modifyvm", "hpsoc-wazuh", "--drag-and-drop", "hosttoguest"], "drag-and-drop"),
    ([V, "modifyvm", "hpsoc-wazuh", "--vrde", "on"], "VRDE"),
    (
        [V, "sharedfolder", "add", "hpsoc-honeypot", "--name", "x", "--hostpath", "C:\\"],
        "not allowed",
    ),
    ([V, "unregistervm", "hpsoc-honeypot", "--delete"], "not allowed"),
    ([V, "hostonlyif", "create"], "not allowed"),
    ([V, "natnetwork", "add", "--netname", "x"], "not allowed"),
    ([V, "list", "hostonlyifs"], "list target"),
    ([V, "controlvm", "hpsoc-honeypot", "nic1", "nat"], "controlvm action"),
    ([V, "snapshot", "hpsoc-template", "delete", "x"], "snapshot action"),
    ([V, "storageattach", "hpsoc-template", "--medium", str(PROJECT_ROOT / "u.iso")], "in place"),
    ([V, "createvm", "--name", "hpsoc-x", "--basefolder", str(PROJECT_ROOT / "vms")], "project"),
    ([V, "createmedium", "disk", "--filename", str(PROJECT_ROOT / "hpsoc-x.vdi")], "project"),
    ([V, "createmedium", "disk", "--filename", r"F:\vm\other.vdi"], "hpsoc"),
    (
        [
            V,
            "clonevm",
            "hpsoc-honeypot",
            "--snapshot",
            "offline-cache-ready",
            "--options",
            "link",
            "--name",
            "hpsoc-wazuh",
        ],
        "template",
    ),
    (
        [
            V,
            "clonevm",
            "hpsoc-template",
            "--snapshot",
            "offline-cache-ready",
            "--options",
            "link",
            "--name",
            "hpsoc-extra",
        ],
        "not defined",
    ),
    ([V, "clonevm", "hpsoc-template", "--name", "hpsoc-wazuh"], "linked clones"),
    (
        [V, "guestcontrol", "hpsoc-honeypot", "run", *GC, "--exe", "/bin/bash", "--", "bash"],
        "not allowed",
    ),
    (
        [
            V,
            "guestcontrol",
            "hpsoc-honeypot",
            "run",
            *GC,
            "--exe",
            "/usr/bin/sudo",
            "--",
            "/bin/bash",
            "/tmp/x.sh",
        ],
        "script not allowed",
    ),
    (
        [
            V,
            "guestcontrol",
            "hpsoc-honeypot",
            "copyto",
            *GC,
            "--target-directory",
            "/tmp/",
            r"C:\Users\someone\Documents",
        ],
        "state/payload",
    ),
    (
        [
            V,
            "guestcontrol",
            "hpsoc-honeypot",
            "copyfrom",
            *GC,
            "--target-directory",
            r"C:\Windows",
            "/etc/shadow",
        ],
        "not --target-directory",
    ),
    (
        [
            V,
            "guestcontrol",
            "hpsoc-honeypot",
            "run",
            "--username",
            "u",
            "--password",
            "pw",
            "--exe",
            "/bin/true",
        ],
        "password-file",
    ),
    ([V, "guestcontrol", "hpsoc-honeypot", "updatega"], "not allowed"),
    (["powershell", "-c", "VBoxManage list vms"], "not a VBoxManage"),
]


@pytest.mark.parametrize("argv, message", REJECT, ids=[" ".join(a[1:4]) for a, _ in REJECT])
def test_guard_rejects(lab, argv, message):
    with pytest.raises(GuardError, match=message):
        check_argv(argv, lab)


# ---------------------------------------------------------------- guards: accepts
ACCEPT = [
    [V, "--version"],
    [V, "list", "vms"],
    [V, "list", "intnets"],
    [V, "showvminfo", "soc-siem01", "--machinereadable"],  # read-only, needed for the foreign check
    [V, "modifyvm", "hpsoc-template", "--nic1", "nat"],
    [V, "modifyvm", "hpsoc-template", "--nic1", "none"],
    [V, "modifyvm", "hpsoc-honeypot", "--nic1", "intnet", "--intnet1", "hpsoc-isolated"],
    [
        V,
        "guestcontrol",
        "hpsoc-honeypot",
        "copyto",
        *GC,
        "--recursive",
        "--target-directory",
        "/home/u/hpsoc-payload/",
        PAYLOAD,
    ],
    [
        V,
        "guestcontrol",
        "hpsoc-honeypot",
        "run",
        *GC,
        "--exe",
        "/usr/bin/sudo",
        "--",
        "/bin/bash",
        "/home/u/hpsoc-payload/honeypot/verify_isolation.sh",
    ],
    [V, "guestcontrol", "hpsoc-template", "run", *GC, "--exe", "/bin/true", "--"],
]


@pytest.mark.parametrize("argv", ACCEPT, ids=[" ".join(a[1:4]) for a in ACCEPT])
def test_guard_accepts(lab, argv):
    check_argv(argv, lab)


# ---------------------------------------------------------------- guest run argument form
# VirtualBox 7.1.4 takes argv[0] from --exe; everything after `--` is ARGUMENTS
# (verified 2026-12-27, runs/20261227T085825Z-template-install/guest-os-release.txt).
RUN = [V, "guestcontrol", "hpsoc-template", "run", *GC]
SCRIPT = "/home/hpsoc/hpsoc-payload/template/template_build_cache.sh"


@pytest.mark.parametrize(
    "tail",
    [
        ["--exe", "/bin/true", "--"],
        ["--exe", "/usr/bin/true", "--"],
        ["--exe", "/usr/bin/sudo", "--", "/bin/bash", SCRIPT],
        [
            "--exe",
            "/usr/bin/sudo",
            "--wait-stdout",
            "--timeout",
            "600000",
            "--",
            "/bin/bash",
            SCRIPT,
        ],
    ],
)
def test_guest_run_corrected_form_accepted(lab, tail):
    check_argv(RUN + tail, lab)


@pytest.mark.parametrize(
    "tail, message",
    [
        (["--exe", "/bin/true", "--", "true"], "no arguments"),  # old form: ran `true true`
        (["--exe", "/usr/bin/sudo", "--", "sudo", "/bin/bash", SCRIPT], "not allowed"),  # old form
        (["--exe", "/bin/true"], "end its options"),  # no `--`
        (["--exe", "/usr/bin/sudo", "--", "/bin/bash"], "not allowed"),  # no script
        (["--exe", "/usr/bin/sudo", "--", "/bin/bash", SCRIPT, "extra"], "not allowed"),
        (["--exe", "/usr/bin/sudo", "--", "/bin/sh", SCRIPT], "not allowed"),
        (["--exe", "/usr/bin/sudo", "--", "-n", "true"], "not allowed"),
        (
            ["--exe", "/usr/bin/sudo", "--", "/bin/bash", "/home/hpsoc/evil.sh"],
            "script not allowed",
        ),
        (["--exe", "/usr/bin/cat", "--", "/etc/os-release"], "not allowed"),
    ],
)
def test_guest_run_wrong_forms_rejected(lab, tail, message):
    with pytest.raises(GuardError, match=message):
        check_argv(RUN + tail, lab)


def test_planned_guest_runs_use_corrected_form(ctx):
    from hpsoc_infra.plan import STAGES, Cmd, build_stage

    runs = [
        s.argv
        for stage in STAGES
        for s in build_stage(stage, ctx)
        if isinstance(s, Cmd) and s.argv[1] == "guestcontrol" and s.argv[3] == "run"
    ]
    assert runs
    for argv in runs:
        args = list(argv[argv.index("--") + 1 :])
        assert argv[argv.index("--exe") + 1] == "/usr/bin/sudo"
        assert len(args) == 2 and args[0] == "/bin/bash", args
        assert "sudo" not in args


def test_executor_readiness_probe_uses_corrected_form(ctx, tmp_path):
    import subprocess

    from hpsoc_infra.executor import Executor
    from hpsoc_infra.plan import Wait

    calls = []

    def runner(argv, **kw):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    ex = Executor(
        ctx,
        "VBoxManage.exe",
        "unused",
        tmp_path / "run",
        runner=runner,
        sleep=lambda s: None,
        state_dir=tmp_path / "state",
    )
    ex.run([Wait("hpsoc-template", "guest-ready", 60)])
    probe = calls[0]
    assert probe[probe.index("--exe") + 1] == "/bin/true"
    assert probe[-1] == "--"  # nothing after `--`


# ---------------------------------------------------------------- copy-out (copyfrom)
# VirtualBox 7.1.4 refused `--target-directory <existing run folder>` for a single file
# (runs/20261227T095735Z-template-cache). The destination must be a named file.
CF = [V, "guestcontrol", "hpsoc-template", "copyfrom", *GC]
SRC = "/opt/hpsoc-offline/MANIFEST.txt"
RUNS = PROJECT_ROOT / "runs"


@pytest.mark.parametrize(
    "dest",
    [
        "<RUN_DIR>\\MANIFEST.txt",
        str(RUNS / "20261227T095735Z-template-cache" / "MANIFEST.txt"),
    ],
)
def test_copyfrom_named_file_in_template_cache_run_accepted(lab, dest):
    check_argv([*CF, SRC, dest], lab)


@pytest.mark.parametrize(
    "tail, message",
    [
        (["--target-directory", "<RUN_DIR>", SRC], "not --target-directory"),  # old form
        (["--target-directory=<RUN_DIR>", SRC], "not --target-directory"),
        ([SRC], "exactly"),  # no destination
        (["/etc/shadow", "<RUN_DIR>\\MANIFEST.txt"], "exactly"),  # other guest file
        ([SRC, "/etc/passwd", "<RUN_DIR>\\MANIFEST.txt"], "exactly"),  # two sources
        ([SRC, "<RUN_DIR>"], "template-cache"),  # a folder, not the file
        ([SRC, "<RUN_DIR>\\other.txt"], "template-cache"),
        ([SRC, str(RUNS / "20261227T095735Z-template-cache")], "template-cache"),
        ([SRC, str(RUNS / "20261227T084953Z-template-create" / "MANIFEST.txt")], "template-cache"),
        ([SRC, str(RUNS / "MANIFEST.txt")], "template-cache"),
        ([SRC, str(RUNS / "x-template-cache" / "sub" / "MANIFEST.txt")], "template-cache"),
        (
            [SRC, str(PROJECT_ROOT / "state" / "x-template-cache" / "MANIFEST.txt")],
            "template-cache",
        ),
        ([SRC, r"C:\Windows\x-template-cache\MANIFEST.txt"], "template-cache"),
    ],
)
def test_copyfrom_other_forms_rejected(lab, tail, message):
    with pytest.raises(GuardError, match=message):
        check_argv([*CF, *tail], lab)


def test_planned_copyfrom_is_named_file_form(ctx):
    from hpsoc_infra.plan import Cmd, build_stage

    cf = [
        s.argv
        for s in build_stage("all", ctx)
        if isinstance(s, Cmd) and s.argv[1] == "guestcontrol" and s.argv[3] == "copyfrom"
    ]
    assert len(cf) == 6  # template-cache MANIFEST + 5 attack-run evidence files
    for argv in cf:
        assert "--target-directory" not in argv
        src, dest = argv[-2:]
        assert dest == "<RUN_DIR>\\" + src.rsplit("/", 1)[-1]
    assert list(cf[0][-2:]) == [SRC, "<RUN_DIR>\\MANIFEST.txt"]
