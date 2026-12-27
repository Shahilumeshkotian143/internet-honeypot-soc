from __future__ import annotations

import subprocess

import pytest
from hpsoc_infra.config import PROJECT_ROOT, load_lab
from hpsoc_infra.plan import PlanContext

TEST_VM_FOLDER = r"X:\lab-vms\hpsoc"  # invented test value
TEST_ISO = r"C:\ISO\ubuntu-24.04.5-live-server-amd64.iso"
TEST_USER = "labadmin"


@pytest.fixture(scope="session")
def lab():
    return load_lab()


@pytest.fixture()
def ctx(lab):
    return PlanContext(
        lab=lab,
        vm_folder=TEST_VM_FOLDER,
        iso_path=TEST_ISO,
        vm_user=TEST_USER,
        payload_dir=str(PROJECT_ROOT / "state" / "payload"),
        project_root=str(PROJECT_ROOT),
    )


@pytest.fixture(autouse=True)
def no_real_processes(request, monkeypatch):
    """No test may start a real process (in particular VBoxManage) unless it is marked
    `allow_processes`. Only the git check-ignore tests and `bash -n` syntax checks opt in."""
    if request.node.get_closest_marker("allow_processes"):
        return

    def refuse(*args, **kwargs):
        raise AssertionError(f"test tried to start a process: {args[:1]}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


def vminfo(name: str, **over: str) -> str:
    """Synthetic `showvminfo --machinereadable` text, written for these tests.

    Key names follow VirtualBox's machine-readable format as documented; matching
    real 7.1.4 output is NOT TESTED until the preflight/verify stages run.
    """
    base = {
        "name": name,
        "VMState": "poweroff",
        "cpus": "1",
        "memory": "1024",
        "clipboard": "disabled",
        "draganddrop": "disabled",
        "vrde": "off",
        "nic1": "intnet",
        "intnet1": "hpsoc-isolated",
        "cableconnected1": "on",
        "SATA-0-0": rf"X:\lab-vms\hpsoc\{name}\{name}.vdi",
        "SATA-1-0": "emptydrive",
    }
    for n in range(2, 9):
        base[f"nic{n}"] = "none"
    base.update(over)
    lines = []
    for k, v in base.items():
        key = f'"{k}"' if "-" in k else k
        escaped = v.replace("\\", "\\\\").replace('"', '\\"')  # as real VirtualBox escapes
        lines.append(f'{key}="{escaped}"')
    return "\n".join(lines) + "\n"
