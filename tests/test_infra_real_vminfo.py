"""Parser and checks on REAL VirtualBox 7.1.4 output recorded in this build.

No hand-written samples are used in this file.

- runs/20261227T084953Z-template-create/hpsoc-template.vminfo: `showvminfo hpsoc-template
  --machinereadable` right after template-create (NAT on nic1, ISO attached, not sealed).
- runs/20261227T081018Z-preflight/iso-detect.rerun.stdout.txt: `unattended detect` stdout.

runs/ is git-ignored. If the evidence is absent (e.g. a fresh clone) these tests skip and
the parser fix counts as NOT TESTED there.
"""

from __future__ import annotations

import pytest
from hpsoc_infra import hostverify as hv
from hpsoc_infra.config import PROJECT_ROOT
from hpsoc_infra.envfile import load_env

TEMPLATE_VMINFO = (
    PROJECT_ROOT / "runs" / "20261227T084953Z-template-create" / "hpsoc-template.vminfo"
)
ISO_STDOUT = PROJECT_ROOT / "runs" / "20261227T081018Z-preflight" / "iso-detect.rerun.stdout.txt"


def _read(path):
    if not path.is_file():
        pytest.skip(f"recorded evidence missing: {path.relative_to(PROJECT_ROOT)}")
    return path.read_text(encoding="utf-8")


@pytest.fixture()
def local_paths():
    """The real capture holds this PC's own paths; read them from the local .env (git-ignored)
    instead of writing them into the repository."""
    env = load_env(PROJECT_ROOT / ".env")
    if not (env.get("HPSOC_VM_FOLDER") and env.get("UBUNTU_ISO_PATH")):
        pytest.skip(".env paths missing (fresh clone): real-capture path check NOT RUN")
    return env["HPSOC_VM_FOLDER"].rstrip("\\"), env["UBUNTU_ISO_PATH"]


@pytest.fixture()
def real_info(local_paths):
    raw = _read(TEMPLATE_VMINFO)
    doubled = '"' + local_paths[0].replace("\\", "\\\\")
    assert doubled in raw  # the capture really has doubled backslashes
    return hv.parse_machinereadable(raw)


def test_real_paths_are_unescaped(real_info, local_paths):
    base = local_paths[0] + r"\hpsoc-template"
    assert real_info["SATA-0-0"] == base + r"\hpsoc-template.vdi"
    assert real_info["SATA-1-0"] == local_paths[1]
    assert real_info["CfgFile"] == base + r"\hpsoc-template.vbox"
    assert real_info["SnapFldr"] == base + r"\Snapshots"
    assert not any("\\\\" in v for v in real_info.values())


def test_real_unquoted_values_unchanged(real_info):
    assert real_info["memory"] == "2048"
    assert real_info["cpus"] == "2"
    assert real_info["name"] == "hpsoc-template"
    assert real_info["nic1"] == "nat"


def test_real_ostype_description_maps_to_lab_id(real_info, lab):
    assert real_info["ostype"] == "Ubuntu (64-bit)"
    assert hv.vm_ostype_id(real_info) == "Ubuntu_64" == lab.template_ostype


def test_unknown_ostype_description_maps_to_none(real_info):
    assert hv.vm_ostype_id({**real_info, "ostype": "Ubuntu (32-bit)"}) is None
    assert hv.vm_ostype_id({k: v for k, v in real_info.items() if k != "ostype"}) is None


def test_real_template_check_verdict_unchanged(real_info, lab):
    """Same verdict as recorded in the build log for this capture: 5 PASS, 2 expected FAIL."""
    findings = hv.check_template_sealed(real_info, lab)
    verdict = {f.check: f.ok for f in findings}
    assert verdict == {
        "name": True,
        "no_shared_folders": True,
        "clipboard_disabled": True,
        "draganddrop_disabled": True,
        "vrde_off": True,
        "all_nics_none": False,  # nic1 = nat until template-seal
        "iso_ejected": False,  # ISO attached until template-seal
    }
    iso = next(f for f in findings if f.check == "iso_ejected")
    assert "ubuntu-24.04.5-live-server-amd64.iso" in iso.detail


def test_real_iso_detect_quote_unescaped():
    info = hv.parse_machinereadable(_read(ISO_STDOUT))
    assert info["OSVersion"] == '24.04.5 LTS "Noble Numbat"'
    assert info["OSTypeId"] == "Ubuntu_64"
    assert info["OSFlavor"] == "Ubuntu-Server "  # trailing space inside quotes kept


def test_real_iso_detect_verdict_unchanged(lab):
    import pathlib

    run = pathlib.Path(ISO_STDOUT).parent
    out = _read(ISO_STDOUT)
    err = _read(run / "iso-detect.rerun.stderr.txt")
    rc = int(_read(run / "iso-detect.rerun.exitcode.txt").strip())
    assert hv.all_ok(hv.check_iso_detect(out, err, rc, lab))
