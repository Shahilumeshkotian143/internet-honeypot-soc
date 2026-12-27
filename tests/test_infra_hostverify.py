"""Verdicts on synthetic showvminfo captures and guest reports (inputs written by these tests)."""

from __future__ import annotations

import json

import build
import pytest
from conftest import vminfo
from hpsoc_infra import hostverify as hv


def clone_info(lab, role, **over):
    c = lab.clone(role)
    fields = {"cpus": str(c.cpus), "memory": str(c.memory_mb), **over}
    return hv.parse_machinereadable(vminfo(c.name, **fields))


def failed(findings):
    return {f.check for f in findings if not f.ok}


def test_parse_machinereadable_handles_quoted_keys():
    info = hv.parse_machinereadable('name="x"\n"SATA-1-0"="emptydrive"\ncpus=2\n')
    assert info == {"name": "x", "SATA-1-0": "emptydrive", "cpus": "2"}


@pytest.mark.parametrize("role", ["wazuh", "honeypot", "attacker"])
def test_isolated_clone_passes(lab, role):
    findings = hv.check_clone_isolated(clone_info(lab, role), lab, lab.clone(role).name)
    assert hv.all_ok(findings), failed(findings)


@pytest.mark.parametrize(
    "over, check",
    [
        ({"nic1": "nat"}, "nic1_intnet"),
        ({"nic1": "bridged"}, "nic1_intnet"),
        ({"intnet1": "soclab-lan"}, "nic1_lab_network"),
        ({"nic2": "nat"}, "no_other_nics"),
        ({"nic8": "hostonly"}, "no_other_nics"),
        ({"SharedFolderNameMachineMapping1": "share"}, "no_shared_folders"),
        ({"clipboard": "bidirectional"}, "clipboard_disabled"),
        ({"draganddrop": "bidirectional"}, "draganddrop_disabled"),
        ({"vrde": "on"}, "vrde_off"),
        ({"memory": "8192"}, "memory"),
    ],
)
def test_clone_violations_detected(lab, over, check):
    findings = hv.check_clone_isolated(clone_info(lab, "honeypot", **over), lab, "hpsoc-honeypot")
    assert check in failed(findings)


def test_template_sealed(lab):
    t = lab.template.name
    ok = hv.parse_machinereadable(vminfo(t, nic1="none"))
    assert hv.all_ok(hv.check_template_sealed(ok, lab))
    nat = hv.parse_machinereadable(vminfo(t, nic1="nat"))
    assert "all_nics_none" in failed(hv.check_template_sealed(nat, lab))
    iso = hv.parse_machinereadable(vminfo(t, nic1="none", **{"SATA-1-0": r"C:\x\u.iso"}))
    assert "iso_ejected" in failed(hv.check_template_sealed(iso, lab))


def test_parse_vm_list():
    text = (
        '"soc-siem01" {8d0dfcc4-f961-41a1-9db7-0038a384670e}\n'
        '"hpsoc-wazuh" {aaaaaaaa-0000-0000-0000-000000000000}\n'
    )
    assert hv.parse_vm_list(text) == ["soc-siem01", "hpsoc-wazuh"]


def test_foreign_intnet(lab):
    infos = {
        "corp-ws01": hv.parse_machinereadable(vminfo("corp-ws01", intnet1="soclab-lan")),
        "hpsoc-wazuh": clone_info(lab, "wazuh"),
    }
    assert hv.all_ok(hv.check_foreign_intnet(infos, lab))
    infos["corp-ws01"] = hv.parse_machinereadable(
        vminfo("corp-ws01", nic2="intnet", intnet2="hpsoc-isolated")
    )
    assert "foreign_vm_not_on_lab_intnet" in failed(hv.check_foreign_intnet(infos, lab))


def report(vm, overrides=None, drop=()):
    checks = {
        "no_default_route": "pass",
        "single_nic": "pass",
        "addresses_in_lab_subnet": "pass",
        "dns_blocked": "pass",
        "unreachable_1.1.1.1_443": "pass",
        "unreachable_10.10.20.5_22": "pass",
        "firewall_policy_drop": "pass",
        "role_marker": "pass",
        "listening_sockets": "info",
    }
    checks.update(overrides or {})
    return "\n".join(
        json.dumps({"vm": vm, "check": k, "result": v, "detail": "x"})
        for k, v in checks.items()
        if k not in drop
    )


def test_guest_report_pass_and_failures():
    vm = "hpsoc-honeypot"
    assert hv.all_ok(hv.check_guest_report(report(vm), vm))
    assert "unreachable_10.10.20.5_22" in failed(
        hv.check_guest_report(report(vm, {"unreachable_10.10.20.5_22": "fail"}), vm)
    )
    assert "dns_blocked" in failed(hv.check_guest_report(report(vm, drop=("dns_blocked",)), vm))
    assert "role_marker" in failed(hv.check_guest_report(report("hpsoc-wazuh"), vm))
    no_probes = report(vm, drop=("unreachable_1.1.1.1_443", "unreachable_10.10.20.5_22"))
    assert "unreachable_probes" in failed(hv.check_guest_report(no_probes, vm))
    assert not hv.all_ok(hv.check_guest_report("", vm))


def test_cli_check_commands(lab, tmp_path, capsys):
    f = tmp_path / "hp.vminfo"
    c = lab.clone("honeypot")
    f.write_text(vminfo(c.name, cpus=str(c.cpus), memory=str(c.memory_mb)))
    assert build.main(["check-vminfo", c.name, str(f)]) == 0
    f.write_text(vminfo(c.name, nic1="nat"))
    assert build.main(["check-vminfo", c.name, str(f)]) == 1
    g = tmp_path / "hp.jsonl"
    g.write_text(report(c.name))
    assert build.main(["check-guest", c.name, str(g)]) == 0
    assert "RESULT: PASS" in capsys.readouterr().out
