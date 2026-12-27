"""Verdicts on VirtualBox VM configuration and guest isolation reports.

Inputs are text captured by the executor (`showvminfo --machinereadable`, the
guest's JSON-lines report). This module never runs VBoxManage itself.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .config import PREFIX, Lab

LINE_RE = re.compile(r'^"?(?P<key>[^"=]+)"?=(?P<val>.*)$')
REQUIRED_GUEST_CHECKS = {
    "no_default_route",
    "single_nic",
    "addresses_in_lab_subnet",
    "dns_blocked",
    "firewall_policy_drop",
    "role_marker",
}


# `VBoxManage unattended detect` with ubuntu-24.04.5-live-server-amd64.iso exits 1 and
# prints exactly two stderr lines, while still printing a full detection result on
# stdout. The second line names the source line, which differs per VirtualBox build:
#   7.1.4r165100:  line 2216  (preflight runs/20261227T081018Z-preflight)
#   7.2.24r175303: line 2235  (preflight runs/20261227T110821Z-preflight)
# The whole stderr must equal ONE of these sequences, line by line, in full.
# Any other build or text fails safe: the check fails.
_ISO_E_NOTIMPL = "VBoxManage.exe: error: Code E_NOTIMPL (0x80004001) (extended info not available)"
_ISO_CONTEXT = (
    'VBoxManage.exe: error: Context: "DetectIsoOS()" at line {} of file VBoxManageMisc.cpp'
)
ISO_DETECT_KNOWN_STDERR = (
    (_ISO_E_NOTIMPL, _ISO_CONTEXT.format(2216)),  # VirtualBox 7.1.4r165100
    (_ISO_E_NOTIMPL, _ISO_CONTEXT.format(2235)),  # VirtualBox 7.2.24r175303
)
# VirtualBox 7.2 reports a release-specific OS type id. Only this exact alias is mapped.
ISO_OSTYPE_ALIASES = {"Ubuntu24_64": "Ubuntu_64"}
ISO_OS_VERSION_PREFIX = "24.04"
ISO_REQUIRED_KEYS = ("OSTypeId", "OSVersion", "IsInstallSupported")


@dataclass(frozen=True)
class Finding:
    vm: str
    check: str
    ok: bool
    detail: str


ESCAPE_RE = re.compile(r"\\(.)")

# `showvminfo --machinereadable` reports the OS type as its description, while lab.toml
# and `unattended detect` use the ID. Only descriptions seen on this host are mapped
# (runs/20261227T084953Z-template-create/hpsoc-template.vminfo); anything else maps to
# None, so an ID comparison fails rather than guessing.
OSTYPE_DESCRIPTION_TO_ID = {"Ubuntu (64-bit)": "Ubuntu_64"}


def parse_machinereadable(text: str) -> dict[str, str]:
    """Parse `key="value"` lines. Quoted values are unescaped the way VirtualBox
    escapes them (`\\\\` -> `\\`, `\\"` -> `"`); unquoted values are kept as-is."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = LINE_RE.match(line.strip())
        if not m:
            continue
        val = m.group("val").strip()
        if len(val) >= 2 and val[0] == val[-1] == '"':
            val = ESCAPE_RE.sub(r"\1", val[1:-1])
        out[m.group("key")] = val
    return out


def vm_ostype_id(info: dict[str, str]) -> str | None:
    """OS type ID for a parsed showvminfo capture (e.g. 'Ubuntu_64'), or None if unknown."""
    return OSTYPE_DESCRIPTION_TO_ID.get(info.get("ostype", ""))


def _nics(info: dict[str, str]) -> dict[int, str]:
    return {n: info.get(f"nic{n}", "none") for n in range(1, 9)}


def _common(vm: str, info: dict[str, str]) -> list[Finding]:
    shared = sorted(k for k in info if k.lower().startswith("sharedfolder"))
    return [
        Finding(vm, "name", info.get("name") == vm, f"name={info.get('name')!r}"),
        Finding(vm, "no_shared_folders", not shared, ", ".join(shared) or "none"),
        Finding(
            vm,
            "clipboard_disabled",
            info.get("clipboard") == "disabled",
            f"clipboard={info.get('clipboard')!r}",
        ),
        Finding(
            vm,
            "draganddrop_disabled",
            info.get("draganddrop") == "disabled",
            f"draganddrop={info.get('draganddrop')!r}",
        ),
        Finding(vm, "vrde_off", info.get("vrde", "off") == "off", f"vrde={info.get('vrde')!r}"),
    ]


def check_template_sealed(info: dict[str, str], lab: Lab) -> list[Finding]:
    vm = lab.template.name
    nics = _nics(info)
    active = {n: v for n, v in nics.items() if v != "none"}
    dvd = info.get("SATA-1-0", "none")
    return [
        *_common(vm, info),
        Finding(vm, "all_nics_none", not active, f"active={active}" if active else "all none"),
        Finding(vm, "iso_ejected", dvd in {"none", "emptydrive", ""}, f"SATA-1-0={dvd!r}"),
    ]


def check_clone_isolated(info: dict[str, str], lab: Lab, vm: str) -> list[Finding]:
    nics = _nics(info)
    extra = {n: v for n, v in nics.items() if n != 1 and v != "none"}
    spec = next(c for c in lab.clones if c.name == vm)
    return [
        *_common(vm, info),
        Finding(vm, "nic1_intnet", nics[1] == "intnet", f"nic1={nics[1]!r}"),
        Finding(
            vm,
            "nic1_lab_network",
            info.get("intnet1") == lab.intnet,
            f"intnet1={info.get('intnet1')!r}",
        ),
        Finding(vm, "no_other_nics", not extra, f"extra={extra}" if extra else "nic2-8 none"),
        Finding(vm, "cpus", info.get("cpus") == str(spec.cpus), f"cpus={info.get('cpus')!r}"),
        Finding(
            vm,
            "memory",
            info.get("memory") == str(spec.memory_mb),
            f"memory={info.get('memory')!r}",
        ),
    ]


def parse_vm_list(text: str) -> list[str]:
    """Parse `VBoxManage list vms` output: lines like `"name" {uuid}`."""
    return re.findall(r'^"(.+)" \{[0-9a-fA-F-]+\}\s*$', text, flags=re.MULTILINE)


def check_foreign_intnet(infos: dict[str, dict[str, str]], lab: Lab) -> list[Finding]:
    """No non-hpsoc VM on the lab intnet, and no hpsoc VM on a first-lab intnet."""
    findings = []
    for vm, info in sorted(infos.items()):
        nets = {info.get(f"intnet{n}") for n in range(1, 9) if info.get(f"nic{n}") == "intnet"}
        nets.discard(None)
        if vm.startswith(PREFIX):
            bad = sorted(nets & set(lab.forbidden_intnets))
            findings.append(Finding(vm, "not_on_first_lab_intnet", not bad, ", ".join(bad) or "ok"))
        else:
            on_lab = lab.intnet in nets
            findings.append(
                Finding(
                    vm,
                    "foreign_vm_not_on_lab_intnet",
                    not on_lab,
                    "ATTACHED TO LAB INTNET" if on_lab else "ok",
                )
            )
    return findings


def check_guest_report(text: str, vm: str) -> list[Finding]:
    findings, seen = [], set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip().startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            findings.append(Finding(vm, f"line_{n}", False, "unparseable JSON"))
            continue
        seen.add(rec.get("check", ""))
        if rec.get("vm") != vm:
            findings.append(
                Finding(vm, rec.get("check", "?"), False, f"report from {rec.get('vm')!r}")
            )
            continue
        result = rec.get("result")
        if result == "info":
            continue
        findings.append(Finding(vm, rec.get("check", "?"), result == "pass", rec.get("detail", "")))
    for missing in sorted(REQUIRED_GUEST_CHECKS - seen):
        findings.append(Finding(vm, missing, False, "check missing from report"))
    if not any(f.check.startswith("unreachable_") for f in findings):
        findings.append(
            Finding(vm, "unreachable_probes", False, "no reachability probes in report")
        )
    return findings


def check_iso_detect(stdout: str, stderr: str, returncode: int, lab: Lab) -> list[Finding]:
    """Verdict for `VBoxManage unattended detect --iso=... --machine-readable`.

    Passes only if ALL hold:
    - exit 0 with empty stderr, or exit 1 with stderr lines exactly equal (in full,
      in order) to ONE sequence in ISO_DETECT_KNOWN_STDERR; any other exit code or line fails
    - stdout is not empty
    - OSTypeId, OSVersion, IsInstallSupported each appear exactly once
    - IsInstallSupported == "on"
    - OSTypeId == lab.template_ostype ("Ubuntu_64"), or an exact ISO_OSTYPE_ALIASES key
      mapping to it ("Ubuntu24_64")
    - OSVersion starts with "24.04"
    """
    vm = "iso"
    err_lines = stderr.splitlines()
    known_lines = {ln for seq in ISO_DETECT_KNOWN_STDERR for ln in seq}
    if returncode == 0:
        exit_ok = not err_lines
        exit_detail = "exit 0, stderr empty" if exit_ok else f"exit 0 but stderr: {err_lines!r}"
    elif returncode == 1:
        exit_ok = any(err_lines == list(seq) for seq in ISO_DETECT_KNOWN_STDERR)
        unexpected = [ln for ln in err_lines if ln not in known_lines]
        exit_detail = (
            "exit 1 with exactly the known E_NOTIMPL/DetectIsoOS stderr lines"
            if exit_ok
            else f"exit 1, stderr does not match the known lines exactly: {err_lines!r}"
            + (f" (unexpected: {unexpected!r})" if unexpected else "")
        )
    else:
        exit_ok, exit_detail = False, f"exit {returncode} is never accepted"

    out_lines = stdout.splitlines()
    info = parse_machinereadable(stdout)
    counts = {
        k: sum(1 for ln in out_lines if LINE_RE.match(ln.strip()) and _key(ln) == k)
        for k in ISO_REQUIRED_KEYS
    }
    once = all(n == 1 for n in counts.values())
    supported = info.get("IsInstallSupported")
    ostype = info.get("OSTypeId")
    ostype_mapped = ISO_OSTYPE_ALIASES.get(ostype, ostype) if ostype is not None else None
    version = info.get("OSVersion")
    return [
        Finding(vm, "exit_and_stderr", exit_ok, exit_detail),
        Finding(vm, "stdout_present", bool(stdout.strip()), f"{len(stdout)} chars"),
        Finding(vm, "keys_exactly_once", once, f"counts={counts}"),
        Finding(vm, "install_supported", supported == "on", f"IsInstallSupported={supported!r}"),
        Finding(
            vm,
            "os_type",
            ostype_mapped == lab.template_ostype,
            f"OSTypeId={ostype!r}"
            + (f" -> {ostype_mapped!r}" if ostype_mapped != ostype else "")
            + f" (expected {lab.template_ostype!r})",
        ),
        Finding(
            vm,
            "os_version",
            bool(version) and version.startswith(ISO_OS_VERSION_PREFIX),
            f"OSVersion={version!r} (must start with {ISO_OS_VERSION_PREFIX!r})",
        ),
    ]


def _key(line: str) -> str:
    m = LINE_RE.match(line.strip())
    return m.group("key") if m else ""


def all_ok(findings: list[Finding]) -> bool:
    return bool(findings) and all(f.ok for f in findings)


# ---------------------------------------------------------------- wazuh-logtest
LOGTEST_BLOCK = "**Phase 1: Completed pre-decoding."
LOGTEST_RULES = "**Phase 3: Completed filtering (rules)."
LOGTEST_ID_RE = re.compile(r"^\s*id:\s*'(\d+)'\s*$", re.MULTILINE)


def parse_logtest(output: str) -> list[int | None]:
    """Rule ID wazuh-logtest reported for each input event, in input order (None = no rule)."""
    out: list[int | None] = []
    for block in output.split(LOGTEST_BLOCK)[1:]:
        if LOGTEST_RULES not in block:
            out.append(None)
            continue
        m = LOGTEST_ID_RE.search(block.split(LOGTEST_RULES, 1)[1])
        out.append(int(m.group(1)) if m else None)
    return out


def check_logtest(output: str, samples: list[dict]) -> list[Finding]:
    """A group passes when every expected rule ID appears among its events' rule IDs.

    This proves the ruleset loads and matches the build's generated sample events in the real
    wazuh-logtest. It does NOT validate a detection: only a recorded attack run does that.
    """
    ids = parse_logtest(output)
    findings = [
        Finding(
            "hpsoc-wazuh",
            "logtest_event_count",
            len(ids) == len(samples),
            f"{len(ids)} logtest results for {len(samples)} sample events",
        )
    ]
    if len(ids) != len(samples):
        return findings
    groups: dict[str, tuple[set[int], set[int | None]]] = {}
    for sample, rid in zip(samples, ids, strict=True):
        want, got = groups.setdefault(sample["group"], (set(), set()))
        want.update(sample["expect"])
        got.add(rid)
    for group, (want, got) in groups.items():
        missing = sorted(want - {g for g in got if g is not None})
        seen = sorted(str(g) for g in got)
        detail = f"expected {sorted(want)}; logtest reported {seen}"
        if missing:
            detail += f"; MISSING {missing}"
        findings.append(Finding("hpsoc-wazuh", f"logtest_{group}", not missing, detail))
    return findings
