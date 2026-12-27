"""Safety guard for every VBoxManage command the build can produce.

``check_argv`` raises GuardError unless the command:
- uses an allow-listed subcommand (no sharedfolder, natnetwork, hostonlyif, unregistervm, ...)
- targets only hpsoc-* VMs and never a protected first-lab VM (read-only commands excepted)
- never configures bridged, host-only, NAT-network or port forwarding
- puts NAT only on nic1 of the template, and only the lab intnet anywhere else
- keeps clipboard, drag-and-drop and VRDE off
- never attaches an ISO from inside the project folder
- copies into guests only from state/payload and out of guests only named evidence files
  into the matching runs/<stamp>-<stage>/ folder
- runs in guests only /bin/true or `sudo /bin/bash <known payload script>`
"""

from __future__ import annotations

import re
from pathlib import PureWindowsPath

from .config import PREFIX, PROJECT_ROOT, Lab

VBOX = "VBoxManage"
PASSWORD_FILE = "<PASSWORD_FILE>"  # noqa: S105 - placeholder token, not a password
RUN_DIR = "<RUN_DIR>"
# The only file ever copied out of a guest, and the only place it may land.
MANIFEST_GUEST_PATH = "/opt/hpsoc-offline/MANIFEST.txt"
MANIFEST_NAME = "MANIFEST.txt"
MANIFEST_HOST_DEST = RUN_DIR + "\\" + MANIFEST_NAME
COPYFROM_RUN_SUFFIX = "-template-cache"
# Phase 3 evidence collected by the attack-run stage: /home/<lab user>/hpsoc-out/<name>.
OUT_FILES = ("alerts.json", "manifest.jsonl", "cowrie.json", "http.json", "hpsoc-scan.json")
OUT_SRC_RE = re.compile(
    r"^/home/[a-z_][a-z0-9_-]{0,31}/hpsoc-out/(" + "|".join(re.escape(f) for f in OUT_FILES) + r")$"
)
ATTACK_RUN_SUFFIX = "-attack-run"

READ_ONLY_SUBCMDS = {"--version", "list", "showvminfo"}
VM_SUBCMDS = {
    "createvm",
    "modifyvm",
    "storagectl",
    "storageattach",
    "startvm",
    "controlvm",
    "snapshot",
    "clonevm",
    "guestcontrol",
    "unattended",
    "showvminfo",
}
ALLOWED_SUBCMDS = VM_SUBCMDS | {"createmedium", "list", "--version"}
LIST_TARGETS = {"vms", "runningvms", "intnets"}
GUEST_SUBCMDS = {"run", "copyto", "copyfrom", "mkdir"}
CONTROLVM_ACTIONS = {"acpipowerbutton", "poweroff"}
SNAPSHOT_ACTIONS = {"take"}
FORBIDDEN_OPTION_PREFIXES = (
    "--bridgeadapter",
    "--bridge-adapter",
    "--hostonlyadapter",
    "--host-only-adapter",
    "--hostonlynet",
    "--host-only-net",
    "--natnetwork",
    "--nat-network",
    "--natpf",
    "--nat-pf",
    "--natnet",
    "--nat-net",
    "--cloud",
)
GUEST_SCRIPTS = {
    "template_build_cache.sh",
    "template_seal.sh",
    "first_boot.sh",
    "verify_isolation.sh",
    "wazuh_install.sh",
    "wazuh_logtest.sh",
    "collect_manager.sh",
    "honeypot_install.sh",
    "collect_honeypot.sh",
    "attacker_install.sh",
    "attack_run.sh",
    # Phase 4: response automation and the live block test
    "response_install_manager.sh",
    "response_install_honeypot.sh",
    "block_test_manager.sh",
    "block_test_manager_post.sh",
    "block_test_pre.sh",
    "block_test_check.sh",
    "block_test_expiry.sh",
    "probe_before.sh",
    "probe_blocked.sh",
    "probe_after.sh",
}
NIC_RE = re.compile(r"^--nic([1-8])$")
INTNET_RE = re.compile(r"^--intnet([1-8])$")


class GuardError(ValueError):
    pass


def _options(argv: list[str]) -> list[tuple[str, str | None]]:
    """Return (option, value) pairs, accepting both `--opt value` and `--opt=value`."""
    out: list[tuple[str, str | None]] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok.startswith("--") and "=" in tok:
            k, v = tok.split("=", 1)
            out.append((k, v))
        elif tok.startswith("--"):
            nxt = argv[i + 1] if i + 1 < len(argv) else None
            if nxt is not None and not nxt.startswith("--"):
                out.append((tok, nxt))
                i += 1
            else:
                out.append((tok, None))
        i += 1
    return out


def _opt(argv: list[str], name: str) -> str | None:
    for k, v in _options(argv):
        if k == name:
            return v
    return None


def _inside(path: str, root) -> bool:
    try:
        PureWindowsPath(path).relative_to(PureWindowsPath(str(root)))
        return True
    except ValueError:
        return False


def _check_vm_name(vm: str, lab: Lab) -> None:
    if vm in lab.protected_vms:
        raise GuardError(f"refusing to touch protected VM {vm!r}")
    if not vm.startswith(PREFIX):
        raise GuardError(f"refusing VM {vm!r}: name must start with {PREFIX!r}")


def _vm_of(argv: list[str]) -> str | None:
    sub = argv[1]
    if sub == "createvm":
        return _opt(argv, "--name")
    if sub == "unattended":
        return argv[3] if argv[2] == "install" else None
    if sub in VM_SUBCMDS:
        return argv[2]
    return None


def check_argv(argv: list[str] | tuple[str, ...], lab: Lab, project_root=PROJECT_ROOT) -> None:
    argv = list(argv)
    if len(argv) < 2 or argv[0] != VBOX:
        raise GuardError(f"not a VBoxManage command: {argv[:2]}")
    sub = argv[1]
    if sub not in ALLOWED_SUBCMDS:
        raise GuardError(f"subcommand {sub!r} is not allowed")

    for tok in argv:
        low = tok.lower()
        if any(low.startswith(p) for p in FORBIDDEN_OPTION_PREFIXES):
            raise GuardError(f"forbidden option {tok!r}")

    if sub == "--version":
        return
    if sub == "list":
        if len(argv) != 3 or argv[2] not in LIST_TARGETS:
            raise GuardError(f"list target not allowed: {argv[2:]}")
        return
    if sub == "unattended" and argv[2] not in {"detect", "install"}:
        raise GuardError(f"unattended action not allowed: {argv[2]}")
    if sub == "createmedium":
        fn = _opt(argv, "--filename") or ""
        if argv[2] != "disk" or not PureWindowsPath(fn).name.startswith(PREFIX):
            raise GuardError(f"createmedium only for hpsoc-* disks, got {fn!r}")
        if _inside(fn, project_root):
            raise GuardError("VM disks must not be created inside the project folder")
        return

    vm = _vm_of(argv)
    if sub == "showvminfo":
        return  # read-only: allowed for any VM (used to prove nothing else joined the intnet)
    if vm is None:
        if sub == "unattended":  # detect
            return
        raise GuardError(f"cannot determine target VM in {argv}")
    _check_vm_name(vm, lab)

    is_template = vm == lab.template.name
    for k, v in _options(argv):
        m = NIC_RE.match(k)
        if m:
            allowed = {"none", "intnet"} | ({"nat"} if is_template and m.group(1) == "1" else set())
            if v not in allowed:
                raise GuardError(f"{vm}: {k} {v!r} not allowed (allowed: {sorted(allowed)})")
        if INTNET_RE.match(k) and v != lab.intnet:
            raise GuardError(f"{vm}: {k} must be {lab.intnet!r}, got {v!r}")
        if k in {"--clipboard-mode", "--clipboard"} and v != "disabled":
            raise GuardError(f"{vm}: clipboard must be disabled")
        if k in {"--drag-and-drop", "--draganddrop"} and v != "disabled":
            raise GuardError(f"{vm}: drag-and-drop must be disabled")
        if k == "--vrde" and v != "off":
            raise GuardError(f"{vm}: VRDE must be off")
        if k == "--basefolder" and v and _inside(v, project_root):
            raise GuardError("VMs must not be stored inside the project folder")
        if k in {"--medium", "--iso"} and v and v.lower().endswith(".iso"):
            if _inside(v, project_root):
                raise GuardError("ISO must be used in place, not from inside the project")

    if sub == "clonevm":
        target = _opt(argv, "--name") or ""
        if vm != lab.template.name:
            raise GuardError("clones may only be made from the template")
        if target not in lab.clone_names:
            raise GuardError(f"clone name {target!r} is not defined in lab.toml")
        if _opt(argv, "--snapshot") != lab.snapshot or _opt(argv, "--options") != "link":
            raise GuardError("clones must be linked clones of the sealed snapshot")
    if sub == "controlvm" and argv[3] not in CONTROLVM_ACTIONS:
        raise GuardError(f"controlvm action {argv[3]!r} not allowed")
    if sub == "snapshot" and argv[3] not in SNAPSHOT_ACTIONS:
        raise GuardError(f"snapshot action {argv[3]!r} not allowed")
    if sub == "guestcontrol":
        _check_guestcontrol(argv, project_root)


def _check_guestcontrol(argv: list[str], project_root) -> None:
    action = argv[3]
    if action not in GUEST_SUBCMDS:
        raise GuardError(f"guestcontrol {action!r} not allowed")
    if _opt(argv, "--passwordfile") != PASSWORD_FILE or "--password" in argv:
        raise GuardError("guestcontrol must use the password-file placeholder")
    if action == "copyto":
        payload = PureWindowsPath(str(project_root)) / "state" / "payload"
        sources = [a for a in argv[4:] if not a.startswith("--") and _inside(a, payload)]
        positional = _positionals(argv[4:])
        if not positional or len(sources) != len(positional):
            raise GuardError("copyto sources must all be inside state/payload")
    if action == "copyfrom":
        # Exactly: copyfrom <known guest file> <destination FILE>. No --target-directory
        # (VirtualBox 7.1.4 refuses an existing folder there). Known guest files: the cache
        # MANIFEST (-> runs/<stamp>-template-cache/MANIFEST.txt) and the attack-run evidence
        # files in ~/hpsoc-out (-> runs/<stamp>-attack-run/<same name>).
        if any(a.startswith("--target-directory") for a in argv):
            raise GuardError("copyfrom must name a destination file, not --target-directory")
        pos = _positionals(argv[4:])
        if len(pos) != 2 or not _copyfrom_source_known(pos[0]):
            raise GuardError(
                f"copyfrom must be exactly <{MANIFEST_GUEST_PATH} or ~/hpsoc-out/<evidence file>>"
                " <destination file>"
            )
        src, dest = pos
        if dest != RUN_DIR + "\\" + src.rsplit("/", 1)[-1]:
            check_copyfrom_destination(dest, PureWindowsPath(str(project_root)) / "runs", src)
    if action == "run":
        # VirtualBox 7.1.4: argv[0] comes from --exe; everything after `--` is passed as
        # the program's ARGUMENTS (verified 2026-12-27: `--exe /usr/bin/cat -- cat FILE`
        # ran `cat cat FILE`). So the program name must NOT be repeated after `--`.
        exe = _opt(argv, "--exe")
        if "--" not in argv:
            raise GuardError("guest run must end its options with `--`")
        args = argv[argv.index("--") + 1 :]
        if exe in {"/bin/true", "/usr/bin/true"}:
            if args:
                raise GuardError(f"readiness probe takes no arguments, got {args}")
            return
        if exe != "/usr/bin/sudo" or len(args) != 2 or args[0] != "/bin/bash":
            raise GuardError(f"guest run not allowed: {exe} -- {args}")
        script = args[1]
        if script.rsplit("/", 1)[-1] not in GUEST_SCRIPTS or "/hpsoc-payload/" not in script:
            raise GuardError(f"guest script not allowed: {script}")


def _positionals(args: list[str]) -> list[str]:
    """Positional (non-option) args, skipping values that belong to options."""
    takes_value = {"--username", "--passwordfile", "--target-directory", "--domain"}
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a in takes_value:
            skip = True
            continue
        if a.startswith("--"):
            continue
        out.append(a)
    return out


def _copyfrom_source_known(src: str) -> bool:
    return src == MANIFEST_GUEST_PATH or bool(OUT_SRC_RE.match(src))


def check_copyfrom_destination(dest: str, runs_dir, source: str = MANIFEST_GUEST_PATH) -> None:
    """A real (substituted) copy-out destination for a known guest file.

    MANIFEST.txt -> <runs>/<name>-template-cache/MANIFEST.txt
    ~/hpsoc-out/<f> -> <runs>/<name>-attack-run/<f>
    """
    if source == MANIFEST_GUEST_PATH:
        name, suffix = MANIFEST_NAME, COPYFROM_RUN_SUFFIX
    else:
        m = OUT_SRC_RE.match(source)
        if not m:
            raise GuardError(f"copy-out of unknown guest file {source!r}")
        name, suffix = m.group(1), ATTACK_RUN_SUFFIX
    p = PureWindowsPath(str(dest))
    runs = PureWindowsPath(str(runs_dir))
    if p.name != name or not p.parent.name.endswith(suffix) or p.parent.parent != runs:
        raise GuardError(f"copy-out only to runs/<stamp>{suffix}/{name}, got {dest!r}")
