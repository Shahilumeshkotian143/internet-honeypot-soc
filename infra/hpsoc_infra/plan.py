"""Build stages as ordered lists of steps. Pure functions: nothing is executed here.

Stage order (each stage is run separately, only after owner approval):
  preflight -> template-create -> template-install -> template-cache -> template-seal
  -> clones -> clone-network -> verify
  -> deploy-wazuh -> deploy-honeypot -> deploy-attacker -> attack-run
  -> deploy-response -> block-test (Phase 4)

Secrets never appear in a step. The executor replaces the placeholder
<PASSWORD_FILE> with a temporary file and <RUN_DIR> with the run's evidence folder.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PureWindowsPath

from .config import Lab, VmSpec
from .guards import (
    MANIFEST_GUEST_PATH,
    MANIFEST_HOST_DEST,
    PASSWORD_FILE,
    RUN_DIR,
    VBOX,
    check_argv,
)

STAGES = (
    "preflight",
    "template-create",
    "template-install",
    "template-cache",
    "template-seal",
    "clones",
    "clone-network",
    "verify",
    "deploy-wazuh",
    "deploy-honeypot",
    "deploy-attacker",
    "attack-run",
    "deploy-response",
    "block-test",
)


@dataclass(frozen=True)
class Cmd:
    argv: tuple[str, ...]
    note: str = ""
    capture: str | None = None  # file name inside the run dir for stdout
    # None = default rule (any non-zero exit fails). "iso-detect" = the ISO check's own
    # verdict (hostverify.check_iso_detect). No other value exists.
    verify: str | None = None


@dataclass(frozen=True)
class Wait:
    vm: str
    until: str  # "poweroff" | "guest-ready"
    timeout_s: int
    note: str = ""


@dataclass(frozen=True)
class Check:
    kind: str  # template-sealed | clone-isolated | guest-report | foreign-intnet | logtest
    vm: str
    source: str  # capture file the check reads
    note: str = ""


Step = Cmd | Wait | Check


@dataclass(frozen=True)
class PlanContext:
    lab: Lab
    vm_folder: str
    iso_path: str
    vm_user: str
    payload_dir: str  # host path of rendered payload (project/state/payload)
    project_root: str = field(default="")

    @property
    def guest_payload(self) -> str:
        return f"/home/{self.vm_user}/hpsoc-payload"


def _vb(*args: str) -> tuple[str, ...]:
    return (VBOX, *args)


def _no_extra_nics() -> list[str]:
    out: list[str] = []
    for n in range(2, 9):
        out += [f"--nic{n}", "none"]
    return out


def _hardening() -> list[str]:
    return [
        "--clipboard-mode",
        "disabled",
        "--drag-and-drop",
        "disabled",
        "--vrde",
        "off",
        "--audio-enabled",
        "off",
        "--usb-ohci",
        "off",
    ]


def _gc(ctx: PlanContext, vm: str, action: str, *rest: str) -> tuple[str, ...]:
    return _vb(
        "guestcontrol",
        vm,
        action,
        "--username",
        ctx.vm_user,
        "--passwordfile",
        PASSWORD_FILE,
        *rest,
    )


def _guest_script(ctx: PlanContext, vm: str, subdir: str, script: str, timeout_ms: int) -> tuple:
    return _gc(
        ctx,
        vm,
        "run",
        "--exe",
        "/usr/bin/sudo",
        "--wait-stdout",
        "--wait-stderr",
        "--timeout",
        str(timeout_ms),
        "--",  # after `--` only ARGUMENTS: VirtualBox takes argv[0] from --exe
        "/bin/bash",
        f"{ctx.guest_payload}/{subdir}/{script}",
    )


def _push_payload(ctx: PlanContext, vm: str, subdir: str) -> list[Step]:
    src = str(PureWindowsPath(ctx.payload_dir) / subdir)
    return [
        Cmd(_gc(ctx, vm, "mkdir", "--parents", ctx.guest_payload), "create payload dir in guest"),
        Cmd(
            _gc(
                ctx, vm, "copyto", "--recursive", "--target-directory", f"{ctx.guest_payload}/", src
            ),
            f"copy rendered payload '{subdir}' into guest (no network path)",
        ),
    ]


def stage_preflight(ctx: PlanContext) -> list[Step]:
    return [
        Cmd(_vb("--version"), "record VirtualBox version", "vbox-version.txt"),
        Cmd(_vb("list", "vms"), "record existing VMs (first lab must be untouched)", "vms.txt"),
        Cmd(_vb("list", "intnets"), "record existing internal networks", "intnets.txt"),
        Cmd(
            _vb("unattended", "detect", f"--iso={ctx.iso_path}", "--machine-readable"),
            "check VirtualBox recognises the Ubuntu ISO for unattended install",
            "iso-detect.txt",
            verify="iso-detect",
        ),
    ]


def stage_template_create(ctx: PlanContext) -> list[Step]:
    t = ctx.lab.template.name
    vdi = str(PureWindowsPath(ctx.vm_folder) / t / f"{t}.vdi")
    tm = ctx.lab.template
    return [
        Cmd(
            _vb(
                "createvm",
                "--name",
                t,
                "--ostype",
                ctx.lab.template_ostype,
                "--basefolder",
                ctx.vm_folder,
                "--register",
            ),
            "create template VM",
        ),
        Cmd(
            _vb(
                "modifyvm",
                t,
                "--cpus",
                str(tm.cpus),
                "--memory",
                str(tm.memory_mb),
                "--vram",
                "16",
                "--graphicscontroller",
                "vmsvga",
                *_hardening(),
                "--nic1",
                "nat",
                "--cableconnected1",
                "on",
                *_no_extra_nics(),
                "--boot1",
                "dvd",
                "--boot2",
                "disk",
                "--boot3",
                "none",
                "--boot4",
                "none",
            ),
            "template hardware; TEMPORARY NAT on nic1 (template only, removed in template-seal)",
        ),
        Cmd(
            _vb(
                "createmedium",
                "disk",
                "--filename",
                vdi,
                "--size",
                str(ctx.lab.template_disk_mb),
                "--format",
                "VDI",
            ),
            "template disk",
        ),
        Cmd(
            _vb(
                "storagectl",
                t,
                "--name",
                "SATA",
                "--add",
                "sata",
                "--controller",
                "IntelAhci",
                "--portcount",
                "3",
                "--bootable",
                "on",
            ),
            "SATA controller",
        ),
        Cmd(
            _vb(
                "storageattach",
                t,
                "--storagectl",
                "SATA",
                "--port",
                "0",
                "--device",
                "0",
                "--type",
                "hdd",
                "--medium",
                vdi,
            ),
            "attach disk",
        ),
        Cmd(
            _vb(
                "storageattach",
                t,
                "--storagectl",
                "SATA",
                "--port",
                "1",
                "--device",
                "0",
                "--type",
                "dvddrive",
                "--medium",
                ctx.iso_path,
            ),
            "attach Ubuntu ISO in place (not copied)",
        ),
    ]


def sudoers_post_install(user: str) -> str:
    # Works whether VirtualBox runs it in the installer (/target) or in the installed system.
    line = f"{user} ALL=(ALL) NOPASSWD:ALL"
    return (
        'sh -c \'d=/target/etc/sudoers.d; [ -d "$d" ] || d=/etc/sudoers.d; '
        f'echo "{line}" > "$d/90-hpsoc"; chmod 0440 "$d/90-hpsoc"\''
    )


def stage_template_install(ctx: PlanContext) -> list[Step]:
    t = ctx.lab.template.name
    return [
        Cmd(
            _vb(
                "unattended",
                "install",
                t,
                f"--iso={ctx.iso_path}",
                f"--user={ctx.vm_user}",
                f"--password-file={PASSWORD_FILE}",
                "--full-user-name=hpsoc lab admin",
                f"--hostname={t}.hpsoc.lab",
                "--locale=en_US",
                "--time-zone=UTC",
                "--install-additions",
                f"--post-install-command={sudoers_post_install(ctx.vm_user)}",
                "--start-vm=headless",
            ),
            "unattended Ubuntu install + Guest Additions; starts template headless",
        ),
        Wait(t, "guest-ready", 5400, "wait for install, reboot and Guest Additions"),
    ]


def stage_template_cache(ctx: PlanContext) -> list[Step]:
    t = ctx.lab.template.name
    return [
        *_push_payload(ctx, t, "template"),
        Cmd(
            _guest_script(ctx, t, "template", "template_build_cache.sh", 3_600_000),
            "install base tools; DOWNLOAD ONLY wazuh-manager/agent, paramiko, Cowrie wheels",
            "template-cache.out",
        ),
        Cmd(
            # VirtualBox 7.1.4 refuses `--target-directory <existing run folder>` for a single
            # file (2026-12-27, runs/20261227T095735Z-template-cache). Name the destination file.
            _gc(ctx, t, "copyfrom", MANIFEST_GUEST_PATH, MANIFEST_HOST_DEST),
            "copy offline-cache manifest (versions, sha256) back as evidence",
        ),
    ]


def stage_template_seal(ctx: PlanContext) -> list[Step]:
    t = ctx.lab.template.name
    return [
        Cmd(
            _guest_script(ctx, t, "template", "template_seal.sh", 600_000),
            "purge sshd, drop netplan/identity, schedule poweroff",
            "template-seal.out",
        ),
        Wait(t, "poweroff", 600, "template powers itself off"),
        Cmd(_vb("modifyvm", t, "--nic1", "none", *_no_extra_nics()), "REMOVE NAT from template"),
        Cmd(
            _vb(
                "storageattach",
                t,
                "--storagectl",
                "SATA",
                "--port",
                "1",
                "--device",
                "0",
                "--type",
                "dvddrive",
                "--medium",
                "emptydrive",
            ),
            "eject ISO",
        ),
        Cmd(
            _vb("showvminfo", t, "--machinereadable"),
            "record template config",
            "template-sealed.vminfo",
        ),
        Check("template-sealed", t, "template-sealed.vminfo", "abort unless every NIC is none"),
        Cmd(
            _vb(
                "snapshot",
                t,
                "take",
                ctx.lab.snapshot,
                "--description",
                "sealed template: offline cache present, no NIC",
            ),
            "snapshot used as the base for linked clones",
        ),
    ]


def _clone_steps(ctx: PlanContext, c: VmSpec) -> list[Step]:
    lab = ctx.lab
    return [
        Cmd(
            _vb(
                "clonevm",
                lab.template.name,
                "--snapshot",
                lab.snapshot,
                "--options",
                "link",
                "--name",
                c.name,
                "--basefolder",
                ctx.vm_folder,
                "--register",
            ),
            f"linked clone {c.name}",
        ),
        Cmd(
            _vb(
                "modifyvm",
                c.name,
                "--cpus",
                str(c.cpus),
                "--memory",
                str(c.memory_mb),
                *_hardening(),
                "--nic1",
                "intnet",
                "--intnet1",
                lab.intnet,
                "--cableconnected1",
                "on",
                "--macaddress1",
                "auto",
                *_no_extra_nics(),
            ),
            f"{c.name}: single NIC on {lab.intnet} only",
        ),
        Cmd(
            _vb("showvminfo", c.name, "--machinereadable"),
            f"record {c.name} config",
            f"{c.name}.vminfo",
        ),
        Check("clone-isolated", c.name, f"{c.name}.vminfo", "abort unless isolated"),
    ]


def stage_clones(ctx: PlanContext) -> list[Step]:
    steps: list[Step] = []
    for c in ctx.lab.clones:
        steps += _clone_steps(ctx, c)
    return steps


def stage_clone_network(ctx: PlanContext) -> list[Step]:
    steps: list[Step] = []
    for c in ctx.lab.clones:
        steps += [
            Cmd(_vb("startvm", c.name, "--type", "headless"), f"start {c.name}"),
            Wait(c.name, "guest-ready", 900, "wait for Guest Additions"),
            *_push_payload(ctx, c.name, c.role),
            Cmd(
                _guest_script(ctx, c.name, c.role, "first_boot.sh", 600_000),
                "identity, firewall FIRST, then static isolated address",
                f"{c.name}-first-boot.out",
            ),
        ]
    return steps


def stage_verify(ctx: PlanContext) -> list[Step]:
    steps: list[Step] = [
        Cmd(_vb("list", "vms"), "list all VMs", "vms.txt"),
        Check(
            "foreign-intnet",
            "*",
            "vms.txt",
            "showvminfo every VM (read-only); fail if a non-hpsoc VM is on the lab intnet",
        ),
    ]
    for c in ctx.lab.clones:
        steps += [
            Cmd(
                _vb("showvminfo", c.name, "--machinereadable"),
                f"record {c.name} config",
                f"{c.name}.vminfo",
            ),
            Check("clone-isolated", c.name, f"{c.name}.vminfo"),
            *_push_payload(ctx, c.name, c.role),
            Cmd(
                _guest_script(ctx, c.name, c.role, "verify_isolation.sh", 300_000),
                "guest-side isolation evidence (JSON lines)",
                f"{c.name}-isolation.jsonl",
            ),
            Check("guest-report", c.name, f"{c.name}-isolation.jsonl"),
        ]
    return steps


def stage_deploy_wazuh(ctx: PlanContext) -> list[Step]:
    w = ctx.lab.clone("wazuh").name
    return [
        *_push_payload(ctx, w, "wazuh"),
        Cmd(
            _guest_script(ctx, w, "wazuh", "wazuh_install.sh", 1_800_000),
            "install wazuh-manager from the offline cache, install hpsoc rules, start manager",
            "wazuh-install.out",
        ),
        Cmd(
            _guest_script(ctx, w, "wazuh", "wazuh_logtest.sh", 600_000),
            "feed the generated sample events through the real wazuh-logtest",
            "logtest.out",
        ),
        Check("logtest", w, "logtest.out", "every sample group must produce its expected rules"),
    ]


def stage_deploy_honeypot(ctx: PlanContext) -> list[Step]:
    h = ctx.lab.clone("honeypot").name
    return [
        *_push_payload(ctx, h, "honeypot"),
        Cmd(
            _guest_script(ctx, h, "honeypot", "honeypot_install.sh", 1_800_000),
            "install wazuh-agent, Cowrie (offline wheels), HTTP honeypot, scan log; agent connects",
            "honeypot-install.out",
        ),
    ]


def stage_deploy_attacker(ctx: PlanContext) -> list[Step]:
    a = ctx.lab.clone("attacker").name
    return [
        *_push_payload(ctx, a, "attacker"),
        Cmd(
            _guest_script(ctx, a, "attacker", "attacker_install.sh", 600_000),
            "install paramiko from the offline cache; check attacksim imports",
            "attacker-install.out",
        ),
    ]


def stage_attack_run(ctx: PlanContext) -> list[Step]:
    lab = ctx.lab
    w, h, a = (lab.clone(r).name for r in ("wazuh", "honeypot", "attacker"))
    out = f"/home/{ctx.vm_user}/hpsoc-out"
    steps: list[Step] = [
        *_push_payload(ctx, a, "attacker"),
        Cmd(
            _guest_script(ctx, a, "attacker", "attack_run.sh", 3_600_000),
            "run the benign attack scenarios against the honeypot only; writes manifest.jsonl",
            "attack-run.out",
        ),
        Cmd(
            _guest_script(ctx, w, "wazuh", "collect_manager.sh", 600_000),
            "wait for analysis to settle, copy alerts.json to ~/hpsoc-out (read-only source)",
            "collect-manager.out",
        ),
        Cmd(
            _guest_script(ctx, h, "honeypot", "collect_honeypot.sh", 600_000),
            "copy raw honeypot logs to ~/hpsoc-out; record the nft blocklist",
            "collect-honeypot.out",
        ),
        Cmd(_gc(ctx, w, "copyfrom", f"{out}/alerts.json", f"{RUN_DIR}\\alerts.json"),
            "copy Wazuh alerts out as evidence"),
        Cmd(_gc(ctx, a, "copyfrom", f"{out}/manifest.jsonl", f"{RUN_DIR}\\manifest.jsonl"),
            "copy the attack manifest out as evidence"),
    ]  # fmt: skip
    for name in ("cowrie.json", "http.json", "hpsoc-scan.json"):
        steps.append(
            Cmd(
                _gc(ctx, h, "copyfrom", f"{out}/{name}", f"{RUN_DIR}\\{name}"),
                f"copy honeypot {name} out as evidence",
            )
        )
    return steps


def stage_deploy_response(ctx: PlanContext) -> list[Step]:
    w, h = ctx.lab.clone("wazuh").name, ctx.lab.clone("honeypot").name
    return [
        *_push_payload(ctx, w, "wazuh"),
        Cmd(
            _guest_script(ctx, w, "wazuh", "response_install_manager.sh", 900_000),
            "install responder.py; add the hpsoc-nft-block active response (never automatic); "
            "analysisd -t; restart manager; agent back",
            "response-install-manager.out",
        ),
        *_push_payload(ctx, h, "honeypot"),
        Cmd(
            _guest_script(ctx, h, "honeypot", "response_install_honeypot.sh", 900_000),
            "install the hpsoc-nft-block AR script + config; local refusal self-test; "
            "ar.conf synced",
            "response-install-honeypot.out",
        ),
    ]


def stage_block_test(ctx: PlanContext) -> list[Step]:
    w, h, a = (ctx.lab.clone(r).name for r in ("wazuh", "honeypot", "attacker"))

    def run(vm: str, sub: str, script: str, note: str, out: str, ms: int = 600_000) -> Cmd:
        return Cmd(_guest_script(ctx, vm, sub, script, ms), note, out)

    return [
        *_push_payload(ctx, a, "attacker"),
        run(
            h,
            "honeypot",
            "block_test_pre.sh",
            "blocklist empty, agent connected",
            "block-test-pre.out",
        ),
        run(
            a,
            "attacker",
            "probe_before.sh",
            "probe: both identities reach the honeypot",
            "probe-before.out",
        ),
        run(
            w,
            "wazuh",
            "block_test_manager.sh",
            "responder --apply on synthetic alerts (one block); "
            "direct requests for allow-listed IPs",
            "block-test-manager.out",
        ),
        run(
            h,
            "honeypot",
            "block_test_check.sh",
            "AR log: target blocked, allow-listed refused; nft holds only the target, with timeout",
            "block-test-check.out",
        ),
        run(
            a,
            "attacker",
            "probe_blocked.sh",
            "probe: target dropped, control open",
            "probe-blocked.out",
        ),
        run(
            h,
            "honeypot",
            "block_test_expiry.sh",
            "wait for the nftables timeout to remove the block",
            "block-test-expiry.out",
        ),
        run(
            a,
            "attacker",
            "probe_after.sh",
            "probe: both identities reach the honeypot again",
            "probe-after.out",
        ),
        run(
            w,
            "wazuh",
            "block_test_manager_post.sh",
            "agent still active; manager log",
            "block-test-manager-post.out",
        ),
    ]


BUILDERS = {
    "preflight": stage_preflight,
    "template-create": stage_template_create,
    "template-install": stage_template_install,
    "template-cache": stage_template_cache,
    "template-seal": stage_template_seal,
    "clones": stage_clones,
    "clone-network": stage_clone_network,
    "verify": stage_verify,
    "deploy-wazuh": stage_deploy_wazuh,
    "deploy-honeypot": stage_deploy_honeypot,
    "deploy-attacker": stage_deploy_attacker,
    "attack-run": stage_attack_run,
    "deploy-response": stage_deploy_response,
    "block-test": stage_block_test,
}


def build_stage(stage: str, ctx: PlanContext) -> list[Step]:
    """Build one stage (or 'all') and guard-check every command in it."""
    names = STAGES if stage == "all" else (stage,)
    steps: list[Step] = []
    for name in names:
        if name not in BUILDERS:
            raise KeyError(f"unknown stage {name!r}; choose from {', '.join(STAGES)} or all")
        steps += BUILDERS[name](ctx)
    root = ctx.project_root or None
    for s in steps:
        if isinstance(s, Cmd):
            if root:
                check_argv(s.argv, ctx.lab, root)
            else:
                check_argv(s.argv, ctx.lab)
    return steps


def describe(step: Step) -> str:
    if isinstance(step, Cmd):
        return " ".join(_quote(a) for a in step.argv)
    if isinstance(step, Wait):
        return f"# WAIT {step.vm} until {step.until} (timeout {step.timeout_s}s)"
    return f"# CHECK {step.kind} {step.vm} from {step.source}"


def _quote(a: str) -> str:
    return f'"{a}"' if (" " in a or "'" in a) else a
