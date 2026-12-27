"""hpsoc lab builder (host side, Windows).

  python infra/build.py plan <stage|all>            print the commands; runs nothing
  python infra/build.py render [--out DIR]          write guest payload to state/payload
  python infra/build.py check-vminfo <vm> FILE      verdict on a saved showvminfo capture
  python infra/build.py check-guest <vm> FILE       verdict on a saved guest isolation report
  python infra/build.py run <stage> --execute --confirm <stage>
                                                    EXECUTE one stage (owner approval first)

Stages: preflight, template-create, template-install, template-cache, template-seal,
        clones, clone-network, verify,
        deploy-wazuh, deploy-honeypot, deploy-attacker, attack-run,
        deploy-response, block-test
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hpsoc_infra import hostverify  # noqa: E402
from hpsoc_infra.config import PROJECT_ROOT, load_lab  # noqa: E402
from hpsoc_infra.envfile import load_env, require  # noqa: E402
from hpsoc_infra.plan import STAGES, PlanContext, build_stage, describe  # noqa: E402
from hpsoc_infra.render import ensure_fake_password, write_payload  # noqa: E402

DEFAULT_VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
PAYLOAD_DIR = PROJECT_ROOT / "state" / "payload"
PLAN_PLACEHOLDERS = {
    "HPSOC_VM_FOLDER": r"<HPSOC_VM_FOLDER>",
    "UBUNTU_ISO_PATH": r"<UBUNTU_ISO_PATH>",
    "HPSOC_VM_USER": "<HPSOC_VM_USER>",
}


def _context(env: dict[str, str], lab) -> PlanContext:
    get = lambda k: env.get(k) or PLAN_PLACEHOLDERS[k]  # noqa: E731
    return PlanContext(
        lab=lab,
        vm_folder=get("HPSOC_VM_FOLDER"),
        iso_path=get("UBUNTU_ISO_PATH"),
        vm_user=get("HPSOC_VM_USER"),
        payload_dir=str(PAYLOAD_DIR),
        project_root=str(PROJECT_ROOT),
    )


def cmd_plan(args, env) -> int:
    lab = load_lab()
    steps = build_stage(args.stage, _context(env, lab))
    print(f"# plan for stage '{args.stage}': {len(steps)} steps. NOTHING IS EXECUTED.")
    for s in steps:
        note = getattr(s, "note", "")
        if note:
            print(f"# {note}")
        print(describe(s))
    return 0


def cmd_render(args, env) -> int:
    out = Path(args.out) if args.out else PAYLOAD_DIR
    # The fake Cowrie password is generated once into state/ (git-ignored), never printed.
    for p in write_payload(load_lab(), out, ensure_fake_password(), env.get("MGMT_IP", "")):
        print(p.relative_to(out).as_posix())
    return 0


def _print_findings(findings) -> int:
    for f in findings:
        print(f"{'PASS' if f.ok else 'FAIL'} {f.vm} {f.check}: {f.detail}")
    ok = hostverify.all_ok(findings)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def cmd_check_vminfo(args, env) -> int:
    lab = load_lab()
    info = hostverify.parse_machinereadable(Path(args.file).read_text(encoding="utf-8"))
    if args.vm == lab.template.name:
        return _print_findings(hostverify.check_template_sealed(info, lab))
    return _print_findings(hostverify.check_clone_isolated(info, lab, args.vm))


def cmd_check_guest(args, env) -> int:
    text = Path(args.file).read_text(encoding="utf-8")
    return _print_findings(hostverify.check_guest_report(text, args.vm))


def cmd_run(args, env) -> int:
    if not args.execute or args.confirm != args.stage:
        print("refusing: pass --execute and --confirm <same stage name> (owner approval required)")
        return 2
    require(env, ["HPSOC_VM_FOLDER", "UBUNTU_ISO_PATH", "HPSOC_VM_USER", "HPSOC_VM_PASSWORD"])
    from hpsoc_infra.executor import Executor  # local import: only the run path can execute

    lab = load_lab()
    ctx = _context(env, lab)
    steps = build_stage(args.stage, ctx)
    write_payload(lab, PAYLOAD_DIR, ensure_fake_password(), env.get("MGMT_IP", ""))
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run_dir = PROJECT_ROOT / "runs" / f"{stamp}-{args.stage}"
    ex = Executor(
        ctx, env.get("VBOXMANAGE_PATH") or DEFAULT_VBOX, env["HPSOC_VM_PASSWORD"], run_dir
    )
    ex.run(steps)
    print(f"stage {args.stage} complete; evidence in {run_dir}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan")
    p.add_argument("stage", choices=[*STAGES, "all"])
    p = sub.add_parser("render")
    p.add_argument("--out")
    p = sub.add_parser("check-vminfo")
    p.add_argument("vm")
    p.add_argument("file")
    p = sub.add_parser("check-guest")
    p.add_argument("vm")
    p.add_argument("file")
    p = sub.add_parser("run")
    p.add_argument("stage", choices=STAGES)
    p.add_argument("--execute", action="store_true")
    p.add_argument("--confirm", default="")
    args = ap.parse_args(argv)
    env = load_env(PROJECT_ROOT / ".env")
    handlers = {
        "plan": cmd_plan,
        "render": cmd_render,
        "check-vminfo": cmd_check_vminfo,
        "check-guest": cmd_check_guest,
        "run": cmd_run,
    }
    return handlers[args.command](args, env)


if __name__ == "__main__":
    raise SystemExit(main())
