"""Execute a planned stage. Used only by `build.py run <stage> --execute --confirm <stage>`.

Safety properties (covered by tests with a fake runner):
- every command is guard-checked again right before it runs
- a failed Check stops the stage before any later step (e.g. no snapshot while NAT is attached)
- the VM password is written to a temp file under state/ and removed afterwards; it never
  appears in argv or in the command log
"""

from __future__ import annotations

import secrets
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from . import hostverify, samples
from .config import PROJECT_ROOT
from .guards import PASSWORD_FILE, RUN_DIR, VBOX, check_argv, check_copyfrom_destination
from .plan import Check, Cmd, PlanContext, Step, Wait, describe

Runner = Callable[..., subprocess.CompletedProcess]


class StageFailed(RuntimeError):
    pass


class Executor:
    def __init__(
        self,
        ctx: PlanContext,
        vbox_path: str,
        password: str,
        run_dir: Path,
        runner: Runner = subprocess.run,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        state_dir: Path | None = None,
        runs_dir: Path | None = None,
    ) -> None:
        self.ctx = ctx
        self.runs_dir = Path(runs_dir or Path(ctx.project_root or PROJECT_ROOT) / "runs")
        self.vbox_path = vbox_path
        self._password = password
        self.run_dir = Path(run_dir)
        self.runner = runner
        self.sleep = sleep
        self.clock = clock
        self.state_dir = Path(state_dir or PROJECT_ROOT / "state")
        self._pw_file: Path | None = None
        self.log: list[str] = []

    # -- helpers ---------------------------------------------------------------
    def _materialise(self, argv: tuple[str, ...]) -> list[str]:
        root = self.ctx.project_root or PROJECT_ROOT
        check_argv(argv, self.ctx.lab, root)
        out = []
        for a in argv:
            if a == VBOX:
                a = self.vbox_path
            a = a.replace(PASSWORD_FILE, str(self._pw_file))
            a = a.replace(RUN_DIR, str(self.run_dir))
            out.append(a)
        if argv[1] == "guestcontrol" and argv[3] == "copyfrom":
            # Re-check the REAL destination after substitution (the guard saw a placeholder).
            check_copyfrom_destination(out[-1], self.runs_dir, out[-2])
        return out

    def _exec(self, argv: tuple[str, ...], capture: str | None = None, check: bool = True):
        real = self._materialise(argv)
        self.log.append(describe(Cmd(argv)))
        proc = self.runner(real, capture_output=True, text=True)  # noqa: S603 - argv list, guarded
        if capture:
            (self.run_dir / capture).write_text(proc.stdout or "", encoding="utf-8")
            if proc.stderr:
                (self.run_dir / f"{capture}.stderr.txt").write_text(proc.stderr, encoding="utf-8")
        if check and proc.returncode != 0:
            raise StageFailed(
                f"command failed ({proc.returncode}): {describe(Cmd(argv))}\n"
                f"{(proc.stderr or '').strip()[:500]}"
            )
        return proc

    def _wait(self, w: Wait) -> None:
        deadline = self.clock() + w.timeout_s
        while self.clock() < deadline:
            if w.until == "poweroff":
                proc = self._exec((VBOX, "showvminfo", w.vm, "--machinereadable"), check=False)
                state = hostverify.parse_machinereadable(proc.stdout or "").get("VMState")
                if state == "poweroff":
                    return
            elif w.until == "guest-ready":
                proc = self._exec(
                    (
                        VBOX,
                        "guestcontrol",
                        w.vm,
                        "run",
                        "--username",
                        self.ctx.vm_user,
                        "--passwordfile",
                        PASSWORD_FILE,
                        "--exe",
                        "/bin/true",
                        "--",  # no arguments: argv[0] comes from --exe
                    ),
                    check=False,
                )
                if proc.returncode == 0:
                    return
            else:
                raise StageFailed(f"unknown wait condition {w.until!r}")
            self.sleep(15)
        raise StageFailed(f"timeout waiting for {w.vm} to reach {w.until}")

    def _check(self, c: Check) -> None:
        lab = self.ctx.lab
        src = self.run_dir / c.source
        text = src.read_text(encoding="utf-8") if src.is_file() else ""
        if c.kind == "template-sealed":
            findings = hostverify.check_template_sealed(hostverify.parse_machinereadable(text), lab)
        elif c.kind == "clone-isolated":
            info = hostverify.parse_machinereadable(text)
            findings = hostverify.check_clone_isolated(info, lab, c.vm)
        elif c.kind == "guest-report":
            findings = hostverify.check_guest_report(text, c.vm)
        elif c.kind == "foreign-intnet":
            infos = {}
            for vm in hostverify.parse_vm_list(text):
                proc = self._exec((VBOX, "showvminfo", vm, "--machinereadable"))
                infos[vm] = hostverify.parse_machinereadable(proc.stdout)
            findings = hostverify.check_foreign_intnet(infos, lab)
        elif c.kind == "logtest":
            findings = hostverify.check_logtest(text, samples.build_samples())
        else:
            raise StageFailed(f"unknown check {c.kind!r}")
        self._verdict(f"check-{c.kind}-{c.vm.replace('*', 'all')}.txt", findings, c.kind, c.vm)

    def _verdict(self, filename: str, findings, kind: str, vm: str) -> None:
        lines = [f"{'PASS' if f.ok else 'FAIL'} {f.vm} {f.check}: {f.detail}" for f in findings]
        ok = hostverify.all_ok(findings)
        lines.append(f"RESULT: {'PASS' if ok else 'FAIL'}")
        (self.run_dir / filename).write_text("\n".join(lines) + "\n", encoding="utf-8")
        if not ok:
            bad = [f"{f.vm}:{f.check} ({f.detail})" for f in findings if not f.ok]
            raise StageFailed(f"check {kind} failed for {vm}: {'; '.join(bad) or 'no findings'}")

    def _exec_iso_detect(self, step: Cmd) -> None:
        """The ISO check only: judged by hostverify.check_iso_detect, not by exit code alone."""
        proc = self._exec(step.argv, step.capture, check=False)
        base = (step.capture or "iso-detect.txt").removesuffix(".txt")
        (self.run_dir / f"{base}.stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
        (self.run_dir / f"{base}.exitcode.txt").write_text(f"{proc.returncode}\n", encoding="utf-8")
        findings = hostverify.check_iso_detect(
            proc.stdout or "", proc.stderr or "", proc.returncode, self.ctx.lab
        )
        self._verdict(f"check-{base}.txt", findings, "iso-detect", "iso")

    # -- main --------------------------------------------------------------------
    def run(self, steps: list[Step]) -> None:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._pw_file = self.state_dir / f".pw-{secrets.token_hex(8)}"
        self._pw_file.write_text(self._password, encoding="utf-8")
        try:
            for step in steps:
                if isinstance(step, Cmd) and step.verify == "iso-detect":
                    self._exec_iso_detect(step)
                elif isinstance(step, Cmd):
                    if step.verify is not None:
                        raise StageFailed(f"unknown verify rule {step.verify!r}")
                    self._exec(step.argv, step.capture)  # default: any non-zero exit fails
                elif isinstance(step, Wait):
                    self.log.append(describe(step))
                    self._wait(step)
                elif isinstance(step, Check):
                    self.log.append(describe(step))
                    self._check(step)
        finally:
            self._pw_file.unlink(missing_ok=True)
            (self.run_dir / "commands.txt").write_text("\n".join(self.log) + "\n", encoding="utf-8")
