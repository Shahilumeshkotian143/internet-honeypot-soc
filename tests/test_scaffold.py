"""Phase 1 scaffold tests.

The .gitignore checks use real git semantics. A throwaway git repo is created
under pytest's basetemp (.pytest_tmp/, inside the project and git-ignored). The
project's .gitignore is copied into it, sample paths are created, and
`git check-ignore` is asked about each one. The project folder itself is not
turned into a git repo.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

pytestmark = pytest.mark.allow_processes  # git check-ignore only; never VBoxManage

ROOT = Path(__file__).resolve().parents[1]
GIT = shutil.which("git")
SKIP_DIRS = {".git", ".venv", ".pytest_tmp", ".pytest_cache", ".ruff_cache", "__pycache__"}

MUST_IGNORE = [
    # secrets
    ".env",
    ".env.local",
    "secrets/vm.txt",
    "keys/lab.pem",
    "keys/lab.key",
    "id_ed25519",
    "id_rsa.pub",
    "client.keys",
    "authd.pass",
    # logs and captured data
    "honeypot.log",
    "cowrie.json",
    "cowrie.json.2026-12-27",
    "audit.jsonl",
    "capture.pcap",
    "tty/session1",
    "downloads/blob",
    "runs/20261227-run1/alerts.json",
    "runs/20261227-run1/manifest.jsonl",
    "data/generated.json",
    # state
    "terraform.tfstate",
    "state/responder-state.json",
    "state/payload/honeypot/nftables.conf",
    "state/.pw-0123456789abcdef",
    # VM images, ISOs, package caches
    "ubuntu-24.04.5-live-server-amd64.iso",
    "hpsoc-wazuh.vdi",
    "hpsoc-wazuh.vbox",
    "offline-cache/pkg.tar",
    "wazuh-agent_4.x_amd64.deb",
    "cowrie-2.0-py3-none-any.whl",
    # tooling
    ".venv/pyvenv.cfg",
    "__pycache__/x.cpython-314.pyc",
    ".pytest_tmp/x",
    # local working files: build log, AI-tool files, lab state, Windows event logs
    "PROGRESS.md",
    "CLAUDE.md",
    ".claude/scheduled_tasks.lock",
    ".claude/settings.local.json",
    ".labstate/state.json",
    "Security.evtx",
    "runs/x/Security.evtx",
]

MUST_TRACK = [
    ".env.example",
    ".gitignore",
    "README.md",
    "LICENSE",
    "PLAN.md",
    "pyproject.toml",
    "requirements-dev.txt",
    "data/.gitkeep",
    "runs/.gitkeep",
    "tests/test_scaffold.py",
    # future project files must not be swallowed by a broad pattern
    ".gitattributes",
    "infra/lab.toml",
    "infra/build.py",
    "infra/hpsoc_infra/plan.py",
    "infra/guest/first_boot.sh",
    "infra/templates/honeypot.nft.tmpl",
    "wazuh/rules/hpsoc_rules.xml",
    "detections/catalog.yml",
    "attacksim/ssh_bruteforce.py",
    "response/responder.py",
    "metrics/report.py",
    "docs/runbook.md",
]

REQUIRED_ENV_KEYS = {
    "MGMT_IP",
    "HPSOC_VM_FOLDER",
    "UBUNTU_ISO_PATH",
    "VBOXMANAGE_PATH",
    "HPSOC_VM_USER",
    "HPSOC_VM_PASSWORD",
    "WAZUH_ENROLLMENT_PASSWORD",
    "WAZUH_API_USER",
    "WAZUH_API_PASSWORD",
    "ABUSEIPDB_API_KEY",
    "RESPONDER_MIN_LEVEL",
    "RESPONDER_BLOCK_SECONDS",
}


def project_files() -> list[Path]:
    out = []
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & SKIP_DIRS):
            out.append(p)
    return out


@pytest.fixture(scope="module")
def ignore_repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if GIT is None:
        pytest.skip("git not found on PATH")
    repo = tmp_path_factory.mktemp("gitignore_repo")
    subprocess.run([GIT, "init", "-q", str(repo)], check=True)
    shutil.copy(ROOT / ".gitignore", repo / ".gitignore")
    return repo


def is_ignored(repo: Path, rel: str) -> bool:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.touch()
    result = subprocess.run(
        [GIT, "-C", str(repo), "check-ignore", "-q", "--no-index", rel],
        capture_output=True,
        text=True,
    )
    assert result.returncode in (0, 1), result.stderr  # 128 would mean git error
    return result.returncode == 0


@pytest.mark.parametrize("rel", MUST_IGNORE)
def test_gitignore_excludes_sensitive_and_generated(ignore_repo: Path, rel: str) -> None:
    assert is_ignored(ignore_repo, rel), f"{rel} should be git-ignored"


@pytest.mark.parametrize("rel", MUST_TRACK)
def test_gitignore_keeps_project_files(ignore_repo: Path, rel: str) -> None:
    assert not is_ignored(ignore_repo, rel), f"{rel} must not be git-ignored"


def test_env_example_has_required_keys_with_empty_values() -> None:
    keys = {}
    for n, line in enumerate((ROOT / ".env.example").read_text().splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        assert "=" in s, f"line {n} is not KEY=VALUE: {line!r}"
        key, value = s.split("=", 1)
        assert value == "", f"{key} must be empty in .env.example, found {value!r}"
        keys[key] = value
    missing = REQUIRED_ENV_KEYS - keys.keys()
    assert not missing, f"missing keys: {sorted(missing)}"


# Git-ignored raw evidence: honeypot captures and logtest output contain the attackers'
# (simulated) password guesses by design. Never committed; see the check-ignore test below.
EVIDENCE_DIRS = {"runs"}


def secret_scan_files() -> list[Path]:
    """Files the secret scan reads. A local .env holds real secrets by design and is never
    read by any test. Git-ignored run evidence (runs/) is not scanned."""
    return [
        p
        for p in project_files()
        if p.name != ".env" and p.relative_to(ROOT).parts[0] not in EVIDENCE_DIRS
    ]


def test_env_file_if_present_is_ignored_and_not_scanned(ignore_repo: Path) -> None:
    # Git rule, checked on an empty placeholder in the throwaway repo (never the real file).
    assert is_ignored(ignore_repo, ".env"), ".env must be git-ignored"
    real = ROOT / ".env"
    scanned = {p.resolve() for p in secret_scan_files()}
    assert real.resolve() not in scanned, ".env must be excluded from the secret scan"
    assert not any(p.name == ".env" for p in scanned)
    # `.env.example` stays committed and stays scanned.
    assert not is_ignored(ignore_repo, ".env.example")
    assert (ROOT / ".env.example").resolve() in scanned


def test_data_folders_exist_and_hold_no_tracked_data(ignore_repo: Path) -> None:
    for folder in ("data", "runs"):
        assert (ROOT / folder / ".gitkeep").is_file()
        for p in (ROOT / folder).rglob("*"):
            if p.is_file() and p.name != ".gitkeep":
                rel = p.relative_to(ROOT).as_posix()
                assert is_ignored(ignore_repo, rel), f"{rel} would be committed"


def test_no_vm_images_or_isos_inside_project() -> None:
    bad = {".iso", ".vdi", ".vmdk", ".vhd", ".vhdx", ".ova", ".vbox"}
    found = [p for p in project_files() if p.suffix.lower() in bad]
    assert not found, f"VM/ISO files inside project: {found}"


# Built by concatenation so this file does not match its own patterns.
PRIVATE_KEY_MARK = "-----BEGIN " + r"[A-Z ]*PRIVATE KEY-----"
AWS_KEY_ID = "AKIA" + r"[0-9A-Z]{16}"
KEYWORDS = "(PASSWORD|SECRET|TOKEN|API_KEY)"
# dotenv style: KEY=value on one line, value non-empty
ENV_ASSIGNMENT = r"^[ \t]*[A-Z0-9_]*" + KEYWORDS + r"[A-Z0-9_]*=[ \t]*\S"
# code style: a keyword-named variable or key assigned a quoted, non-empty literal
# (values that start with "<" are placeholders such as <PASSWORD_FILE>, not secrets)
QUOTED_LITERAL = KEYWORDS + r"\w*[ \t]*[:=][ \t]*[\"'][^\"'\s<][^\"'\s]*[\"']"
SECRET_PATTERNS = [
    re.compile(PRIVATE_KEY_MARK),
    re.compile(AWS_KEY_ID),
    re.compile(ENV_ASSIGNMENT, re.MULTILINE),
    re.compile(QUOTED_LITERAL, re.IGNORECASE),
]


def test_secret_scan_patterns_catch_known_bad_examples() -> None:
    """The scanner itself must flag obvious cases and ignore empty placeholders."""
    bad = ["HPSOC_VM_PASSWORD=hunter2", "api_" + 'key = "abc123"', "AKIA" + "ABCDEFGHIJKLMNOP"]
    good = [
        "HPSOC_VM_PASSWORD=",
        "HPSOC_VM_PASSWORD=\n# comment",
        "SECRET_PATTERNS = [",
        'PASSWORD_FILE = "<PASSWORD_FILE>"',
    ]
    for s in bad:
        assert any(p.search(s) for p in SECRET_PATTERNS), s
    for s in good:
        assert not any(p.search(s) for p in SECRET_PATTERNS), s


def test_no_secret_looking_content_in_project_files() -> None:
    """Heuristic scan: key material and non-empty secret-style assignments."""
    hits = []
    for p in secret_scan_files():
        text = p.read_text(encoding="utf-8", errors="ignore")
        for pat in SECRET_PATTERNS:
            m = pat.search(text)
            if m:
                hits.append(f"{p.relative_to(ROOT)}: {m.group(0)[:40]!r}")
    assert not hits, "possible secrets:\n" + "\n".join(hits)


def test_readme_has_ai_disclosure_and_test_status() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert (
        "## AI assistance\n\nBuilt with AI assistance. Design, testing and validation by me.\n"
        in text
    )
    assert "## What is tested and what is not" in text
    assert "NOT TESTED" in text


MIT_BODY = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def test_license_is_the_standard_mit_text() -> None:
    """Unchanged MIT wording, so license detection recognises it."""
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text == "MIT License\n\nCopyright (c) 2026 Shahil Umesh Kotian\n\n" + MIT_BODY


def test_pyproject_targets_python_312() -> None:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert cfg["project"]["requires-python"] == ">=3.12"
    assert cfg["tool"]["ruff"]["target-version"] == "py312"


def test_evidence_dirs_excluded_from_secret_scan_are_git_ignored(ignore_repo: Path) -> None:
    """The secret scan may skip runs/ only because nothing under it can be committed."""
    for d in EVIDENCE_DIRS:
        for rel in (f"{d}/x/alerts.json", f"{d}/x/logtest.out", f"{d}/x/cowrie.json"):
            assert is_ignored(ignore_repo, rel), rel
        assert not is_ignored(ignore_repo, f"{d}/.gitkeep")
