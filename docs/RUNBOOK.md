# Runbook: build, test and tear down the honeypot lab

This runbook rebuilds the lab from nothing on one Windows PC with VirtualBox. Every stage runs separately, after you have read its plan. A stage that fails stops at its first failing step and leaves its evidence under `runs/`.

Tested on: Windows 11, VirtualBox **7.2.24 r175303**, Ubuntu Server 24.04.5 guests, host Python 3.14.4 (guest Python 3.12.3). VirtualBox 7.1.4 crashed `VBoxManage.exe` twice during guest sessions in this project (see [FINAL_REPORT.md](FINAL_REPORT.md)), so use 7.2.24 or later.

## 1. Safety rules (read first)

- Every lab VM is named `hpsoc-*`. The builder refuses any other name, and it refuses `soc-siem01`, `corp-lnx01` and `corp-ws01` outright.
- The clones have exactly one adapter: internal network `hpsoc-isolated` (10.66.10.0/24). No NAT, bridged or host-only adapter. Only `hpsoc-template` has a temporary NAT adapter, during `template-cache`, and `template-seal` removes it before the snapshot.
- The attack scripts refuse every target except the honeypot (10.66.10.20) and every source except the attacker's own lab addresses.
- Secrets live in `.env` only (git-ignored). Never paste `.env` contents anywhere.
- Run each stage once. If it fails, read its evidence before changing anything. Do not retry a state-changing stage blindly.

## 2. Prerequisites

| Item | Notes |
|---|---|
| VirtualBox 7.2.24+ | Default path `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe`, or set `VBOXMANAGE_PATH` |
| Ubuntu Server 24.04.5 ISO | Used in place; never copied into the project |
| Git Bash | For `bash -n` checks of the guest scripts |
| Python 3.12+ on the host | A venv with `requirements-dev.txt` (pytest, ruff) |
| Disk and memory | About 25 GB for the template disk plus linked clones; 6.5 GB RAM for the three clones running together |

Fill in `.env` from `.env.example`:

| Key | Needed for |
|---|---|
| `HPSOC_VM_FOLDER` | Where the `hpsoc-*` VMs are stored (outside the project) |
| `UBUNTU_ISO_PATH` | The ISO above |
| `HPSOC_VM_USER`, `HPSOC_VM_PASSWORD` | The guest login used by `VBoxManage guestcontrol` |
| `WAZUH_ENROLLMENT_PASSWORD` | Agent enrollment |
| `MGMT_IP` | Optional. A management address that must never be blocked. When empty, the lab uses the stand-in `mgmt_standin_ip` from `infra/lab.toml` |

Lab topology, ports, the block time and the block-test identities are in `infra/lab.toml`, not in `.env`.

## 3. Host checks before any VM work

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m ruff format --check .
.\.venv\Scripts\python.exe -m pytest
```

All tests must pass. They need no VM and start no VirtualBox process.

## 4. Build stages

For every stage:

1. Print the plan and read it: `.\.venv\Scripts\python.exe infra\build.py plan <stage>`. Nothing runs.
2. Optional but recommended: save `VBoxManage showvminfo <vm> --machinereadable` for every VM before and after, and compare them. The recorded runs did this with a helper script that is not part of this repository.
3. Run it once: `.\.venv\Scripts\python.exe infra\build.py run <stage> --execute --confirm <stage>`.
4. Read the evidence in `runs/<UTC stamp>-<stage>/`: `commands.txt`, each step's captured output (`*.out`, and `*.stderr.txt` when there was stderr), and any check results.

| # | Stage | What it does | Pass looks like |
|---|---|---|---|
| 1 | `preflight` | Read-only: VirtualBox version, ISO check, existing VMs and networks | Exit 0; no `hpsoc-*` name clash |
| 2 | `template-create` | Creates `hpsoc-template` (NAT on nic1 only) | VM exists with the expected settings |
| 3 | `template-install` | Unattended Ubuntu install from the ISO | Guest reachable through guestcontrol |
| 4 | `template-cache` | Downloads every package and wheel the lab needs into `/opt/hpsoc-offline`; copies `MANIFEST.txt` out | `runs/<stamp>-template-cache/MANIFEST.txt` |
| 5 | `template-seal` | Seals the template, powers it off, **removes NAT**, takes snapshot `offline-cache-ready` | Template has nic1-8 `none`; snapshot exists |
| 6 | `clones` | Three linked clones: `hpsoc-wazuh`, `hpsoc-honeypot`, `hpsoc-attacker`, each with one `hpsoc-isolated` adapter | Three VMs, nic1 intnet only |
| 7 | `clone-network` | Per-clone netplan and nftables; static addresses .10 / .20 / .50 | Exit 0 |
| 8 | `verify` | Isolation evidence: VM settings plus an in-guest report (no route, no DNS, no outside reachability, drop policies) | Every check PASS |
| 9 | `deploy-wazuh` | Wazuh manager from the offline cache; project rules; real `wazuh-logtest` on generated samples | Logtest: every sample group PASS |
| 10 | `deploy-honeypot` | Wazuh agent, Cowrie (offline wheels), HTTP honeypot, scan log | Agent `connected`; 2222/2223/8080 listening |
| 11 | `deploy-attacker` | paramiko from the cache; the attack simulation | `attacksim` importable |
| 12 | `attack-run` | Runs every scenario against the honeypot only; copies `alerts.json`, the manifest and the raw honeypot logs out | `attack-run.out`: 0 scenario errors |
| 13 | `deploy-response` | Manager: `responder.py` plus one active-response command that never fires on its own. Honeypot: the `hpsoc-nft-block` script and its own allow-list, with a local refusal self-test | `ar.conf` lists `hpsoc-nft-block0`; self-test refused every allow-listed address |
| 14 | `block-test` | Live block of one attacker identity for `block_seconds`, allow-list and bypass checks, probes before, during and after, then expiry | Every line PASS; the probes match expectations |

Stages 1-8 build and isolate the VMs. Stages 9-12 are the detection pipeline. Stages 13-14 are the response.

## 5. After an attack run

```powershell
# Detection verdicts for this run (writes validation.md / validation.json into the run folder)
.\.venv\Scripts\python.exe tools\validate_run.py runs\<stamp>-attack-run

# Responder dry-run on the same alerts (writes runs\<stamp>-responder-dry-run\; nothing is sent)
.\.venv\Scripts\python.exe tools\responder_dry_run.py runs\<stamp>-attack-run

# Metrics report from recorded evidence (writes runs\<stamp>-metrics\)
.\.venv\Scripts\python.exe tools\metrics.py --attack-run runs\<stamp>-attack-run `
    --dry-run runs\<stamp>-responder-dry-run --block-test runs\<stamp>-block-test
```

How to read the verdicts:
- **VALIDATED:** an alert with that rule ID, from the step's source address, inside the step's time window, in this run.
- **NOT TRIGGERED:** a step expected the rule but no such alert arrived. Investigate before running again.
- **NOT TESTED:** no step expects the rule.

The manager's `alerts.json` is cumulative across runs. The tools count only alerts inside the run's own span.

## 6. Troubleshooting (all seen in this project)

| Symptom | Cause | Fix |
|---|---|---|
| `VBoxManage` exits `0xC0000374` around a guest session | A VirtualBox 7.1.4 heap-corruption crash in `VBoxManage.exe` | Upgrade to 7.2.24 (0 crashes since) |
| HTTP rules NOT TRIGGERED; agent log `(1103) Could not open file .../http.json` | The log file did not exist when the agent started, and the agent never retried | Fixed: `httppot.py` creates its log at start-up, and the install restarts the agent after it |
| Telnet attempts take ~12 s each; 100101 not triggered for Telnet | Cowrie waits for the client to answer `WONT ECHO` before checking the login | Fixed: the client answers `WONT`/`DONT` per RFC 854/1143 |
| Alert times a few seconds before their attack step | The VM clocks differ (no NTP on the isolated network); the manager ran about 4.3-5.2 s behind | `tools/metrics.py` bounds and corrects the offset; keep step windows generous |
| "Alerts in run" too high | `alerts.json` is cumulative | Fixed: counts use the run's span only |

## 7. Undo and teardown (NOT TESTED: written, not run)

None of these commands has been run in this project. Read them, and check every VM name, before you run anything.

**Remove the response automation only:**

```bash
# on hpsoc-wazuh, as root: restore ossec.conf from the backup made by deploy-response
cp -p /var/ossec/etc/ossec.conf.hpsoc-pre-response /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
rm -r /opt/hpsoc-response
# on hpsoc-honeypot, as root
rm /var/ossec/active-response/bin/hpsoc-nft-block /var/ossec/etc/hpsoc-response.json
nft list set inet hpsoc blocklist      # should list no elements
```

**Remove the lab VMs** (only these four names, clones before the template, because the linked clones depend on the template's snapshot):

```powershell
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
foreach ($vm in "hpsoc-attacker", "hpsoc-honeypot", "hpsoc-wazuh", "hpsoc-template") {
    & $vb controlvm $vm poweroff        # an error is fine if it is already off
    & $vb unregistervm $vm --delete
}
& $vb list vms                          # soc-siem01, corp-lnx01 and corp-ws01 must still be listed
```

The internal network `hpsoc-isolated` has no settings of its own; it disappears once no VM uses it. Evidence under `runs/` is kept until you delete it yourself.
