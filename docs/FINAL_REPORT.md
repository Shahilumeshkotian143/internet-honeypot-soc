# internet-honeypot-soc: final report

Date: 2026-12-27. Everything below comes from recorded runs in the isolated lab or from host tests. The evidence folders are listed in section 7. Anything not shown by that evidence is marked **NOT TESTED**.

## 1. Summary

- An SSH/Telnet honeypot (Cowrie 3.1.13) and a small HTTP honeypot send their logs through a Wazuh 4.14.12 agent to a Wazuh manager. **Nineteen custom detections**, mapped to MITRE ATT&CK, were all **VALIDATED** by one recorded attack run (attack run #3).
- A responder blocks attacker addresses on the honeypot with an nftables set entry that **expires on its own**. A live test blocked one attacker identity and checked that the allow-list held, both in the responder and in the honeypot's own script. The block lasted ~120 s of 120 s configured, then expired.
- Everything ran on three VirtualBox VMs on an internal network with no route out. All attack traffic came from this project's own benign scripts, aimed only at the honeypot.

## 2. What was built

| Part | Where | What it is |
|---|---|---|
| Lab and build | `infra/` | `lab.toml` (topology, the single source of truth); `build.py` (plan, render, guarded run) with a command guard that allows only `hpsoc-*` VMs, intnet-only adapters and known guest scripts |
| Honeypots | `honeypot/` | Cowrie in a venv (unprivileged user, fake account with a generated password); `httppot.py` (stdlib HTTP honeypot, JSON log); nftables scan log |
| Detections | `wazuh/rules/hpsoc_rules.xml`, `detections/catalog.toml` | 4 base rules plus 19 detections (IDs 100100-100208), each with ATT&CK IDs and the scenario that should trigger it |
| Attack simulation | `attacksim/` | 10 scenarios, each from its own source address; a guard that refuses every target except the honeypot; a manifest of every step |
| Validation | `tools/validate_run.py` | Joins a run's manifest with the manager's alerts: same rule, same source, inside the step's window |
| Response | `response/`, stages `deploy-response`, `block-test` | `responder.py` (manager; dry-run by default; audit log; allow-list; level threshold; expiry; cap) and `nft_block.py` (honeypot active-response script; re-checks everything; nft argument list, no shell) |
| Metrics | `tools/metrics.py`, [METRICS.md](METRICS.md) | Coverage, latency (with a bounded clock-offset correction), volume, response |
| Runbook | [RUNBOOK.md](RUNBOOK.md) | Rebuild from zero, verdicts, troubleshooting, teardown |

| VM | Address | Role |
|---|---|---|
| `hpsoc-wazuh` | 10.66.10.10 | Wazuh manager (no indexer or dashboard), rules, responder |
| `hpsoc-honeypot` | 10.66.10.20 | Cowrie (22 and 23 redirected to 2222/2223), HTTP honeypot (80 to 8080), Wazuh agent; may send only to the manager on 1514/1515 |
| `hpsoc-attacker` | 10.66.10.50, plus identities .100-.120 | Attack simulation; may send only to the honeypot |

## 3. Detection results (attack run #3, `runs/20261227T134758Z-attack-run/`)

74 steps, 0 scenario errors. "Alerts in run" counts only alerts inside this run's span.

| ID | Kind | Detection | ATT&CK | Status | Alerts in run |
|---|---|---|---|---|---|
| 100100 | base | Honeypot login failed (SSH/Telnet) | T1110.001 | **VALIDATED** | 41 |
| 100101 | detection | SSH/Telnet brute force (>= 8 failures, same IP and user, 60 s) | T1110.001 | **VALIDATED** | 3 |
| 100102 | detection | Password spraying (>= 8 failures, same IP, different users, 120 s) | T1110.003 | **VALIDATED** | 1 |
| 100103 | detection | Successful honeypot login | T1078 | **VALIDATED** | 1 |
| 100104 | detection | Successful login after brute force (same IP, 300 s) | T1110.001, T1078 | **VALIDATED** | 1 |
| 100105 | base | Command in honeypot session | T1059.004 | **VALIDATED** | 2 |
| 100106 | detection | Tool download attempt (wget/curl/tftp/ftpget) | T1105 | **VALIDATED** | 1 |
| 100107 | detection | System discovery (uname, /proc/cpuinfo, lscpu) | T1082 | **VALIDATED** | 2 |
| 100108 | detection | SSH authorized_keys tampering | T1098.004 | **VALIDATED** | 1 |
| 100109 | detection | Cron persistence attempt | T1053.003 | **VALIDATED** | 1 |
| 100110 | detection | Shell history clearing | T1070.003 | **VALIDATED** | 1 |
| 100111 | detection | Cryptominer indicator (pattern only) | T1496 | **VALIDATED** | 1 |
| 100119 | base | Dropped connection attempt logged by nftables (HPSOC-SCAN) | - | **NOT TESTED** | 0 |
| 100120 | detection | Connection-scan burst (>= 20 dropped SYNs, same IP, 20 s) | T1046 | **VALIDATED** | 56 |
| 100200 | base | HTTP request to honeypot | - | **VALIDATED** | 1 |
| 100201 | detection | Fake admin login attempt (POST) | T1110.001 | **VALIDATED** | 6 |
| 100202 | detection | Admin login brute force (>= 6 POSTs, same IP, 60 s) | T1110.001 | **VALIDATED** | 2 |
| 100203 | detection | Path traversal / LFI | T1190 | **VALIDATED** | 1 |
| 100204 | detection | Secret-file probing (.env, .git, backups) | T1595.003 | **VALIDATED** | 2 |
| 100205 | detection | Command injection / Shellshock pattern | T1190 | **VALIDATED** | 2 |
| 100206 | detection | SQL injection pattern | T1190 | **VALIDATED** | 1 |
| 100207 | detection | Log4Shell-style JNDI string (pattern only) | T1190 | **VALIDATED** | 1 |
| 100208 | detection | Scanner User-Agent | T1595.002 | **VALIDATED** | 2 |

**Detections VALIDATED: 19 of 19. ATT&CK techniques with a validated detection: 13 of 13.**

- 100101 is validated for SSH (.101, and .104 before the fake-account login) **and for Telnet** (.102). That needed the Telnet fix in section 5.
- 100119 has level 2, which is below the manager's alert log level (3), so it never reaches `alerts.json` and no attack run can validate it. The real `wazuh-logtest` in `deploy-wazuh` checked it: 82 of 82 sample events, all 22 sample groups PASS.
- "Pattern only" means the strings look like an attack but nothing behind them works. No real exploit or malware was used.

## 4. Response results

**Dry-run** (`runs/20261227T135434Z-responder-dry-run/`): attack run #3's alerts replayed with sending disabled. All 5 self-checks PASS.
- It would block each of the 8 attack sources that reach level 10 (.101-.108), once each, and nothing on the allow-list or outside the lab.
- .109 (scanner user-agent) peaks at level 6, so a level-10 responder never blocks it. This follows from the threshold.

**Live block test** (`runs/20261227T141430Z-block-test/`, after `deploy-response` in `runs/20261227T141353Z-deploy-response/`): 10 PASS, 0 FAIL.

| Check | Result |
|---|---|
| Before: blocklist empty; .101 and .102 reach the honeypot | PASS |
| Responder `--apply` on 7 synthetic alerts (labelled as such in the file) | .101 blocked once; the repeat skipped; manager, honeypot, .100 and the management stand-in skipped as allow-listed; 192.0.2.10 refused as outside the lab |
| Direct block requests for the manager, honeypot, .100 and the management stand-in, bypassing the responder | **All four refused by the honeypot's own script** ("allow-listed") |
| nftables set during the block | Exactly `10.66.10.101`, `timeout 2m` |
| Probe while blocked | .101 dropped; .102 open |
| Expiry | Gone after ~120 s (configured 120 s), by the nftables timeout alone |
| Probe after expiry; agent state | .101 and .102 open; agent active throughout |

The active-response entry in `ossec.conf` is tied to a rule group that no rule has, so Wazuh never runs it on its own. Only the responder's `agent_control -b ... -u <honeypot agent>` triggers it.

`MGMT_IP` is empty because no management address exists on the isolated network. The unused lab address 10.66.10.5 stood in for it, so the "management address is never blocked" path was tested live with the stand-in, not with a real value.

## 5. Problems found and fixed during the build

| Problem | How it showed | Fix | Evidence |
|---|---|---|---|
| `VBoxManage.exe` crash (`0xC0000374`) on VirtualBox 7.1.4 | `template-seal` and `clone-network` stopped mid-stage | The owner upgraded to 7.2.24; **0 crashes** on 7.2.24 in every later stage | `runs/20261227T101315Z-template-seal/`, `runs/20261227T102156Z-clone-network/` |
| HTTP logs never reached Wazuh | Attack run #1: all 9 HTTP rules NOT TRIGGERED; agent error 1103 | `httppot.py` creates its log at start-up; the install restarts the agent after the HTTP honeypot | `runs/20261227T114824Z-attack-run/`, `runs/20261227T123528Z-attack-run/` |
| Telnet brute force too slow to trigger 100101 | ~12 s per attempt; no 60 s window held 8 failures | The client acknowledges `WONT`/`DONT` (Cowrie waits for `DONT ECHO` before checking a login); now ~45 ms per attempt | `runs/20261227T134758Z-attack-run/` |
| "Alerts in run" overcounted | Counts included earlier runs (cumulative `alerts.json`) | Counts use the run's own span | same |
| VM clocks differ | Alerts appear before their steps | The manager offset is bounded from the block test (4.3-5.2 s behind) and corrected in the metrics | [METRICS.md](METRICS.md) |

## 6. NOT TESTED

- **100119** in an attack run (level below the alert log level; logtest only).
- **Real attackers or real internet traffic.** All traffic was simulated by this project's scripts, so the metrics describe the simulation.
- **Threat-intel enrichment and GeoIP** (no internet in the lab).
- **The responder running continuously.** It runs on demand over an alerts file; no service or timer is installed.
- **The allow-list with a real `MGMT_IP` value** (only the stand-in was used). **The allow-list on recorded alerts:** the allow-list identity (.100) only produced level-5 alerts, so the level check stopped them first; the live block test covered the allow-list with synthetic alerts.
- **Active response `delete`** on the VM. Expiry relied on the nftables timeout.
- **The undo and teardown steps** in RUNBOOK.md section 7 (written, not run).
- **Repeatability.** Each scenario ran in one recorded run after its fixes. No run-to-run variance was measured.
- **The VM before/after state comparisons.** These used a helper script from the build session that is not in the repository.

## 7. Evidence index

All under `runs/` (git-ignored; kept locally).

| Folder | What |
|---|---|
| `20261227T112503Z-verify` | Isolation evidence (VM settings, in-guest reports) on 7.2.24 |
| `20261227T114521Z-deploy-wazuh` | Manager install, real wazuh-logtest |
| `20261227T123501Z-deploy-honeypot` | Honeypot re-deploy after the HTTP fix |
| `20261227T114810Z-deploy-attacker` | Attacker install |
| `20261227T114824Z-attack-run` | Attack run #1 (HTTP rules not triggered: found the 1103 problem) |
| `20261227T123528Z-attack-run` | Attack run #2 (19/19; Telnet not triggering 100101) |
| `20261227T134758Z-attack-run` | **Attack run #3: the results in section 3** |
| `20261227T135434Z-responder-dry-run` | Responder dry-run on run #3 |
| `20261227T141353Z-deploy-response` | Response deployment |
| `20261227T141430Z-block-test` | **Live block test: section 4** |
| `20261227T142047Z-metrics` | Metrics report (copied to [METRICS.md](METRICS.md)) |
| `*-baseline-before-*`, `*/postcheck` | VM settings before and after each stage; VirtualBox crash count |

## 8. Safety record

- Clones: one adapter each, on `hpsoc-isolated` only, verified by `verify`. The template's NAT adapter was removed before cloning.
- `hpsoc-template`, `soc-siem01`, `corp-lnx01` and `corp-ws01`: unchanged in every before/after comparison of the later stages.
- No password was printed or committed. Temporary password files were removed after every stage (`state/.pw-*` = 0).
- Nothing has been committed or pushed.

## 9. AI assistance

This project was built with AI assistance (Anthropic's Claude, through Claude Code). The AI drafted the plan, code, configuration, tests and documents under the owner's direction, with an approval gate before each VM change, install and live action. The claims in this report are limited to what the recorded runs and tests show.
