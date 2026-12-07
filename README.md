# soc-home-lab

A home SOC lab: Wazuh as the SIEM, Sysmon on a Windows endpoint, attacks simulated with Atomic Red Team, custom detection rules mapped to MITRE ATT&CK, and an incident report for every detection.

![CI](https://github.com/eriksalihu/soc-home-lab/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

> **Status: configuration ready, lab not built yet.** The configs, rules, test plan and tooling are in this repository and checked in CI. The lab itself, the test results and the incident reports come next. Nothing below claims a detection that has not been tested.

## Overview

The goal is to practise the core of a tier-1 SOC job end to end: collect endpoint telemetry, detect attacker behaviour, triage the alert, and write it up. Every detection is tied to an ATT&CK technique and a repeatable Atomic Red Team test, so each one can be shown to work (or shown to miss, which is just as useful).

## Features

**In this repository (done)**

- ✅ Sysmon configuration that collects exactly what the rules need: process creation, LSASS access, Run-key changes, Startup-folder files and network connections from commonly abused tools
- ✅ Wazuh agent snippet that forwards the Sysmon and PowerShell logs
- ✅ Six custom Wazuh rules (100100-100105), each mapped to an ATT&CK technique
- ✅ A test plan with one Atomic Red Team test per technique and the expected alert
- ✅ A step-by-step setup guide and an incident report template
- ✅ `alert_summary.py`: turns a Wazuh `alerts.json` export into a summary table for reports
- ✅ CI that checks the XML, rule IDs, ATT&CK mappings and command-line regexes on every push

**In the lab (to do)**

- ☐ Build the Wazuh server and Windows endpoint ([docs/SETUP.md](docs/SETUP.md))
- ☐ Run each test in [docs/TEST-PLAN.md](docs/TEST-PLAN.md) and record the result
- ☐ Write an incident report per detection in [reports/](reports/)
- ☐ Add screenshots of the dashboard and alerts
- ☐ Tune the rules based on false positives seen in the lab
- ☐ Add a Linux endpoint (SSH brute force, sudo abuse)

## Architecture

```mermaid
flowchart LR
    subgraph win["Windows 10/11 VM"]
        art["Atomic Red Team"] -->|"simulated technique"| os["Windows"]
        os --> sysmon["Sysmon"]
        sysmon --> agent["Wazuh agent"]
    end
    subgraph srv["Ubuntu 24.04 VM"]
        manager["Wazuh manager + custom rules"] --> indexer["Wazuh indexer"]
        indexer --> dash["Wazuh dashboard"]
    end
    agent -->|"events, port 1514"| manager
    dash --> analyst["Analyst: triage and incident report"]
    manager -->|"alerts.json"| summary["tools/alert_summary.py"]
    summary --> analyst
```

Both VMs sit on an isolated host-only or NAT network.

## Quick start

To check the configuration and try the tooling without the lab (Python 3.11 or newer):

```bash
git clone https://github.com/eriksalihu/soc-home-lab.git
cd soc-home-lab
pip install -r requirements-dev.txt
pytest -v
python tools/alert_summary.py samples/alerts-sample.json --min-level 8
```

To build the lab, follow [docs/SETUP.md](docs/SETUP.md).

## Usage

`alert_summary.py` reads Wazuh's one-alert-per-line `alerts.json` and summarises it by rule, ATT&CK technique and agent. On the **synthetic** sample file in `samples/` (made up for testing, not lab output; first table shown):

```text
$ python tools/alert_summary.py samples/alerts-sample.json --min-level 8
WARNING line 6 skipped: Expecting value: line 1 column 1 (char 0)
## Alert summary

- Alerts: 4
- Time range: 2026-12-01T10:00:05.000+0000 to 2026-12-01T10:05:40.000+0000
- Lab rules that fired: 100100, 100102, 100104
- Lines skipped: 1

| Rule | Description | Count |
|---|---|---|
| 100100 | Lab: PowerShell started with an encoded command line | 1 |
| 100104 | Lab: local user account created with net user /add | 1 |
| 90001 | Synthetic example: built-in rule for account creation | 1 |
| 100102 | Lab: value written to a Run or RunOnce registry key (persistence) | 1 |
```

Options: `--min-level 0-16`, `--format markdown|json`, `-o FILE`. Lines that are not valid alerts are counted and skipped instead of stopping the run.

## How it works

The detection chain for one technique, for example T1059.001:

1. Atomic Red Team runs `powershell.exe -EncodedCommand ...` on the Windows VM.
2. Sysmon logs event 1 (process creation) with the full command line.
3. The Wazuh agent forwards the event from the `Microsoft-Windows-Sysmon/Operational` channel.
4. Wazuh's default ruleset puts it in the `sysmon_event1` group; custom rule 100100 matches the image name and the `-enc` switch and raises a level 12 alert tagged T1059.001.
5. The analyst triages the alert in the dashboard and writes a report from the template.

## Detections and ATT&CK mapping

| Rule | Level | Technique | Detects | Sysmon event |
|---|---|---|---|---|
| 100100 | 12 | T1059.001 PowerShell | PowerShell started with `-EncodedCommand` or a short form | 1 |
| 100101 | 12 | T1003.001 LSASS Memory | A process other than known system processes opening LSASS | 10 |
| 100102 | 10 | T1547.001 Registry Run Keys | A value written under `CurrentVersion\Run` or `RunOnce` | 13 |
| 100103 | 8 | T1053.005 Scheduled Task | `schtasks.exe /create` | 1 |
| 100104 | 10 | T1136.001 Local Account | `net user ... /add` | 1 |
| 100105 | 10 | T1105 Ingress Tool Transfer | `certutil -urlcache` downloads | 1 |
| built-in | | T1685.005 Clear Windows Event Logs (formerly T1070.001) | Security log cleared (event 1102) | none |

These rules are deliberately simple and can be evaded, for example by calling the Windows API directly instead of `net.exe`. The lab results will show which ones work and which need more work.

## Authorized use only

Atomic Red Team runs real attack techniques. Use it only on lab VMs you own, on an isolated network, with a snapshot to restore afterwards.

## Limitations

- The rules have been checked for syntax and regex behaviour, not yet against real events in a running Wazuh.
- The parent group names (`sysmon_event1`, `sysmon_event_10`, `sysmon_event_13`) come from Wazuh's default Sysmon ruleset and should be confirmed in the lab.
- One Windows endpoint only. There is no Active Directory, so domain techniques are out of scope for now.
- The sample alerts in `samples/` are synthetic and exist only to test the summary script.

## What I learned

<!-- Erik: fill this in after building the lab and running the tests. -->

## License

MIT
