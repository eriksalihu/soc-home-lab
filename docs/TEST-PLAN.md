# Detection test plan

Each row is one attack technique to simulate on the Windows VM with Atomic Red Team, and the alert the lab should produce. The **Result** column stays empty until the test has really been run in the lab.

Run tests only on the lab VM, take a snapshot first, and clean up afterwards with `-Cleanup`.

```powershell
# On the Windows VM, in an elevated PowerShell, after installing Invoke-AtomicRedTeam
Invoke-AtomicTest T1059.001 -ShowDetailsBrief        # list the tests for a technique
Invoke-AtomicTest T1059.001 -TestNumbers 1 -CheckPrereqs
Invoke-AtomicTest T1059.001 -TestNumbers 1
Invoke-AtomicTest T1059.001 -TestNumbers 1 -Cleanup
```

Choose the test number from the `-ShowDetailsBrief` list: pick one whose command matches what the rule looks for.

| # | Technique | What to simulate | Sysmon event | Expected rule | Result | Wazuh alert seen (rule ID, time) | Notes |
|---|---|---|---|---|---|---|---|
| 1 | T1059.001 PowerShell | A test that runs `powershell.exe -EncodedCommand ...` | 1 | 100100 | | | |
| 2 | T1003.001 LSASS Memory | A test that opens LSASS (for example a ProcDump or comsvcs.dll MiniDump test) | 10 | 100101 | | | Windows Defender may block it: record that too |
| 3 | T1547.001 Registry Run Keys | A test that adds a value under `HKCU\...\CurrentVersion\Run` | 13 | 100102 | | | |
| 4 | T1053.005 Scheduled Task | A test that runs `schtasks /create` | 1 | 100103 | | | |
| 5 | T1136.001 Local Account | A test that runs `net user <name> <password> /add` | 1 | 100104 | | | Also check the built-in Windows Security rules for event 4720 |
| 6 | T1105 Ingress Tool Transfer | A test that downloads a file with `certutil -urlcache` | 1 | 100105 | | | |
| 7 | T1685.005 Clear Windows Event Logs (formerly T1070.001; Atomic Red Team may still list it under the old ID) | A test that runs `wevtutil cl` | none (Security event 1102) | built-in Wazuh rule | | | No custom rule: record which built-in rule fired |

## How to record a result

- **Detected**: the expected rule fired. Note the rule ID and the alert time from the Wazuh dashboard.
- **Detected by another rule**: a different rule fired. Note which one and why.
- **Missed**: no alert. Check the event reached Wazuh (search the raw event in Discover), then decide whether the rule or the Sysmon config needs changing.
- **Blocked**: the test was stopped before it ran, for example by Windows Defender. That is a prevention result, not a detection.

After a test is detected, run the matching cleanup and write an incident report with [incident-report-template.md](incident-report-template.md).
