# Expected results (predictions, not test results)

> **Nothing on this page has been tested.** These are predictions written before the lab was built, based on how Sysmon, Wazuh and Windows Defender normally behave. Real results go in the **Result** column of [TEST-PLAN.md](TEST-PLAN.md) and in [../reports/](../reports/). When a real result differs from the prediction, the difference is the interesting part: record why.

## Predicted outcome per test

| # | Technique | Expected rule | Predicted outcome | Reasoning |
|---|---|---|---|---|
| 1 | T1059.001 PowerShell (encoded command) | 100100 | Detected | Sysmon event 1 records the full command line, including `-EncodedCommand`. Defender may block what the script does, but the process start is still logged. |
| 2 | T1003.001 LSASS memory | 100101 | Blocked by Defender, possibly also detected | Defender usually stops ProcDump or comsvcs.dll dumps of LSASS. Sysmon event 10 may still record the attempt to open LSASS before the block. |
| 3 | T1547.001 Registry Run key | 100102 | Detected, with false positives | Installers, OneDrive and Teams also write Run keys, so the rule will probably need an exclusion list. |
| 4 | T1053.005 Scheduled task | 100103 | Detected | Windows creates most of its own tasks without `schtasks.exe`, so few false positives are expected. |
| 5 | T1136.001 Local account | 100104 | Detected twice | Rule 100104 fires on `net user /add`, and the built-in Windows rules should also fire on Security event 4720 (account created). |
| 6 | T1105 Ingress tool transfer | 100105 | Detected, possibly blocked | Defender often flags certutil downloads. The command line is logged either way. |
| 7 | T1685.005 Clear Windows event logs | built-in | Detected | Clearing the Security log writes event 1102, which the default Windows ruleset alerts on. |

## Most likely problem

**None of the custom rules fire at first.** The rules depend on the parent groups `sysmon_event1`, `sysmon_event_10` and `sysmon_event_13` from Wazuh's default Sysmon ruleset. If the installed version names them differently, or the agent does not forward the Sysmon channel, the events arrive but no custom rule matches.

How to check:

1. In the Wazuh dashboard, search Discover for the raw event, for example `data.win.system.eventID: 1`.
2. If nothing is there, check the agent's `localfile` block for `Microsoft-Windows-Sysmon/Operational` and restart the agent.
3. If the event is there, look at its `rule.groups` field and update the `<if_group>` of the custom rule to match.

## Other things that may go wrong

- **Atomic Red Team blocked by Defender before it runs:** record it as "Blocked", not "Missed". Adding a Defender exclusion for the Atomic folder is common in labs, but note that it makes the test less realistic.
- **Alert noise from rule 100102:** add exclusions for known software (by image path) after the first run, and note each one in the rule's comment.
- **Time skew between the VMs:** alerts appear with odd timestamps. Sync both VMs to the same NTP source.
