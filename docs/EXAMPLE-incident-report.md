# Example incident report (illustrative, not a real incident)

> **This is a worked example of [the template](incident-report-template.md), not the result of a test that was run.** It shows the level of detail a real report should have. Real reports go in [../reports/](../reports/), one per test that was actually run.

## INC-000: Encoded PowerShell execution on the Windows lab VM

| Field | Value |
|---|---|
| Severity | High (Wazuh level 12) |
| ATT&CK | T1059.001 PowerShell |
| Detection | Custom rule 100100 |
| Status | Closed, true positive (authorized test) |

### Summary

Rule 100100 alerted on `powershell.exe` started with `-EncodedCommand` by the lab administrator account.

### Timeline

1. Atomic Red Team test for T1059.001 started from an elevated PowerShell session.
2. Sysmon logged event 1 (process creation) with the full command line.
3. The Wazuh agent forwarded the event and rule 100100 raised a level 12 alert.
4. The alert was triaged in the dashboard.
5. The test's cleanup command was run and the VM snapshot restored.

### Analysis

- The Base64 command was decoded to check what it did. In this example, it ran a harmless test payload.
- The parent process was an elevated PowerShell session, which matches the planned test.
- No follow-up network connection, new Run key (rule 100102) or scheduled task (rule 100103) followed.

### Response

Confirmed as authorized testing, ran the Atomic cleanup and restored the snapshot.

### What a real incident would need

- Isolate the host from the network.
- Decode the full command and collect the script it loaded, if any.
- Look for persistence (Run keys, scheduled tasks, new accounts) and outbound connections around the alert time.
- Reset the user's credentials if the command ran under a real account.

### Lesson

Encoded commands hide intent from simple keyword rules, so decoding them is a core triage step.
