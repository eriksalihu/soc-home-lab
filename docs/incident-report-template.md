# Incident report: <short title>

> Copy this file to `reports/YYYY-MM-DD-<technique>.md` and fill it in. Use only evidence you actually collected in the lab.

| Field | Value |
|---|---|
| Report date | |
| Analyst | |
| Severity | Low / Medium / High / Critical |
| Status | Open / Contained / Closed |
| ATT&CK technique(s) | |
| Affected host(s) | |

## 1. Summary

Two or three sentences: what happened, how it was detected, and the current status.

## 2. Detection

- Alert: rule ID, description, level
- First alert time (UTC):
- Source: Wazuh dashboard, Sysmon event ID ...

## 3. Timeline (UTC)

| Time | Event | Source |
|---|---|---|
| | | |

## 4. Analysis

- What process ran, with which command line, started by which parent process and user?
- What did it change (files, registry, accounts, network connections)?
- Is it malicious, a test, or a false positive, and why?

## 5. Indicators

| Type | Value | Notes |
|---|---|---|
| Process | | |
| Command line | | |
| Registry key / file | | |
| Hash (SHA-256) | | |

## 6. Containment and remediation

What was done (or would be done in a real environment): isolate the host, remove the persistence, reset credentials, and so on.

## 7. Lessons learned

- What worked in the detection?
- What was missing, noisy or slow?
- Changes to rules or configuration (link the commit):

## 8. Evidence

Screenshots and exported alerts, stored in `reports/evidence/`. Remove any real personal data before committing.
