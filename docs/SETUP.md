# Lab setup guide

This guide builds the lab step by step. Tick each box when it is done, and write down anything that did not work as described: those notes become part of the write-up.

## What you need

| Machine | Purpose | Suggested resources |
|---|---|---|
| Ubuntu Server 24.04 VM | Wazuh manager, indexer and dashboard (all-in-one) | 4 vCPU, 8 GB RAM, 50 GB disk (Wazuh's recommendation for up to 25 agents) |
| Windows 10/11 VM | Monitored endpoint with Sysmon and the Wazuh agent; Atomic Red Team runs here | 2 vCPU, 4 GB RAM, 60 GB disk |

Use VirtualBox, VMware Workstation Player or Hyper-V. If your computer cannot run both VMs at once, give the Ubuntu VM 6 GB of RAM and close other programs.

**Network:** put both VMs on a host-only or NAT network that can reach each other but is isolated from your home network. Atomic Red Team runs real attack techniques, so keep it away from machines you care about.

## Step 1: Wazuh server

- [ ] Install Ubuntu Server 24.04 and update it: `sudo apt update && sudo apt full-upgrade -y`
- [ ] Give it a static IP on the lab network and note it: `____________`
- [ ] Install Wazuh with the official all-in-one installer (check the [quickstart](https://documentation.wazuh.com/current/quickstart.html) for the current version first):

  ```bash
  curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
  ```

- [ ] Save the admin password the installer prints in a password manager, not in this repository.
- [ ] Open `https://<server-ip>` from the host and log in to the dashboard.

## Step 2: Windows endpoint

- [ ] Install Windows and take a snapshot named `clean`.
- [ ] Install Sysmon from Microsoft Sysinternals, using this repository's config:

  ```powershell
  .\Sysmon64.exe -accepteula -i ..\configs\sysmon\sysmonconfig.xml
  ```

- [ ] Check that events appear in Event Viewer under Applications and Services Logs, Microsoft, Windows, Sysmon, Operational.
- [ ] Turn on PowerShell script block logging (Group Policy: Administrative Templates, Windows Components, Windows PowerShell, Turn on PowerShell Script Block Logging).
- [ ] Install the Wazuh agent from the dashboard ("Deploy new agent") and point it at the server IP.
- [ ] Add [`configs/wazuh/agent-ossec-snippet.xml`](../configs/wazuh/agent-ossec-snippet.xml) to the agent's `ossec.conf`, then restart the agent: `Restart-Service -Name wazuh`
- [ ] Confirm the agent shows as **active** in the dashboard and that Sysmon events arrive (search for `data.win.system.channel: Microsoft-Windows-Sysmon/Operational`).

## Step 3: custom rules

- [ ] Copy [`configs/wazuh/local_rules.xml`](../configs/wazuh/local_rules.xml) to `/var/ossec/etc/rules/local_rules.xml` on the server (merge it if the file already has rules).
- [ ] Check the rules load without errors: `sudo /var/ossec/bin/wazuh-analysisd -t`
- [ ] Restart the manager: `sudo systemctl restart wazuh-manager`
- [ ] Optional: test a rule with `sudo /var/ossec/bin/wazuh-logtest` and a sample event.

## Step 4: Atomic Red Team

- [ ] Take a new snapshot of the Windows VM named `before-atomics`.
- [ ] Install Invoke-AtomicRedTeam by following the [official instructions](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Installing-Invoke-AtomicRedTeam).
- [ ] Windows Defender will block some tests. Record those as "Blocked" rather than turning Defender off; if you do add an exclusion to see the detection, note it in the report.

## Step 5: run the test plan

- [ ] Work through [TEST-PLAN.md](TEST-PLAN.md) one row at a time.
- [ ] For each detection, fill in the result, take screenshots of the alert and the raw event, and write a report in `reports/`.
- [ ] Summarise the alerts for the reports: export alerts from the dashboard, or copy `/var/ossec/logs/alerts/alerts.json` from the server, then run `python tools/alert_summary.py alerts.json --min-level 8`.
- [ ] Revert the Windows VM to `before-atomics` when you are done.

## Troubleshooting

| Problem | Things to check |
|---|---|
| Agent stays "never connected" | Server IP in the agent config, firewall on ports 1514 and 1515, both VMs on the same network |
| No Sysmon events in Wazuh | The `localfile` block is inside `<ossec_config>`, the agent was restarted, Sysmon is running (`Get-Service Sysmon64`) |
| A custom rule never fires | Search for the raw event first. Compare the field names in the event with the rule (`win.eventdata.commandLine` and so on) and check the parent group name in the default ruleset |
| Dashboard is very slow | The server VM needs more RAM; 8 GB is the comfortable minimum |
