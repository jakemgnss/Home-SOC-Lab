# Scheduled alert configurations

## SOC - Linux Endpoint Test Detection

**Purpose:** Controlled verification of audited file activity in the authorized SOC lab directory.  
**Observed trigger:** December 7, 2026, 21:20:00 MST.  
**Status:** Alert enabled and trigger history validated; saved result inspection pending.

| Setting | Configuration |
| --- | --- |
| App | search |
| Permissions | Private |
| Alert type | Scheduled, cron |
| Cron | `*/5 * * * *` |
| Earliest | `-6m@m` |
| Latest | `-1m@m` |
| Expires | 24 hours |
| Trigger condition | Number of results greater than 0 |
| Trigger | Once per qualifying execution |
| Throttle | Disabled |
| Action | Add to Triggered Alerts |
| Severity | Low (intended) |

Cron, time window, expiry, trigger mode and severity describe the guided configuration; the final alert detail screenshot confirmed enabled state, scheduled cron mode, private permissions, result threshold, action and trigger history, but not every saved field. Verify the saved settings in Splunk before reproducing this configuration.

The five-minute event-time window is delayed by one minute to allow for ingestion. It is not guaranteed to capture events arriving after that allowance or during skipped runs.

### SPL

```spl
index=auditd "soc_lab_test" "type=SYSCALL"
| rex field=_raw "comm=\"(?<process>[^\"]+)\""
| rex field=_raw "auid=(?<audit_user_id>\d+)"
| rex field=_raw "euid=(?<effective_user_id>\d+)"
| rex field=_raw "success=(?<result>\S+)"
| rex field=_raw "key=\"(?<detection_key>[^\"]+)\""
| table _time host audit_user_id effective_user_id process result detection_key
| sort - _time
```

### Safe test

```bash
sudo touch /opt/soc-audit-lab/alert-validation.txt
```

Generate a fresh authorized test action, check the matching syscall in Splunk, then review Activity → Triggered Alerts and the saved results after the applicable scheduled run. The lab alert is a functional test, not a malicious activity classification. No email action was configured.

## SOC - ICMP Detection

Previously validated scheduled network alert for custom Suricata signature 1000001. The exact saved search and schedule window have not been exported. See [custom rule](../suricata/local.rules) and the main README. Do not treat the example query as a verified export of the saved alert.

## Future alerts

Individual account, credential, group and sudoers change alerts are not configured or validated as of this release. Consolidation and schedule staggering should be considered to limit concurrent search pressure.
