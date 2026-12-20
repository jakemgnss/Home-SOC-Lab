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

## Linux - Sensitive File Modification

**Purpose:** Detect successful audited activity on monitored identity, credential, group and sudoers files, aggregating related syscalls by process execution and user attribution.
**Observed trigger:** December 20, 2026, 14:10:00 MST.
**Status:** Scheduled alert and saved View Results verified in the lab.

| Setting | Configuration |
| --- | --- |
| App | search |
| Permissions | Private |
| Alert type | Scheduled, cron |
| Cron | `*/5 * * * *` |
| Earliest | `-7m@m` |
| Latest | `-2m@m` |
| Expires | 7 days |
| Trigger condition | Number of results greater than 0 |
| Trigger | Once per qualifying execution (digest) |
| Throttle | Disabled |
| Action | Add to Triggered Alerts |
| Severity | High (fixed alert action setting) |

The five-minute search window allows two minutes of delay for ingestion. The recorded search evaluated 14:03–14:08 MST and produced two grouped results from 12 matching successful SYSCALL records. Both groups had High SPL severity because credential changes were present. The High action severity is fixed even when a search result is classified Medium. This is a broad monitoring alert, not a finding of compromise.

### SPL (validated search)

```spl
index=auditd "type=SYSCALL"
("identity_changes" OR "credential_changes" OR "group_changes" OR "sudoers_changes")
| rex field=_raw "comm=\"(?<process>[^\"]+)\""
| rex field=_raw " pid=(?<process_id>\d+)"
| rex field=_raw "auid=(?<audit_user_id>\d+)"
| rex field=_raw "euid=(?<effective_user_id>\d+)"
| rex field=_raw "success=(?<result>\S+)"
| rex field=_raw "key=\"(?<detection_key>[^\"]+)\""
| search result=yes
| eval priority=if(detection_key="credential_changes" OR detection_key="sudoers_changes",2,1)
| stats count AS events
    values(detection_key) AS affected_rules
    max(priority) AS priority
    earliest(_time) AS first_seen
    latest(_time) AS last_seen
    by host process process_id audit_user_id effective_user_id
| eval severity=if(priority=2,"High","Medium")
| sort - last_seen
| convert ctime(first_seen) ctime(last_seen)
| table first_seen last_seen host severity process process_id audit_user_id effective_user_id affected_rules events
```

See the [account lifecycle investigation](../investigations/004-linux-sensitive-file-detection.md) for safe reproduction, observations and limitations. The screenshot evidence records the configured window, schedule and action through the observed saved search results and trigger history; no raw savedsearches.conf export was taken.

### V1.2 follow-up (December 20)

Two directory rules now share `sudoers_changes`, expanding the monitored scope to `/etc/sudoers.d/` without changing this saved alert. The primary file self-referencing `chmod` test yielded one High result in the saved 14:33–14:38 window; the directory file lifecycle test yielded two High results in the saved 14:48–14:53 window. These windows are consistent with the 14:40 and 14:55 runs; separate trigger-history rows were not captured. Post-reboot fresh telemetry was verified manually. A new scheduled alert was not created for the broad privileged command hunting query.

[Privileged activity case study and evidence](../investigations/005-linux-privileged-activity-monitoring.md).

## Future alerts

Validate safe coverage of content changes and failed operations separately; tune legitimate administrator activity and monitor skipped searches, late arrivals and log rotation. Individual category alerts are not deployed; the consolidated alert covers the four configured keys, with all four exercised across V1.1 and V1.2 (sudoers attribute and directory activity, not genuine policy changes). Stagger schedules where needed to reduce contention.
