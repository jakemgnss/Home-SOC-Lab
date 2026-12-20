# 003 — Linux endpoint detection validation

**Dates:** December 6–7, 2026 (MST)  
**Disposition:** Authorized controlled activity; successful detection pipeline test, not an incident or confirmed compromise.

## Objective

Extend the home SOC from network IDS and authentication logs to kernel audit telemetry, reconstruct related audit records, confirm timestamp accuracy, verify reboot persistence and demonstrate scheduled alerting.

## Initial ingestion and event correlation (December 6)

- Initial record-distribution search: 187 audit records across 18 record types.
- Temporary rule key search: seven records (six controlled system calls and one rule-creation record).
- Correlation search: 220 input records at a later search time, yielding three grouped events for splunk-test.txt.
- Correlation key: hostname plus the complete audit timestamp/serial pair.

| Audit serial | Process | Matching grouped records |
| ---: | --- | ---: |
| 126 | touch | 5 |
| 127 | zsh | 5 |
| 128 | chmod | 4 |

The 14 records represented three grouped audited actions, not 14 independent incidents. Related records included CWD, PATH, PROCTITLE and SYSCALL. Both of the first two groups contained CREATE path records with different inode values; the exact file lifecycle was not independently reconstructed, so the second group is not asserted to be a simple append to the same inode.

## Timestamp and rule health (December 7)

The timestamp comparison search examined 122 records; all 122 audit epochs parsed, and the minimum and maximum difference from Splunk _time rounded to 0.000 seconds. This validates the tested sample, not every future event. Audit log storage was approximately 100 KiB before the permanent rules were installed. The kernel reported zero lost records and zero backlog.

## Permanent rule validation

Ten persistent rules were loaded using augenrules. The lab-directory write and attribute-change rules were tested using controlled file operations as root via sudo.

| Local time | Serial | Process | Evidence |
| --- | ---: | --- | --- |
| 20:34:14.560 | 346 | touch | Successful openat; PATH record indicates CREATE |
| 20:35:00.789 | 353 | tee | Successful openat with append access |
| 20:35:34.518 | 367 | chmod | Successful fchmodat |

The rule-key search returned five records: two CONFIG_CHANGE records and the three SYSCALL records. The structured SPL search returned the three system calls with process, executable, audit user ID and result.

The original login UID (auid=1000) remained visible while uid and euid were 0. This demonstrates attribution of authorized sudo activity, not detection of an unauthorized privilege escalation.

## Reboot persistence

All four services (NetworkManager, splunkd, suricata, auditd) returned active after reboot; the ten audit rules reloaded. The kernel reported lost=0 and backlog=0. Creating reboot-validation.txt generated a fresh PATH record in Splunk at 20:52:34.390, serial 110. The wireless connection was on 2.4 GHz at the check; long-term stability remains unresolved.

## Automated detection

At 21:14:50.943 MST, the controlled alert-validation.txt operation generated a successful touch/openat SYSCALL record (serial 176). Splunk received it with sourcetype linux_audit and key soc_lab_test.

The enabled scheduled alert **SOC - Linux Endpoint Test Detection** recorded a trigger at 21:20:00 MST. The interval from the observed test event to the trigger was approximately 5 minutes 9 seconds. This is consistent with the intended five-minute schedule and delayed search window.

The trigger history establishes that the alert fired; inspecting its saved View Results is still required to independently confirm serial 176 was the triggering result. This is not a measurement of general detection latency.

## Results and limitations

- Live audit ingestion, record grouping, timestamp extraction, persistent rule loading, controlled detection and a scheduled alert trigger were demonstrated.
- The four sensitive-file categories are configured but their individual detection behavior has not been tested.
- No real credential files were intentionally changed as part of the controlled test.
- No malicious activity is claimed. Log rotation, sustained performance, individual system-file tests and dashboard expansion remain pending.

Related: [Auditd configuration](../auditd/README.md), [SPL library](../splunk/auditd-detection-queries.spl), [Alert configuration](../splunk/alert-configurations.md).

## Follow-up (December 20, 2026)

See [004 — Linux sensitive-file detection](004-linux-sensitive-file-detection.md) for the subsequent account lifecycle exercise, three exercised sensitive-file rule keys and verified saved results of the new scheduled alert. This does not retroactively validate the original December 7 saved alert result or the sudoers-specific rule.
