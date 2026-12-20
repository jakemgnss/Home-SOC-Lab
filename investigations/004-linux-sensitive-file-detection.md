# 004 — Linux sensitive-file and account lifecycle detection

**Date:** December 20, 2026 (MST)  
**Environment:** Authorized Kali Linux home SOC lab, Auditd and Splunk Enterprise.  
**Disposition:** Benign true positive / authorized controlled detection validation, not a confirmed compromise.

## Objective

Validate the configured account, credential and group audit rules with an authorized local account lifecycle test, develop a grouped detection, schedule it, and inspect the saved alert results. Dashboard V2 and the existing persistent rules remain unchanged.

## Health and baseline

All four services (`splunkd`, `suricata`, `auditd`, `rsyslog`) returned active and enabled after starting the first two with their lowercase unit names. Splunk listened on loopback ports 8000 and 8089. Suricata, Auditd and Linux authentication telemetry were verified with recent events; a test `sudo whoami` appeared from `/var/log/auth.log`. The initial missing Linux index was due to a typo (`index=linx`), not demonstrated ingestion loss. Whether there was an earlier service startup failure was not established.

## Safe test

Use only on a system you own or are authorized to administer. Check that neither the test account nor its group exists (stop if either lookup returns an entry).

```bash
getent passwd socauditcheck
getent group socauditcheck
```

Create and inspect the temporary, non-interactive account:

```bash
sudo useradd -M -U -s /usr/sbin/nologin socauditcheck
id socauditcheck
sudo passwd -S socauditcheck
```

The initial account had UID/GID 1001 and password status `L`. The original login UID was 1000; the commands executed with effective UID 0 via authorized sudo. Local evidence included successful `openat` and `rename` syscalls associated with `/etc/passwd`, `/etc/shadow` and `/etc/group`. Query each audit key shortly after testing:

```bash
sudo ausearch -k identity_changes -ts recent -i
sudo ausearch -k credential_changes -ts recent -i
sudo ausearch -k group_changes -ts recent -i
```

Remove the test account and verify both entries are absent:

```bash
sudo userdel socauditcheck
getent passwd socauditcheck
getent group socauditcheck
```

The initial cleanup was observed to return no account or group entries. Do not delete an unrelated pre-existing account. The test did not intentionally grant any privileges or modify sudoers.

## Manual detection results

| Operation | Identity | Credential | Group | Total SYSCALL records |
| --- | ---: | ---: | ---: | ---: |
| `useradd` | 2 | 2 | 2 | 6 |
| `userdel` | 2 | 2 | 2 | 6 |
| Total | 4 | 4 | 4 | 12 |

The 60-minute search produced six process/key rows. The grouped alert query reduced the 12 underlying records to two process execution rows (a reduction of 83.3% in result rows, not data loss, incident reduction or a measured reduction in false positives). Both were High from the credential rule; `identity_changes` and `group_changes` are assigned Medium when present alone.

![Account lifecycle detection](../screenshots/19-auditd-account-lifecycle-detection.webp)

![Correlated sensitive-file detection](../screenshots/20-auditd-correlated-sensitive-file-detection.webp)

## Automated detection and saved alert investigation

The saved alert **Linux - Sensitive File Modification** runs every five minutes with a two-minute delayed, five-minute event-time window. For a fresh controlled test, first verify the account and group are absent using the two `getent` checks above. Then create and remove the account (the second operation runs only if the first succeeds):

```bash
sudo useradd -M -U -s /usr/sbin/nologin socauditcheck && sudo userdel socauditcheck
getent passwd socauditcheck
getent group socauditcheck
```

Both account management processes appeared in the repeat test's saved results. Final post-repeat `getent` output was not provided; verify both entries are gone. No alert was dependent on manually rerunning the search.

| Observation (MST) | Process or alert | Evidence |
| --- | --- | --- |
| 14:04:36.946–14:04:36.966 | `useradd`, PID 257490 | Six successful matching syscall records |
| 14:04:37.030–14:04:37.054 | `userdel`, PID 257499 | Six successful matching syscall records |
| 14:03:00–14:08:00 | Scheduled search window | 12 matching records, two grouped results |
| 14:10:00 | Linux - Sensitive File Modification | Scheduled High alert (digest) |

The saved search result supports an observed trigger interval of approximately 5 minutes 23 seconds after the first matched event in this repeat test. It does not establish a general latency SLA.

![Triggered scheduled alert](../screenshots/21-auditd-triggered-sensitive-file-alert.webp)

![Saved alert investigation results](../screenshots/22-auditd-alert-investigation-results.webp)

## Detection logic and analyst disposition

The search extracts process, PID, audit UID, effective UID, success and rule key from matching syscall records. It selects successful operations, groups related records by host and process execution identity and preserves first/last timestamps, count and distinct affected keys. The highest matching priority is retained per group. The alert fires once per qualifying search; multiple result rows may be present within one alert.

The initiating UID and effective root UID, expected command names, authorized change context and controlled test timing support a benign true-positive disposition. Without that context, an analyst should pivot to raw audit records (including matching audit timestamp/serial, PATH and PROCTITLE), account details, authentication logs and approved change history before classifying the activity. The grouped result alone does not establish unauthorized persistence, credential theft or privilege escalation.

## MITRE ATT&CK relevance

- [T1136.001 — Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/): account-creation behavior is relevant to persistence; this controlled test is not an adversary incident.
- Account deletion was tested as controlled cleanup and lifecycle visibility, not asserted as a separate adversary technique.

## Limitations and next steps

- Only three of the four sensitive-file keys were exercised; `/etc/sudoers` behavior remains unvalidated. Existing coverage does not include `/etc/sudoers.d/`, other credential paths or remote identity stores.
- The scheduled search filters to successful operations. A matching open syscall or rename does not automatically prove unauthorized content changes; failed operations need separate detection coverage.
- Grouping by host/PID/process/UIDs within a search window is a practical lab heuristic, not a globally unique execution identifier. PID reuse, missing extraction fields and boundary splits can affect grouping.
- The delayed event-time window may miss sufficiently late events, skipped scheduled runs or downtime; monitor latency, scheduler health and sustained ingestion. Tune legitimate account changes and review false positives before any production use.
- The static High alert severity is independent of the per-result classification. The prior December 7 lab-directory alert still has an uninspected saved result; this milestone validated the new sensitive-file alert instead.

Related: [Auditd integration](../auditd/README.md) · [SPL queries 10–12](../splunk/auditd-detection-queries.spl) · [Alert settings](../splunk/alert-configurations.md).

## V1.2 follow-up

[Investigation 005 — Privileged activity monitoring](005-linux-privileged-activity-monitoring.md) documents the subsequent sudoers attribute test, drop-in directory coverage and post-reboot ingestion, completing behavior validation across all four configured sensitive-file rule keys. A later `getent` baseline confirmed the account and group were absent. Failed-operation and true sudoers content-change coverage remain untested.
