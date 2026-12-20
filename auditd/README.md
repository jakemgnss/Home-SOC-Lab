# Auditd integration V1.2 — Privileged activity monitoring

**Validation dates:** December 6–7 and 20, 2026 (MST)  
**Environment:** Kali Linux, x86-64, standalone Splunk Enterprise, Auditd 4.1.2.  
**Status:** Live telemetry, persistent rules and controlled scheduled detection validated. All four sensitive-file rule categories exercised; sudoers attribute and directory activity validated without editing privilege policy.

## Architecture

Linux kernel audit subsystem → Auditd → `/var/log/audit/audit.log` → Splunk file monitor → `index=auditd`, `sourcetype=linux_audit` → SPL investigation and scheduled alert.

## Installation and initial validation

```bash
sudo apt update
sudo apt install auditd audispd-plugins
sudo systemctl enable --now auditd
sudo auditctl -s
sudo auditctl -l
sudo tail -n 10 /var/log/audit/audit.log
```

The lab uses direct file ingestion rather than an audit dispatcher plugin. The initial temporary watch on `/var/tmp/soc-audit-lab` successfully recorded creation, opening for append and permission modification. It did not survive reboot, as expected.

## Read access and ingestion

In this lab, `/var/log/audit` was owned by root:adm with mode 0750, and audit.log was root:adm with mode 0640. The existing non-root Splunk service account already belonged to adm, so no permission changes were needed.

```bash
sudo ls -ld /var/log/audit
sudo ls -l /var/log/audit/audit.log
ps -C splunkd -o user,group,supgrp
test -r /var/log/audit/audit.log && echo Readable
```

Run the following as the lab Splunk service account, not root. The lab installation is at ~/splunk; adjust this path to your installation. Confirm the auditd index exists first, and avoid duplicate inputs.

```bash
~/splunk/bin/splunk list monitor
~/splunk/bin/splunk add monitor /var/log/audit/audit.log -index auditd -sourcetype linux_audit
```

Verify with `index=auditd` in Search & Reporting. Membership in adm grants access to other protected logs as well; use narrowly scoped access in a production deployment. Do not make audit logs world-readable. Log rotation and sustained ingestion under load remain to be tested.

## Persistent rules

[50-soc-lab.rules](50-soc-lab.rules) contains the ten original rules loaded and checked in the lab. [55-soc-sudoers-directory.rules](55-soc-sudoers-directory.rules) adds two persistent directory rules, for twelve custom rules total. Both b32 and b64 syscall architectures are covered on this x86-64 machine.

| Key | Target | Status |
| --- | --- | --- |
| identity_changes | /etc/passwd | Account creation and deletion validated |
| credential_changes | /etc/shadow | Account creation and deletion validated |
| group_changes | /etc/group | Account creation and deletion validated |
| sudoers_changes | /etc/sudoers | Attribute syscall validated; checksum/mode and syntax unchanged |
| sudoers_changes | /etc/sudoers.d/ | Controlled file creation and deletion; reboot and fresh ingestion validated |
| soc_lab_test | /opt/soc-audit-lab/ | Controlled detection validated |

The rules monitor write access and attribute changes, not all reads or all process execution. A matching syscall does not by itself prove a malicious or completed content change. The new directory watch covers sudoers drop-ins; other account files, scheduled tasks and systemd units are not included yet.

Review existing rules for conflicts and immutable mode before loading. Preserve the existing base configuration. Create the test directory first; all watched paths must exist. The lab base file includes -D, -b 8192, --backlog_wait_time 60000 and -f 1. Loading the merged ruleset can replace existing kernel rules, so use only on an authorized test host after review.

```bash
sudo mkdir -p /opt/soc-audit-lab
sudo install -o root -g root -m 0640 50-soc-lab.rules /etc/audit/rules.d/50-soc-lab.rules
sudo augenrules --load
sudo auditctl -l
sudo auditctl -s
```

## Controlled validation

For the original file-operation validation, use only the designated lab directory. The later account-lifecycle exercise uses standard account-management tools on the authorized lab host, not manual edits to sensitive files.

```bash
sudo touch /opt/soc-audit-lab/validation.txt
echo "SOC PERSISTENT RULE VALIDATION" | sudo tee -a /opt/soc-audit-lab/validation.txt
sudo chmod 600 /opt/soc-audit-lab/validation.txt
sudo ausearch -k soc_lab_test -ts recent -i
```

The December 7 test produced three successful syscall records in Splunk. After a reboot, all ten rules reloaded and a newly created reboot-validation.txt produced a fresh PATH record. Kernel health showed zero lost records and zero backlog in the recorded snapshots.

## Sensitive-file validation (December 20)

On the authorized Kali host, a temporary account was created with no home directory, a corresponding group, a non-interactive shell and a locked password. Standard account utilities exercised the existing identity, credential and group audit rules; no manual edits were made to `/etc/passwd`, `/etc/shadow`, `/etc/group` or `/etc/sudoers`. The initial test confirmed removal of both the account and its group via `getent`.

Manual SPL validation returned two successful syscall records for each of the three rule keys on creation and again on deletion (12 records total). Grouping by host, process, PID, audit UID and effective UID yielded two investigation records. A separate repeat test confirmed the scheduled alert and its saved results at 14:10 MST.

[Reproduction, investigation and evidence](../investigations/004-linux-sensitive-file-detection.md).

## Privileged activity expansion (December 20)

After checking existing sudoers integrity, a self-referencing permission operation generated a successful `fchmodat` event. SHA-256, mode 0440, ownership and syntax were unchanged. The directory rules were loaded from the new file with `auditctl -R`; `augenrules` regenerated the merged file without reloading the existing active rules. See the [controlled installation and validation procedure](../investigations/005-linux-privileged-activity-monitoring.md).

A controlled empty-file create/delete test within `/etc/sudoers.d/` returned matching PATH and SYSCALL records. A reboot confirmed active services, four sudoers-related rules, zero lost events and backlog in the snapshot, and fresh Splunk events after boot. Sudo authentication logs were also structured and categorized for manual privileged-activity hunting. All test activity was authorized; no actual privilege policy write or unauthorized escalation was tested.

## Investigation and alerting

- [Auditd SPL library](../splunk/auditd-detection-queries.spl)
- [Endpoint validation case study](../investigations/003-linux-endpoint-validation.md)
- [Scheduled alert configuration](../splunk/alert-configurations.md)

Future work includes true sudoers content-write test design and failed-operation coverage, production-oriented alert tuning, log rotation validation, additional ATT&CK coverage, dedicated endpoint dashboard panels and cross-source correlation.
