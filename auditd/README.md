# Auditd integration V1

**Validation dates:** December 6–7, 2026 (MST)  
**Environment:** Kali Linux, x86-64, standalone Splunk Enterprise, Auditd 4.1.2.  
**Status:** Live telemetry, persistent rules and controlled scheduled detection validated. Sensitive-file rules loaded but not individually tested.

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

[50-soc-lab.rules](50-soc-lab.rules) contains the ten rules loaded and checked in the lab. Both b32 and b64 syscall architectures are covered on this x86-64 machine.

| Key | Target | Status |
| --- | --- | --- |
| identity_changes | /etc/passwd | Loaded; behavior test pending |
| credential_changes | /etc/shadow | Loaded; behavior test pending |
| group_changes | /etc/group | Loaded; behavior test pending |
| sudoers_changes | /etc/sudoers | Loaded; behavior test pending |
| soc_lab_test | /opt/soc-audit-lab/ | Controlled detection validated |

The rules monitor write access and attribute changes, not all reads or all process execution. A matching syscall does not by itself prove a malicious or completed content change. Monitoring of sudoers drop-ins, other account files, scheduled tasks and systemd units is not included yet.

Review existing rules for conflicts and immutable mode before loading. Preserve the existing base configuration. Create the test directory first; all watched paths must exist. The lab base file includes -D, -b 8192, --backlog_wait_time 60000 and -f 1. Loading the merged ruleset can replace existing kernel rules, so use only on an authorized test host after review.

```bash
sudo mkdir -p /opt/soc-audit-lab
sudo install -o root -g root -m 0640 50-soc-lab.rules /etc/audit/rules.d/50-soc-lab.rules
sudo augenrules --load
sudo auditctl -l
sudo auditctl -s
```

## Controlled validation

Use only the designated lab directory, not real credential or privilege configuration files.

```bash
sudo touch /opt/soc-audit-lab/validation.txt
echo "SOC PERSISTENT RULE VALIDATION" | sudo tee -a /opt/soc-audit-lab/validation.txt
sudo chmod 600 /opt/soc-audit-lab/validation.txt
sudo ausearch -k soc_lab_test -ts recent -i
```

The December 7 test produced three successful syscall records in Splunk. After a reboot, all ten rules reloaded and a newly created reboot-validation.txt produced a fresh PATH record. Kernel health showed zero lost records and zero backlog in the recorded snapshots.

## Investigation and alerting

- [Auditd SPL library](../splunk/auditd-detection-queries.spl)
- [Endpoint validation case study](../investigations/003-linux-endpoint-validation.md)
- [Scheduled alert configuration](../splunk/alert-configurations.md)

Future work includes individual sensitive-file tests, production-oriented alert tuning, log rotation validation, ATT&CK mapping, dedicated endpoint dashboard panels and cross-source correlation.
