# 005 — Sudoers coverage and privileged activity monitoring

**Date:** December 20, 2026 (MST)  
**Environment:** Authorized Kali Linux home SOC lab, Auditd, Rsyslog and Splunk Enterprise.  
**Disposition:** Authorized, benign true-positive detection validation and hunting exercise; no confirmed compromise or unauthorized privilege escalation.

## Objective

Exercise the remaining sudoers audit category without altering privilege policy, correlate endpoint and authentication telemetry, close the sudoers drop-in coverage gap, validate persistence after reboot and create a structured privileged-command hunting search. The existing sensitive-file scheduled alert and Dashboard V2 are unchanged.

## Primary sudoers file validation

Baseline: two `sudoers_changes` rules (b32 and b64), a regular `/etc/sudoers` file owned by root:root with mode 0440, and successful `visudo -c` syntax checks for the main file and included configuration. The previous test account and group were absent in `getent`.

On the authorized lab host only, the original permission mode was reapplied using a self-reference; no content or privilege changes were intended. Capture and compare the checksums, verify file mode/owner and use `visudo -c` before and after the test. Never weaken sudoers permissions or directly edit the privilege policy for a detection test.

```bash
sudo visudo -c
sudo stat -c '%U:%G %a' /etc/sudoers
sudo sha256sum /etc/sudoers
sudo chmod --reference=/etc/sudoers /etc/sudoers
sudo sha256sum /etc/sudoers
sudo stat -c '%U:%G %a' /etc/sudoers
sudo visudo -c
sudo ausearch -k sudoers_changes -ts recent -i
```

Both observed full checksums matched before redaction (the published screenshot masks the middle of each hash), ownership/mode remained root:root 0440, and all syntax checks passed. The syscall was `fchmodat` (success=yes) associated with `chmod` and `sudoers_changes`. This is attribute-monitoring validation, not a content-write test or a privilege escalation.

![Primary sudoers integrity and local audit evidence](../screenshots/23-sudoers-integrity-and-audit.webp)

## Cross-source attribution

| Source | Local time | Evidence |
| --- | --- | --- |
| Auditd | 14:36:33.049 | `chmod`, PID 282005, audit UID 1000, effective UID 0, success=yes |
| Linux auth.log | 14:36:33.050 | Logged sudo command to reapply `/etc/sudoers` permissions as root |

The observed timestamps differ by 1 ms. Matching host, operation, actor context and test timing support correlation; exact timestamp proximity alone is not a reliable join identifier or proof of causation. The auth record provides the requested command and run-as account; Auditd provides the syscall and success outcome. The local initiating username is redacted in public evidence.

![Privileged command attribution](../screenshots/24-privileged-command-attribution.webp)

The saved sensitive-file result window 14:33–14:38 returned one High result (`chmod`, `sudoers_changes`), consistent with the 14:40 scheduled execution. The new trigger-history row itself was not captured separately; the result window is documented evidence, not an independent assertion about the exact trigger creation time.

![Scheduled sudoers investigation result](../screenshots/25-sudoers-scheduled-alert-results.webp)

## Extend coverage to the included directory

The prior `/etc/sudoers` path rules did not monitor `/etc/sudoers.d/`. Two new directory rules were added in [55-soc-sudoers-directory.rules](../auditd/55-soc-sudoers-directory.rules), using the existing `sudoers_changes` key for both syscall architectures. The lab now has twelve custom rules (ten base rules plus two directory rules). The existing scheduled alert requires no change.

Before deployment, inspect current rules for duplicates, confirm the directory exists and check audit status for immutable mode. On a host authorized for this experiment, install the new file only if it does not already exist; review it rather than overwrite an existing configuration. Use targeted loading rather than replacing the entire active ruleset.

```bash
sudo auditctl -l | grep -F '/etc/sudoers.d'
sudo auditctl -s
# If no matching rules exist and the destination file is absent:
sudo install -o root -g root -m 0600 55-soc-sudoers-directory.rules /etc/audit/rules.d/55-soc-sudoers-directory.rules
sudo auditctl -R /etc/audit/rules.d/55-soc-sudoers-directory.rules
# Continue only if loading succeeds:
sudo augenrules
sudo auditctl -l | grep sudoers_changes
sudo grep -F '/etc/sudoers.d' /etc/audit/audit.rules
```

In the observed lab, `auditctl -R` loaded the two rules successfully and `augenrules` merged the persistent config. Four sudoers-related rules appeared in the active ruleset and both new entries appeared in the merged file.

## Controlled directory file lifecycle

Only an empty, temporary file with a dotted name was created and removed in the authorized lab directory. The sudoers included-directory mechanism skips filenames containing a period; the empty file did not define any privileges. No genuine sudo policy file was edited.

```bash
test_file=$(sudo mktemp /etc/sudoers.d/soc-audit-test.XXXXXX) && echo "$test_file" && sudo rm -- "$test_file"
sudo visudo -c
sudo ls -l /etc/sudoers.d/
sudo ausearch -k sudoers_changes -ts recent -i
```

| Operation | Local time | Audit evidence |
| --- | --- | --- |
| `mktemp` | 14:52:29.929 | `openat` success; PATH CREATE, inode 789685, audit serial 2108 |
| `rm` | 14:52:29.945 | `unlinkat` success; PATH DELETE, matching inode 789685, audit serial 2115 |

Both actions were attributed to audit UID 1000 and effective UID 0, 16 ms apart. `visudo -c` remained valid and the directory listing showed the original files only. The saved 14:48–14:53 window contained two High grouped results for `mktemp` and `rm`, consistent with the 14:55 scheduled run.

![Persistent directory rules and cleanup](../screenshots/26-sudoers-directory-persistent-validation.webp)

![Audit file create and delete evidence](../screenshots/27-sudoers-directory-audit-evidence.webp)

![Scheduled directory result](../screenshots/28-sudoers-directory-scheduled-results.webp)

## Reboot and fresh telemetry validation

System boot time was 14:59:45. All four services (`splunkd`, `suricata`, `auditd`, `rsyslog`) returned active, all four sudoers rules remained loaded and kernel audit health reported lost=0 and backlog=0. A fresh temporary file operation after reboot was observed at 15:05:24.894 (`mktemp`) and 15:05:24.906 (`rm`) in Splunk, confirming post-reboot ingestion of matching activity. Both earlier and newer event pairs appeared in the bounded search. No long-term reliability or zero-loss guarantee is inferred from this snapshot.

![Post-reboot services and rule health](../screenshots/29-sudoers-post-reboot-health.webp)

![Boot timestamp and fresh test](../screenshots/30-sudoers-post-reboot-test.webp)

![Fresh post-reboot directory telemetry](../screenshots/31-sudoers-post-reboot-detection.webp)

## Privileged activity hunting

Ran the harmless non-interactive identity check:

```bash
sudo /bin/bash -c 'id -u'
```

Output `0` confirmed execution as root in the authorized test. The authentication search extracts the actor, requested run-as user, executable basename and command, assigns a hunting category and filters to root-targeted commands. The elevated shell was observed at 15:08:49.953. The 14:09–15:09 window returned thirteen categorized result rows:

| Category | Results |
| --- | ---: |
| Audit administration | 8 |
| Privilege configuration | 3 |
| Sensitive permission operation | 1 |
| Elevated shell | 1 |
| Identity administration | 0 |

Account lifecycle activity from earlier tests was outside the window. `auditctl -s`, `auditctl -l` and `visudo -c` are read-only examples that can appear in this broad hunting category. The screenshot shows a portion of the result table, while the reported counts reflect the two observed adjacent result views. The hunting query is manual, not a newly scheduled alert.

![Privileged activity hunting results](../screenshots/32-privileged-activity-hunting.webp)

See [Auditd SPL searches 13–14](../splunk/auditd-detection-queries.spl) and [Linux authentication searches 11–12](../splunk/detection-queries.spl).

## ATT&CK relevance and limitations

- [T1548.003 — Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/) is relevant context when investigating misuse of sudo or privilege configuration. The exercise did not compromise a machine, grant unauthorized privileges, bypass sudo or validate adversary-specific exploitation.
- Category matching is a simple utility-name/command heuristic for logged sudo commands. It can miss different paths or wrappers, commands inside an elevated shell, non-sudo execution, other privilege mechanisms, missing data and evolving tactics. A matching record alone does not prove success or malicious intent.
- The directory watch and primary file watch share a key. Investigators must inspect associated PATH records to distinguish locations; the grouped alert does not extract the affected file path. Content-write behavior on genuine sudoers files and failed attempts remain intentionally untested.
- False-positive tuning, latency, skipped scheduler runs, log rotation, full network visibility, persistence and audit-tampering detections remain future work. No new real-time scheduled alert was added.

Related: [Auditd integration](../auditd/README.md) · [Scheduled alert settings](../splunk/alert-configurations.md) · [Previous sensitive-file investigation](004-linux-sensitive-file-detection.md).
