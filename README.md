# Home SOC Lab

A hands-on Security Operations Center lab built on Kali Linux, integrating Splunk Enterprise, Suricata IDS, Linux authentication logs, Auditd endpoint telemetry, custom detections and automated alerting.

This project demonstrates practical skills in SIEM administration, detection engineering, alert triage, network monitoring, Linux systems administration and technical troubleshooting.

**Current release:** Auditd Integration V1.2 — Privileged activity monitoring (Dashboard V2) | **Status:** Operational lab, ongoing development | **Last documented validation:** December 20, 2026 (MST)

![SOC Operations Center V2](screenshots/05-soc-dashboard-v2.png)

[Dashboard V2 configuration](splunk/soc-dashboard-V2.json) · [SPL query library](splunk/detection-queries.spl) · [Custom IDS rule](suricata/local.rules) · [Auditd integration](auditd/README.md) · [Investigation reports](#investigation-and-troubleshooting-reports)

## Project overview

I repurposed an older MacBook Air with 8 GB of RAM into a dedicated cybersecurity workstation. My goal is to understand the complete security monitoring lifecycle: collect telemetry, develop detections, investigate alerts, troubleshoot infrastructure and validate recovery.

This is a personal learning environment, not a production SOC. All testing is limited to systems and networks I own or am authorized to monitor.

## Key accomplishments

- Deployed Splunk Enterprise under a non-root service account with persistent systemd startup.
- Integrated live Suricata EVE JSON telemetry and Linux authentication logs.
- Built and deployed a 14-panel SOC dashboard using Dashboard Studio, JSON and SPL.
- Created a custom ICMP detection rule and validated scheduled SIEM alerting.
- Corrected duplicate JSON field counting and IDS severity classification.
- Investigated an alert flood in which one decoder signature accounted for over 450,000 alerts.
- Restored intermittent wireless connectivity and revalidated the end-to-end detection pipeline.
- Integrated Auditd as a third security data source and validated event correlation, timestamps and persistent kernel audit rules.
- Validated scheduled endpoint alerting and post-reboot telemetry ingestion.
- Validated account creation and deletion across identity, credential and group audit rules; correlated 12 syscall records into two investigation records.
- Configured and independently reviewed the saved results of a scheduled sensitive-file alert using fresh authorized test activity.
- Expanded sudoers monitoring to include drop-ins (twelve persistent custom audit rules), validated unchanged file integrity, successful attribute and directory operations, and fresh telemetry after reboot.
- Correlated sudo command attribution with endpoint audit records and created a manual privileged-activity hunting search across five investigative categories.
- Published two SPL query libraries (26 documented searches) and seven technical investigation and troubleshooting reports.

## Architecture

```mermaid
flowchart TD
    A[Authorized network traffic] --> B[Suricata IDS - wlan0]
    B --> C[EVE JSON logs]
    D[Linux authentication activity] --> E[Rsyslog - auth.log]
    L[Linux kernel audit activity] --> M[Auditd]
    M --> N[Audit log - audit.log]
    N --> F[Splunk Enterprise]
    C --> F
    E --> F
    F --> G[Dashboard Studio V2]
    F --> H[SPL detection and investigation searches]
    H --> I[Scheduled alerts]
    G --> J[Alert triage and health monitoring]
    I --> J
    J --> K[Investigation and remediation validation]
```

Suricata monitors traffic visible to the workstation's network interface. This is not full home-network visibility; broader authorized capture would require additional infrastructure such as port mirroring.

## Technology stack

| Tool | Purpose |
| --- | --- |
| Kali Linux | Security workstation and Linux administration |
| Splunk Enterprise | Log ingestion, indexing, SPL, dashboards and scheduled alerts |
| Suricata 8.0.8 | Passive network intrusion detection and EVE JSON telemetry |
| Wireshark | Packet capture and network analysis tooling |
| systemd | Service startup, recovery and lifecycle management |
| Rsyslog | Local authentication log collection |
| Auditd 4.1.2 | Linux kernel audit records, persistent rules and endpoint telemetry |
| NetworkManager | Wireless connectivity configuration and troubleshooting |
| GitHub | Configuration version control and technical documentation |

## SOC Operations Center V2

The updated dashboard contains 14 visualizations and 14 search data sources, covering security telemetry, authentication, IDS alerts, network destinations, data coverage, daily ingestion and Splunk internal errors.

### Validated dashboard snapshot

The following figures were observed in the December 5 seven-day dashboard export. They are historical lab measurements, not live counters or counts of confirmed security incidents.

| Metric | Observed value |
| --- | ---: |
| Indexed security events | 490,007 |
| IDS alerts | 457,316 |
| High-priority IDS alerts | 16 |
| Low-priority IDS alerts | 457,300 |
| Failed authentication messages matching the search | 0 |
| Splunk internal error events | 3,414 |

The IDS severity totals matched the overall alert count. The high alert volume includes a historical decoder alert flood. Zero matching authentication events does not establish that all systems are safe. The internal error count remains an operational issue to investigate.

### V2 improvements

- Explicit JSON field extraction and corrected priority classification.
- Reduced duplicate values in signature and destination reporting.
- Daily indexed volume calculated from license usage records in MiB.
- Internal error searches parse severity and component directly from raw logs.
- Global time-range tokens applied to previously fixed-time panels.
- Corrected dashboard layout and panel labels.

Global time-range behavior across every panel still requires interactive testing. Search concurrency errors remain a known optimization target.

### Configuration and deployment

| Resource | Description |
| --- | --- |
| [soc-dashboard-V2.json](splunk/soc-dashboard-V2.json) | Current deployed dashboard |
| [soc-dashboard.json](splunk/soc-dashboard.json) | Original V1 dashboard retained for reference |
| [detection-queries.spl](splunk/detection-queries.spl) | Twelve documented searches for investigation, SIEM health and privileged-activity hunting |
| [local.rules](suricata/local.rules) | Custom ICMP detection rule |
| [50-soc-lab.rules](auditd/50-soc-lab.rules) | Ten persistent Linux audit rules |
| [55-soc-sudoers-directory.rules](auditd/55-soc-sudoers-directory.rules) | Two additional sudoers directory audit rules |
| [auditd-detection-queries.spl](splunk/auditd-detection-queries.spl) | Fourteen endpoint investigation and detection searches |
| [alert-configurations.md](splunk/alert-configurations.md) | Scheduled endpoint alerts, configurations and validation notes |

To deploy the dashboard:

1. Create a Dashboard Studio dashboard in Splunk Enterprise, or back up the existing configuration.
2. Open the source editor and import the V2 JSON.
3. Configure the required indexes and corresponding data inputs.
4. Save and validate the visualizations and global time range against your local telemetry.

| Index | Status |
| --- | --- |
| `linux` | Live authentication ingestion validated (`linux_secure`) |
| `suricata` | Live EVE JSON ingestion validated (`_json`) |
| `auditd` | Live Linux audit ingestion validated (`linux_audit`) |
| `zeek`, `network`, `lab` | Created/reserved for additional lab integrations; ingestion not yet validated |
| `_internal`, `_audit` | Splunk internal indexes used for operational visibility |

The Suricata input monitors `/var/log/suricata/eve.json`; Linux authentication logs are collected through Rsyslog, and Auditd is monitored through `/var/log/audit/audit.log`. The dashboard depends on the local data inputs and index configuration and has not been validated on a separate deployment.

## Detection engineering — Custom ICMP rule

The custom Suricata rule identifies ICMP echo requests from the configured HOME_NET to an authorized lab target. The public rule uses a documentation-only destination address; replace it with an authorized target before testing.

| Attribute | Result |
| --- | --- |
| Signature | LOCAL SOC LAB ICMP Ping Detected |
| Signature ID | 1000001 |
| Rule priority | 3 (low) |
| Controlled test | Four matching detections |
| Splunk alert | Scheduled alert, observed triggering |

Example investigation query:

```spl
index=suricata
| search alert.signature_id=1000001
| table _time src_ip dest_ip alert.signature
| sort - _time
```

The initial controlled test verified detection and scheduled alerting. A subsequent test after wireless remediation produced four new matching Suricata and Splunk events, confirming that the monitoring pipeline was operational.

ICMP echo requests are not inherently malicious. This rule validates the detection pipeline rather than identifying a confirmed security incident. The exact saved alert configuration is not yet published.

## Linux endpoint monitoring — Auditd Integration V1

The Linux kernel audit subsystem now provides a third validated security data source. Auditd records are collected through a local file monitor and indexed in Splunk as `index=auditd`, `sourcetype=linux_audit`. The existing non-root service account could already read the protected log through adm membership; no broad permission changes were required.

[Deployment guide](auditd/README.md) · [Persistent audit rules](auditd/50-soc-lab.rules) · [Endpoint SPL library](splunk/auditd-detection-queries.spl) · [Scheduled alert configuration](splunk/alert-configurations.md)

### Validation highlights

| Test | Observed result |
| --- | --- |
| Initial telemetry distribution | 187 records across 18 audit record types |
| Audit event correlation | 14 related records grouped into three test events |
| Timestamp integrity | 122 of 122 records parsed; difference 0.000 seconds at millisecond precision |
| Persistent configuration | Ten rules loaded and reloaded after reboot |
| Kernel health | Zero lost records and zero backlog in validation snapshots |
| Controlled activity | Successful touch, tee and chmod system calls |
| Post-reboot ingestion | Fresh PATH record for the reboot test file |
| Scheduled endpoint alert | Trigger recorded December 7, 2026, 21:20 MST |

These figures are from separate validation windows, not current counts. The observed scheduled trigger was about five minutes nine seconds after a matching controlled event; the saved trigger result still requires inspection to independently confirm the exact match.

### Detection coverage

| Rule key | Scope | Validation |
| --- | --- | --- |
| `identity_changes` | /etc/passwd | Creation and deletion validated |
| `credential_changes` | /etc/shadow | Creation and deletion validated |
| `group_changes` | /etc/group | Creation and deletion validated |
| `sudoers_changes` | /etc/sudoers | Attribute syscall validated; integrity and syntax unchanged |
| `sudoers_changes` | /etc/sudoers.d/ | Temporary file lifecycle, scheduled result and post-reboot telemetry validated |
| `soc_lab_test` | /opt/soc-audit-lab/ | Controlled behavior validated |

Rules cover writes and attribute changes on both syscall architectures in the lab. They do not prove malicious behavior or cover every sensitive path. Audit records retain the original login UID even when an authorized command executes as root, supporting attribution during investigation.

### December 20 milestone — Account lifecycle and automated sensitive-file detection

A controlled local account creation and deletion test exercised the `/etc/passwd`, `/etc/shadow` and `/etc/group` rules. The original account was created with no home directory, a non-interactive shell and a locked password, then removed. The initial cleanup was verified via `getent`.

| Validation | Observed outcome |
| --- | --- |
| Creation and deletion | 6 matching successful SYSCALL records per operation |
| Process/key comparison | 12 underlying records across 6 result rows |
| Process-level grouping | 2 grouped records (83.3% fewer result rows) |
| User attribution | Audit UID 1000; effective UID 0 |
| Repeat scheduled test | 12 matching records across 2 grouped results |
| Scheduled alert | High, triggered December 20 at 14:10 MST |
| Saved alert results | Verified `useradd` and `userdel` activity within the 14:03–14:08 search window |

The alert runs every five minutes with a two-minute ingestion delay. The SPL assigns High to credential or sudoers rule activity and Medium to identity or group-only activity; the alert action is configured High. This is authorized benign true-positive activity, not a confirmed attack. Local account creation maps to [MITRE ATT&CK T1136.001](https://attack.mitre.org/techniques/T1136/001/). At the time of V1.1, sudoers behavior remained to be tested. V1.2 subsequently exercised attribute and directory monitoring; actual policy-content writes, failed operations, long-term performance and late arrivals remain unvalidated.

[Detailed case study and test procedure](investigations/004-linux-sensitive-file-detection.md) · [SPL searches 10–12](splunk/auditd-detection-queries.spl) · [Alert settings](splunk/alert-configurations.md)

![Validated saved alert results](screenshots/22-auditd-alert-investigation-results.webp)

### December 20 milestone — Privileged activity monitoring (V1.2)

Validated the fourth sensitive-file key (`sudoers_changes`) by reapplying the primary sudoers file's existing permissions. The SHA-256 checksum, ownership, mode and syntax remained unchanged. Added two directory rules to cover `/etc/sudoers.d/`, reusing the existing detection key and scheduled alert. The current lab has **12 custom audit rules**.

| Validation | Observed outcome |
| --- | --- |
| Primary sudoers event | Successful `chmod`/`fchmodat`; saved search returned one High result |
| Cross-source correlation | Sudo command log and Auditd record aligned within 1 ms in the controlled test |
| Directory activity | `mktemp` and `rm`: CREATE and DELETE, same inode, 16 ms apart |
| Scheduled directory results | 2 High records in the saved 14:48–14:53 window |
| Reboot persistence | All four services active, all four sudoers rules active, zero lost records/backlog in snapshot |
| Fresh post-reboot telemetry | Creation and deletion at 15:05:24, after 14:59:45 boot |
| Manual privilege hunting | 13 categorized events, including an authorized elevated shell executing `id -u` |

These were controlled benign true positives, not confirmed compromises. The sudoers attribute and empty-file directory tests do not establish detection of actual policy modifications or unauthorized escalation. The manual hunting search surfaces commands requiring context, not automatic malicious verdicts.

[Detailed privileged activity case study](investigations/005-linux-privileged-activity-monitoring.md) · [Directory audit rules](auditd/55-soc-sudoers-directory.rules) · [Hunting searches](splunk/detection-queries.spl)

![Privileged activity hunting](screenshots/32-privileged-activity-hunting.webp)

The current dashboard remains V2. Dedicated endpoint panels and V3 are planned, not deployed.

## Investigation and troubleshooting reports

These reports document real lab observations, guided troubleshooting, evidence, remediation and outstanding questions. None represents a confirmed compromise.

| Report | Skills demonstrated | Outcome |
| --- | --- | --- |
| [001 — Kali DHCP alert triage](investigations/001-kali-dhcp-alert.md) | Alert triage, SPL, environmental context | Initial three alerts provisionally classified as benign true positives; remaining alerts require review |
| [002 — EtherType alert flood](investigations/002-ethertype-alert-flood.md) | Alert-volume analysis, data quality, raw event inspection | Flood declined and pipeline revalidated; underlying cause unconfirmed |
| [003 — Linux endpoint detection validation](investigations/003-linux-endpoint-validation.md) | Audit event correlation, attribution, timestamp integrity and persistence | Controlled scheduled trigger observed; individual sensitive-file tests pending |
| [004 — Linux sensitive-file detection](investigations/004-linux-sensitive-file-detection.md) | Account lifecycle, process-level correlation, scheduled alert results, ATT&CK mapping | Three sensitive-file rule categories and automated alert validated; sudoers and failures pending |
| [005 — Linux privileged activity monitoring](investigations/005-linux-privileged-activity-monitoring.md) | Integrity checks, cross-source attribution, expanded directory coverage, reboot validation and command hunting | All four sensitive-file rule categories exercised; controlled elevated shell identified |
| [Wireless connectivity](troubleshooting/wireless-connectivity.md) | ARP, routing, wireless bands, NetworkManager | Connectivity restored after restricting the profile to 2.4 GHz |
| [Splunk service recovery](troubleshooting/splunk-service-recovery.md) | systemd, file ownership, socket checks, HTTP validation | Startup failure resolved without broadly weakening permissions |

### Alert flood investigation highlight

A corrected 24-hour signature search returned 456,997 alerts, of which 456,579 matched the Unknown EtherType decoder signature (99.91%). I investigated the alert timeline, raw event samples, installed threshold configuration and system resources. Connectivity recovery and the subsequent decline in alerts were correlated, but a definitive cause was not established. No detection rule was disabled.

## Project evidence

The following screenshots record different test windows; their counts are not directly interchangeable.

### Dashboard and telemetry — initial implementation

| Evidence | Demonstrates |
| --- | --- |
| [01 — Original SOC dashboard](screenshots/01-soc-dashboard.png) | Initial Dashboard Studio implementation |
| [02 — Live Suricata telemetry](screenshots/02-suricata-splunk-telemetry.png) | Structured JSON ingestion (4,206 indexed events in the snapshot) |
| [03 — Custom ICMP detection](screenshots/03-custom-icmp-detection.png) | Signature 1000001, four matching events |
| [04 — Triggered Splunk alert](screenshots/04-triggered-splunk-alert.png) | Scheduled automated alerting |

### V2 investigations and operational validation

| Evidence | Demonstrates |
| --- | --- |
| [05 — SOC Operations Center V2](screenshots/05-soc-dashboard-v2.png) | Current dashboard deployment |
| [06 — Corrected signature counts](screenshots/06-corrected-signature-counts.png) | Duplicate-field correction and decoder alert flood |
| [07 — IDS severity classification](screenshots/07-ids-severity-classification.png) | Correct classification of the initial 343 alerts |
| [08 — High-priority alert triage](screenshots/08-high-priority-alert-triage.png) | Initial DHCP-related alert investigation |
| [09 — System resource validation](screenshots/09-system-resource-validation.png) | Disk, RAM, swap and log storage checks |
| [10 — Post-remediation validation](screenshots/10-post-remediation-validation.png) | Four new custom detections after connectivity recovery |
| [11 — Daily ingestion validation](screenshots/11-daily-ingestion-validation.png) | Daily license usage reporting |

**Corrected signature frequency**

![Corrected signature counts](screenshots/06-corrected-signature-counts.png)

**Detection pipeline recovery**

![Post-remediation ICMP validation](screenshots/10-post-remediation-validation.png)

### Auditd V1 evidence

| Evidence | Demonstrates |
| --- | --- |
| [12 — Linux endpoint triggered alert](screenshots/12-linux-endpoint-triggered-alert.png) | Scheduled endpoint alert trigger at 21:20 MST |
| [13 — Auditd event distribution](screenshots/13-auditd-event-distribution.png) | 187 records across 18 audit record types |
| [14 — Auditd event correlation](screenshots/14-auditd-event-correlation.png) | 14 related records grouped into three audited actions |
| [15 — Auditd timestamp validation](screenshots/15-auditd-timestamp-validation.png) | 122 parsed timestamps; rounded differences of zero |
| [16 — Auditd persistent rules](screenshots/16-auditd-persistent-rules.png) | Ten rules and kernel audit health |
| [17 — Auditd structured investigation](screenshots/17-auditd-structured-investigation.png) | SPL extraction of process, user ID, executable and syscall result |
| [18 — Auditd reboot validation](screenshots/18-auditd-reboot-validation.png) | Fresh PATH record after reboot |

**Structured endpoint investigation**

![Structured Auditd investigation](screenshots/17-auditd-structured-investigation.png)

**Scheduled endpoint alert**

![Linux endpoint triggered alert](screenshots/12-linux-endpoint-triggered-alert.png)

### Auditd V1.1 — Sensitive-file detection evidence

| Evidence | Demonstrates |
| --- | --- |
| [19 — Account lifecycle detection](screenshots/19-auditd-account-lifecycle-detection.webp) | 12 records, 6 process/key rows for creation and deletion |
| [20 — Correlated sensitive-file detection](screenshots/20-auditd-correlated-sensitive-file-detection.webp) | Two grouped process executions and custom severity |
| [21 — Triggered sensitive-file alert](screenshots/21-auditd-triggered-sensitive-file-alert.webp) | Scheduled High alert at 14:10 MST |
| [22 — Saved alert investigation results](screenshots/22-auditd-alert-investigation-results.webp) | 12 repeat-test records, two grouped results within the scheduled window |

**Automated sensitive-file alert**

![Triggered sensitive-file alert](screenshots/21-auditd-triggered-sensitive-file-alert.webp)

### Auditd V1.2 — Privileged activity monitoring evidence

| Evidence | Demonstrates |
| --- | --- |
| [23 — Primary file integrity and audit event](screenshots/23-sudoers-integrity-and-audit.webp) | Unchanged checksums and mode; successful syscall |
| [24 — Structured sudo command attribution](screenshots/24-privileged-command-attribution.webp) | Command evidence for cross-source correlation |
| [25 — Saved primary sudoers alert result](screenshots/25-sudoers-scheduled-alert-results.webp) | One grouped High result in scheduled window |
| [26 — Merged directory rule and safe cleanup](screenshots/26-sudoers-directory-persistent-validation.webp) | Both directory rules in merged config; syntax valid |
| [27 — Audit PATH creation/deletion and matching inode](screenshots/27-sudoers-directory-audit-evidence.webp) | Matching inode; successful create/delete |
| [28 — Saved directory monitoring results](screenshots/28-sudoers-directory-scheduled-results.webp) | Two High results in saved search window |
| [29 — Reboot health and rule persistence](screenshots/29-sudoers-post-reboot-health.webp) | All services active; sudoers rules retained |
| [30 — Boot time and controlled fresh test](screenshots/30-sudoers-post-reboot-test.webp) | Boot timestamp precedes fresh test |
| [31 — Fresh telemetry after reboot](screenshots/31-sudoers-post-reboot-detection.webp) | Four records including two after reboot |
| [32 — Privileged activity hunting](screenshots/32-privileged-activity-hunting.webp) | Elevated shell and administrative categories |

**Post-reboot rule validation**

![Post-reboot rule validation](screenshots/29-sudoers-post-reboot-health.webp)

Some evidence images combine adjacent views of the same search; raw event details and identifying information are redacted where applicable. Counts refer to individual validation windows.

Screenshots are prepared for public portfolio use with sensitive identifiers redacted where applicable. Historical Git commits should be reviewed separately for earlier unredacted information.

## Technical skills demonstrated

| Area | Practical experience |
| --- | --- |
| SIEM administration | Indexes, data inputs, Dashboard Studio, scheduled searches and health monitoring |
| Detection engineering | Custom Suricata signatures, persistent Linux audit rules, SPL, field extraction and detection validation |
| SOC analysis | Alert triage, signature analysis, audit event correlation, user attribution, raw log review and evidence-based disposition |
| Linux administration | systemd, permissions, service recovery, Rsyslog, Auditd and resource monitoring |
| Networking | TCP/IP, ICMP, DHCP, ARP, wireless troubleshooting and passive IDS visibility |
| Technical documentation | Reproducible searches, case studies, configuration version control and evidence |

## Project roadmap

### Completed

- [x] Kali Linux and Splunk Enterprise deployment
- [x] Non-root service configuration and startup recovery
- [x] Linux authentication and Suricata log integration
- [x] Custom ICMP detection and scheduled alert validation
- [x] IDS count and severity classification corrections
- [x] Initial alert triage and alert flood investigation
- [x] Wireless recovery and detection pipeline revalidation
- [x] Dashboard V2 deployment and configuration publication
- [x] SPL query library, investigation reports and troubleshooting documentation
- [x] Initial and updated screenshot evidence published (V1/V2 dashboard)
- [x] Auditd integration, record correlation and timestamp validation
- [x] Ten persistent audit rules and controlled lab-directory detection
- [x] Post-reboot endpoint validation and scheduled endpoint alert trigger
- [x] Auditd configuration, SPL and case study publication
- [x] Seven Auditd evidence screenshots published and linked
- [x] Account creation and deletion detection validated across identity, credential and group keys
- [x] Process-level correlation, severity classification and saved scheduled sensitive-file alert results validated
- [x] Local account creation mapped to MITRE ATT&CK T1136.001
- [x] Four additional Auditd evidence screenshots, three SPL searches and case study published
- [x] Sudoers attribute monitoring and directory rule expansion validated
- [x] Post-reboot service and sudoers rule persistence, fresh event ingestion and privileged activity hunting validated
- [x] V1.2 case study, two new rules, four SPL searches and evidence published

### Next steps

- [ ] Inspect the original December 7 lab-directory endpoint alert results and verify exact saved settings
- [ ] Validate log rotation and sustained Auditd ingestion
- [ ] Optimize dashboard search concurrency and validate global time-range behavior
- [ ] Design safe tests for genuine sudoers content changes and failed-operation coverage; tune sensitive-file alerting and monitor scheduler health
- [ ] Develop Linux persistence and audit tampering detections
- [ ] Build SOC Operations Center V3 with dedicated endpoint monitoring
- [ ] Integrate Zeek for network metadata
- [ ] Correlate network and endpoint telemetry
- [ ] Expand MITRE ATT&CK mapping to additional validated detections
- [ ] Export exact saved ICMP alert configuration and document incident response workflows
- [ ] Explore SPAN/port mirroring for broader authorized network visibility
- [ ] Review TLS certificate verification and embedded database exposure
- [ ] Review historical screenshot exposure and remaining high-priority alerts

## Lessons learned

A running service is not necessarily a healthy application. Verify ports, application responses and downstream data flow. A SIEM only has visibility into the data it receives, so empty searches require context. Validate detections using controlled traffic, distinguish alerts from confirmed incidents and preserve uncertainty when evidence does not establish a root cause.

I built this lab with guided learning and troubleshooting assistance and continue to practice reproducing the configuration and explaining the underlying concepts independently.
