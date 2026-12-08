# Home SOC Lab

A hands-on Security Operations Center lab built on Kali Linux, integrating Splunk Enterprise, Suricata IDS, Linux authentication logs, Auditd endpoint telemetry, custom detections and automated alerting.

This project demonstrates practical skills in SIEM administration, detection engineering, alert triage, network monitoring, Linux systems administration and technical troubleshooting.

**Current release:** Auditd Integration V1 (Dashboard V2) | **Status:** Operational lab, ongoing development | **Last documented validation:** December 7, 2026 (MST)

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
- Published two SPL query libraries (19 documented searches) and five technical investigation and troubleshooting reports.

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
| [detection-queries.spl](splunk/detection-queries.spl) | Ten documented searches for investigation and SIEM health |
| [local.rules](suricata/local.rules) | Custom ICMP detection rule |
| [50-soc-lab.rules](auditd/50-soc-lab.rules) | Ten persistent Linux audit rules |
| [auditd-detection-queries.spl](splunk/auditd-detection-queries.spl) | Nine endpoint investigation and detection searches |
| [alert-configurations.md](splunk/alert-configurations.md) | Scheduled endpoint alert settings and validation notes |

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
| `identity_changes` | /etc/passwd | Loaded; individual test pending |
| `credential_changes` | /etc/shadow | Loaded; individual test pending |
| `group_changes` | /etc/group | Loaded; individual test pending |
| `sudoers_changes` | /etc/sudoers | Loaded; individual test pending |
| `soc_lab_test` | /opt/soc-audit-lab/ | Controlled behavior validated |

Rules cover writes and attribute changes on both syscall architectures in the lab. They do not prove malicious behavior or cover every sensitive path. Audit records retain the original login UID even when an authorized command executes as root, supporting attribution during investigation.

The current dashboard remains V2. Dedicated endpoint panels and V3 are planned, not deployed.

## Investigation and troubleshooting reports

These reports document real lab observations, guided troubleshooting, evidence, remediation and outstanding questions. None represents a confirmed compromise.

| Report | Skills demonstrated | Outcome |
| --- | --- | --- |
| [001 — Kali DHCP alert triage](investigations/001-kali-dhcp-alert.md) | Alert triage, SPL, environmental context | Initial three alerts provisionally classified as benign true positives; remaining alerts require review |
| [002 — EtherType alert flood](investigations/002-ethertype-alert-flood.md) | Alert-volume analysis, data quality, raw event inspection | Flood declined and pipeline revalidated; underlying cause unconfirmed |
| [003 — Linux endpoint detection validation](investigations/003-linux-endpoint-validation.md) | Audit event correlation, attribution, timestamp integrity and persistence | Controlled scheduled trigger observed; individual sensitive-file tests pending |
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

### Next steps

- [ ] Inspect the triggered endpoint alert results and verify exact saved settings
- [ ] Validate log rotation and sustained Auditd ingestion
- [ ] Optimize dashboard search concurrency and validate global time-range behavior
- [ ] Individually validate sensitive-file rules and configure additional endpoint alerts
- [ ] Build SOC Operations Center V3 with dedicated endpoint monitoring
- [ ] Integrate Zeek for network metadata
- [ ] Correlate network and endpoint telemetry
- [ ] Map relevant detections to MITRE ATT&CK
- [ ] Export exact saved ICMP alert configuration and document incident response workflows
- [ ] Explore SPAN/port mirroring for broader authorized network visibility
- [ ] Review TLS certificate verification and embedded database exposure
- [ ] Review historical screenshot exposure and remaining high-priority alerts

## Lessons learned

A running service is not necessarily a healthy application. Verify ports, application responses and downstream data flow. A SIEM only has visibility into the data it receives, so empty searches require context. Validate detections using controlled traffic, distinguish alerts from confirmed incidents and preserve uncertainty when evidence does not establish a root cause.

I built this lab with guided learning and troubleshooting assistance and continue to practice reproducing the configuration and explaining the underlying concepts independently.
