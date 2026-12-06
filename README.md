# Home-SOC-Lab
Personal SOC lab integrating Splunk Enterprise, Suricata IDS, Kali Linux, and custom threat detection rules.
A hands-on security operations lab built on Kali Linux to develop practical skills in SIEM administration, network monitoring, detection engineering, and security investigations.

## Project overview

I repurposed an older MacBook Air with 8 GB of RAM as a dedicated cybersecurity workstation. My goal is to understand how security tools work together, from collecting network and endpoint telemetry to detecting and investigating suspicious activity.

This is an ongoing learning project, not a production SOC. All testing is limited to systems and networks I own or am authorized to monitor.

## Technology stack

| Tool | Purpose |
| --- | --- |
| Kali Linux | Security workstation and Linux administration |
| Splunk Enterprise | Log ingestion, indexing, SPL searches, dashboards, and scheduled alerts |
| Suricata | Passive network intrusion detection and EVE JSON telemetry |
| Wireshark | Packet capture and network forensics |
| systemd | Service startup and lifecycle management |
| Rsyslog | Local authentication log collection |

## Architecture

```mermaid
flowchart TD
    A[Authorized network traffic] --> B[Suricata IDS - wlan0]
    B --> C[EVE JSON logs]
    D[Linux authentication activity] --> E[Rsyslog - auth.log]
    C --> F[Splunk Enterprise]
    E --> F
    F --> G[Dashboard Studio]
    F --> H[SPL detection searches]
    H --> I[Scheduled alerts]
```

Suricata monitors traffic visible to the workstation's network interface. This does not provide full visibility across the home network without additional capture infrastructure, such as port mirroring.

## Implementation

- Installed Splunk Enterprise locally and configured automatic startup using systemd under a non-root account.
- Restricted Splunk Web and the management API to loopback access.
- Investigated and repaired a service restart loop caused by incorrect file ownership.
- Configured custom indexes and verified live Linux authentication log ingestion.
- Built a custom SOC dashboard in Dashboard Studio using JSON and SPL.
- Configured Suricata for live network monitoring and connected its EVE JSON logs to Splunk (`index=suricata`, sourcetype `_json`).
- Created and tested a custom ICMP detection rule, and configured a scheduled Splunk alert.

## Detection case study: ICMP activity

The purpose of this test was to validate the full detection pipeline from live network traffic to a SIEM alert. ICMP echo requests are not inherently malicious; this is a controlled functional test rather than a confirmed security incident.

| Attribute | Recorded lab result |
| --- | --- |
| Detection name | LOCAL SOC LAB ICMP Ping Detected |
| Suricata signature ID | 1000001 |
| Suricata severity | 3 |
| Observed alerts | 4 |
| Splunk alert schedule | Every five minutes (`*/5 * * * *`) |

Example investigation query for the custom signature:

```spl
index=suricata
| spath
| search event_type=alert alert.signature_id=1000001
| table _time src_ip dest_ip proto alert.signature alert.severity
```

The test generated Suricata alerts that were indexed in Splunk, and a scheduled Splunk alert was observed to trigger. The query above is a reproducible example; supporting screenshots are included below. The exact saved alert configuration is not yet published.

## Troubleshooting case study: Splunk startup failure

**Symptom:** systemd briefly reported Splunk as running, but its web interface was unreachable and its expected ports were not listening.

**Investigation:** I used `systemctl`, `journalctl`, `ss`, `curl`, and Linux file ownership checks to narrow down the failure. The logs reported permission errors, and critical Splunk files were owned by root while the service ran as a non-root account.

**Remediation:** I stopped the service, corrected ownership within the lab installation, and restarted it without broadly weakening file permissions.

**Validation:** Splunk Web returned an HTTP 303 redirect, and the service subsequently operated normally. I also investigated recurring internal Splunk errors separately from the resolved startup problem.

## Investigation and troubleshooting reports

The following case studies document actual lab observations, guided troubleshooting, validation steps and unresolved questions. They do not represent confirmed compromises or production incidents.

| Resource | Focus |
| --- | --- |
| [SPL detection query library](splunk/detection-queries.spl) | Ten lab-tested searches for detection, investigation and SIEM health |
| [Kali DHCP alert triage](investigations/001-kali-dhcp-alert.md) | High-priority alert review and environmental context |
| [EtherType alert flood](investigations/002-ethertype-alert-flood.md) | Alert-volume analysis, data quality and recovery validation |
| [Wireless connectivity](troubleshooting/wireless-connectivity.md) | ARP, wireless bands and NetworkManager |
| [Splunk service recovery](troubleshooting/splunk-service-recovery.md) | systemd, permissions and application health |

## Project status

- [x] Kali Linux and Splunk Enterprise installation
- [x] Persistent service startup and startup troubleshooting
- [x] Custom SOC dashboard
- [x] Live Linux authentication logs
- [x] Live Suricata telemetry ingestion
- [x] Custom ICMP detection test
- [x] Scheduled Splunk alert validation
- [x] Publish initial redacted screenshots, dashboard JSON and custom rule
- [x] Publish validated SPL query library and initial investigation and troubleshooting reports
- [ ] Publish validated Dashboard V2 JSON and updated redacted screenshots
- [ ] Document exact scheduled alert configuration and review historical screenshot exposure
- [ ] Integrate Zeek and Auditd
- [ ] Explore SPAN/port mirroring for broader authorized lab visibility
- [ ] Expand detection coverage and map relevant detections to MITRE ATT&CK
- [ ] Document additional investigations and incident response workflows
- [ ] Further harden TLS certificate verification and review embedded database network exposure

## Lessons learned

- A running service is not necessarily a healthy application; verify its ports and application response.
- Correct file ownership rather than granting unrestricted permissions or running everything as root.
- A SIEM only has visibility into the data sources it receives; an empty dashboard is not proof that no threats exist.
- Validate detections with controlled traffic before relying on alerts.

I built this lab with guided learning and troubleshooting assistance, and continue to practice reproducing the configuration and explaining the underlying concepts independently.

---

## Project Screenshots

### 01 — SOC Operations Center

Custom Splunk Dashboard Studio interface built using JSON and SPL, displaying security events, intrusion detection alerts, network activity, data source coverage, and SIEM health.

- 4,974 security events
- 49 IDS alerts
- Live Linux and Suricata telemetry

![SOC Operations Center](screenshots/01-soc-dashboard.png)

---

### 02 — Live Suricata Telemetry

Successfully integrated Suricata's EVE JSON logs into Splunk Enterprise, validating continuous network security monitoring and structured event ingestion.

- 4,206 indexed events
- Source: /var/log/suricata/eve.json
- Sourcetype: _json
- Index: suricata

![Suricata Telemetry](screenshots/02-suricata-splunk-telemetry.png)

---

### 03 — Custom ICMP Detection

Developed and validated a custom Suricata detection rule using controlled ICMP traffic. Investigated the resulting events within Splunk using SPL.

- Signature: LOCAL SOC LAB ICMP Ping Detected
- Signature ID: 1000001
- Protocol: ICMP
- Severity: 3
- Successfully detected four matching events

![Custom ICMP Detection](screenshots/03-custom-icmp-detection.png)

---

### 04 — Automated Security Alerting

Configured and validated a scheduled Splunk alert, demonstrating the complete detection pipeline from network activity to IDS detection, SIEM ingestion, and automated alerting.

- Alert: SOC - ICMP Detection
- Type: Scheduled
- Severity: Low
- Mode: Digest

![Triggered Splunk Alert](screenshots/04-triggered-splunk-alert.png)

---

*Network identifiers and sensitive system information have been redacted for operational security. All testing was conducted within an authorized home lab environment.*

## Splunk Dashboard Configuration

The SOC Operations Center dashboard was built using Splunk
Dashboard Studio, JSON, and Search Processing Language (SPL).

The configuration includes 13 visualizations and 13 data
sources covering network monitoring, authentication activity,
intrusion detection, data ingestion, and SIEM health.

[View Dashboard JSON Configuration](splunk/soc-dashboard.json)

### Deployment

1. Create a new Dashboard Studio dashboard in Splunk Enterprise.
2. Open the source editor.
3. Import the provided JSON configuration.
4. Configure the required indexes and data inputs.
5. Save and validate the dashboard.

### Required Security Indexes

- linux
- suricata
- zeek
- auditd
- network
- lab

Linux and Suricata ingestion have been validated. Additional
data source integrations are planned for future development.

## Technical Skills Demonstrated

- Linux system administration and service management
- Network monitoring and TCP/IP analysis
- SIEM configuration and administration
- Root cause analysis and technical troubleshooting
- Log ingestion and structured JSON parsing
- Search Processing Language (SPL)
- IDS configuration and detection engineering
- Automated alerting and event correlation
- Technical documentation and version control
- Security hardening and least privilege

## Custom Suricata Detection Rules

[View Custom Detection Rules](suricata/local.rules)

The custom detection rule identifies ICMP echo requests
originating from the configured HOME_NET and directed
toward an authorized lab target.

### Detection Validation

- Generated four controlled ICMP echo requests.
- Confirmed Suricata generated four matching alerts.
- Verified successful ingestion into Splunk Enterprise.
- Investigated the events using SPL.
- Validated automated scheduled alerting.

### Detection Limitations

ICMP echo requests are not inherently malicious. This rule
was designed to validate the detection pipeline rather than
identify a confirmed security incident.

The destination IP address has been anonymized for public
documentation and must be replaced before deployment.
