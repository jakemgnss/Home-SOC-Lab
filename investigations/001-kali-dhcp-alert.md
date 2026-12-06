# 001 — Kali Linux DHCP hostname alert

**Date investigated:** December 5, 2026  
**Environment:** Authorized home SOC lab, Kali Linux, Suricata and Splunk Enterprise  
**Disposition:** Provisionally benign true positive; further verification pending.

## Summary

While validating IDS severity classification, I identified three high-priority alerts in the initial seven-day search. Each matched `ET INFO Possible Kali Linux hostname in DHCP Request Packet`. The known source was my authorized Kali workstation and the destination was my home router.

## Evidence

| Field | Observation |
| --- | --- |
| Event dates | November 28–29, 2026 |
| Initial matching events | 3 |
| Protocol | UDP |
| Source | Authorized Kali workstation (address redacted) |
| Destination | Home router (address redacted) |
| Suricata priority | 1 (high) |

The count represents the initial search snapshot, not all subsequent matching events. The later dashboard contained additional high-priority alerts that require separate review.

## Investigation

I explicitly extracted the event type, severity and signature from EVE JSON into distinct fields to avoid collisions with automatically extracted JSON fields.

```spl
index=suricata
| spath input=_raw path=event_type output=ids_event_type
| search ids_event_type=alert
| spath input=_raw path=alert.severity output=ids_severity
| search ids_severity="1"
| spath input=_raw path=alert.signature output=ids_signature
| table _time src_ip dest_ip proto ids_signature
```

The results were consistent with expected DHCP communication from a known Kali device. A high rule priority does not establish that a host is compromised.

## Disposition and next actions

- Tentatively classify the initial events as benign true positives: the signature appears to identify expected activity.
- Before final closure, inspect the DHCP hostname/options, ports and raw event data, and corroborate against the known device inventory or DHCP records.
- Investigate any additional high-priority alerts independently.
- Do not disable the detection globally based on these initial findings.

## Lessons learned

Alert severity, environmental context and evidence must be evaluated together. Identifying a security-oriented operating system is not proof of malicious behavior.

Related: [SPL query library](../splunk/detection-queries.spl).
