# 002 — Suricata EtherType alert flood

**Date investigated:** December 5, 2026  
**Environment:** Kali Linux, Suricata 8.0.8, Splunk Enterprise  
**Status:** Recovery observed and detection pipeline revalidated; underlying cause not confirmed.

## Summary

During routine IDS review, I identified a sudden increase in alerts from the signature `SURICATA Ethertype unknown` (SID 2200121). The surge occurred during a period of intermittent Wi-Fi connectivity problems. The alert volume declined after restricting the wireless connection to 2.4 GHz.

## Evidence and impact

| Metric | Recorded observation |
| --- | ---: |
| IDS events in corrected 24-hour search | 456,997 |
| Unknown EtherType alerts | 456,579 |
| Share of alerts from this signature | 99.91% |
| Available disk space at resource check | 60 GB |
| Available memory | 3.8 GiB |
| Swap used | 0 B |
| Suricata log directory size | 364 MB |

These figures are snapshots taken during investigation. They demonstrate substantial alert noise, but do not establish malicious activity or a resource exhaustion event. CPU and disk I/O during the peak were not measured.

## Investigation

I removed redundant JSON extraction and deduplicated repeated values within the signature field. The corrected signature totals matched the event count.

```spl
index=suricata
| search event_type=alert
| eval ids_signature=mvdedup('alert.signature')
| stats count AS Alerts by ids_signature
| sort - Alerts
```

I examined the alert trend and sampled raw events using a bounded search.

```spl
index=suricata
| search alert.signature="SURICATA Ethertype unknown"
| timechart span=15m count AS Alerts
```

```spl
index=suricata
| search alert.signature="SURICATA Ethertype unknown"
| head 10
| table _time in_iface alert.signature_id alert.category alert.severity _raw
```

The decoder signature is low priority. Its presence alone does not indicate compromise. Inspection of the installed rule files found the following threshold:

```text
threshold: type limit, track by_rule, seconds 60, count 1;
```

The rule appeared in two files on disk. The observed configuration listed the consolidated ruleset and custom local rules; file duplication on disk does not prove both copies were loaded. The reason for the apparent rate-limit discrepancy remains unverified.

## Remediation and validation

I restricted the saved wireless connection to 2.4 GHz and reconnected. Connectivity recovered. A subsequent 15-minute search returned zero matching decoder alerts.

```spl
index=suricata earliest=-15m
| search alert.signature_id=2200121
| stats count AS Unknown_Ethertype_Alerts
```

Because an empty search could also indicate missing telemetry, I generated four controlled ICMP echo requests to my authorized router. Four new custom signature events appeared in Splunk (SID 1000001), at approximately 18:28 local time on December 5. This verified the detection pipeline after the change.

No detection rule was disabled or suppressed.

## Conclusion and limitations

A wireless capture or driver-related decoding issue is a working hypothesis, not an established root cause. The timing of the connectivity change and recovery is evidence of a correlation, not proof of causation.

Future work: monitor recurrence, compare packet capture and decoder statistics during any recurrence, and verify the effective threshold behavior before tuning the rule. Historical alert counts remain in the SIEM.

Related: [wireless troubleshooting](../troubleshooting/wireless-connectivity.md), [SPL query library](../splunk/detection-queries.spl).
