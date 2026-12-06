# Wireless connectivity troubleshooting

**Date:** December 5, 2026  
**Environment:** Older MacBook Air running Kali Linux, Broadcom wireless adapter, NetworkManager  
**Status:** Connectivity restored; root cause not confirmed.

## Symptoms

The workstation intermittently lost network access. Rebooting initially restored connectivity, but the problem returned. Pings to both the default gateway and an external IP returned Destination Host Unreachable. The neighbor table showed a FAILED entry for the gateway on wlan0.

## Diagnostic approach

| Command | Purpose |
| --- | --- |
| `ip -br addr` | Check interface state and assigned addresses |
| `ip route` | Inspect default route |
| `ip neigh` | Inspect neighbor/ARP resolution |
| `nmcli device status` | Check NetworkManager connection state |
| `nmcli device wifi list` | Compare available access points, bands and signal |
| `iwconfig wlan0` | Check association frequency and power management |
| `journalctl -u NetworkManager -b` | Review connection lifecycle logs |

The interface was recognized and associated with the wireless network. The gateway neighbor entry failed, indicating local reachability or address resolution trouble rather than simply DNS failure. NetworkManager reported CONNECTED_LOCAL in the supplied logs. Power management was already off.

The selected 5 GHz connection used channel 112 (5.56 GHz), with a reported signal of 79/100. The same SSID was available on 2.4 GHz, channel 1, at 100/100. Signal scores are observations from the scan, not a complete assessment of link quality.

## Remediation

Restricted the existing NetworkManager profile to 2.4 GHz. Replace PROFILE_NAME with the actual saved connection name.

```bash
sudo nmcli connection modify "PROFILE_NAME" 802-11-wireless.band bg
sudo nmcli connection down "PROFILE_NAME"
sudo nmcli connection up "PROFILE_NAME"
```

This change persists in the saved profile. To remove the restriction, set the band to an empty value and reconnect.

```bash
sudo nmcli connection modify "PROFILE_NAME" 802-11-wireless.band ""
```

## Validation

Connectivity returned after the change. I subsequently generated four successful controlled pings to the lab gateway and verified four matching Suricata detections in Splunk. This confirmed recovery of network access and the monitoring pipeline.

## Lessons and limitations

A wireless association and assigned IP do not guarantee gateway reachability. Band steering, roaming, channel behavior and driver compatibility are possible explanations, but none was proven as the underlying cause. Long-term stability should be monitored. I did not reinstall the driver or globally change router settings as part of this remediation.

Related: [decoder alert flood investigation](../investigations/002-ethertype-alert-flood.md).
