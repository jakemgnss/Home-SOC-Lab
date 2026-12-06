# Splunk service recovery

**Environment:** Splunk Enterprise on Kali Linux, managed by systemd under a dedicated non-root lab user  
**Status:** Startup failure resolved and application response validated.

## Symptoms

The service appeared to start but repeatedly failed. Splunk Web was unreachable and the expected listening ports were absent. The systemd service reported permission-related failures.

## Investigation

I inspected the systemd service status and journal, tested local listening sockets and checked the HTTP response from Splunk Web.

```bash
systemctl status splunkd.service
sudo journalctl -u splunkd.service -b --no-pager
sudo ss -lntp
curl -I http://127.0.0.1:8000
```

File ownership checks showed that critical files in the lab installation were owned by root while the service was configured to run as an unprivileged user. This explained the observed permission failures.

## Remediation

I stopped the service, corrected ownership within the verified standalone lab installation, cleared the failed state and restarted the service. The commands below describe the approach; substitute the actual service account and installation path. Recursive ownership changes must only be performed after reviewing the installation and its required permissions.

```bash
sudo systemctl stop splunkd.service
sudo chown -R LAB_USER:LAB_GROUP /path/to/splunk
sudo systemctl reset-failed splunkd.service
sudo systemctl start splunkd.service
```

I avoided running the service as root or granting broad write permissions as a workaround.

## Validation

- Splunk Web returned HTTP 303, indicating that the application was responding to a local HTTP request.
- The service subsequently operated normally and indexed Linux and Suricata telemetry.
- Dashboard searches and a controlled detection test provided additional application-level validation.

An HTTP redirect alone does not prove that every Splunk subsystem is healthy.

## Remaining work

Recurring internal errors, search concurrency limits, TLS verification and embedded database network exposure are separate issues that require further review. This report documents recovery of the startup failure, not full production hardening.

## Lessons learned

A running systemd process is not proof of application health. Verify service logs, ownership, sockets, HTTP responses and downstream functionality. Preserve least privilege and limit remediation to the affected installation.

Related: [SPL query library](../splunk/detection-queries.spl).
