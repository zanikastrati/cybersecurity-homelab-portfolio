# Lab 03: File Integrity Monitoring (FIM) & Web Application Attack Detection

## 1. Objective
Extend Windows/Linux endpoint telemetry on `target-linux` (`10.10.50.20`) to detect unauthorized file modifications in real time using Wazuh FIM (`syscheck`) and ingest Apache2 web server logs to identify sqli, path traversal, and web enumeration attacks (MITRE ATT&CK `T1190`, `T1565.001`).

## 2. Agent Target Configuration
Configured `/var/ossec/etc/ossec.conf` on `target-linux` with real-time inotify monitoring and Apache2 log forwarding:

```xml
<syscheck>
  <directories realtime="yes" check_all="yes" report_changes="yes">/var/www/html,/etc/ssh/sshd_config</directories>
</syscheck>

<localfile>
  <log_format>apache</log_format>
  <location>/var/log/apache2/access.log</location>
</localfile>

<localfile>
  <log_format>apache</log_format>
  <location>/var/log/apache2/error.log</location>
</localfile>
```

## 3. Simulated Attacks & SIEM Detection Results
1. **File Integrity Monitoring (Web Defacement & Webshell Injection):**
   - Modified `/var/www/html/index.html` and created/deleted `/var/www/html/backdoor_test.php`.
   - Triggered Wazuh FIM alerts in real time with content `diff` tracking.

2. **Web Application Attack Simulation:**
   - Sent SQL injection (`id=1%20UNION%20SELECT%201,2,3--`) and path traversal (`../../../../etc/passwd`) payloads from `10.10.50.1` to `10.10.50.20`.

## 4. Triggered Wazuh Rules Summary

| Rule ID | Severity Level | Description | MITRE ATT&CK Technique |
| isi--- | isi--- | isi--- | isi--- |
| `550` | Level 7 (Medium) | `Integrity checksum changed (defacement detected in /var/www/html/index.html)` | `T1565.001` (Stored Data Manipulation) |
| `553` | Level 7 (Medium) | `File deleted (/var/www/html/backdoor_test.php)` | `T1070.004` indicator |
| `31101` | Level 5 (Low) | `Web server 400 error code (Path traversal - 400 Bad Request)` | `T1190` (Exploit Public-Facing Application) |
| `31104` | Level 6 (Medium) | `Common web attack (SQL injection payload detected in URI)` | `T1190` (Exploit Public-Facing Application) |
| `31106` | Level 6 (Medium) | `A web attack returned code 200 (success) indicating potential exploitation` | `T1190` (High-priority SOC triage indicator) |
