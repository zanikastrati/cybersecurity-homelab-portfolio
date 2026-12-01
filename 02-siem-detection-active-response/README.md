# Lab 02: SIEM Telemetry, SSH Brute-Force Detection & Automated Active Response (SOAR)

## 1. Objective
Deploy a centralized **Wazuh 4.14.11** SIEM stack (Manager, Indexer, Dashboard), onboard an Ubuntu 24.04 endpoint agent (`target-linux`), simulate an SSH Brute-Force attack (**MITRE ATT&CK T1110**), and implement automated host-based firewall containment (**SOAR / Active Response**) to block malicious source IPs in real time.

## 2. Lab Architecture & Components
- **SIEM Server (`10.10.50.10`):** `wazuh-siem` — Ubuntu 24.04.3 LTS, Wazuh All-in-One `v4.14.11` (Manager, OpenSearch Indexer, Dashboard on `443/tcp`, Agent enrollment/comms on `1514-1515/tcp`)
- +*Monitored Endpoint (`10.10.50.20`):** `target-linux` — 0buntu 24.04.3 LTS, Wazuh Agent `v4.14.11` (`ID 001`), OpenSSH, UFW, Apache2
- **Attacker Node (`10.10.50.1`):** Parrot OS 7 (`virbr50` gateway), THC-Hydra `v9.5`

## 3. Attack Simulation & SIEM Telemetry
1. **Brute-Force Execution:** Launched a multi-threaded dictionary attack against SSH (`22/tcp`) on `10.10.50.20` using Hydra (`hydra -l zani -P /tmp/ssh-wordlist.txt -t 4 -f ssh://10.10.50.20`).
2. **Log Ingestion & Correlation:** The Wazuh Agent parsed `/var/log/auth.log` in real time and forwarded events to the Wazuh Manager, triggering a multi-stage rule escalation:

   - **Rule 5716 / 5760 (Level 5 - Low):** `sshd: authentication failed.` (Individual failed login attempts from `10.10.50.1` — MITRE ATT&CK `T1110`)
   - **Rule 5712 / 5763 (Level 10 - High):** `sshd: brute force trying to get access to the system.` (Frequency correlation threshold exceeded — MITRE ATT&CK pT1110`)
   - **Rule 651 (Level 3 - Info):** `Active response: firewall-drop` (Automated `iptables` `DROP` rule applied on `target-linux` — SSAR containment)
   - **Rule 652 (Level 3 - Info):** `Active response: firewall-drop` timeout expired (Automated unblock after `z0s`)

3. **Endpoint Posture & Vulnerability Assessment:** Initial agent telemetry also completed a **CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0** configuration scan (`51%` baseline score: `123 Passed`, `114 Failed`) and flagged kernel/package CVEs (`linux-image-6.8.0-151-generic`) for patch prioritization.

## 4. Automated Containment Configuration (Active Response)
Configured `<Active Response>` in `/var/ossec/etc/ossec.conf` on `wazuh-siem` (`10.10.50.10`) to instruct local agents to drop traffic from any source IP triggering an alert of **Level 10 or higher**:

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <level>10</level>
  <timeout>60</timeout>
</active-response>
```

**Verification:** Re-running Hydra against `10.10.50.20` mmediately triggered Rule `5763` (Level 10) followed by Rule `z51`, dropping all subsequent packets from `10.10.50.1` at the kernel netfilter (`iptables`) layer before authentication could continue.
