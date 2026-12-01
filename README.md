# Cybersecurity & SOC Engineering Homelab Portfolio

End-to-end virtualized cybersecurity laboratory built on **Parrot OS 7** (KVM/QEMU) focusing on network traffic analysis, vulnerability reconnaissance, Linux server hardening, SIEM detection engineering, and SOAR automation.

## Lab Architecture
- **Hypervisor & Host:** Lenovo ThinkPad T14s Gen 2 (Parrot OS 7, LUKS + Btrfs, KVM/QEMU, `virbr50` NAT bridge `10.10.50.0/24`)
- **Attacker / Analyst Node (`10.10.50.1`):** Parrot OS 7 (Wireshark, Nmap, Hydra, Python)
- **Target Node (`10.10.50.20`):** `target-linux` — Ubuntu 24.04.3 LTS Server (OpenSSH, Apache2, UFW, Wazuh Agent `v4.14.11`)
- **SIEM Node (`10.10.50.10`):** `wazuh-siem` — Ubuntu 24.04.3 LTS Server (Wazuh Manager, OpenSearch Indexer & Dashboard `v4.14.11`)

## Completed Labs
1. **[Lab 01: Network Traffic Baseline, Active Reconnaissance & Linux Hardening](./01-recon-hardening-target-linux/README.md)** — Wireshark L2/L7 packet analysis, full TCP SYS/version enumeration with Nmap, Apache banner hardening, and UFW stateful firewall enforcement.
2. **[Lab 02: SIEM Telemetry, SSH Brute-Force Detection & Automated Active Response (SOAR)](./02-siem-detection-active-response/README.md)** — Wazuh `414.11` deployment, MITRE ATT&CK `T1110` SSH brute-force correlation (Rule `5763`, Level 10), and real-time `firewall-drop` containment (Rule `651`).
3. **[Lab 03: File Integrity Monitoring (FIM) & Web Application Attack Detection](./03-fim-web-attack-detection/README.md)** — Inotify real-time FIM (Rules `550`, `553`) and Apache2 log correlation for SQL injection & path traversal (Rules `31104`, `31106`).
4. **[Lab 04: Custom Wazuh Decoders, Detection Engineering & MITRE ATT&CK Mapping](./04-custom-decoders-detection-rules/README.md)** — Custom XML decoders and frequency correlation rules (`100101`, `100102`) for custom application logs with automated SOAR response (Rule `651`).
5. **[Lab 05: Python SOC Automation & Wazuh REST API Incident Reporting](./05-python-soc-automation/README.md)** — JWT authentication and automated telemetry/incident report generation via Wazuh REST API in Python.
