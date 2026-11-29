# Lab 01: Network Traffic Baseline, Active Reconnaissance & Linux Hardening

## 1. Objective
Establish a traffic baseline on an isolated virtual lab network (`cyberlab` / `virbr50`), conduct active service and vulnerability reconnaissance against an Ubuntu 24.04 target host (`10.10.50.20`), and remediate exposed service banners and host-level firewall gaps.

## 2. Lab Environment & Methodology
- **Analyst / Attacker Host:** Parrot OS 7 (`10.10.50.1` on `virbr50`)
- **Target Host:** `target-linux` — Ubuntu 24.04.3 LTS Server (`10.10.50.20`, KVM/QEMU)
- **Tools Used:** Wireshark `4.4.19`, Nmap `7.98`, UFW, Apache2
- **Commands Executed:**
  - Passive & L2/L7 Packet Capture: `wireshark -i virbr50 -k` (filters: `arp`, `tcp.port == 80`, `http`, `tcp.flags.syn == 1 && tcp.flags.ack == 0`)
  - Full TCP SYN & Service Scan: `sudo nmap -sS -sV -sC -O -p- 10.10.50.20 -oN ~/nmap-target-linux-baseline.txt`

## 3. Key Findings

| Port / Protocol | State | Service | Exposed Version / Banner | Risk Level |
| :--- | :--- | :--- | :--- | :--- |
| `22/tcp` | Open | SSH | `OpenSSH 9.6p1 Ubuntu 3ubuntu13.20` | Low |
| `80/tcp` | Open | HTTP | `Apache/2.4.58 (Ubuntu)` (Default Page) | Medium |
| `1-65535/tcp` (other) | Closed (`RST`) | N/A | Unfiltered TCP Reset responses | Low |

- **Information Disclosure (Banner Grabbing):** Both passive HTTP inspection in Wireshark and active Nmap `-sV` enumeration revealed exact web server (`Apache/2.4.58`) and OS (`Ubuntu`) versions, enabling targeted CVE lookup.
- **Absence of Host Firewall:** Closed ports immediately returned TCP `RST` packets instead of dropping unsolicited probes, confirming no active host-based firewall (`ufw`/`iptables`).
- **Virtualization Fingerprinting:** Layer 2 ARP traffic and Nmap MAC vendor lookup (`52:54:00:F5:A5:51`) identified the target as a QEMU/KVM virtual machine.

## 4. Risk Analysis & Remediation
1. **HTTP Banner Hardening:** Modified `/etc/apache2/conf-available/security.conf` on `10.10.50.20` by setting `ServerTokens Prod` and `ServerSignature Off`, reducing the exposed HTTP `Server` header to `Apache` without version or OS metadata.
2. **Host Firewall Enforcement:** Enabled `ufw` on `10.10.50.20` with a default-deny incoming policy (`ufw default deny incoming`), permitting only required administrative and web ports (`22/tcp`, `80/tcp`). Post-remediation Nmap verification confirmed closed ports transitioned from `closed` (`RST`) to `filtered`.
3. **Enterprise Network Correlation:** In a 3-Tier enterprise topology, ARP spoofing risks observed during Layer 2 packet captures are mitigated via **DHCP Snooping** and **Dynamic ARP Inspection (DAI)** on access switches, while unauthorized reconnaissance between VLANs (e.g., `GUEST` VLAN 30 to `SERVERS` VLAN 20) is blocked via **Extended ACLs** (`GUEST_ISOLATION`).

## 5. Next Steps
- Provision VM 1 (`wazuh-siem` at `10.10.50.10`) and deploy the Wazuh Agent onto `target-linux` (`10.10.50.20`).
- Simulate an SSH brute-force attack from `10.10.50.1` and analyze real-time SIEM rule triggers and Active Response mitigation.
