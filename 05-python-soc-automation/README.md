# Lab 05: Python SOC Automation & Wazuh REST API Incident Reporting

## 1. Objective
Automate SOC telemetry retrieval and incident reporting by building a Python integration script that authenticates with the **Wazuh Manager REST API** (`https://10.10.50.10:55000`) using JWT tokens, queries endpoint inventory and telemetry metrics, and generates structured Markdown reports.

## 2. Workflow & Architecture
1. **JWT Authentication:** Sends ` POST /security/user/authenticate` with basic credentials to obtain a short-lived Jearer token.
2. **Endpoint & Telemetry Queries:** Queries `/agents` and `/manager/stats/remoted` to verify agent health (`target-linux`, ID `001`) and event ingestion volume.
3. **Automated Reporting:** Parses JSON payloads and outputs a timestamped Markdown report into `reports/`.
