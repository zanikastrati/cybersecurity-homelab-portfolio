#!/usr/bin/env python3
import os
import json
import urllib3
import requests
from datetime import datetime, timezone

# Çaktivizo paralajmërimet për certifikatën self-signed të laboratorit
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_HOST = "10.10.50.10"
API_URL = f"https://{WAZUH_HOST}:55000"
API_USER = "wazuh"
API_PASS = os.getenv("WAZUH_API_PASS", "wazuh")


def get_jwt_token():
    response = requests.post(
        f"{API_URL}/security/user/authenticate",
        auth=(API_USER, API_PASS),
        verify=False,
        timeout=10,
    )
    response.raise_for_status()
    return response.json()["data"]["token"]


def get_agents_summary(token):
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.get(
        f"{API_URL}/agents",
        headers=headers,
        verify=False,
        timeout=10,
    )
    response.raise_for_status()
    return response.json()["data"]["affected_items"]


def get_manager_stats(token):
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.get(
        f"{API_URL}/manager/stats/remoted",
        headers=headers,
        verify=False,
        timeout=10,
    )
    response.raise_for_status()
    return response.json()["data"]["affected_items"]


def generate_markdown_report(agents, stats):
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    report_path = os.path.join("reports", f"soc_telemetry_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md")

    lines = [
        "# Automated SOC Telemetry & Endpoint Status Report",
        f"- **Generated At:** `{timestamp}`",
        f"- **SIEM Manager:** `wazuh-siem` (`{WAZUH_HOST}`)",
        "",
        "## 1. Monitored Endpoints Inventory",
        "| Agent ID | Hostname | IP Address | OS | Wazuh Version | Status |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for agent in agents:
        os_info = agent.get("os", {}).get("name", "Linux")
        os_ver = agent.get("os", {}).get("version", "")
        lines.append(
            f"| `{agent.get('id')}` | `{agent.get('name')}` | `{agent.get('ip')}` | "
            f"{os_info} {os_ver} | `{agent.get('version')}` | **{agent.get('status').upper()}** |"
        )

    lines.extend([
        "",
        "## 2. Remoted Telemetry Ingestion Metrics",
        "```json",
        json.dumps(stats, indent=2),
        "```",
    ])

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return report_path


if __name__ == "__main__":
    print("[*] Authenticating to Wazuh Manager REST API...")
    jwt_token = get_jwt_token()
    print("[+] JWT Token acquired successfully.")

    agents_data = get_agents_summary(jwt_token)
    remoted_stats = get_manager_stats(jwt_token)

    output_file = generate_markdown_report(agents_data, remoted_stats)
    print(f"[+] Automated SOC report generated: {output_file}")
