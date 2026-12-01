# Automated SOC Telemetry & Endpoint Status Report
- **Generated At:** `2026-12-01 17:36:26 UTC`
- **SIEM Manager:** `wazuh-siem` (`10.10.50.10`)

## 1. Monitored Endpoints Inventory
| Agent ID | Hostname | IP Address | OS | Wazuh Version | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `000` | `wazuh-siem` | `127.0.0.1` | Ubuntu 24.04.3 LTS | `Wazuh v4.14.11` | **ACTIVE** |
| `001` | `target-linux` | `10.10.50.20` | Ubuntu 24.04.3 LTS | `Wazuh v4.14.11` | **ACTIVE** |

## 2. Remoted Telemetry Ingestion Metrics
```json
[
  {
    "queue_size": 0.0,
    "total_queue_size": 131072.0,
    "tcp_sessions": 1.0,
    "tcp_sessions_unassociated": 0.0,
    "evt_count": 56.0,
    "ctrl_msg_count": 32.0,
    "discarded_count": 0.0,
    "sent_bytes": 4210.0,
    "recv_bytes": 22048.0,
    "dequeued_after_close": 0.0,
    "ctrl_msg_queue_usage": 0.0,
    "ctrl_msg_queue_inserted": 32.0,
    "ctrl_msg_queue_replaced": 0.0,
    "ctrl_msg_queue_processed": 32.0
  }
]
```
