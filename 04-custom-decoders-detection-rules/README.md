# Lab 04: Custom Wazuh Decoders, Detection Engineering & MITRE ATT&CK Mapping

## 1. Objective
Design and validate custom log parsing and correlation rules in **Wazuh 4.14.11** to ingest telemetry from a custom internal application (`CORP-VPN`), map attacks to **MITRE ATT&CK T1110.001**), and trigger automated containment (`firewall-drop`).

## 2. Log Source & Custom Decoder (`local_decoder.xml`)
- **Telemetry Source:** `/var/log/corp-vpn.log` on `target-linux` (`10.10.50.20`)
- **Sample Raw Log:** `Dec  1 18:25:00 target-linux CORP-VPN[4120]: AUTH_FAIL user=admin srcip=10.10.50.99 reason=invalid_token`

```xml
<decoder name="corp-vpn">
  <program_name>^CORP-VPN</program_name>
</decoder>

<decoder name="corp-vpn-auth">
  <parent>corp-vpn</parent>
  <regex offset="after_parent">^(\S+) user=(\S+) srcip=(\S+) reason=(\S+)</regex>
  <order>action, dstuser, srcip, status</order>
</decoder>
```

## 3. Custom Correlation Rules (`local_rules.xml`)
Validated with `wazuh-logtest` before production reload:

```xml
<group name="corp_vpn,authentication,">
  <rule id="100101" level="5">
    <decoded_as>corp-vpn</decoded_as>
    <action>AUTH_FAIL</action>
    <description>CORP-VPN: Failed authentication for user $(dstuser) from $(srcip) (Reason: $(status)).</description>
    <mitre><id>T1110</id></mitre>
  </rule>

  <rule id="100102" level="10" frequency="5" timeframe="60">
    <if_matched_sid>100101</if_matched_sid>
    <same_source_ip />
    <description>CORP-VPN: Brute-force attack detected from $(srcip) against user $(dstuser).</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
</group>
```

## 4. Verification & SOAR Containment
Simulated 6 failed login attempts from `10.10.50.99` in `/var/log/corp-vpn.log`:

- +*Rule 100101 (Level 5):** Decoded individual `AUTH_FAIL` events with extracted `dstuser=admin` and `srcip=10.10.50.99`.
- +*Rule 100102 (Level 10):** Triggered brute-force correlation alert after 5 failures within 60 seconds (MITRE ATT&CK `T1110.001`).
- **Rule 651 (Level 3):** Automatically executed `firewall-drop` Active Response on `target-linux`, blocking `10.10.50.99` at the firewall layer.
