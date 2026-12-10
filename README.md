# SIEM Deployment & Detection Engineering with Wazuh

Deployed a SIEM, simulated real attacks, and tuned detections — the core work of a SOC analyst.

**Highlights:** detected an SSH brute-force compromise in seconds, caught an attacker wiping the Windows Security log, and raised that alert from level 5 to level 14 with a custom detection rule.

## Overview
I deployed a Wazuh SIEM monitoring a Windows and a Linux endpoint, simulated three controlled attacks, confirmed detection, improved a weak alert with a custom rule, and mapped everything to MITRE ATT&CK — ending with a formal incident report.

## Tools & Technologies
Wazuh (SIEM) · Ubuntu · Windows · Kali Linux · Hydra · MITRE ATT&CK · Windows Event Logs

## What I Did
- Deployed a Wazuh Manager and enrolled two endpoint agents (Windows + Ubuntu), confirming log ingestion
- Simulated three attacks and confirmed detection:
  - SSH brute force (Hydra) → MITRE T1110.001
  - Hidden admin account on Windows → T1136.001
  - Clearing the Windows Security log → T1070.001
- Detection engineering: found the log-clearing alert under-prioritised (level 5) and wrote a custom Wazuh rule raising it to level 14
- Mapped all attacks to MITRE ATT&CK tactics and techniques
- Wrote a formal incident report (timeline, evidence, impact, recommendations)

## Screenshots
![Wazuh — SSH brute-force alerts escalating](wazuh-ssh-bruteforce-alerts.png)
![Wazuh — hidden admin account creation & group change](wazuh-hidden-admin-alerts.png)
![Wazuh — "The audit log was cleared" detection](wazuh-log-cleared-alert.png)

## Detection Engineering — Custom Rule
The Windows log-clearing event fired at only **level 5**. I wrote a custom Wazuh rule to raise it to **level 14** (critical) and map it to MITRE **T1070.001**:

```xml
<group name="local,windows,">
  <rule id="100100" level="14">
    <if_sid>63103</if_sid>
    <description>Critical: Windows Security audit log was cleared - possible anti-forensics</description>
    <mitre>
      <id>T1070.001</id>
    </mitre>
  </rule>
</group>
```

Deployed in `/var/ossec/etc/rules/local_rules.xml` and validated with `wazuh-logtest`.

## Full Report
See [siem-wazuh-report.pdf](siem-wazuh-report.pdf) for full documentation.

## Skills Demonstrated
SIEM deployment · Log ingestion · Attack simulation · Detection engineering & rule tuning · MITRE ATT&CK mapping · Incident reporting
