# Cyberion ThreatShield - MITRE ATT&CK Coverage Matrix

## 1. Overview

This matrix maps the detection engineering and threat hunting work in Cyberion ThreatShield to MITRE ATT&CK Enterprise techniques.

The matrix distinguishes between:
- Detected: covered by an existing Sigma rule.
- Investigated: examined during threat hunting, but not necessarily covered by a dedicated detection rule.
- Observed - mapping review: behavior was observed, but the corresponding ATT&CK mapping requires further validation.
- Coverage gap: no dedicated detection or investigation has been completed for the technique.

A technique listed in this matrix is not automatically evidence of an attack.

## 2. Project Evidence

The matrix is based on:
- Fifteen Sigma detection rules, including supplemental telemetry rules.
- Threat Hunt 1: LSASS Access Investigation (CT-TH-001).
- Threat Hunt 2: PowerShell Execution Investigation (CT-TH-002).
- Incident Case 1: LSASS Credential Access Investigation (CT-IR-001).
- Incident Case 2: PowerShell Execution Investigation (CT-IR-002).
- Windows Sysmon, Windows Security, and PowerShell Operational telemetry from Splunk Attack Data.

## 3. Coverage Matrix

| Technique ID | ATT&CK Technique | Project Evidence / Relevance | Coverage Status |
|---|---|---|---|
| T1003 | OS Credential Dumping | Parent technique of the LSASS Memory sub-technique investigated in CT-TH-001. | Parent mapping |
| T1003.001 | OS Credential Dumping: LSASS Memory | Four LSASS-focused Sigma rules; investigated in CT-TH-001 and CT-IR-001. | Detected |
| T1055 | Process Injection | Sysmon Event ID 8 remote-thread creation targeting LSASS; covered by the remote-thread Sigma rule. | Detected |
| T1059 | Command and Scripting Interpreter | Parent technique of PowerShell execution investigated in CT-TH-002. | Parent mapping |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Encoded PowerShell Sigma rule; investigated in CT-TH-002 and CT-IR-002. | Detected |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Public-directory network agent execution rule; detects a process executing from a public directory with network-related command-line arguments. | Detected |
| T1105 | Ingress Tool Transfer | Rule 14 detects PowerShell downloads of known credential-access utilities; four matching controlled-lab events were identified. | Detected |
| T1218.011 | System Binary Proxy Execution: Rundll32 | Rundll32 and comsvcs MiniDump behavior examined by an existing LSASS detection rule. The rule currently maps to T1003.001. | Observed - mapping review |
| T1057 | Process Discovery | Relevant Windows discovery technique; no dedicated detection or completed investigation. | Coverage gap |
| T1082 | System Information Discovery | Relevant Windows discovery technique; no dedicated detection or completed investigation. | Coverage gap |
| T1016 | System Network Configuration Discovery | Relevant network discovery technique; no dedicated detection or completed investigation. | Coverage gap |
| T1033 | System Owner/User Discovery | Relevant user and account discovery technique; no dedicated detection or completed investigation. | Coverage gap |
| T1083 | File and Directory Discovery | Relevant file-system discovery technique; no dedicated detection or completed investigation. | Coverage gap |
| T1112 | Modify Registry | Registry activity was reviewed, but no dedicated detection for adversarial registry modification has been completed. | Coverage gap |
| T1562.001 | Impair Defenses: Disable or Modify Tools | Rule 8 detects PowerShell changes to the Sysmon Operational channel registry configuration; two matching Event ID 13 records were found. Malicious intent is not established. | Detected |
| T1543.003 | Create or Modify System Process: Windows Service | Rule 9 detects a service ImagePath configured to execute from a temporary directory; one matching Event ID 13 record was found. Controlled lab activity. | Detected |
| T1070.001 | Indicator Removal: Clear Windows Event Logs | Rule 15 detects Windows Security Event ID 1102; one matching event was verified in an external test dataset. | Detected |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Rule 12 detects suspicious schtasks.exe creation commands referencing files in the Windows Public directory or an alternate data stream; two matching Sysmon Event ID 1 records were found. | Detected |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Relevant Windows persistence technique; no dedicated detection or completed investigation. | Coverage gap |
| T1047 | Windows Management Instrumentation | Relevant Windows execution technique; no dedicated detection or completed investigation. | Coverage gap |
| T1569.002 | System Services: Service Execution | Relevant Windows service execution technique; no dedicated detection or completed investigation. | Coverage gap |
| T1021.001 | Remote Services: Remote Desktop Protocol | Relevant remote-access technique; no dedicated detection or completed investigation. | Coverage gap |
| T1555 | Credentials from Password Stores | Relevant credential-access technique; no dedicated detection or completed investigation. | Coverage gap |
| T1552.001 | Unsecured Credentials: Credentials In Files | Relevant credential-access technique; no dedicated detection or completed investigation. | Coverage gap |

## 4. Existing Sigma Rule Mapping

| Sigma Rule | ATT&CK Tag | Detection Purpose |
|---|---|---|
| windows_lsass_credential_dumping.yml | T1003.001 | Detects suspicious credential-dumping tools accessing LSASS. |
| windows_lsass_dump_file_creation.yml | T1003.001 | Detects LSASS-related memory dump file creation. |
| windows_lsass_remote_thread_creation.yml | T1055, T1003.001 | Detects remote-thread creation targeting LSASS. |
| windows_lsass_temp_directory_access.yml | T1003.001 | Detects suspicious LSASS access from temporary directories. |
| windows_powershell_encoded_command.yml | T1059.001 | Detects encoded PowerShell command execution. |
| windows_rundll32_comsvcs_lsass_dump.yml | T1003.001 | Detects Rundll32 comsvcs MiniDump activity associated with LSASS dumping. |
| windows_suspicious_public_directory_network_agent.yml | T1036.005 | Detects suspicious network-agent execution from a public directory. |
| windows_powershell_sysmon_configuration_tampering.yml | T1562.001 (analyst mapping; CLI tag validation unavailable) | Detects PowerShell modifications to Sysmon Operational channel registry configuration. |
| windows_suspicious_service_imagepath.yml | T1543.003 (analyst mapping) | Detects service ImagePath values pointing to temporary directories. |
| windows_service_temporary_executable_execution.yml | T1543.003 (analyst mapping) | Detects services.exe launching executables from temporary directories; complements Rule 9 registry ImagePath detection. |
| windows_suspicious_scheduled_task_creation.yml | T1053.005 | Detects suspicious scheduled-task creation commands referencing Public-directory files or an alternate data stream. |
| windows_powershell_credential_access_tool_download.yml | T1105 | Detects PowerShell downloads of known credential-access utilities. |
| windows_security_log_cleared.yml | T1070.001 (analyst mapping; CLI tag validation unavailable) | Detects Windows Security Event ID 1102 indicating that the Security audit log was cleared. |

## 5. Coverage Summary

| Coverage Category | Technique Entries |
|---|---:|
| Directly detected by existing Sigma rules | 9 |
| Parent technique mappings | 2 |
| Investigated without independent attack confirmation | 0 |
| Observed behavior requiring mapping review | 1 |
| Coverage gaps | 12 |
| Total technique entries | 24 |

Note: Parent techniques and sub-techniques are separate ATT&CK identifiers. The nine directly detected technique entries are T1003.001, T1055, T1059.001, T1036.005, T1105, T1562.001, T1543.003, T1070.001, and T1053.005. T1105 is supported by Rule 14's four matching controlled-lab events; this detection evidence does not independently confirm a real-world attack. Multiple Sigma rules cover T1003.001.

## 6. Coverage Limitations

- This matrix represents the current project scope and evidence, not complete enterprise ATT&CK coverage.
- A validated Sigma rule does not mean it has been deployed in a production SIEM.
- Dataset matches do not independently establish malicious activity.
- T1105 is directly detected by Rule 14 in controlled-lab data; matching events do not independently confirm a real-world attack.
- T1218.011 requires further mapping review; the current Rundll32 rule is tagged T1003.001.
- Coverage-gap entries are planned areas for future detection engineering, not observed incidents.
- Parent techniques are included for hierarchy and reporting clarity.

## 7. Next Steps

1. Develop additional Sigma rules for relevant uncovered techniques.
2. Validate new rules using suitable telemetry or test datasets.
3. Investigate false positives and tune at least three rules.
4. Update this matrix whenever a rule or threat hunt provides new evidence.
5. Review technique mappings against the official MITRE ATT&CK Enterprise knowledge base.

## 8. References

- MITRE ATT&CK Enterprise: https://attack.mitre.org/
- Splunk Attack Data: https://github.com/splunk/attack_data
- Project detection rules: ../detection-rules/
- Project threat hunts: ../threat-hunts/
- Project incident cases: ../incident-cases/


## Rule 10 — Supplemental network telemetry

- Rule: `windows_public_directory_unusual_network_connection.yml`
- Source: Sysmon Event ID 3 (network connection).
- Observed match: `C:\\Users\\Public\\splunkd.exe` connecting to `10.0.1.12:7010`.
- Dataset result: 1 match among 31 network events.
- Relationship: Provides network-event coverage complementary to Rule 7's process-creation detection.
- ATT&CK mapping: No additional technique claimed. The connection alone does not establish malicious intent or a specific ATT&CK technique.
- Limitation: The destination IP and port are specific to this controlled lab and must be tuned for other environments.

## Rule 11 — Supplemental executable-staging telemetry

- Rule: `windows_powershell_public_executable_staging.yml`
- Source: Sysmon Event ID 11 (file creation).
- Detection: PowerShell creates an `.exe` file under `C:\Users\Public`.
- Dataset result: 2 matches — `splunkd.exe` and `sandcat.exe`.
- Relationship: Adds file-staging visibility before or independently of process execution detections such as Rule 7.
- ATT&CK mapping: No additional technique claimed; file creation alone is insufficient to establish a specific technique.
- Limitation: Both matches come from the same controlled lab activity. Authorized software deployment and testing may produce similar events.


## Rule 12 — Scheduled-task creation detection

- Rule: `windows_suspicious_scheduled_task_creation.yml`
- Source: Sysmon Event ID 1 (process creation).
- Detection: Identifies `schtasks.exe` creation commands whose task actions reference files in the Windows Public directory or the observed alternate data stream indicator.
- Dataset result: 2 matching events — `SoundIentifier` and `Disk Diag`.
- ATT&CK mapping: T1053.005 — Scheduled Task.
- Limitation: The events establish scheduled-task creation, not successful execution of the task actions or confirmed compromise. The matching indicators come from the controlled dataset and require tuning before broader deployment.


## Rule 15 — Windows Security audit log clearing

- Rule: `windows_security_log_cleared.yml`
- Source: Windows Security Event ID 1102, provider `Microsoft-Windows-Eventlog`.
- Dataset test: one matching event from `DE_1102_security_log_cleared.evtx`; account `EXAMPLE\\user01` on `PC01.example.corp`.
- ATT&CK mapping: T1070.001 — Clear Windows Event Logs.
- Limitation: Event 1102 confirms that the Security audit log was cleared, not that the action was malicious. Validate the account, authorization, and surrounding activity.
- Test data provenance: `https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES`. The repository did not contain a LICENSE file when inspected. The raw dataset is not included in this project; the test reads a locally cloned CSV at `/tmp/EVTX-ATTACK-SAMPLES/evtx_data.csv`.
