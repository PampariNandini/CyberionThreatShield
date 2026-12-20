# Cyberion ThreatShield - Executive Report

## 1. Executive Summary

Cyberion ThreatShield is a detection engineering and threat hunting project focused on Windows security telemetry. The project analyzes Sysmon, Windows Security, and PowerShell Operational logs to identify suspicious behavior, develop Sigma detection rules, investigate security events, and document SOC response procedures.

The current implementation includes fifteen Sigma detection rules, two hypothesis-driven threat hunts, two incident investigation reports, three incident response playbooks, an IOC research report, a data dictionary, and a MITRE ATT&CK coverage matrix.

The analysis uses controlled security-testing data from Splunk Attack Data, including Atomic Red Team activity associated with LSASS credential access. Findings are treated as laboratory observations rather than confirmed real-world compromises.

## 2. Project Objectives

- Analyze Windows endpoint telemetry for suspicious activity.
- Develop and validate Sigma detection rules.
- Map detection coverage to MITRE ATT&CK.
- Conduct hypothesis-driven threat hunts.
- Investigate suspicious activity and document evidence.
- Develop practical incident response playbooks.
- Research indicators of compromise and document their confidence.
- Evaluate detection quality and identify tuning opportunities.

## 3. Data Sources and Methodology

The project uses three primary telemetry sources:

- Windows Sysmon logs.
- Windows Security event logs.
- Windows PowerShell Operational logs.

The datasets originate from Splunk Attack Data and include controlled Atomic Red Team activity for the LSASS Memory technique (T1003.001).

Dataset processing successfully parsed 7,956 Sysmon XML events. Eighteen lines were not parsed as XML. The analysis used Python scripts to inspect event fields, identify relevant activity, extract process relationships, and compare observed events against detection logic.

Sigma CLI was used to validate rule syntax and metadata. Custom Python scripts were used for dataset-based matching. These tests do not represent production SIEM deployment or full Sigma backend execution.

## 4. Detection Engineering Results

Fifteen Sigma rules have been developed and tested against relevant available telemetry.

| Detection Rule | Primary Detection Objective |
|---|---|
| windows_lsass_credential_dumping.yml | Suspicious credential-dumping tools accessing LSASS |
| windows_powershell_encoded_command.yml | Encoded PowerShell command execution |
| windows_rundll32_comsvcs_lsass_dump.yml | Rundll32 comsvcs MiniDump activity |
| windows_lsass_remote_thread_creation.yml | Remote-thread creation targeting LSASS |
| windows_lsass_dump_file_creation.yml | LSASS-named dumps and dumps created by known dumping tools |
| windows_lsass_temp_directory_access.yml | LSASS access from temporary-directory executables |

| windows_suspicious_public_directory_network_agent.yml | Suspicious network-agent execution from a public directory |
| windows_powershell_sysmon_configuration_tampering.yml | PowerShell modification of Sysmon configuration |
| windows_suspicious_service_imagepath.yml | Suspicious service ImagePath configuration |
| windows_public_directory_unusual_network_connection.yml | Network connection from a Public-directory executable |
| windows_powershell_public_executable_staging.yml | PowerShell staging executables in the Public directory |
| windows_suspicious_scheduled_task_creation.yml | Suspicious scheduled-task creation |
| windows_service_temporary_executable_execution.yml | Service execution of a temporary-directory executable |
| windows_powershell_credential_access_tool_download.yml | PowerShell downloads of known credential-access utilities |
| windows_suspicious_public_directory_network_agent.yml | Suspicious network-agent execution from a public directory |

All fifteen rules passed the documented Sigma syntax checks. Dataset-based test scripts identified relevant matching events for the rules.

Rule 14 identified four PowerShell download events involving WCE, ProcDump, Dumpert, and Mimikatz in controlled Atomic Red Team activity. This is evidence of tool acquisition, not proof of execution or credential compromise. The rules are research and validation artifacts; they have not been deployed in a production SIEM.

## 5. Threat Hunting and Incident Investigation

### Threat Hunt 1 - LSASS Access Investigation

Investigated suspicious process access to LSASS, remote-thread creation, temporary executable activity, file creation, and process termination.

A correlated laboratory activity sequence contained 80 relevant events:
- 2 process creation events.
- 37 remote-thread creation events.
- 38 LSASS process-access events.
- 1 file creation event.
- 2 process termination events.

The evidence was consistent with controlled Atomic Red Team credential-access simulation. Successful credential extraction was not established.

### Threat Hunt 2 - PowerShell Execution Investigation

Investigated encoded PowerShell commands, decoded payloads, parent processes, package installation, automation, and download-related indicators.

A focused Sysmon process analysis identified 37 encoded-command events and 12 unique decoded payloads. Parent processes included PowerShell and cmd.exe.

The observed activity included system administration and automation behavior, Splunk-related activity, and Atomic Red Team setup. The findings did not establish a confirmed compromise.

### Incident Case Reports

Two incident investigation reports document:
- Simulated LSASS credential-access activity.
- PowerShell execution and encoded-command investigation.

Both reports include evidence, timelines, detection mapping, investigation conclusions, and limitations.

## 6. MITRE ATT&CK Coverage

The current coverage matrix contains 24 technique entries:

| Coverage Category | Entries |
|---|---:|
| Directly detected | 9 |
| Parent technique mappings | 2 |
| Investigated without independent attack confirmation | 0 |
| Observed behavior requiring mapping review | 1 |
| Coverage gaps | 12 |
| Total | 24 |

Directly detected techniques:
- T1003.001 - OS Credential Dumping: LSASS Memory
- T1055 - Process Injection
- T1059.001 - Command and Scripting Interpreter: PowerShell
- T1036.005 - Masquerading: Match Legitimate Resource Name or Location
- T1105 - Ingress Tool Transfer
- T1562.001 - Impair Defenses: Disable or Modify Tools
- T1543.003 - Create or Modify System Process: Windows Service
- T1070.001 - Indicator Removal: Clear Windows Event Logs
- T1053.005 - Scheduled Task/Job: Scheduled Task

The matrix distinguishes direct Sigma-rule detections from parent technique mappings, observed behavior requiring mapping review, and coverage gaps. Detection matches are based on available controlled-lab evidence and do not independently establish malicious intent.

## 7. Incident Response and IOC Research

Three response playbooks have been documented:
1. LSASS credential-access response.
2. Suspicious PowerShell execution response.
3. Suspicious file-transfer response.

The playbooks provide manual investigation, containment considerations, evidence preservation, recovery, and escalation guidance. They do not execute automated SOAR actions.

The IOC research report documents observed host-based, process, file, PowerShell, and network indicators. Observed domains and hashes are not automatically classified as malicious. No threat attribution or confirmed real-world compromise is claimed.

## 8. Detection Tuning and Quality Assessment

Detection assessment has resulted in two documented improvements:

- Rule 1: Replaced broad filename matching with suffix-based executable matching. The refined selector retained all 11 intended known-tool matches in the analyzed LSASS access events while removing three overlapping matches.
- Rule 5: Expanded dump-file detection to include dump extensions created by known credential-dumping tools. This identified an additional Dumpert dump-file event while retaining the previous matches.

The Rule 5 change improves detection coverage; it is not claimed as a false-positive reduction.

Other reviewed rules were left unchanged where the available evidence did not justify safe exclusions or additional conditions. No production false-positive reduction has been measured or claimed. The requirement to tune at least three rules to reduce false positives remains outstanding.

## 9. Key Limitations

- The datasets represent controlled laboratory activity, not a live enterprise environment.
- Dataset matches do not independently prove malicious intent.
- Some telemetry is incomplete or unparsed.
- Sigma syntax validation does not establish production detection effectiveness.
- Custom Python matching scripts are not equivalent to full SIEM rule execution.
- Production alert volume, precision, recall, and false-positive rates have not been measured.
- No live AWS integration, production SIEM deployment, or automated response execution is included.
- Twelve ATT&CK technique entries remain coverage gaps in the current matrix.

## 10. Current Project Status

| Deliverable | Current Status |
|---|---|
| Sigma detection rules | 15 of 15 completed |
| MITRE ATT&CK matrix | 24 technique entries documented; 9 directly detected |
| Threat hunts | 2 of 2 completed |
| Incident case reports | 2 of 2 completed |
| Incident response playbooks | 3 of 3 completed |
| IOC research | Completed |
| Dataset documentation | Completed |
| Data dictionary | Completed |
| Tuning assessment report | Completed; further FP-reduction work required |
| Executive report | Completed |
| Presentation | 15-slide deck; Rule 12 update pending |

## 11. Recommended Next Steps

1. Complete evidence-based false-positive tuning for at least three rules.
2. Identify evidence-supported opportunities to tune at least three rules for false-positive reduction.
3. Expand ATT&CK coverage with additional telemetry-backed detections.
4. Update the executive presentation to include Rules 12–15.
5. Review project documentation and repository organization.
6. Where possible, validate detections against additional representative datasets and a suitable SIEM backend.

## 12. Conclusion

Cyberion ThreatShield has established a documented detection engineering and threat hunting workflow using Windows security telemetry. The project demonstrates practical work in Sigma rule development, ATT&CK mapping, event analysis, investigation reporting, IOC research, and manual incident response planning.

The completed work provides a foundation for further detection development. The 15-rule target has been reached. Remaining priorities are evidence-based false-positive tuning of at least three rules, broader validation with benign and adversarial telemetry, and final submission review.


## Rule 10 implementation update

A tenth Sigma detection was added for a network connection from `C:\\Users\\Public\\splunkd.exe` to the lab endpoint `10.0.1.12:7010`. Its dataset test matched one Sysmon Event ID 3 record among 31 network events. This provides supplemental network telemetry alongside Rule 7; it is not independent proof of compromise. The endpoint and port are lab-specific, and no additional ATT&CK technique is claimed.


## Rule 11 implementation update

An eleventh Sigma detection was added for PowerShell creating executable files in the Windows Public directory. The dataset test identified two Sysmon Event ID 11 records: `splunkd.exe` and `sandcat.exe`. The observed `sandcat.exe` event has no matching process-creation event in this dataset. The rule therefore detects executable staging, not confirmed execution. Both matches belong to controlled lab activity; neither independently proves compromise. No additional ATT&CK technique is claimed.


## Rule 12 implementation update

A twelfth Sigma detection was added for suspicious Windows scheduled-task creation. The dataset test identified two Sysmon Event ID 1 records: `SoundIentifier` and `Disk Diag`. Sigma validation completed with zero errors, condition errors, or issues. The rule maps to ATT&CK T1053.005. The observed records establish task creation only; they do not prove that the scheduled actions executed or that the host was compromised.


## Rule 15 — Windows Security audit log clearing

A fifteenth Sigma rule was added for Windows Security Event ID 1102, mapped to ATT&CK T1070.001. Its test identified one matching event from the external EVTX-ATTACK-SAMPLES dataset: account `EXAMPLE\\user01` on `PC01.example.corp`. The external raw dataset is not redistributed in this repository. The test expects a local clone at `/tmp/EVTX-ATTACK-SAMPLES/evtx_data.csv`. Event 1102 establishes that the Security audit log was cleared; it does not independently establish malicious intent. Authorized administrative activity is a potential false positive.
