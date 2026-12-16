# Incident Case Report 2: PowerShell Execution and Command-Line Investigation

## 1. Case Overview

- Case ID: CT-IR-002
- Project: Cyberion ThreatShield
- Investigation Type: PowerShell Execution Investigation
- Data Source: Splunk Attack Data
- Telemetry: Windows Sysmon and PowerShell Operational Logs
- Related MITRE ATT&CK Technique: T1059.001 - PowerShell
- Investigation Status: Completed
- Assessment: Suspicious indicators investigated; no confirmed compromise established.

## 2. Executive Summary

This investigation examined PowerShell execution activity, encoded commands, Base64-related operations, script execution indicators, and download-related strings in Windows telemetry.

The analysis identified encoded PowerShell activity and commands associated with package-provider installation, Splunk components, Atomic Red Team setup, and system administration automation.

Although several indicators initially warranted investigation, contextual analysis showed that observed activity was consistent with a mixture of software installation, monitoring-agent operations, and controlled lab setup.

The available evidence does not establish a confirmed real-world compromise.

## 3. Investigation Objectives

- Identify encoded PowerShell execution.
- Examine Base64-related script operations.
- Investigate download-related command indicators.
- Correlate PowerShell processes with their parent processes.
- Review associated DNS activity.
- Distinguish suspicious indicators from legitimate administrative activity.
- Evaluate existing Sigma detection coverage.

## 4. Data Sources and Observations

The investigation used:

- Sysmon Event ID 1: Process Creation.
- Sysmon Event ID 22: DNS Query.
- PowerShell Event ID 4103: Module Logging.
- PowerShell Event ID 4104: Script Block Logging.

### 4.1 PowerShell Log Indicator Counts

| Indicator | Observed Matches |
|---|---:|
| EncodedCommand | 75 |
| FromBase64String | 114 |
| Invoke-Expression | 1 |
| DownloadFile | 4 |
| DownloadString | 0 |

These are indicator-match counts, not necessarily unique events or confirmed malicious executions.

### 4.2 Sysmon Process Creation Findings

The separate Sysmon Event ID 1 analysis identified:

- Total process creation events: 417
- PowerShell process events: 100
- Encoded-command PowerShell process events in the earlier broad extraction: 55

A subsequent focused Sysmon Event ID 1 extraction identified 37 encoded-command PowerShell process-creation events. The XML timestamps were verified from the `System/TimeCreated` attribute:
- Parent `powershell.exe`: 19 events.
- Parent `cmd.exe`: 18 events.
- User context: `ATTACKRANGE\\Administrator`.
- UTC time range: 2020-11-03 15:50:19 to 15:53:05.

The 37-event focused result and the earlier 55-event broad result use different extraction methods. They are documented separately and must not be added together or presented as the same count. Parent process and user context support investigation but do not independently establish malicious intent.

## 5. Investigation Findings

### 5.1 Encoded PowerShell Commands

Encoded PowerShell commands were identified and examined.

Some commands contained wrapper logic involving:

- Console code-page configuration.
- Input processing.
- Payload splitting.
- ScriptBlock creation and invocation.

Encoded execution is a useful detection indicator, but encoding alone does not establish malicious intent.

### 5.2 Administrative Automation

One decoded command contained StrictMode configuration and a system restart command with an Ansible-related restart message.

This provided context suggesting administrative automation rather than independently establishing malicious activity.

### 5.3 Package Provider Installation

Process investigation identified PowerShell activity associated with:

- Get-PackageProvider
- Install-PackageProvider -Name NuGet

These commands are consistent with PowerShell package-management operations.

### 5.4 Splunk Process Relationships

The investigation identified PowerShell-related processes associated with Splunk Universal Forwarder components.

Observed parent-child relationships included Splunk services launching monitoring-related processes.

This context was considered when evaluating PowerShell activity to reduce false-positive interpretations.

### 5.5 Atomic Red Team Setup Activity

One PowerShell process was associated with downloading and executing Atomic Red Team installation scripts from GitHub.

This activity was consistent with controlled security-testing environment setup.

### 5.6 DNS and Download Investigation

DNS activity included requests to software repositories and package-related domains.

Download-related strings were investigated in context. The presence of a download command or external domain alone was not treated as proof of compromise.

## 6. Detection Coverage

The investigation evaluated the existing detection rule:

- Rule: windows_powershell_encoded_command.yml
- Detection Category: PowerShell encoded-command execution
- Sysmon Event ID: 1
- MITRE ATT&CK: T1059.001
- Validation Status: Sigma validation passed.

The existing rule provides coverage for encoded PowerShell command execution.

No duplicate rule was created solely because encoded commands or download-related indicators appeared in the dataset.

## 7. MITRE ATT&CK Mapping

| Technique ID | Technique | Investigation Relevance |
|---|---|---|
| T1059.001 | PowerShell | Directly relevant to observed PowerShell execution |
| T1105 | Ingress Tool Transfer | Investigative context for download activity; not independently confirmed as an attack |

## 8. False-Positive Considerations

The following activity requires contextual evaluation:

- Encoded commands used by administrative automation.
- Package-provider installation commands.
- Splunk monitoring-agent processes.
- Atomic Red Team installation activity.
- Downloads from legitimate software repositories.
- DNS requests to package and source-code hosting services.

Detection decisions should consider command-line arguments, process ancestry, execution context, and related telemetry.

## 9. Investigation Conclusion

The investigation identified PowerShell encoded-command indicators, Base64-related operations, and download-related activity.

Contextual analysis associated several observations with administrative automation, software installation, Splunk monitoring, and Atomic Red Team lab setup.

The hypothesis that encoded PowerShell activity required investigation was supported by the observed indicators. However, the available evidence does not establish a confirmed malicious compromise.

The investigation is therefore documented as a completed security investigation case with no confirmed compromise.

## 10. Limitations

- Indicator counts are not equivalent to unique malicious events.
- Different telemetry sources use different counting methods.
- Encoded commands may have legitimate administrative purposes.
- DNS and download activity alone cannot establish malicious behavior.
- The dataset represents controlled lab and monitoring activity.
- No successful unauthorized access or compromise was established.

## 11. References

- Splunk Attack Data: Windows telemetry dataset.
- MITRE ATT&CK: T1059.001 - PowerShell.
- MITRE ATT&CK: T1105 - Ingress Tool Transfer.
- Cyberion ThreatShield Threat Hunt 2: CT-TH-002.
- Cyberion ThreatShield Detection Rule: windows_powershell_encoded_command.yml.
