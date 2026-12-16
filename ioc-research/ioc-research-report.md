# Cyberion ThreatShield - IOC Research Report

## 1. Report Overview

- Project: Cyberion ThreatShield
- Report ID: CT-IOC-001
- Research Type: Host-based and Network Indicator Research
- Primary Sources: Splunk Attack Data, Sysmon, Windows Security and PowerShell Operational Logs
- Related Threat Hunts: CT-TH-001 and CT-TH-002
- Related Incident Cases: CT-IR-001 and CT-IR-002
- Research Status: Initial evidence-based research completed
- Classification: Controlled lab observations; no confirmed real-world compromise.

## 2. Objective

Identify and document observable indicators from the supplied Windows security datasets.

The research examines:

- Suspicious process names and executable paths.
- LSASS-related file artifacts.
- Network domains observed during PowerShell activity.
- Encoded PowerShell execution indicators.
- Relevant process and event relationships.

The purpose is to support SOC investigation, detection engineering, threat hunting and incident response.

## 3. Data Sources

| Source | Data | Research Use |
|---|---|---|
| Sysmon | Process, process-access, remote-thread and file events | Host-based indicators |
| Windows Security | Event ID 4688 process creation records | Process execution corroboration |
| PowerShell Operational Logs | Event IDs 4103 and 4104 | Script and command investigation |
| Threat Hunt 1 | CT-TH-001 | LSASS-related observations |
| Threat Hunt 2 | CT-TH-002 | PowerShell and network observations |
| Incident Case 1 | CT-IR-001 | LSASS investigation evidence |
| Incident Case 2 | CT-IR-002 | PowerShell investigation evidence |

## 4. Host-Based Indicators

### 4.1 Credential-access tool names

The LSASS investigation identified the following executable names in Sysmon Event ID 10 process-access telemetry.

| Observed executable | Observation | Classification |
|---|---|---|
| procdump.exe | 2 LSASS access events | Lab-associated tool |
| procdump64.exe | 4 LSASS access events | Lab-associated tool |
| Outflank-Dumpert.exe | 2 LSASS access events | Lab-associated tool |
| notprocdump.exe | 1 LSASS access event | Lab-associated tool |
| notprocdump64.exe | 2 LSASS access events | Lab-associated tool |

These names are useful investigation pivots. Their presence alone does not establish malicious execution or unauthorized credential theft.

### 4.2 Temporary executable

Observed path:

`C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe`

Associated evidence:

- 38 Sysmon Event ID 10 records targeting LSASS.
- 37 Sysmon Event ID 8 remote-thread creation records targeting LSASS.
- Related process creation and termination events.
- GrantedAccess value observed: `0x1fffff`.

Classification: Strongly suspicious behavior within the controlled Atomic Red Team simulation.

This is not evidence of a confirmed real-world compromise.

### 4.3 Related file artifact

Observed path:

`C:\Windows\Temp\wceaux.dll`

Associated with the temporary executable activity in the LSASS investigation.

Classification: Lab-associated file artifact requiring contextual validation.

A filename or path alone does not establish maliciousness.

### 4.4 Other LSASS-related observations

The investigation also identified:

- `C:\AtomicRedTeam\atomics\T1003.001\bin\wce.exe`
- `C:\Users\ADMINI~1\AppData\Local\Temp\wce-output.txt`

The observed command line was associated with the controlled LSASS memory simulation.

These values should be used as investigation pivots rather than universal malicious-file signatures.

## 5. Network Indicators

The PowerShell investigation identified the following domains in the supplied telemetry.

| Observed domain | Investigation context | Classification |
|---|---|---|
| onegetcdn.azureedge.net | Package-provider activity | Observed infrastructure |
| raw.githubusercontent.com | Script and Atomic Red Team setup activity | Observed repository infrastructure |
| github.com | Repository-related activity | Observed repository infrastructure |
| codeload.github.com | Repository archive retrieval context | Observed repository infrastructure |
| www.powershellgallery.com | PowerShell package-provider activity | Observed package infrastructure |
| psg-prod-eastus.azureedge.net | PowerShell Gallery-related infrastructure | Observed package infrastructure |

These domains were observed during activity associated with package installation, automation and lab setup.

They are not classified as malicious domains by this research.

Domain reputation and ownership should be checked using current, trusted threat-intelligence sources before making a production blocking decision.

## 6. PowerShell Execution Indicators

The PowerShell investigation recorded the following indicator matches:

| Indicator | Observed matches |
|---|---:|
| EncodedCommand | 75 |
| FromBase64String | 114 |
| Invoke-Expression | 1 |
| DownloadFile | 4 |
| DownloadString | 0 |

These values represent indicator matches in the PowerShell log. They are not necessarily unique events or unique malicious executions.

Separate Sysmon Event ID 1 analysis recorded:

- Total process-creation events: 417.
- PowerShell process events: 100.
- Encoded-command PowerShell process events: 55.

The PowerShell log counts and Sysmon process-event counts come from different sources and must not be combined as if they were equivalent.

## 7. MITRE ATT&CK Mapping

| Technique | Name | Research relevance |
|---|---|---|
| T1003.001 | LSASS Memory | Primary credential-access simulation |
| T1003 | OS Credential Dumping | Parent technique |
| T1055 | Process Injection | Remote-thread investigation context |
| T1059.001 | PowerShell | Encoded-command investigation |
| T1105 | Ingress Tool Transfer | Download-related investigative context |

T1105 is included as investigation context. The observed downloads do not independently establish malicious tool transfer.

## 8. IOC Confidence and Classification

This report uses the following confidence descriptions:

| Classification | Meaning |
|---|---|
| High contextual confidence | Directly supported by correlated dataset events, but not necessarily malicious in a real environment |
| Medium contextual confidence | Observed in logs with a plausible investigation context |
| Low confidence | Requires additional evidence before meaningful attribution or classification |
| Not established | Insufficient evidence to make a reliable determination |

Important distinction:

Confidence that an indicator was observed is different from confidence that it is malicious.

The temporary executable's LSASS activity has strong supporting event correlation in the controlled simulation. The observed domains have contextual evidence of repository and package activity, not proof of malicious infrastructure.

## 9. Missing Threat Intelligence Data

The current research does not establish:

- Verified malicious public IP addresses.
- Confirmed malicious domain reputation.
- SHA-256 hashes of the observed executable artifacts.
- Confirmed malware-family attribution.
- Confirmed threat-actor attribution.
- Confirmed real-world compromise.

No hashes or IP addresses have been invented or inferred.

Future enrichment can include authorized file hashing, digital-signature verification, passive DNS review and trusted threat-intelligence lookups.

## 10. Recommended SOC Actions

### Host-based indicators

- Investigate processes accessing LSASS from unusual directories.
- Correlate process-access events with remote-thread creation.
- Review process ancestry and command-line arguments.
- Collect file hashes and signature information for suspicious artifacts.
- Validate whether the activity belongs to an authorized security test.

### Network indicators

- Review DNS and proxy logs for unusual access patterns.
- Confirm whether repository and package destinations are approved.
- Correlate downloads with subsequent file creation and execution.
- Avoid blocking shared package or repository infrastructure based only on its appearance in this dataset.

### PowerShell indicators

- Preserve original command lines.
- Decode encoded commands safely without executing them.
- Investigate parent-child process relationships.
- Correlate script activity with network and file telemetry.
- Distinguish administrative automation from unauthorized execution.

## 11. Limitations

- The source dataset is based on controlled lab activity.
- Some observed tool names are associated with Atomic Red Team testing.
- Domain observations do not establish malicious reputation.
- No verified malicious IP or file hash is currently available.
- Indicator counts are source-specific and may not represent unique events.
- The research is not a substitute for live threat-intelligence validation.
- No production threat-intelligence feed integration is claimed.

## 12. Conclusion

The research identified host-based and network indicators useful for SOC investigations.

The strongest evidence relates to the controlled LSASS credential-access simulation, where process-access and remote-thread events were correlated with a temporary executable.

The PowerShell investigation identified encoded-command indicators and repository or package-related domains. Contextual analysis is necessary to distinguish authorized automation and software installation from suspicious behavior.

This report provides an initial IOC research foundation for Cyberion ThreatShield. It does not claim confirmed real-world malicious indicators, malware attribution or compromise.

## 13. References

- MITRE ATT&CK T1003.001: https://attack.mitre.org/techniques/T1003/001/
- MITRE ATT&CK T1055: https://attack.mitre.org/techniques/T1055/
- MITRE ATT&CK T1059.001: https://attack.mitre.org/techniques/T1059/001/
- MITRE ATT&CK T1105: https://attack.mitre.org/techniques/T1105/
- Splunk Attack Data: https://github.com/splunk/attack_data
- Sysmon documentation: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
