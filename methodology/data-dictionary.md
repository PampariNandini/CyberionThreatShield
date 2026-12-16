# Cyberion ThreatShield - Data Dictionary

## 1. Document Overview

- Project: Cyberion ThreatShield
- Document: Windows Security Telemetry Data Dictionary
- Document ID: CT-DOC-001
- Data Sources: Windows Sysmon, Windows Security and PowerShell Operational Logs
- Primary Purpose: Detection engineering, threat hunting and incident investigation
- Status: Initial dataset-based documentation completed

## 2. Purpose

This document describes the log sources, event identifiers, field names and investigation relevance of the telemetry used by Cyberion ThreatShield.

It provides a common reference for understanding the datasets, writing Sigma detection rules, investigating suspicious activity and documenting SOC findings.

Field availability may differ between event types and log sources.

## 3. Dataset Overview

| Dataset | File | Size |
|---|---|---:|
| Windows Sysmon | windows-sysmon.log | 14,235,927 bytes |
| Windows Security | windows-security.log | 8,480 bytes |
| Windows PowerShell | windows-powershell.log | 8,568,252 bytes |

All datasets are stored under `datasets/raw/`.

The data originates from the Splunk Attack Data repository and represents controlled lab activity.

## 4. Windows Sysmon

Sysmon provides detailed Windows endpoint telemetry, including process creation, network connections, process access, remote-thread creation, file creation, registry activity and DNS queries.

The dataset contains the following observed event IDs.

| Event ID | Event type | Observed count | Investigation purpose |
|---|---|---:|---|
| 1 | Process creation | 417 | Identify executable launches and process ancestry |
| 3 | Network connection | 31 | Examine process-associated network connections |
| 4 | Sysmon service state change | 2 | Review Sysmon service state |
| 5 | Process termination | 2 | Examine process termination |
| 6 | Driver loaded | 8 | Review driver loading and signature information |
| 8 | Create remote thread | 37 | Investigate remote-thread activity |
| 10 | Process access | 6,909 | Investigate access to sensitive processes such as LSASS |
| 11 | File created | 382 | Examine file creation activity |
| 12 | Registry object create/delete | 8 | Investigate registry object changes |
| 13 | Registry value set | 59 | Examine registry value modifications |
| 16 | Sysmon configuration change | 1 | Review Sysmon configuration changes |
| 22 | DNS query | 100 | Investigate process-associated DNS queries |

Counts represent parsed Sysmon events in the supplied dataset.

### 4.1 Common Sysmon Fields

| Field | Description | Investigation relevance |
|---|---|---|
| UtcTime | Event timestamp in UTC | Build timelines and correlate events |
| RuleName | Sysmon rule name, when populated | Identify event filtering or tagging context |
| ProcessGuid | Unique process identifier | Correlate process activity |
| ProcessId | Process identifier | Identify a process within its execution context |
| Image | Executable image path | Identify the process generating an event |
| User | User account associated with activity | Investigate account context |
| CommandLine | Process command-line arguments | Identify suspicious execution parameters |
| ParentImage | Parent executable path | Reconstruct process ancestry |
| ParentProcessId | Parent process identifier | Correlate parent and child processes |
| ParentProcessGuid | Parent process GUID | Improve process correlation |
| Hashes | Available file hash information | Support file identification and enrichment |

Not every field is present in every event type.

### 4.2 Event ID 1 - Process Creation

Purpose: Records process creation activity.

Important fields:

- Image
- CommandLine
- ParentImage
- ParentCommandLine
- ProcessGuid
- ProcessId
- ParentProcessGuid
- ParentProcessId
- User
- IntegrityLevel
- Hashes
- CurrentDirectory
- OriginalFileName
- Company
- Product
- Description
- UtcTime

SOC use:

- Investigate suspicious executable launches.
- Review parent-child process relationships.
- Identify encoded PowerShell command execution.
- Examine executable paths, command lines and available hashes.

### 4.3 Event ID 3 - Network Connection

Purpose: Records network connections associated with processes.

Important fields:

- Image
- ProcessGuid
- ProcessId
- Protocol
- Initiated
- SourceIp
- SourcePort
- DestinationIp
- DestinationHostname
- DestinationPort
- DestinationPortName
- SourceHostname
- SourcePortName
- UtcTime

SOC use:

- Correlate process execution with network activity.
- Investigate unexpected outbound connections.
- Review destination hosts and ports.

### 4.4 Event ID 4 - Sysmon Service State Change

Purpose: Records Sysmon service state changes.

Important fields:

- State
- Version
- SchemaVersion
- UtcTime

SOC use:

- Review service state changes.
- Investigate possible monitoring interruptions.

### 4.5 Event ID 5 - Process Termination

Purpose: Records process termination.

Important fields:

- Image
- ProcessGuid
- ProcessId
- UtcTime

SOC use:

- Establish process execution duration and termination context.
- Correlate process termination with earlier suspicious activity.

### 4.6 Event ID 6 - Driver Loaded

Purpose: Records driver loading activity.

Important fields:

- Image
- ImageLoaded
- Hashes
- Signed
- Signature
- SignatureStatus
- UtcTime

SOC use:

- Review driver paths and signature information.
- Investigate unexpected or untrusted driver loading.

### 4.7 Event ID 8 - Create Remote Thread

Purpose: Records remote-thread creation activity.

Important fields:

- SourceImage
- SourceProcessGuid
- SourceProcessId
- TargetImage
- TargetProcessGuid
- TargetProcessId
- NewThreadId
- StartAddress
- StartModule
- StartFunction
- UtcTime

SOC use:

- Investigate process injection behavior.
- Correlate source and target processes.
- Review remote-thread activity involving sensitive processes.

### 4.8 Event ID 10 - Process Access

Purpose: Records one process accessing another process.

Important fields:

- SourceImage
- SourceProcessGUID
- SourceProcessId
- SourceThreadId
- TargetImage
- TargetProcessGUID
- TargetProcessId
- GrantedAccess
- CallTrace
- UtcTime

SOC use:

- Investigate unusual access to LSASS.
- Review source process identity and target process.
- Examine access rights and call traces.
- Correlate process access with remote-thread and file events.

The value `0x1fffff` was observed in the LSASS investigation. It should be interpreted in context rather than treated as malicious by itself.

### 4.9 Event ID 11 - File Created

Purpose: Records file creation activity.

Important fields:

- Image
- ProcessGuid
- ProcessId
- TargetFilename
- CreationUtcTime
- UtcTime

SOC use:

- Investigate suspicious files created by unusual processes.
- Correlate file creation with process execution.
- Review temporary-directory artifacts and dump files.

### 4.10 Event ID 12 - Registry Object Create/Delete

Purpose: Records registry object creation or deletion activity.

Important fields:

- EventType
- Image
- ProcessGuid
- ProcessId
- TargetObject
- UtcTime

SOC use:

- Investigate registry object changes.
- Identify the process responsible for registry activity.

### 4.11 Event ID 13 - Registry Value Set

Purpose: Records registry value modifications.

Important fields:

- EventType
- Image
- ProcessGuid
- ProcessId
- TargetObject
- Details
- UtcTime

SOC use:

- Investigate registry configuration changes.
- Review changes to security-related settings.
- Correlate registry modifications with process execution.

### 4.12 Event ID 16 - Sysmon Configuration Change

Purpose: Records Sysmon configuration changes.

Important fields:

- Configuration
- ConfigurationFileHash
- UtcTime

SOC use:

- Review changes to Sysmon configuration.
- Investigate unexpected monitoring configuration updates.

### 4.13 Event ID 22 - DNS Query

Purpose: Records DNS queries associated with processes.

Important fields:

- Image
- ProcessGuid
- ProcessId
- QueryName
- QueryResults
- QueryStatus
- UtcTime

SOC use:

- Investigate process-associated domain lookups.
- Correlate DNS activity with process execution.
- Review unusual destinations with supporting network evidence.

A DNS query alone does not establish malicious communication.

## 5. Windows Security Event Log

The supplied Windows Security dataset contains Event ID 4688.

### 5.1 Event ID 4688 - Process Creation

Purpose: Records creation of a new process through Windows security auditing.

Observed count: 4 records.

Observed metadata fields:

| Field | Description |
|---|---|
| LogName | Windows event log name |
| SourceName | Event provider |
| EventCode | Event identifier |
| EventType | Event type value in the exported record |
| Type | Exported event severity/type label |
| ComputerName | Host generating the event |
| TaskCategory | Event task category |
| OpCode | Event operation code |
| RecordNumber | Record identifier in the source log |
| Keywords | Event keywords |
| Message | Detailed event message |

The multiline Message contains process-creation details and security context.

SOC use:

- Identify newly created processes.
- Review creator and target account information.
- Examine process paths and command lines when present.
- Corroborate Sysmon process-creation evidence.

The current dataset contains only four Event ID 4688 records. It should not be treated as a complete Windows process execution history.

## 6. PowerShell Operational Log

The supplied PowerShell dataset uses the provider:

`Microsoft-Windows-PowerShell/Operational`

### 6.1 Observed Event Codes

| Event ID | Observed count | Research relevance |
|---|---:|---|
| 4100 | 2 | PowerShell operational/error-related event context |
| 4103 | 16 | Module and command invocation logging |
| 4104 | 1,027 | Script-block logging |
| 4105 | 4,239 | Script-block invocation start records |
| 4106 | 4,241 | Script-block invocation completion records |
| 12039 | 9 | Additional observed PowerShell provider event |
| 32784 | 1 | Additional observed PowerShell provider event |
| 40961 | 145 | Additional observed PowerShell provider event |
| 40962 | 144 | Additional observed PowerShell provider event |
| 53504 | 148 | Additional observed PowerShell provider event |
| 8193 | 3 | Additional observed provider event |
| 8194 | 3 | Additional observed provider event |
| 8195 | 3 | Additional observed provider event |
| 8196 | 9 | Additional observed provider event |
| 8197 | 10 | Additional observed provider event |

Counts reflect the supplied log extraction. Event meanings for less-investigated codes are intentionally not inferred here.

### 6.2 Common PowerShell Metadata Fields

| Field | Description | Investigation relevance |
|---|---|---|
| LogName | Name of the event log | Identify the source log |
| SourceName | Event provider | Identify the logging provider |
| EventCode | Event identifier | Categorize PowerShell activity |
| EventType | Exported event type value | Preserve source metadata |
| Type | Exported event severity/type label | Provide event context |
| ComputerName | Host generating the event | Identify the endpoint |
| User | User context in the exported record | Investigate account context |
| Sid | Security identifier | Identify the security principal |
| SidType | SID type value | Preserve identity metadata |
| TaskCategory | Event task category | Understand event context |
| OpCode | Event operation code | Understand provider operation |
| RecordNumber | Source record number | Locate the original event |
| Keywords | Event keywords | Preserve source metadata |
| Message | Detailed event content | Investigate script and command activity |

### 6.3 Event ID 4103 - Module Logging

Purpose: Records PowerShell module and command invocation details.

The Message may contain:

- CommandInvocation details.
- ParameterBinding details.
- Command names.
- Parameter names and values.
- Module-related execution context.

SOC use:

- Review commands executed through PowerShell.
- Investigate suspicious parameter values.
- Correlate command execution with process and network telemetry.

### 6.4 Event ID 4104 - Script Block Logging

Purpose: Records PowerShell script-block content.

The Message may contain:

- Script-block text.
- Script fragments.
- Script execution content.
- Script-block identifiers or fragment information.

SOC use:

- Investigate encoded or obfuscated PowerShell behavior.
- Search for suspicious command patterns.
- Examine download and execution behavior.
- Correlate script content with Sysmon process-creation events.

### 6.5 Event IDs 4105 and 4106

These event IDs were observed in the dataset and are associated with script-block invocation start and completion logging.

SOC use:

- Correlate script-block invocation activity.
- Examine execution context alongside Event ID 4104.
- Preserve event order when building timelines.

## 7. Sigma Detection Field Mapping

The six current Sigma rules use Sysmon as their primary log source.

| Sigma field | Corresponding Sysmon field | Purpose |
|---|---|---|
| Image | Image | Identify executable |
| CommandLine | CommandLine | Inspect execution arguments |
| ParentImage | ParentImage | Inspect process ancestry |
| SourceImage | SourceImage | Identify accessing process |
| TargetImage | TargetImage | Identify accessed process |
| GrantedAccess | GrantedAccess | Inspect process access rights |
| TargetFilename | TargetFilename | Identify created file |
| Event ID | EventID | Select relevant event type |
| category | Sigma log-source metadata | Describe the event category |
| service | Sigma log-source metadata | Identify the logging service |
| product | Sigma log-source metadata | Identify the operating-system product |

Sigma field names and backend field mappings may differ depending on the SIEM and processing pipeline.

## 8. Important Investigation Concepts

### Process Correlation

Use ProcessGuid and ParentProcessGuid where available to correlate process activity. Process IDs can be reused, so they should not be treated as globally unique identifiers.

### Event Correlation

Combine multiple event types when investigating suspicious behavior.

Example LSASS investigation:

1. Event ID 1 - Identify process creation.
2. Event ID 10 - Examine access to LSASS.
3. Event ID 8 - Review remote-thread activity.
4. Event ID 11 - Examine related file creation.
5. Event ID 5 - Review process termination.

### Timestamp Handling

Sysmon UtcTime values are UTC timestamps. Preserve timezone information when correlating them with other log sources.

### Message Parsing

Windows Security and PowerShell exports contain multiline Message fields. Text inside Message may include arbitrary command or script content.

Do not interpret every `name=value` expression inside Message as a top-level event metadata field.

## 9. Data Quality and Limitations

- The datasets originate from controlled lab activity.
- Sysmon field availability varies by event ID.
- The Windows Security dataset contains only four process-creation records.
- PowerShell Message fields contain multiline script and command content.
- Exported event counts are specific to the supplied files.
- Not every observed event is malicious.
- Some event codes have not been independently investigated.
- The data dictionary describes observed fields and intended investigative use, not a complete Windows event schema.
- Sigma validation does not establish production SIEM deployment.

## 10. Related Project Documentation

- `methodology/dataset-selection.md`
- `threat-hunts/hunt-01-lsass-access-investigation.md`
- `threat-hunts/hunt-02-powershell-execution-investigation.md`
- `incident-cases/case-01-lsass-credential-access.md`
- `incident-cases/case-02-powershell-execution-investigation.md`
- `ioc-research/ioc-research-report.md`
- `attack-coverage/mitre-attack-coverage-matrix.md`

## 11. Conclusion

This data dictionary documents the principal Windows telemetry sources and fields used by Cyberion ThreatShield.

It provides a reference for interpreting Sysmon, Windows Security and PowerShell events during detection engineering, threat hunting and incident response.

The documentation is based on the actual supplied dataset field inventory and should be extended when additional log sources or telemetry fields are introduced.
