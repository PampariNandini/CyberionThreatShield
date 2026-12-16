# Cyberion ThreatShield - False-Positive Tuning Report

## 1. Document Overview

- Project: Cyberion ThreatShield
- Document ID: CT-DET-001
- Focus: Sigma detection-rule precision and false-positive assessment
- Data source: Splunk Attack Data
- Assessment environment: Controlled Windows security telemetry dataset
- Status: Initial tuning assessment

## 2. Objectives

The objectives of this assessment are to:

- Review existing Sigma detection logic.
- Identify overly broad matching conditions.
- Preserve relevant detection coverage.
- Investigate legitimate administrative and security-testing activity.
- Document tuning decisions and their limitations.

A reduction in dataset matches is not automatically evidence of fewer real-world false positives.

## 3. Rule 1 - Suspicious Credential Dumping Tool Accessing LSASS

### Original detection logic

- Log source: Windows Sysmon
- Event category: Process access
- Target: lsass.exe
- Source executable matching: known credential-dumping utility names
- Original filename matching modifier: contains

### Identified issue

The `contains` modifier can cause overlapping executable-name matches.

For example, the pattern `procdump.exe` also matches a filename ending in `notprocdump.exe`.

This creates unnecessary overlap in the source-process selector.

### Tuning change

Changed:

`SourceImage|contains`

To:

`SourceImage|endswith`

The executable names remain:

- procdump.exe
- procdump64.exe
- notprocdump.exe
- notprocdump64.exe
- Outflank-Dumpert.exe

### Before-and-after results

| Measurement | Before | After |
|---|---:|---:|
| Total LSASS access events | 163 | 163 |
| Filename selector matches | 14 | 11 |
| Intended matching events retained | 11 | 11 |
| Sigma validation errors | 0 | 0 |

### Assessment

The suffix-based matching removes overlapping substring matches while retaining all 11 intended dataset events.

This is a selector-precision improvement. It does not establish a measured reduction in production false-positive alerts.

## 4. Rule 2 - PowerShell Encoded Command Execution

### Original detection logic

- Log source: Windows Sysmon
- Event category: Process creation
- Process: powershell.exe
- Command-line indicators:
  - -EncodedCommand
  - -enc

### Dataset investigation

An additional contextual investigation identified:

- 37 encoded-command process events in the inspected dataset.
- 12 unique decoded payloads.
- 19 events with PowerShell as parent.
- 18 events with cmd.exe as parent.

The 37-event count is specific to the latest targeted analysis. It should not be conflated with earlier analysis counts produced using different extraction methods.

### Observed legitimate or lab-related activity

Examples included:

- PowerShell automation wrappers.
- WMI operating-system information queries.
- Ansible-triggered restart activity.
- NuGet package-provider installation.
- Atomic Red Team installation and setup.
- Controlled Atomic Red Team T1003.001 execution and cleanup.

Other commands, including `whoami` and registry modifications, require context and should not automatically be classified as benign.

### Tuning decision

No command-specific or parent-process exclusions were added.

Reasons:

- Encoded PowerShell is a useful security investigation signal.
- Both cmd.exe and PowerShell can be used to launch malicious encoded commands.
- Administrative commands may also appear in malicious execution chains.
- The available dataset does not justify broad exclusions.
- Exclusions could hide genuine malicious activity.

### Recommended SOC triage

Analysts should review:

1. Decoded script content.
2. Parent and child process relationships.
3. Executing user and host.
4. Script download or network activity.
5. Related PowerShell operational events.
6. Whether the activity matches an approved administrative or security-testing operation.

### Assessment

The original detection remains unchanged.

The investigation identified legitimate automation and controlled lab activity, supporting contextual triage rather than broad suppression.

## 5. Validation Principles

All rule changes must preserve the intended detection behavior.

Validation should include:

- Sigma syntax and condition validation.
- Dataset-based matching tests.
- Before-and-after match comparison.
- Review of retained and excluded events.
- Documentation of known limitations.

Dataset-based scripts provide custom field-matching checks. They do not establish production SIEM execution or real-world alert precision.

## 6. Current Tuning Status

| Rule | Assessment | Change | Status |
|---|---|---|---|
| Rule 1 - LSASS tool access | Overlapping filename matches | contains to endswith | Tuned and validated |
| Rule 2 - Encoded PowerShell | Automation and lab activity observed | No exclusion justified | Assessed; unchanged |
| Rule 3 - Rundll32 Comsvcs | One matching process event | No change justified | Assessed; unchanged |
| Rule 4 - LSASS remote thread | 37 events from one temporary executable | No change justified | Assessed; unchanged |
| Rule 5 - LSASS dump-file creation | Previously missed Dumpert dump file | Added known-tool dump-file selection; six matches retained | Tuned and validated; coverage improved |
| Rule 6 - Temporary-directory LSASS access | 38 events, one source process and one access mask | No change justified | Assessed; unchanged |

## 7. Limitations

- The assessment uses a controlled dataset, not a production SOC alert corpus.
- Known lab activity does not represent every legitimate enterprise workload.
- A filename match does not prove malicious execution.
- Encoded PowerShell does not independently establish malicious intent.
- No production false-positive rate or precision metric has been calculated.
- Additional benign and malicious validation datasets are needed for stronger tuning conclusions.

## 8. Conclusion

The assessment produced two evidence-backed detection improvements. Rule 1's suffix-based matching retained all 11 intended dataset events while removing three overlapping filename matches. Rule 5 was expanded to detect dump files created by known credential-dumping tools, adding the previously missed Dumpert dump event while retaining all five existing matches.

Rule 5's change improves observed dataset coverage; it does not establish a reduction in production false-positive alerts. Rules 2, 3, 4 and 6 were investigated and retained unchanged because the available evidence did not justify safe exclusions or additional conditions.

The project will continue to evaluate detection quality using evidence-based changes, reproducible tests and documented limitations.

## 9. Rule 5 Assessment - LSASS Dump File Creation

### Rule reviewed

- Rule: `windows_lsass_dump_file_creation.yml`
- Detection: Sysmon Event ID 11 file creation
- Original selection: TargetFilename contains `lsass` and ends with `.dmp`.
- Updated selection: Retains the original LSASS-named dump condition and adds an alternative selection for `.dmp`, `.mdmp` and `.hdmp` files created by ProcDump, NotProcDump or Outflank-Dumpert executable names.
- Validation: Sigma check completed with zero errors, condition errors, or issues.

### Dataset findings

Six matching dump-file creation events were identified by the updated test and reviewed against the available Sysmon telemetry.

| Creating process | Observed activity |
|---|---|
| procdump64.exe | Created `C:\Windows\Temp\lsass_dump.dmp` |
| rundll32.exe | Created `lsass-comsvcs.dmp` using the Comsvcs MiniDump command |
| procdump64.exe | Created `C:\Windows\Temp\lsass_dump.dmp` |
| notprocdump64.exe | Created `C:\Windows\Temp\lsass_dump.dmp` |
| Outflank-Dumpert.exe | Created `C:\Windows\Temp\dumpert.dmp`; additional match from the updated selection |
| taskmgr.exe | Created `lsass (2).DMP` in a temporary directory |

### Task Manager event context

The Task Manager process was launched with command line `taskmgr.exe /4`, with `explorer.exe` as its parent. The event was recorded under `ATTACKRANGE\Administrator`.

This context is consistent with a Task Manager-launched diagnostic action, but the available telemetry does not establish whether the dump was authorized. The event is therefore not classified as a confirmed false positive.

### Tuning decision

The rule was improved by adding a known-tool file-creation selection. The updated test matched six events across 382 Sysmon Event ID 11 events, compared with five matches under the original filename-only selection. The additional match was `dumpert.dmp`, created by `Outflank-Dumpert.exe`.

The Task Manager event remains included. Excluding Task Manager based only on its process name could suppress potentially relevant LSASS dump activity. This change demonstrates improved coverage in the inspected dataset, not a measured reduction in production false positives.

### Limitations

The assessment uses a controlled dataset. Authorization, operator intent, and the contents or purpose of the Task Manager dump could not be independently established.

## 10. Rule 3 Assessment - Rundll32 Comsvcs LSASS Dump

### Investigation findings

The dataset contained one Sysmon Event ID 1 Rundll32 process-creation event.

- Total Rundll32 events: 1
- Events containing `comsvcs.dll`: 1
- Events containing `MiniDump`: 1
- Events matching all rule conditions: 1

The observed command used `comsvcs.dll MiniDump` to create `lsass-comsvcs.dmp`. Its parent process was Windows PowerShell.

### Tuning decision

The existing rule was retained. The dataset contained no additional Rundll32 events against which a more selective condition could be evaluated. No measurable precision improvement could be established.

## 11. Rule 4 Assessment - LSASS Remote Thread Creation

### Investigation findings

The dataset contained 37 Sysmon Event ID 8 events targeting `lsass.exe`.

- Matching events: 37
- Unique source processes: 1
- Source: temporary executable under the user's local Temp directory
- Target: `C:\Windows\System32\lsass.exe`
- StartModule: `-` in all 37 events
- StartFunction: `-` in all 37 events
- StartAddress: identical across the observed events

The activity was consistent with the controlled Atomic Red Team LSASS credential-access scenario.

### Tuning decision

The existing rule was retained. Adding a requirement for missing module information or excluding the temporary executable would risk missing other relevant activity. The available dataset does not justify either change.

## 12. Rule 6 Assessment - Temporary-Directory LSASS Access

### Investigation findings

The dataset contained 38 Sysmon Event ID 10 events targeting `lsass.exe` from temporary-directory processes.

- Matching events: 38
- Unique source processes: 1
- Source: `C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe`
- GrantedAccess: `0x1fffff` in all 38 events
- Other access masks in this subset: 0

### Tuning decision

The existing rule was retained. All observed temporary-directory LSASS access events shared the same source and access mask. There was insufficient diversity in this subset to justify narrowing or broadening the selection safely.

No false-positive reduction is claimed.
