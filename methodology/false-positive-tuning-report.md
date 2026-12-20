# Cyberion ThreatShield - False-Positive Tuning Report

## 1. Document Overview

- Project: Cyberion ThreatShield
- Document ID: CT-DET-001
- Focus: Sigma detection-rule precision and false-positive assessment
- Data source: Splunk Attack Data
- Assessment environment: Controlled Windows security telemetry dataset
- Status: Expanded investigation of all 15 detection rules; three-rule production false-positive reduction requirement remains outstanding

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
| 1 - LSASS tool access | Overlapping filename matches | `contains` to `endswith` | Selector precision improved; no production FP reduction claimed |
| 2 - Encoded PowerShell | Automation and lab activity observed | No exclusion justified | Assessed; unchanged |
| 3 - Rundll32 Comsvcs | Controlled LSASS dump activity | No change justified | Assessed; unchanged |
| 4 - LSASS remote thread | 37 events from one temporary executable | No change justified | Assessed; unchanged |
| 5 - LSASS dump-file creation | Dumpert dump was previously missed | Added known-tool dump-file selection | Coverage improved; no production FP reduction claimed |
| 6 - Temporary-directory LSASS access | 38 events from one source process | No change justified | Assessed; unchanged |
| 7 - Public-directory network agent | One controlled Caldera agent process | No exclusion justified | Assessed; unchanged |
| 8 - Sysmon configuration tampering | Two registry changes from encoded PowerShell chain | No exclusion justified | Assessed; unchanged |
| 9 - Suspicious service ImagePath | One temporary WCE service executable | No exclusion justified | Assessed; unchanged |
| 10 - Public-directory network connection | One connection to the observed Caldera endpoint | No exclusion justified | Assessed; unchanged |
| 11 - PowerShell public executable staging | Two public-directory executable creations | No exclusion justified | Assessed; unchanged |
| 12 - Scheduled task creation | Two suspicious task-creation events | No exclusion justified | Assessed; unchanged |
| 13 - Service temporary executable | One SYSTEM-level WCE execution event | No exclusion justified | Assessed; unchanged |
| 14 - Credential-tool download | Four known-tool download events | No exclusion justified | Assessed; unchanged |
| 15 - Security log cleared | One verified Event ID 1102 record | No exclusion justified | Assessed; unchanged |

No three rules have yet demonstrated evidence-supported false-positive reduction. Rule 1 improved selector precision and Rule 5 improved dataset coverage; neither is counted as a verified production false-positive reduction.

## 7. Limitations

- The assessment uses a controlled dataset, not a production SOC alert corpus.
- Known lab activity does not represent every legitimate enterprise workload.
- A filename match does not prove malicious execution.
- Encoded PowerShell does not independently establish malicious intent.
- No production false-positive rate or precision metric has been calculated.
- Additional benign and malicious validation datasets are needed for stronger tuning conclusions.

## 8. Conclusion

The assessment reviewed all 15 Sigma rules using the available controlled Windows telemetry. Two changes were retained: Rule 1's suffix-based matching reduced overlapping filename-selector matches while retaining the 11 intended dataset events, and Rule 5's additional known-tool selection detected a previously missed Dumpert dump-file event.

These are selector-precision and detection-coverage improvements respectively. Neither establishes a measured reduction in production false-positive alerts.

Rules 2–15 were investigated using available event context. In each case, the evidence did not justify a safe exclusion or additional condition without risking relevant detection coverage. Controlled security-testing activity, administrative context, and a single observed event are not sufficient by themselves to classify an alert as a false positive.

The project requirement to tune at least three rules to reduce false positives remains outstanding. Further work requires representative benign enterprise telemetry, validated authorization context, and repeatable before-and-after testing. The project does not claim a production false-positive rate or precision improvement.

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


## 13. Rule 7 Assessment - Public-Directory Network Agent

### Investigation findings

The matching process-creation event showed:

- Image: `C:\Users\Public\splunkd.exe`
- Command line included `-socket 10.0.1.12:7010`, an HTTP endpoint, and `-contact tcp`.
- Parent process: Windows PowerShell.
- Parent command referenced `C:\caldera_manx_agent.ps1`.
- User: `NT AUTHORITY\SYSTEM`.

The observed process and command line are consistent with controlled Caldera agent activity in the dataset.

### Tuning decision

The rule was retained. No confirmed benign Public-directory network-agent execution was identified. Excluding the executable, SYSTEM account, or PowerShell parent would be too broad.

No false-positive reduction is claimed.

## 14. Rule 8 Assessment - Sysmon Configuration Tampering

### Investigation findings

Two Sysmon Event ID 13 registry modifications matched the rule:

- `MaxSize` was modified.
- `Retention` was modified.
- Both events originated from the observed encoded PowerShell activity chain.
- The account was `ATTACKRANGE\Administrator`.

The changes are consistent with the controlled security-monitoring tampering scenario. The available event context does not establish whether the changes were authorized.

### Tuning decision

The rule was retained. Administrator privileges and PowerShell parentage are not sufficient grounds for exclusion because both can occur during malicious activity.

No false-positive reduction is claimed.

## 15. Rule 9 Assessment - Suspicious Service ImagePath

### Investigation findings

One matching service registry modification was identified:

- Service: `WCESERVICE`
- Executable path: a temporary-directory executable.
- Modifying process: `C:\Windows\system32\services.exe`
- Observed timestamp: `2020-11-03 15:52:58.605`.

The executable and service activity are consistent with the controlled WCE service-execution scenario also observed during the Rule 13 investigation.

### Tuning decision

The rule was retained. Excluding `services.exe`, the observed service name, or SYSTEM-level activity without additional authorization evidence could hide suspicious service configuration changes.

No false-positive reduction is claimed.

## 16. Rule 10 Assessment - Public-Directory Unusual Network Connection

### Investigation findings

The dataset contained 31 Sysmon Event ID 3 network events. One matched the rule:

- Image: `C:\Users\Public\splunkd.exe`
- Destination: `10.0.1.12:7010`
- Initiated: `true`
- User: `NT AUTHORITY\SYSTEM`.

This connection is consistent with the controlled Caldera agent activity also observed during the Rule 7 investigation.

### Tuning decision

The rule was retained. The existing endpoint, port, executable, and initiated-connection conditions are already specific to the observed lab behavior. No benign connection to this endpoint was established.

The rule is environment-specific and requires local tuning before production deployment. No false-positive reduction is claimed.

## 17. Rule 11 Assessment - PowerShell Public-Executable Staging

### Investigation findings

Two Sysmon Event ID 11 matches were observed:

- `C:\Users\Public\splunkd.exe`
- `C:\Users\Public\sandcat.exe`

Both file-creation events recorded PowerShell as the process image. These files are consistent with the controlled Caldera-related activity observed in the dataset.

The available file-creation records do not independently prove subsequent execution or compromise.

### Tuning decision

The rule was retained. No confirmed benign executable-staging event was identified that would justify an exclusion. File creation alone should be interpreted as an investigation signal, not proof of execution.

No false-positive reduction is claimed.

## 18. Rule 12 Assessment - Suspicious Scheduled Task Creation

### Investigation findings

Two Sysmon Event ID 1 events matched the rule:

- Task `SoundIentifier` used a WMIC process-creation command referencing `C:\Users\Public\Disk101.ini` and an alternate data stream.
- Task `Disk Diag` launched `explorer.exe` with `C:\Users\Public\Weber0.js`.
- Both were created by `schtasks.exe` with `/Create`.
- Both recorded `cmd.exe` as the parent process.
- The account was `ATTACKRANGE\Administrator`.

The command lines contain suspicious task actions and Public-directory references. The available records do not independently establish task execution or operator intent.

### Tuning decision

The rule was retained. The task names and Administrator account are not safe exclusion criteria. No confirmed benign scheduled-task event was identified.

No false-positive reduction is claimed.

## 19. Rule 13 Assessment - Service Temporary Executable Execution

### Investigation findings

The test identified one matching Sysmon Event ID 1 event:

- Parent: `services.exe`
- Child: executable under the user's local temporary directory.
- User: `NT AUTHORITY\SYSTEM`
- File hash matched the expected WCE sample hash used by the test.

The event is consistent with controlled WCE service-execution activity.

### Tuning decision

The rule was retained. SYSTEM execution is expected for many services and does not establish benign intent. Excluding `services.exe` or SYSTEM activity would materially weaken the detection.

No false-positive reduction is claimed.

## 20. Rule 14 Assessment - PowerShell Credential-Access Tool Download

### Investigation findings

The test identified four PowerShell download events associated with known credential-access utilities:

- WCE
- ProcDump
- Outflank-Dumpert
- Mimikatz

Each match required a PowerShell process, a download-related command indicator, and a known tool indicator in the command line.

### Tuning decision

The rule was retained. The observed events are consistent with controlled security-testing activity. A download event does not prove that the downloaded utility was executed or that credentials were compromised.

No exclusions were justified by the available evidence. No false-positive reduction is claimed.

## 21. Rule 15 Assessment - Windows Security Audit Log Cleared

### Investigation findings

The external EVTX-ATTACK-SAMPLES test input contained one matching Event ID 1102 record.

The test verified:

- Security channel.
- Microsoft-Windows-Eventlog provider.
- Computer: `PC01.example.corp`.
- Subject account: `EXAMPLE\user01`.
- Timestamp: `2019-03-19 23:35:07.524200`.

The event confirms that the Windows Security audit log was cleared. It does not independently establish whether the action was malicious or authorized.

### Tuning decision

The rule was retained. Excluding the observed account or administrators without approved maintenance records would be unsafe.

The test currently depends on an external CSV at `/tmp/EVTX-ATTACK-SAMPLES/evtx_data.csv`, which is not included in the repository. Consequently, the test is not independently reproducible from the repository alone.

No false-positive reduction is claimed.

## 22. Overall False-Positive Reduction Requirement

The investigation of all 15 rules did not identify three rules with sufficient evidence to support safe false-positive-reduction changes.

The two existing changes have different purposes:

- Rule 1: selector precision improvement by replacing substring matching with suffix matching.
- Rule 5: detection-coverage improvement by adding known-tool dump-file detection.

Neither change is counted as a verified reduction in production false positives.

To complete the remaining requirement, the project needs representative benign enterprise telemetry, independently verified authorized activity, and repeatable before-and-after tests that demonstrate retained malicious coverage while reducing confirmed benign matches. Until that evidence is available, the three-rule false-positive-reduction requirement remains outstanding.


### Rule 15 external dataset validation update

The optional EVTX-ATTACK-SAMPLES CSV test was updated to evaluate all matching Security-channel Event ID 1102 records rather than restricting the test to a single EVTX filename. The external dataset contains 21 Security-channel Event ID 1102 records. The test now expects all 21 to satisfy the Rule 15 Event ID 1102 detection condition. This is dataset-specific validation, not a production detection-rate or false-positive-reduction measurement.

### Additional administrative-context regression tests (2026-12-20)

Added three synthetic regression cases to `scripts/test_powershell_encoded_sigma.py`:
- WMI administrative query: detected and flagged for analyst review.
- Ansible restart automation: detected and flagged for analyst review.
- NuGet provider installation: detected and flagged for analyst review.

Validation: 11/11 synthetic regression tests passed; Sigma validation reported zero errors, condition errors, or issues. The dataset evaluation reported 37 encoded-command matches across 417 Sysmon process events.

These synthetic cases validate rule behavior, not confirmed benign activity or measured false-positive reduction. No detection exclusions were introduced.
