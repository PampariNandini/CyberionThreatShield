# Threat Hunt 1: Suspicious LSASS Access Investigation

## 1. Hunt Information

- Hunt ID: CT-HUNT-001
- Title: Investigation of Suspicious LSASS Process Access
- Platform: Windows
- Data Source: Splunk Attack Data
- Dataset Scenario: MITRE ATT&CK T1003.001 - LSASS Memory
- Hunt Type: Hypothesis-driven threat hunt
- Classification: Controlled lab simulation
- Status: Completed

## 2. Hypothesis

An executable running from a user-writable temporary directory may attempt to access the Local Security Authority Subsystem Service (LSASS) process with excessive permissions and create a remote thread.

Such behavior may indicate credential-dumping activity.

## 3. Objectives

- Identify processes accessing LSASS.
- Investigate unusual process access permissions.
- Identify remote thread creation targeting LSASS.
- Correlate process creation, file creation, and process termination events.
- Evaluate suspicious activity while considering legitimate administrative tools.

## 4. Data Sources

The investigation used the following telemetry:

| Event ID | Telemetry | Purpose |
|---|---|---|
| Sysmon 1 | Process Creation | Identify executable and command line |
| Sysmon 5 | Process Termination | Establish process termination |
| Sysmon 8 | Create Remote Thread | Identify remote thread creation |
| Sysmon 10 | Process Access | Investigate LSASS access |
| Sysmon 11 | File Create | Identify related file creation |

Dataset files:
- datasets/raw/windows-sysmon/windows-sysmon.log
- datasets/raw/windows-security/windows-security.log

## 5. Hunting Methodology

The investigation followed these steps:

1. Filter Sysmon Event ID 10 records targeting lsass.exe.
2. Group events by SourceImage and GrantedAccess.
3. Identify unusual executables and high-access permissions.
4. Examine Sysmon Event ID 8 for remote thread creation targeting LSASS.
5. Correlate process creation and termination events.
6. Review file creation activity associated with the suspicious executable.
7. Evaluate findings against the controlled Atomic Red Team scenario.

## 6. Hunting Queries

### Query 1: LSASS Process Access

- Event ID: `10`
- TargetImage ends with `\lsass.exe`

Purpose: Identify processes accessing LSASS.

### Query 2: Remote Thread Creation

- Event ID: `8`
- TargetImage ends with `\lsass.exe`

Purpose: Identify processes creating remote threads in LSASS.

### Query 3: Process Creation

- Event ID: `1`
- Image contains `\AppData\Local\Temp\`

Purpose: Identify executable launches from a user-writable temporary directory.

### Query 4: File Creation

- Event ID: `11`
- TargetFilename: `C:\Windows\Temp\wceaux.dll`

Purpose: Correlate file creation with suspicious process activity.

Note: These are generic investigation filters, not executable SIEM queries.

## 7. Findings

### Finding 1: LSASS Process Access

- Total Sysmon Event ID 10 events targeting LSASS: 163.
- Temporary executable access events: 38.
- GrantedAccess: 0x1fffff.
- Source:
  C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe
- Target: C:\Windows\system32\lsass.exe

Assessment: Suspicious process access observed in the controlled test dataset.

### Finding 2: Remote Thread Creation

- Total Sysmon Event ID 8 events targeting LSASS: 37.
- All 37 were associated with the same temporary executable.

Assessment: Consistent with the simulated credential-access scenario.

### Finding 3: Process Execution

Two process creation events were associated with the temporary executable.

First execution:
- C:\AtomicRedTeam\atomics\T1003.001\bin\wce.exe -o C:\Users\ADMINI~1\AppData\Local\Temp\wce-output.txt

Second execution:
- C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe -S

### Finding 4: Related File Creation

One Sysmon Event ID 11 event recorded creation of:

C:\Windows\Temp\wceaux.dll

### Finding 5: Process Termination

Two Sysmon Event ID 5 events recorded termination of processes associated with the temporary executable.

## 8. Event Summary

| Event ID | Observed Events | Description |
|---|---:|---|
| 1 | 2 | Process creation |
| 8 | 37 | Remote thread creation |
| 10 | 38 | LSASS process access |
| 11 | 1 | File creation |
| 5 | 2 | Process termination |
| Total | 80 | Correlated event records |

These are telemetry observations, not 80 separate attacks.

## 9. False Positive Considerations

LSASS access alone does not prove malicious activity.

Legitimate processes such as Windows services, Task Manager, and approved diagnostic tools may access LSASS.

Consider:
- Verify process path and digital signature.
- Review parent process and command line.
- Examine GrantedAccess values in context.
- Correlate process access with remote thread creation.
- Check whether activity is associated with approved security testing.
- Avoid alerting on every process that accesses LSASS.

## 10. MITRE ATT&CK Mapping

| Technique | ID | Relevance |
|---|---|---|
| OS Credential Dumping | T1003 | Credential-access behavior |
| LSASS Memory | T1003.001 | LSASS memory access |
| Process Injection | T1055 | Remote thread creation behavior |

T1055 is supporting behavioral context; remote thread creation alone does not establish successful process injection.

## 11. Detection Coverage

Relevant project rules:

- windows_lsass_credential_dumping.yml
- windows_lsass_remote_thread_creation.yml
- windows_lsass_dump_file_creation.yml
- windows_lsass_temp_directory_access.yml

These rules cover different parts of the observed behavior. Correlate their matches rather than treating them as independent confirmed attacks.

## 12. Hunt Conclusion

The investigation identified a sequence of events consistent with a controlled LSASS credential-access simulation involving a temporary executable.

Evidence includes:
- Repeated LSASS process access.
- Remote thread creation targeting LSASS.
- Temporary executable process creation.
- Related DLL file creation.
- Subsequent process termination.

The dataset is associated with an Atomic Red Team T1003.001 test scenario. It does not establish a real-world compromise or successful credential extraction.

## 13. Limitations

- Findings are based on a supplied test dataset.
- The dataset represents controlled security testing.
- Repeated telemetry events do not represent separate attacks.
- Successful credential extraction was not independently established.
- Production-system compromise was not established.

## 14. Recommendations

1. Monitor processes accessing LSASS with unusual permissions.
2. Correlate LSASS access with remote thread creation.
3. Investigate executable launches from temporary directories.
4. Review process ancestry and executable signatures.
5. Tune detections to reduce false positives.
6. Use multiple telemetry sources to validate suspicious activity.

---
