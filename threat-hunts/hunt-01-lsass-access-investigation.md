# Threat Hunt 1: LSASS Credential Access Investigation

## 1. Hunt Overview

- Hunt ID: CT-TH-001
- Title: Investigation of Suspicious LSASS Process Access
- Data source: Splunk Attack Data
- Telemetry: Windows Sysmon
- Primary event IDs: 1, 5, 8, 10, 11
- MITRE ATT&CK: T1003 - OS Credential Dumping
- Sub-technique: T1003.001 - LSASS Memory
- Hunt classification: Controlled lab activity investigation

## 2. Hypothesis

An executable operating from a temporary directory may attempt to access the Local Security Authority Subsystem Service (LSASS), create remote threads, and perform suspicious file operations consistent with credential-dumping behavior.

The investigation aims to identify unusual source processes accessing LSASS and correlate process access with surrounding endpoint telemetry.

## 3. Investigation Scope

The investigation focused on:

- Sysmon Event ID 1: Process creation.
- Sysmon Event ID 5: Process termination.
- Sysmon Event ID 8: CreateRemoteThread.
- Sysmon Event ID 10: Process access.
- Sysmon Event ID 11: File creation.

The primary dataset was collected from the Splunk Attack Data repository and includes an Atomic Red Team T1003.001 LSASS memory scenario.

## 4. Hunting Methodology

### Step 1: Identify LSASS process access

Sysmon Event ID 10 records were filtered for events where TargetImage referred to lsass.exe.

Results:
- Total LSASS process-access events: 163.
- svchost.exe: 101 events.
- Temporary-directory executable: 38 events.
- taskmgr.exe: 6 events.
- procdump64.exe: 4 events.
- procdump.exe: 2 events.
- Outflank-Dumpert.exe: 2 events.
- notprocdump64.exe: 2 events.
- notprocdump.exe: 1 event.
- Other Windows processes: remaining events.

### Step 2: Investigate suspicious temporary executable

A temporary executable was identified:

C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe

The executable was associated with:
- 38 Sysmon Event ID 10 records targeting LSASS.
- 37 Sysmon Event ID 8 remote-thread creation events targeting LSASS.
- 2 Sysmon Event ID 1 process-creation records.
- 1 Sysmon Event ID 11 file-creation record.
- 2 Sysmon Event ID 5 process-termination records.

The process-creation telemetry included the command:

C:\AtomicRedTeam\atomics\T1003.001\bin\wce.exe -o C:\Users\ADMINI~1\AppData\Local\Temp\wce-output.txt

A second process instance used the -S argument.

The file-creation event involved:

C:\Windows\Temp\wceaux.dll

### Step 3: Correlate the event timeline

The observed activity occurred on 2020-11-03.

The process-creation, LSASS process-access, remote-thread creation, file-creation, and process-termination events provide a correlated sequence consistent with the Atomic Red Team LSASS credential-access simulation.

The telemetry indicates simulated credential-dumping behavior. It does not independently establish successful credential extraction.

### Step 4: Examine other process-access activity

The investigation also examined Sysmon Event ID 10 events targeting:

C:\Windows\sysmon64.exe

Total events: 3,718.

Source distribution:
- svchost.exe: 3,703.
- taskmgr.exe: 5.
- lsass.exe: 4.
- services.exe: 4.
- csrss.exe: 2.

The dominant svchost.exe activity was repetitive. The smaller set of events included RPC-related call traces from LSASS and services.exe, Windows subsystem activity from csrss.exe, and Task Manager process inspection.

These events targeted the Sysmon process, not LSASS. They were excluded from the LSASS credential-access finding and did not justify a separate detection rule.

## 5. Detection Findings

The investigation identified a temporary-directory executable accessing LSASS with GrantedAccess 0x1fffff.

The same executable was associated with remote-thread creation targeting LSASS.

The correlation of process creation, process access, remote-thread creation, and file creation provides stronger evidence than any individual event alone.

The dataset also contained known credential-dumping tool names, including ProcDump and Outflank-Dumpert. These were treated as supporting detection evidence and not as proof of a separate real-world compromise.

## 6. False-Positive Considerations

Potential false-positive sources identified during the investigation:

- svchost.exe and other Windows service processes.
- Task Manager process inspection.
- Windows subsystem processes such as csrss.exe.
- Legitimate administrative and diagnostic utilities.
- High-access masks without suspicious process context.

Detection logic should correlate the target process, source process, access rights, file paths, and surrounding telemetry rather than alerting on a high-access mask alone.

The 3,718 events targeting sysmon64.exe were excluded from the LSASS finding because the target process was different.

## 7. Existing Detection Coverage

The following project rules provide coverage for the observed behavior:

| Rule | Detection |
|---|---|
| Rule 1 | Known credential-dumping tools accessing LSASS |
| Rule 3 | Rundll32 Comsvcs LSASS dump activity |
| Rule 4 | Remote thread creation targeting LSASS |
| Rule 5 | LSASS dump-file creation |
| Rule 6 | Temporary-directory executable accessing LSASS |

Rule 2 covers encoded PowerShell execution and is separate from the primary LSASS behavior investigated here.

## 8. MITRE ATT&CK Mapping

| Technique | Name | Relevance |
|---|---|---|
| T1003 | OS Credential Dumping | Primary behavior |
| T1003.001 | LSASS Memory | Primary sub-technique |
| T1055 | Process Injection | Remote-thread creation telemetry |

The mapping identifies relevant observed behavior; it does not claim that every technique was successfully executed beyond the available telemetry.

## 9. Hunt Conclusion

The hypothesis was supported by the collected telemetry.

A temporary-directory executable associated with an Atomic Red Team T1003.001 scenario generated repeated LSASS process-access events and remote-thread creation events.

The combined telemetry is consistent with controlled credential-dumping simulation activity.

No conclusion of real-world compromise or successful credential extraction is made.

The investigation also identified substantial background process-access activity against sysmon64.exe. This activity was examined separately and excluded from the LSASS finding.

## 10. Limitations

- The dataset represents controlled lab activity.
- Repeated events do not represent separate attacks.
- Process-access telemetry alone does not prove successful credential extraction.
- Some Windows processes legitimately access other processes.
- The investigation is limited to the available dataset and recorded telemetry.
- No live endpoint response or production compromise assessment was performed.

## 11. Deliverable Status

Threat Hunt 1 documents the hypothesis, investigation scope, event correlation, findings, false-positive considerations, detection coverage, ATT&CK mapping, and limitations.
