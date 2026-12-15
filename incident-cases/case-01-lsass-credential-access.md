# Incident Case 01: Simulated LSASS Credential Access

## 1. Case Overview

- Case ID: CT-IR-001
- Title: Simulated LSASS Credential Access Using Temporary Executable
- Data source: Splunk Attack Data
- ATT&CK technique: T1003.001 - LSASS Memory
- Severity: High (lab investigation classification)
- Status: Investigated - Controlled Lab Activity
- Investigation date: 2020-11-03 dataset activity

## 2. Executive Summary

Sysmon telemetry records a temporary executable interacting with
the Local Security Authority Subsystem Service (LSASS).

The activity includes process creation, repeated LSASS process
access, remote thread creation, DLL file creation, and process
termination.

The observed behavior is consistent with the Atomic Red Team
T1003.001 simulated credential-dumping scenario.

This is controlled lab activity and is not evidence of a
confirmed real-world compromise.

## 3. Key Evidence

Temporary executable:

C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe

Observed telemetry:

| Sysmon Event ID | Description | Observed events |
|---|---|---:|
| 1 | Process creation | 2 |
| 8 | Remote thread creation | 37 |
| 10 | Process access targeting LSASS | 38 |
| 11 | File creation | 1 |
| 5 | Process termination | 2 |
| Total | | 80 |

## 4. Event Timeline

All events occurred on 2020-11-03.

| Timestamp | Event | Observation |
|---|---|---|
| 15:52:58.591 | Process creation | Temporary executable launched with WCE output-file arguments |
| 15:52:58.621 | LSASS access and remote thread | Temporary executable interacts with LSASS |
| 15:52:58.621 | File creation | wceaux.dll created under Windows Temp |
| 15:52:58.621 | Process creation | Second process instance launched with -S |
| 15:52:58.637–15:52:59.231 | Repeated activity | LSASS access and remote thread events |
| 15:52:59.247 | Process termination | Both observed process instances terminate |

## 5. Technical Findings

### Process execution

The first process event records the temporary executable with
the command line:

C:\AtomicRedTeam\atomics\T1003.001\bin\wce.exe -o C:\Users\ADMINI~1\AppData\Local\Temp\wce-output.txt

Its recorded parent image is wce.exe.

A second process instance uses the -S argument and has
services.exe as its recorded parent.

### LSASS interaction

- 38 Sysmon Event ID 10 records target LSASS.
- The observed GrantedAccess value is 0x1fffff.
- 37 Sysmon Event ID 8 records remote thread creation targeting LSASS.

### File creation

Sysmon Event ID 11 records creation of:

C:\Windows\Temp\wceaux.dll

### Process termination

Two Sysmon Event ID 5 records show termination of the
temporary executable's two observed process instances.

## 6. Detection Coverage

The investigation supports the following project detections:

- Rule 1: Known credential-dumping tool accessing LSASS.
- Rule 4: Remote thread creation targeting LSASS.
- Rule 5: LSASS dump-file creation (separate supporting dataset evidence).
- Rule 6: Temporary-directory process accessing LSASS.

The Event ID 11 DLL creation is supporting evidence and is
not independently classified as malicious.

## 7. MITRE ATT&CK Mapping

- Tactic: Credential Access
- Technique: T1003 - OS Credential Dumping
- Sub-technique: T1003.001 - LSASS Memory

## 8. Investigation Limitations

- The dataset represents a controlled Atomic Red Team scenario.
- Repeated telemetry events do not necessarily represent separate attacks.
- Process and event correlations are based on the available Sysmon fields.
- The investigation does not establish successful credential extraction.
- No real-world victim compromise is claimed.

## 9. Conclusion

The correlated Sysmon events demonstrate simulated LSASS
credential-access behavior in the supplied lab dataset.

Multiple telemetry types provide useful detection coverage
and support the project's LSASS-focused Sigma rules.

The case demonstrates how process creation, process access,
remote thread creation, file creation, and process termination
can be correlated during a security investigation.
