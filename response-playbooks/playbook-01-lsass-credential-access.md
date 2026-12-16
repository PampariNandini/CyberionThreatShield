# Response Playbook 1: Suspected LSASS Credential Access

## 1. Playbook Overview

- Playbook ID: CT-RP-001
- Project: Cyberion ThreatShield
- Category: Credential Access
- Platform: Windows
- Primary Data Source: Sysmon
- Related MITRE ATT&CK: T1003.001 - OS Credential Dumping: LSASS Memory
- Supporting Technique: T1055 - Process Injection
- Severity: High; Critical when corroborated by strong evidence of credential theft or active compromise.
- Response Type: Manual SOC investigation and incident response.

## 2. Objective

Provide SOC analysts with a structured procedure to investigate suspected unauthorized access to the Local Security Authority Subsystem Service (LSASS).

The playbook covers alert validation, evidence preservation, investigation, containment, recovery, and documentation.

This is a manual response procedure. It does not execute automated containment or SOAR actions.

## 3. Trigger Conditions

Initiate this playbook when one or more of the following conditions occur:

- A Sigma alert identifies a suspicious process accessing lsass.exe.
- A process from a temporary directory accesses LSASS with suspicious permissions.
- Sysmon Event ID 8 records remote-thread creation targeting LSASS.
- A process creates a file with an LSASS-related memory dump name.
- Rundll32 executes comsvcs.dll with MiniDump-related arguments.
- Multiple LSASS-related indicators appear within a short investigation window.

A single indicator must be investigated in context. It does not automatically prove credential theft.

## 4. Initial Alert Triage

### Step 1: Validate the alert

Collect:

- Alert timestamp.
- Hostname and affected endpoint.
- Source process name and full path.
- Process ID and parent process ID.
- Command-line arguments.
- Target process.
- Granted access permissions.
- User account and logon context.
- Related Sysmon event identifiers.

### Step 2: Assign severity

| Severity | Criteria | Recommended Priority |
|---|---|---|
| Critical | Multiple strong indicators with evidence of active credential compromise or unauthorized access | P1 |
| High | Suspicious LSASS access combined with unusual process behavior or dump-file activity | P1 |
| Medium | One suspicious indicator without sufficient corroborating evidence | P2 |
| Low | Activity explained by an authorized administrative or diagnostic operation | P3 |

Severity should be adjusted based on organizational context and available evidence.

## 5. Evidence Collection and Preservation

Collect relevant telemetry before taking disruptive actions, when safe and operationally possible.

Recommended evidence:

- Sysmon Event ID 1: Process Creation.
- Sysmon Event ID 5: Process Termination.
- Sysmon Event ID 8: Create Remote Thread.
- Sysmon Event ID 10: Process Access.
- Sysmon Event ID 11: File Create.
- Sysmon Event ID 13: Registry Value Set, when relevant.
- Windows Security authentication and process-creation events.
- EDR alerts and endpoint investigation records.
- Relevant process ancestry and command-line information.
- File metadata and cryptographic hashes of suspicious artifacts, where authorized.

Record collection timestamps, host identifiers, analyst details, and evidence locations.

Preserve original evidence and maintain an audit trail. Follow organizational evidence-handling and retention procedures.

## 6. Investigation Procedure

### Step 1: Examine the source process

Determine:

- Whether the executable is expected and approved.
- Whether it is running from a temporary or unusual directory.
- Whether its digital signature and hash are trustworthy.
- Whether its parent process is expected.
- Whether the command line indicates dumping or process manipulation.

### Step 2: Examine LSASS access

Review Sysmon Event ID 10.

Investigate:

- SourceImage.
- TargetImage.
- GrantedAccess.
- CallTrace.
- Process ID and timestamp.
- Related events from the same source process.

Do not treat every LSASS access event as malicious. Windows components and authorized diagnostic tools can access processes legitimately.

### Step 3: Examine remote-thread activity

Review Sysmon Event ID 8.

Determine whether the source process created a remote thread targeting LSASS and whether the activity correlates with suspicious process access.

### Step 4: Check for dump-file creation

Review Sysmon Event ID 11 and relevant file-system telemetry.

Look for suspicious files associated with LSASS memory dumping. Verify the creator process, path, timestamp, and file metadata.

A filename alone is not sufficient evidence.

### Step 5: Correlate the timeline

Build a chronological timeline of:

- Process creation.
- LSASS access.
- Remote-thread activity.
- File creation.
- Process termination.
- Related authentication and endpoint alerts.

Determine whether the events represent one correlated activity sequence or unrelated background activity.

## 7. Containment Recommendations

If evidence supports active credential theft:

1. Notify the incident response lead.
2. Follow the organization's endpoint isolation procedure.
3. Restrict suspicious account activity according to approved identity-response procedures.
4. Prevent further execution of confirmed malicious artifacts using approved endpoint controls.
5. Preserve relevant logs and forensic evidence.
6. Coordinate credential rotation or reset through authorized identity administrators.

Do not terminate critical Windows processes or delete suspected evidence without following approved incident-response procedures.

Containment decisions must consider business impact and evidence-preservation requirements.

## 8. Eradication and Recovery

After the incident is contained:

- Remove confirmed malicious artifacts through approved procedures.
- Review persistence mechanisms and related unauthorized changes.
- Validate endpoint security controls.
- Reset affected credentials when compromise is established or reasonably suspected.
- Revoke exposed sessions or tokens where applicable.
- Confirm that affected endpoints are patched and monitored.
- Restore systems using trusted recovery procedures when necessary.

## 9. Post-Incident Validation

Verify:

- No further suspicious LSASS access alerts occur.
- No unauthorized processes or persistence mechanisms remain.
- Affected credentials and sessions have been addressed.
- Endpoint monitoring is functioning.
- Relevant detection rules are enabled in the organization's SIEM or EDR environment.
- Evidence and response actions are documented.

## 10. Project Detection Rule References

The following Cyberion ThreatShield Sigma rules support investigation:

| Rule | Investigation Purpose |
|---|---|
| windows_lsass_credential_dumping.yml | Suspicious credential-dumping tools accessing LSASS |
| windows_lsass_dump_file_creation.yml | LSASS-related dump-file creation |
| windows_lsass_remote_thread_creation.yml | Remote-thread creation targeting LSASS |
| windows_lsass_temp_directory_access.yml | LSASS access from temporary directories |
| windows_rundll32_comsvcs_lsass_dump.yml | Rundll32 comsvcs MiniDump activity |

These rules have passed Sigma validation. They are project detection content and are not claimed to be deployed in a production SIEM.

## 11. Lessons Learned

- Correlating multiple Sysmon event types improves investigation context.
- Process ancestry and command-line arguments help distinguish suspicious behavior from legitimate administration.
- LSASS access alone does not establish credential theft.
- Temporary-directory execution combined with suspicious LSASS access warrants investigation.
- Evidence preservation should precede disruptive response actions when operationally safe.
- Detection rules should be tuned to reduce false positives without weakening coverage.

## 12. Related Project Investigation

Threat Hunt: CT-TH-001 - LSASS Access Investigation.

Incident Case: CT-IR-001 - Simulated LSASS Credential Access.

The project dataset contains controlled Atomic Red Team activity. It does not establish a real-world compromise or successful unauthorized credential extraction.

## 13. References

- MITRE ATT&CK T1003.001: https://attack.mitre.org/techniques/T1003/001/
- MITRE ATT&CK T1055: https://attack.mitre.org/techniques/T1055/
- Sysmon documentation: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- NIST SP 800-61: Computer Security Incident Handling Guide.
