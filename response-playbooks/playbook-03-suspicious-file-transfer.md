# Response Playbook 3: Suspicious File and Tool Transfer

## 1. Playbook Overview

- Playbook ID: CT-RP-003
- Project: Cyberion ThreatShield
- Category: File and Tool Transfer
- Platform: Windows
- Primary Data Sources: Sysmon, PowerShell Operational Logs, DNS, Proxy and Firewall Logs
- Related MITRE ATT&CK: T1105 - Ingress Tool Transfer
- Supporting Investigation Context: T1059.001 - PowerShell
- Severity: Medium to High, depending on evidence and impact.
- Response Type: Manual SOC investigation and incident response.

## 2. Objective

Provide SOC analysts with a structured procedure to investigate unexpected file downloads, executable transfers, and suspicious tool delivery to Windows endpoints.

The playbook focuses on identifying the source, destination, file characteristics, execution behavior, and potential impact of transferred files.

A download or file transfer alone does not establish malicious activity. Investigation must consider the full execution context.

This is a manual response procedure. It does not perform automated SOAR actions.

## 3. Trigger Conditions

Initiate this playbook when one or more of the following conditions occur:

- An endpoint downloads an executable from an unexpected external source.
- PowerShell or another scripting interpreter retrieves files from an unusual destination.
- A newly downloaded file executes shortly after creation.
- An unexpected executable appears in a temporary or user-writable directory.
- Network telemetry identifies suspicious outbound connections associated with file retrieval.
- EDR or antivirus reports a suspicious downloaded artifact.
- Multiple file-transfer indicators appear alongside suspicious process execution.

Validate whether the activity is authorized before escalating.

## 4. Initial Alert Triage

### Step 1: Collect alert details

Record:

- Alert timestamp.
- Hostname and affected endpoint.
- User account and logon context.
- Source process and full executable path.
- Process ID and parent process ID.
- Command-line arguments.
- File name and creation path.
- File creation timestamp.
- Source URL or destination domain, where available.
- Network connection details.
- Related EDR or antivirus alerts.

### Step 2: Assign severity

| Severity | Criteria | Recommended Priority |
|---|---|---|
| Critical | Confirmed malicious file execution with evidence of active compromise or significant impact | P1 |
| High | Suspicious transfer followed by execution or other corroborating malicious activity | P1 |
| Medium | Unexpected transfer requiring additional validation | P2 |
| Low | Verified approved software download or administrative activity | P3 |

Use organizational severity definitions and business impact when assigning the final priority.

## 5. Evidence Collection and Preservation

Collect relevant evidence, including:

- Sysmon Event ID 1: Process Creation.
- Sysmon Event ID 3: Network Connection, if enabled.
- Sysmon Event ID 11: File Create.
- PowerShell Event ID 4103: Module Logging, when available.
- PowerShell Event ID 4104: Script Block Logging, when available.
- DNS query records.
- Proxy and firewall logs.
- EDR and antivirus detections.
- Downloaded file metadata and cryptographic hashes.
- Relevant browser or application download records, where authorized.

Preserve original event records, timestamps, file metadata, and collection details.

Follow organizational evidence-retention and chain-of-custody procedures. Do not execute suspicious files during evidence collection.

## 6. Investigation Procedure

### Step 1: Identify the transfer mechanism

Determine which process initiated the transfer.

Investigate:

- PowerShell download commands.
- Browser-based downloads.
- Approved software deployment tools.
- Command-line transfer utilities.
- Other applications responsible for retrieving files.

Review the complete command line and parent process.

### Step 2: Verify the source and destination

Examine:

- Source URL and domain.
- Destination IP address, where available.
- DNS resolution history.
- Proxy and firewall records.
- Whether the source is an approved software repository.
- Whether the destination is expected for the affected endpoint.

Do not classify a domain as malicious based only on its name or reputation result. Correlate it with file and process evidence.

### Step 3: Analyze the transferred file

Where authorized, collect:

- File name and full path.
- File size and type.
- SHA-256 hash.
- Digital signature and signer information.
- Creation and modification timestamps.
- Antivirus or EDR verdict.
- File reputation information from approved sources.

Use an isolated analysis environment for suspicious files. Do not execute unknown artifacts on production systems.

### Step 4: Determine whether the file executed

Review process-creation telemetry.

Identify:

- Whether the downloaded file was executed.
- Which user launched it.
- Its parent process.
- Its command-line arguments.
- Child processes created by it.
- Related network connections.
- Additional files or configuration changes.

A file being downloaded does not prove that it was executed.

### Step 5: Correlate the activity timeline

Build a timeline containing:

- Initial network request.
- DNS resolution.
- File transfer.
- File creation.
- File hash collection.
- Process execution, if present.
- Subsequent network connections.
- Related endpoint alerts.

Determine whether the events represent approved software installation, administrative activity, security testing, or suspicious behavior.

## 7. False-Positive Assessment

Check whether the activity is associated with:

- Approved software installation.
- Enterprise software deployment.
- Operating-system updates.
- Approved package managers.
- Authorized administrative scripts.
- Security-tool installation or updates.
- Controlled Atomic Red Team testing.

For the Cyberion ThreatShield investigation dataset, downloads and repository activity included package installation, Splunk-related components, and Atomic Red Team setup.

These observations must not automatically be classified as malicious.

Document the evidence supporting any benign determination.

## 8. Containment Recommendations

If evidence supports malicious file transfer or execution:

1. Notify the incident response lead.
2. Follow the organization's endpoint isolation procedure where necessary.
3. Block confirmed malicious URLs or domains through approved network controls.
4. Restrict access to confirmed malicious files using authorized endpoint controls.
5. Identify other endpoints that received the same file or contacted the same confirmed malicious destination.
6. Preserve relevant endpoint and network evidence.
7. Coordinate account restrictions with identity administrators if account compromise is suspected.

Do not block shared infrastructure or isolate critical systems without considering business impact and authorization.

## 9. Eradication and Recovery

After containment:

- Remove confirmed malicious files using approved procedures.
- Investigate and remove related persistence mechanisms.
- Review child processes and other artifacts created by the suspicious file.
- Reset affected credentials when compromise is established or reasonably suspected.
- Revoke affected sessions or tokens where applicable.
- Restore modified system settings.
- Validate endpoint protection and network monitoring.
- Restore affected systems through trusted recovery procedures when required.
- Monitor for repeated connections or file delivery.

## 10. Post-Incident Validation

Verify:

- Confirmed malicious files are contained or removed.
- Related endpoints have been investigated.
- Confirmed malicious destinations are handled through approved controls.
- No related suspicious execution or persistence remains.
- Endpoint and network monitoring are functioning.
- Evidence and response actions are documented.
- Detection gaps and tuning opportunities are recorded.

## 11. Detection and Investigation References

Relevant project investigation content:

- windows_powershell_encoded_command.yml
- CT-TH-002 - PowerShell Execution and Suspicious Command-Line Investigation.
- CT-IR-002 - PowerShell Execution Investigation.

The existing PowerShell rule detects encoded-command indicators. It is not a dedicated file-transfer detection rule.

No dedicated file-transfer Sigma rule is claimed as completed by this playbook.

## 12. Lessons Learned

- File-transfer activity must be correlated with process and network telemetry.
- File hashes and digital signatures help support artifact investigation.
- A download does not automatically establish execution or compromise.
- Approved software repositories and automation can generate similar telemetry.
- Process ancestry helps identify the application responsible for a transfer.
- Investigation findings should guide future detection engineering and false-positive tuning.

## 13. Project Scope and Limitations

This document is a manual SOC response procedure.

The project dataset contains download-related indicators associated with software installation, Splunk components, and lab setup. It does not establish a confirmed malicious file transfer or real-world compromise.

The playbook does not claim automated response, production deployment, or dedicated file-transfer detection coverage.

## 14. References

- MITRE ATT&CK T1105: https://attack.mitre.org/techniques/T1105/
- MITRE ATT&CK T1059.001: https://attack.mitre.org/techniques/T1059/001/
- Sysmon documentation: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Microsoft PowerShell Logging: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging
- NIST SP 800-61: Computer Security Incident Handling Guide.
