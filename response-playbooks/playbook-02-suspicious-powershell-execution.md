# Response Playbook 2: Suspicious PowerShell Execution

## 1. Playbook Overview

- Playbook ID: CT-RP-002
- Project: Cyberion ThreatShield
- Category: Execution
- Platform: Windows
- Primary Data Sources: Sysmon and Windows PowerShell Operational Logs
- Related MITRE ATT&CK: T1059.001 - PowerShell
- Supporting Investigation Context: T1105 - Ingress Tool Transfer
- Severity: Medium to High, depending on evidence and impact.
- Response Type: Manual SOC investigation and incident response.

## 2. Objective

Provide SOC analysts with a structured procedure to investigate suspicious PowerShell execution, including encoded commands, Base64 operations, dynamic script execution, and download-related activity.

The objective is to determine whether the observed execution is malicious, authorized administration, software installation, or security-tool activity.

This is a manual response procedure. It does not perform automated SOAR actions.

## 3. Trigger Conditions

Initiate this playbook when one or more of the following conditions occur:

- A detection identifies PowerShell using -EncodedCommand or an encoded-command abbreviation.
- PowerShell uses FromBase64String or dynamically invokes a script block.
- PowerShell executes unusual or obfuscated command lines.
- PowerShell downloads or executes scripts from an unexpected source.
- An unusual parent process launches PowerShell.
- Multiple suspicious PowerShell indicators occur on the same endpoint.

Encoded commands and download activity are not inherently malicious. Validate the full execution context before escalating.

## 4. Initial Alert Triage

### Step 1: Collect alert information

Record:

- Alert timestamp and hostname.
- User account and logon context.
- PowerShell executable path and version, where available.
- Process ID and parent process ID.
- Full command line.
- Parent process name and path.
- Relevant Sysmon and PowerShell event identifiers.
- Associated network connections and destination domains.

### Step 2: Assign severity

| Severity | Criteria | Recommended Priority |
|---|---|---|
| Critical | Strong evidence of active compromise, credential theft, or harmful execution | P1 |
| High | Suspicious encoded execution with corroborating malicious behavior | P1 |
| Medium | Unusual execution requiring further investigation | P2 |
| Low | Verified authorized automation or administrative activity | P3 |

Use organizational severity definitions and business impact when assigning the final priority.

## 5. Evidence Collection and Preservation

Collect relevant telemetry, including:

- Sysmon Event ID 1: Process Creation.
- Sysmon Event ID 3: Network Connection, if enabled.
- Sysmon Event ID 11: File Create, when relevant.
- PowerShell Event ID 4103: Module Logging.
- PowerShell Event ID 4104: Script Block Logging.
- PowerShell Event ID 4100: Error-related records, when available.
- Windows Security process-creation and authentication events.
- EDR alerts and endpoint telemetry.
- Relevant DNS, proxy, firewall, and network logs.

Preserve original event records, timestamps, command lines, process metadata, and collected file hashes.

Follow organizational evidence-retention and chain-of-custody procedures.

## 6. Investigation Procedure

### Step 1: Inspect the command line

Review the complete PowerShell command line.

Look for:

- -EncodedCommand and abbreviated forms.
- FromBase64String.
- Invoke-Expression or dynamic script-block execution.
- Hidden or unusual execution options.
- Unexpected file paths.
- Commands that modify security settings or create persistence.

Do not classify a command as malicious based on one keyword alone.

### Step 2: Decode encoded commands safely

When an encoded command is available:

1. Preserve the original encoded value.
2. Decode a copy in an isolated analysis environment.
3. Determine the expected text encoding.
4. Review the decoded content without executing it.
5. Record the decoded command and its interpretation.
6. Identify downloads, file writes, process launches, or security-control changes.

Never execute an unknown decoded command on a production endpoint.

### Step 3: Examine process ancestry

Review Sysmon Event ID 1.

Determine:

- Which process launched PowerShell.
- Whether the parent process is expected.
- Whether the process belongs to an approved management tool.
- Whether the execution matches a known software installation or automation task.
- Whether the same user or process launched related commands.

Examples of legitimate context may include approved Ansible automation, Splunk components, package installation, and authorized security testing.

### Step 4: Investigate downloads and network activity

Where relevant, examine:

- Download URLs and destination domains.
- DNS resolution records.
- Proxy and firewall logs.
- Downloaded file names and hashes.
- File creation timestamps.
- Subsequent process execution.

A repository or download domain alone does not establish malicious activity. Verify the source, destination, content, and execution context.

### Step 5: Correlate the timeline

Build a timeline containing:

- PowerShell process creation.
- Encoded command execution.
- Script block and module logging.
- Network connections.
- File creation.
- Child process execution.
- Related authentication and endpoint alerts.

Determine whether the events form one suspicious activity chain or represent unrelated administrative operations.

## 7. False-Positive Assessment

Before escalating, investigate whether the activity is associated with:

- Approved configuration-management tools.
- Software installation and package providers.
- Splunk Universal Forwarder components.
- Authorized Atomic Red Team testing.
- Approved administrative scripts.
- Known enterprise automation.

Document the evidence supporting a benign classification. Do not suppress a detection solely because the executable is PowerShell.

## 8. Containment Recommendations

If malicious execution is supported by evidence:

1. Notify the incident response lead.
2. Follow the organization's endpoint isolation procedure where necessary.
3. Restrict affected accounts or sessions through approved identity procedures.
4. Block confirmed malicious destinations using approved network controls.
5. Prevent further execution of confirmed malicious files through authorized endpoint controls.
6. Preserve relevant process, script, file, and network evidence.
7. Coordinate containment actions with system owners.

Avoid terminating critical processes or deleting scripts before evidence is preserved, when operationally safe.

## 9. Eradication and Recovery

After containment:

- Remove confirmed malicious scripts and artifacts through approved procedures.
- Review scheduled tasks, services, startup entries, and other persistence mechanisms.
- Investigate potentially exposed credentials and rotate them when necessary.
- Revoke affected sessions or tokens where applicable.
- Restore modified security settings.
- Validate PowerShell logging and endpoint monitoring.
- Confirm that affected systems are functioning normally.
- Monitor for repeated suspicious execution.

## 10. Project Detection Rule Reference

Project rule:

- windows_powershell_encoded_command.yml

Detection purpose:

Identify PowerShell process creation events containing encoded-command indicators.

Validation status:

The Sigma rule passed syntax and metadata validation. Dataset testing identified matching encoded-command process events in the supplied lab telemetry.

The rule is project detection content and is not claimed to be deployed in a production SIEM.

## 11. Post-Incident Documentation

Record:

- Incident or investigation identifier.
- Affected hosts and accounts.
- Original and decoded command lines.
- Process ancestry.
- Relevant event identifiers.
- Network destinations and file hashes.
- Evidence supporting malicious or benign classification.
- Containment and recovery actions.
- Detection gaps and tuning recommendations.
- Final incident disposition.

## 12. Related Project Investigation

Threat Hunt: CT-TH-002 - PowerShell Execution and Suspicious Command-Line Investigation.

Incident Case: CT-IR-002 - PowerShell Execution Investigation.

The project dataset includes encoded commands associated with automation, package-provider installation, Splunk components, and Atomic Red Team setup. These observations do not establish a confirmed compromise.

## 13. Lessons Learned

- Encoded PowerShell commands require contextual analysis.
- Decoding should occur in a safe analysis environment without executing unknown content.
- Process ancestry helps distinguish administrative automation from suspicious execution.
- Network destinations and downloads require corroborating evidence.
- Different log sources may report different counts and must not be treated as equivalent unique events.
- Detection tuning should reduce false positives while retaining meaningful coverage.

## 14. References

- MITRE ATT&CK T1059.001: https://attack.mitre.org/techniques/T1059/001/
- MITRE ATT&CK T1105: https://attack.mitre.org/techniques/T1105/
- Microsoft PowerShell Logging: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging
- Sysmon documentation: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- NIST SP 800-61: Computer Security Incident Handling Guide.
