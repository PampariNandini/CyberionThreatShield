# Threat Hunt 2: PowerShell Execution and Suspicious Command-Line Investigation

## 1. Hunt Overview

- Hunt ID: CT-TH-002
- Data source: Splunk Attack Data
- Telemetry: Windows Sysmon and PowerShell operational logs
- Primary focus: PowerShell execution, encoded commands, process relationships and network-related activity
- Related MITRE ATT&CK techniques:
  - T1059.001 - PowerShell
  - T1105 - Ingress Tool Transfer (investigative context only)

## 2. Hypothesis

Encoded PowerShell commands, Base64 decoding, command execution and download activity may be used to conceal malicious actions.

The hunt investigates whether these indicators are associated with suspicious process relationships or network activity, while distinguishing legitimate automation and lab setup operations.

## 3. Investigation Scope

The investigation examined:

- Sysmon Event ID 1 process creation.
- PowerShell encoded-command activity.
- Parent-child process relationships.
- PowerShell operational log indicators.
- DNS activity associated with PowerShell processes.
- Download-related command indicators.

## 4. PowerShell Indicator Analysis

The PowerShell log analysis script reported:

| Indicator | Occurrences |
|---|---:|
| EncodedCommand | 75 |
| FromBase64String | 114 |
| Invoke-Expression | 1 |
| DownloadFile | 4 |
| DownloadString | 0 |

A separate Sysmon Event ID 1 analysis reported:
- Total process creation events: 417.
- PowerShell-related process events: 100.
- Encoded-command process events in the earlier broad extraction: 55.

A subsequent focused extraction inspected Sysmon Event ID 1 records for PowerShell images with `-EncodedCommand` or `-enc` in the command line. It identified 37 matching process-creation events:
- Parent process `powershell.exe`: 19 events.
- Parent process `cmd.exe`: 18 events.
- User context: `ATTACKRANGE\\Administrator`.
- Observed UTC time range: 2020-11-03 15:50:19 to 15:53:05.

The focused extraction used an explicit command-line filter and XML `System/TimeCreated` timestamp attribute. Its 37-event result is distinct from the earlier 55-event broad extraction; the two counts should not be combined or treated as equivalent. Parent-process identity provides context, not proof of malicious or benign intent.

## 5. Encoded Command Investigation

Several encoded PowerShell entries contained a wrapper pattern involving:

- Changing the console code page.
- Reading input.
- Splitting a supplied payload.
- Creating and invoking a script block.

This pattern is consistent with automation-style command execution. The wrapper alone does not establish malicious intent.

Another decoded command included StrictMode configuration and a system restart command with the message:

"Reboot initiated by Ansible"

This provides context for identifying legitimate automation activity in the dataset.

## 6. Process Relationship Investigation

The investigation identified PowerShell-related activity associated with:

- Splunk Universal Forwarder processes.
- Package-provider installation.
- Atomic Red Team installation.
- Ansible-triggered system restart.

Examples of Splunk process relationships included:

splunkd.exe
  └── splunk-powershell.exe

The Splunk-related executable activity should not be classified as malicious solely because it involves PowerShell.

Earlier process analysis also associated package-provider installation with PowerShell encoded commands and Atomic Red Team installation with repository downloads.

## 7. Network and Download Activity

Earlier DNS analysis identified PowerShell queries involving:

- onegetcdn.azureedge.net
- raw.githubusercontent.com
- github.com
- codeload.github.com
- www.powershellgallery.com
- psg-prod-eastus.azureedge.net

The investigation associated some of this activity with package-provider setup and Atomic Red Team installation.

DownloadFile indicators were also observed in the PowerShell log analysis. Earlier review found installer-related download activity, including Splunk/NXLog setup context.

No DownloadString matches were reported by the indicator analysis.

A domain lookup or download indicator alone is insufficient to establish malicious activity. Process context and command purpose must be considered.

## 8. Findings

The investigation identified multiple encoded PowerShell commands and Base64-related references.

The available decoded examples and surrounding process context included automation, package installation, Splunk activity and Atomic Red Team lab setup.

The evidence reviewed does not establish that these encoded commands represent a confirmed compromise.

The investigation did not identify a sufficiently distinct, independently supported behavior to justify an additional Sigma rule beyond the existing encoded PowerShell detection.

## 9. False-Positive Considerations

Potential legitimate sources include:

- Splunk Universal Forwarder scripts.
- Ansible automation.
- PowerShell package-provider installation.
- Atomic Red Team installation and setup.
- Software installer downloads.
- Administrative scripts using encoded command wrappers.

Encoded commands, Base64 decoding and download indicators should be evaluated with parent process, command content, destination, execution context and surrounding events.

## 10. Existing Detection Coverage

The project already includes:

windows_powershell_encoded_command.yml

This rule detects encoded PowerShell process-creation command lines.

Threat Hunt 2 complements the rule by investigating execution context, parent-child relationships and related network activity rather than simply duplicating the encoded-command indicator.

## 11. MITRE ATT&CK Mapping

| Technique | Name | Relevance |
|---|---|---|
| T1059.001 | PowerShell | PowerShell execution |
| T1105 | Ingress Tool Transfer | Investigative context for observed downloads |

The mappings represent relevant investigative techniques and do not establish confirmed malicious execution.

## 12. Hunt Conclusion

The hypothesis was partially supported: encoded PowerShell and Base64-related activity were present in the dataset.

However, contextual investigation associated several observed commands with legitimate automation, package installation, Splunk operations and controlled Atomic Red Team setup.

No confirmed compromise was established from the reviewed evidence.

The hunt demonstrates why encoded-command indicators require contextual analysis and why detections should be tuned to reduce false positives.

## 13. Limitations

- Indicator counts represent script-specific matches, not necessarily unique events.
- PowerShell operational logs and Sysmon process-creation logs use different counting methods.
- Some command content was available only as partial encoded strings in the analysis output.
- DNS and download activity does not independently prove malicious transfer.
- The dataset represents controlled lab activity and not a live production incident.
- No successful compromise was established.

## 14. Deliverable Status

Threat Hunt 2 documents the hypothesis, data sources, indicator analysis, decoded command context, process relationships, network observations, false-positive considerations, existing detection coverage, ATT&CK mapping and limitations.
