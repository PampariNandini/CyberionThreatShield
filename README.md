# Cyberion ThreatShield
## Detection Engineering & Threat Hunting Platform

**Project Code:** CDL-DET-V2
**Track:** Detection Engineering
**Status:** Core deliverables implemented; final validation completed

## Project Overview
An evidence-based detection engineering and threat hunting project focused on Windows security telemetry, Sigma detection rules, MITRE ATT&CK mapping, incident investigation, and response documentation.

## Key Deliverables

| Deliverable | Count / Status |
|---|---:|
| Sigma detection rules | 15 |
| Python test scripts | 15 |
| MITRE ATT&CK technique entries | 24 |
| Directly detected techniques | 9 |
| Threat hunt reports | 2 |
| Incident investigation cases | 2 |
| Incident response playbooks | 3 |
| IOC research report | Completed |
| Data dictionary | Completed |
| False-positive assessment | 15 rules reviewed |
| Executive report | Completed |
| Final presentation | Completed |

## Detection Coverage
- LSASS access and credential-dumping indicators
- Suspicious PowerShell execution
- Credential-access tool downloads
- Public-directory executable staging
- Suspicious service execution and ImagePath modification
- Scheduled task creation
- Sysmon configuration tampering
- Unusual network connections
- Windows Security audit-log clearing

## Technology Stack
Python, Sigma, Sysmon, Windows Security event logs, MITRE ATT&CK, Splunk Attack Data, Git, and GitHub.

## Repository Structure
- `detection-rules/` — 15 Sigma rules
- `scripts/` — analysis and test scripts
- `datasets/` — dataset documentation
- `threat-hunts/` — two threat hunting reports
- `incident-cases/` — two investigation cases
- `response-playbooks/` — three response playbooks
- `attack-coverage/` — MITRE ATT&CK matrix
- `ioc-research/` — IOC research
- `methodology/` — data dictionary and tuning report
- `reports/` — executive report
- `presentation/` — final presentation

## Validation
The final local audit reported:
- 15 Sigma rules validated.
- Zero Sigma validation errors, condition errors, or issues.
- 15 Python test scripts passed in the previous complete audit.
- Zero Python test failures in that audit.

Run Sigma validation with `sigma check detection-rules/*.yml`.

Run the Python test scripts with `for f in scripts/test_*.py; do python3 "$f" || break; done`.

## False-Positive Assessment and Limitations
All 15 rules were investigated and documented. Rule 1 received a selector-precision improvement, and Rule 5 received expanded dump-file coverage. These are not measured production false-positive reductions.

The requirement to demonstrate false-positive reduction in at least three rules remains outstanding because available telemetry does not establish sufficient benign activity to justify safe exclusions.

The analysis uses controlled security telemetry and does not establish production SOC precision or false-positive rates.

The Rule 15 test depends on an external EVTX-ATTACK-SAMPLES CSV file that is not included in this repository.

## Project Scope
Detection engineering, threat hunting, telemetry analysis, investigation documentation, and response guidance. This is not a custom application or automated response platform.
