# Cyberion ThreatShield
## Detection Engineering & Threat Hunting Platform

**Project Code:** CDL-DET-V2
**Track:** Detection Engineering
**Status:** Core deliverables implemented; final review in progress

## Project Overview

An evidence-based detection engineering and threat hunting project focused on Windows security telemetry, Sigma detection rules, MITRE ATT&CK mapping, incident investigation, and response documentation.

The repository also includes a local Streamlit dashboard for exploring detection rules, ATT&CK coverage, validation information, and documented SOC investigations.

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

Python, Sigma CLI, Streamlit, pandas, Sysmon, Windows Security event logs, MITRE ATT&CK, Splunk Attack Data, Git, and GitHub.

## Repository Structure

- `detection-rules/` — 15 Sigma rules
- `scripts/` — analysis and test scripts
- `datasets/` — dataset documentation
- `threat-hunts/` — two threat hunting reports
- `incident-cases/` — two investigation cases
- `response-playbooks/` — three response playbooks
- `attack-coverage/` — MITRE ATT&CK coverage matrix
- `ioc-research/` — IOC research
- `methodology/` — data dictionary and tuning assessment
- `reports/` — executive report
- `presentation/` — final presentation
- `dashboard/` — local Streamlit dashboard

## Installation

### Requirements

- Python 3.14.4 or a compatible Python environment
- pip
- Git
- Linux, WSL Ubuntu, or another supported Python environment

### Setup

Clone the repository:

```bash
git clone https://github.com/PampariNandini/CyberionThreatShield.git
cd CyberionThreatShield
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python3 -m pip install -r requirements.txt
```

## Running the Dashboard

From the repository root, with the virtual environment activated:

```bash
streamlit run dashboard/app.py
```

The dashboard provides:

- Security operations overview
- Sigma detection rule inventory
- MITRE ATT&CK coverage visualization
- SOC investigation workbench
- Validation center
- Investigation report preview and Markdown export

Investigation notes are stored locally and are not intended as a production case-management backend.

## Validation

Validate the Sigma rules:

```bash
sigma check detection-rules/*.yml
```

Run the Python test scripts:

```bash
for f in scripts/test_*.py; do python3 "$f" || break; done
```

Run the consolidated test runner:

```bash
python3 scripts/run_all_tests.py
```

The Rule 15 test depends on an external EVTX-ATTACK-SAMPLES CSV file that is not included in this repository. Review its test output and dataset requirements when reproducing the complete test suite.

## False-Positive Assessment and Limitations

All 15 rules were investigated and documented. Rule 1 received a selector-precision improvement, and Rule 5 received expanded dump-file coverage. These changes are not measured production false-positive reductions.

The requirement to demonstrate false-positive reduction in at least three rules remains outstanding because available telemetry does not establish sufficient benign activity to justify safe exclusions.

The analysis uses controlled security telemetry and does not establish production SOC precision, recall, or false-positive rates. Dataset matches do not independently establish malicious intent.

A validated Sigma rule does not mean it has been deployed in a production SIEM. Custom Python matching scripts are not equivalent to full SIEM rule execution.

## Project Scope

Detection engineering, threat hunting, telemetry analysis, investigation documentation, and response guidance. The included dashboard is a local project tool; this repository does not provide a production SIEM deployment, live AWS integration, or automated SOAR response execution.

## Dashboard Screenshots

### Security Operations Overview
![Cyberion Overview](docs/screenshots/overview.png)

### Detection Rules
![Detection Rules](docs/screenshots/detection-rules.png)

### MITRE ATT&CK Coverage
![MITRE ATT&CK](docs/screenshots/mitre-attack.png)

### SOC Investigation
![SOC Investigation](docs/screenshots/soc-investigation.png)

## Demonstration Workflow

1. Review the Windows telemetry datasets.
2. Inspect the Sigma detection rules.
3. Validate rules using `sigma check detection-rules/`.
4. Run Python tests using `python3 scripts/run_all_tests.py`.
5. Review MITRE ATT&CK technique mappings.
6. Examine documented security investigations in the SOC dashboard.

## Validation Limitations

- The optional external EVTX-ATTACK-SAMPLES CSV test requires an external dataset.
- Measurable false-positive reduction across three rules has not yet been established using sufficient benign telemetry.
- This project is a local detection engineering and threat hunting platform, not a production SIEM.
