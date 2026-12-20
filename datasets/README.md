# Dataset Documentation

## Purpose

This directory contains the Windows event-log data used for local detection-rule testing, threat hunting, and investigation activities in Cyberion ThreatShield.

## Available local datasets

| Directory | File | Observed format |
|---|---|---|
| `raw/windows-powershell/` | `windows-powershell.log` | PowerShell Operational event-log text export |
| `raw/windows-scheduled-task/` | `windows-sysmon.log` | Sysmon XML event records |
| `raw/windows-security/` | `windows-security.log` | Windows Security event-log text export |
| `raw/windows-sysmon/` | `windows-sysmon.log` | Sysmon XML event records |

The files are local research inputs. Their contents and original source metadata should be consulted before making claims about collection environment, provenance, or licensing.

## Storage and version control

Raw `.log` files are excluded from Git by the repository-wide `*.log` rule. This keeps large telemetry files out of the source repository.

The directory structure is retained with `.gitkeep` placeholders. A fresh clone will therefore contain the folder structure but will not automatically contain the raw log files.

To reproduce local tests that depend on these files, obtain the authorized source datasets and place the files in the paths listed above. Do not commit sensitive or restricted telemetry.

## Processing and validation

- Preserve original raw files when possible.
- Use the project scripts to parse and analyze the relevant event records.
- Keep raw inputs separate from processed outputs.
- Do not treat a rule match as proof of a successful compromise.
- Record dataset source, collection method, date, and licensing information when those details are available.

## Known data limitation

The external EVTX-ATTACK-SAMPLES CSV required by the Rule 15 test is not currently included in this repository. That test therefore requires the separately obtained dataset before it can be reproduced.

## Directory structure

- `raw/` — local raw event-log inputs.
- `processed/` — space for derived or normalized data.
- `data_dictionary/` — dataset and field documentation.
