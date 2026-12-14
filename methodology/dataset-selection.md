# Dataset Selection and Provenance

Project: Cyberion ThreatShield

## 1. Primary Source

Splunk Attack Data
https://github.com/splunk/attack_data

## 2. Selected Attack Scenario

MITRE ATT&CK T1003.001
OS Credential Dumping: LSASS Memory

## 3. Telemetry Sources

1. Windows Sysmon
2. Windows Security
3. Windows PowerShell

## 4. Acquired Dataset Files

| File | Size (bytes) |
|---|---:|
| windows-sysmon.log | 14,235,927 |
| windows-security.log | 8,480 |
| windows-powershell.log | 8,568,252 |

## 5. Collection Method

Public Windows security telemetry was downloaded from the
Splunk Attack Data repository.

The files are retained in datasets/raw/ for analysis.

## 6. Initial Validation

- Sysmon: 7,956 XML events parsed successfully.
- Windows Security: plain-text event export containing
  Event ID 4688 records.
- Windows PowerShell: plain-text PowerShell operational
  event export containing Event IDs 4103 and 4104.

The different log formats require separate parsing methods.

## 7. Analysis Performed

- Sysmon process-access event analysis.
- LSASS access investigation.
- PowerShell encoded-command investigation.
- Process-creation event inspection.
- Initial Sigma detection-rule testing.

## 8. Data Integrity

SHA-256 hashes:

- Sysmon: a1905850598f1e943708c3329190e29c6cb046389c1575cb2afd6369b5f269f1
- Windows Security: 962debff1935335a6c6396a19d778127af1316b964226ba4427fae4fb9c9361b
- PowerShell: 93ce15580ad5bb985371dd3a8eb8741c0b0231d36f464265fc5d0645d2636b45

## 9. Limitations

- Not every LSASS access event represents malicious activity.
- Encoded PowerShell commands may be used legitimately.
- Detection matches require contextual investigation.
- Dataset findings should not be interpreted as confirmed
  incidents without supporting evidence.

## 10. Status

Dataset acquisition and initial validation completed.
Further analysis and detection engineering are ongoing.
