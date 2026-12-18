#!/usr/bin/env python3
import csv
import sys
from pathlib import Path

source = Path("/tmp/EVTX-ATTACK-SAMPLES/evtx_data.csv")
target = "DE_1102_security_log_cleared.evtx"

if not source.is_file():
    sys.exit("FAIL: external test CSV not found: " + str(source))

matches = []
with source.open(newline="", encoding="utf-8-sig") as f:
    for row in csv.DictReader(f):
        if row.get("EVTX_FileName") == target and row.get("EventID") == "1102":
            matches.append(row)

print("===== RULE 15 TEST: WINDOWS SECURITY LOG CLEARED =====")
print("Source: EVTX-ATTACK-SAMPLES (external local test input)")
print("Matching Event ID 1102 records:", len(matches))

if len(matches) != 1:
    sys.exit("FAIL: expected exactly one Event ID 1102 record")

event = matches[0]
def field_ending(suffix):
    return next((v for k, v in event.items() if k.endswith(suffix) and v), "")

checks = {
    "Channel": event.get("Channel") == "Security",
    "Provider": event.get("ProviderName") == "Microsoft-Windows-Eventlog",
    "Computer": event.get("Computer") == "PC01.example.corp",
    "User": field_ending("SubjectUserName") == "user01",
    "Domain": field_ending("SubjectDomainName") == "EXAMPLE",
    "Timestamp": event.get("SystemTime") == "2019-03-19 23:35:07.524200",
}
for name, passed in checks.items():
    print(f"{name}: {'PASS' if passed else 'FAIL'}")

if not all(checks.values()):
    sys.exit("FAIL: event evidence did not match expected fields")

print("Result: PASS — one verified Windows Security log-clearing event.")
print("Interpretation: event evidence does not by itself prove malicious intent.")
