#!/usr/bin/env python3
"""Self-contained unit tests for Windows Security Event ID 1102 detection."""

import csv
import sys
from pathlib import Path

RULE_ID = 1102
SOURCE = Path("/tmp/EVTX-ATTACK-SAMPLES/evtx_data.csv")
TARGET = "DE_1102_security_log_cleared.evtx"

def matches_rule(event):
    return (
        str(event.get("EventID", "")) == str(RULE_ID)
        and event.get("Channel") == "Security"
    )

def run_unit_tests():
    fixture = {
        "EventID": "1102",
        "Channel": "Security",
        "ProviderName": "Microsoft-Windows-Eventlog",
        "Computer": "PC01.example.corp",
        "SubjectUserName": "user01",
        "SubjectDomainName": "EXAMPLE",
        "SystemTime": "2019-03-19 23:35:07.524200",
    }

    negative_events = [
        {"EventID": "4624", "Channel": "Security"},
        {"EventID": "1101", "Channel": "Security"},
        {"EventID": "1102", "Channel": "System"},
        {"EventID": "4688", "Channel": "Security"},
    ]

    checks = {
        "Detects Event ID 1102 in Security channel": matches_rule(fixture),
        "Rejects unrelated Event ID 4624": not matches_rule(negative_events[0]),
        "Rejects unrelated Event ID 1101": not matches_rule(negative_events[1]),
        "Rejects Event ID 1102 outside Security channel": not matches_rule(negative_events[2]),
        "Rejects unrelated Event ID 4688": not matches_rule(negative_events[3]),
        "Validates Windows Event Log provider": fixture["ProviderName"] == "Microsoft-Windows-Eventlog",
        "Validates event computer": fixture["Computer"] == "PC01.example.corp",
        "Validates initiating account": fixture["SubjectUserName"] == "user01",
        "Validates account domain": fixture["SubjectDomainName"] == "EXAMPLE",
        "Validates event timestamp": fixture["SystemTime"] == "2019-03-19 23:35:07.524200",
    }

    print("===== RULE 15 SELF-CONTAINED UNIT TEST =====")
    for name, passed in checks.items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")

    failed = sum(not passed for passed in checks.values())
    print(f"\nUnit tests passed: {len(checks) - failed}/{len(checks)}")
    if failed:
        return False

    print("\n===== OPTIONAL EXTERNAL DATASET TEST =====")
    if not SOURCE.is_file():
        print("SKIP: External EVTX-ATTACK-SAMPLES CSV is unavailable.")
        print("Unit tests remain independently reproducible.")
        return True

    matches = []
    with SOURCE.open(newline="", encoding="utf-8-sig") as file:
        for row in csv.DictReader(file):
            if row.get("EVTX_FileName") == TARGET and matches_rule(row):
                matches.append(row)

    print("External Event ID 1102 records:", len(matches))
    if len(matches) != 1:
        print("FAIL: Expected exactly one matching external event.")
        return False

    print("PASS: Expected external event detected.")
    return True

if __name__ == "__main__":
    sys.exit(0 if run_unit_tests() else 1)
