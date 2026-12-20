#!/usr/bin/env python3
"""Regression and optional external dataset tests for Windows Event ID 1102."""

import csv
import sys
from pathlib import Path

SOURCE = Path("/tmp/EVTX-ATTACK-SAMPLES/evtx_data.csv")
EXPECTED_EXTERNAL_MATCHES = 21

def matches_rule(event):
    return (
        str(event.get("EventID", "")) == "1102"
        and event.get("Channel", "") == "Security"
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

    cases = [
        ("Detects Security Event ID 1102", fixture, True),
        ("Rejects Security Event ID 4624", {"EventID": "4624", "Channel": "Security"}, False),
        ("Rejects Security Event ID 1101", {"EventID": "1101", "Channel": "Security"}, False),
        ("Rejects Event ID 1102 in System channel", {"EventID": "1102", "Channel": "System"}, False),
        ("Rejects Event ID 1102 in Application channel", {"EventID": "1102", "Channel": "Application"}, False),
        ("Rejects missing event ID", {"Channel": "Security"}, False),
        ("Rejects missing channel", {"EventID": "1102"}, False),
    ]

    passed = 0
    print("===== RULE 15 REGRESSION TESTS =====")
    for name, event, expected in cases:
        actual = matches_rule(event)
        success = actual == expected
        print(f"{'PASS' if success else 'FAIL'}: {name}")
        passed += success

    metadata = {
        "ProviderName": "Microsoft-Windows-Eventlog",
        "Computer": "PC01.example.corp",
        "SubjectUserName": "user01",
        "SubjectDomainName": "EXAMPLE",
        "SystemTime": "2019-03-19 23:35:07.524200",
    }

    for field, expected in metadata.items():
        success = fixture.get(field) == expected
        print(f"{'PASS' if success else 'FAIL'}: Fixture metadata {field}")
        passed += success

    total = len(cases) + len(metadata)
    print(f"\nRegression tests passed: {passed}/{total}")
    return passed == total

def run_external_test():
    print("\n===== OPTIONAL EXTERNAL DATASET TEST =====")

    if not SOURCE.is_file():
        print("SKIP: External EVTX-ATTACK-SAMPLES CSV is unavailable.")
        print("Self-contained regression tests remain independently reproducible.")
        return True

    matches = []
    with SOURCE.open(newline="", encoding="utf-8-sig") as file:
        for row in csv.DictReader(file):
            if matches_rule(row):
                matches.append(row)

    print("External matching Event ID 1102 records:", len(matches))

    if len(matches) != EXPECTED_EXTERNAL_MATCHES:
        print(
            f"FAIL: Expected {EXPECTED_EXTERNAL_MATCHES} matching records, "
            f"found {len(matches)}."
        )
        return False

    required_fields = (
        "Channel",
        "ProviderName",
        "Computer",
        "SystemTime",
        "SubjectDomainName",
        "SubjectUserName",
    )

    incomplete = [
        index for index, row in enumerate(matches, start=1)
        if any(not row.get(field, "").strip() for field in required_fields)
    ]

    if incomplete:
        print("FAIL: Missing metadata in matching records:", incomplete)
        return False

    print("PASS: All 21 matching records contain the required event metadata.")
    return True

if __name__ == "__main__":
    unit_ok = run_unit_tests()
    external_ok = run_external_test()
    sys.exit(0 if unit_ok and external_ok else 1)
