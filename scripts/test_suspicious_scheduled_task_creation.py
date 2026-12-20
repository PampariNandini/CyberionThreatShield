import xml.etree.ElementTree as ET

DATASET = "datasets/raw/windows-scheduled-task/windows-sysmon.log"

def matches_rule(image, command):
    image = (image or "").lower()
    command = (command or "").lower()

    return (
        image.endswith("\\schtasks.exe")
        and "/create" in command
        and "/tr" in command
        and (
            "\\users\\public\\" in command
            or "disk101.ini:" in command
        )
    )

def run_regression_tests():
    cases = [
        ("Public directory task", r"C:\Windows\System32\schtasks.exe",
         r'schtasks.exe /Create /TN "Test" /TR "C:\Users\Public\payload.exe"', True),
        ("Alternate data stream task", r"C:\Windows\System32\schtasks.exe",
         r'schtasks.exe /Create /TN "Test" /TR "wmic process call create C:\Users\Public\Disk101.ini:59e9c935"', True),
        ("Normal task query", r"C:\Windows\System32\schtasks.exe",
         "schtasks.exe /Query /FO LIST", False),
        ("Different executable", r"C:\Windows\System32\cmd.exe",
         r'schtasks.exe /Create /TN "Test" /TR "C:\Users\Public\payload.exe"', False),
        ("Task creation without suspicious path", r"C:\Windows\System32\schtasks.exe",
         r'schtasks.exe /Create /TN "Backup" /TR "C:\Program Files\Backup\backup.exe"', False),
    ]

    passed = 0
    print("===== RULE 12 REGRESSION TESTS =====")
    for name, image, command, expected in cases:
        actual = matches_rule(image, command)
        success = actual == expected
        print(f"{'PASS' if success else 'FAIL'} | {name} | expected={expected} actual={actual}")
        passed += success

    print(f"Regression result: {passed}/{len(cases)} passed")
    return passed, len(cases)

def evaluate_dataset():
    matches = []

    for raw in open(DATASET, encoding="utf-8", errors="replace"):
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            continue

        system = root.find("{*}System")
        if system is None or system.findtext("{*}EventID") != "1":
            continue

        event_data = root.find("{*}EventData")
        if event_data is None:
            continue

        fields = {
            item.attrib.get("Name", ""): item.text or ""
            for item in event_data
        }

        if matches_rule(fields.get("Image"), fields.get("CommandLine")):
            matches.append(fields)

    print("\n===== RULE 12 DATASET EVALUATION =====")
    print("Matching events:", len(matches))

    for event in matches:
        print("\nTask command:", event.get("CommandLine"))
        print("User:", event.get("User"))
        print("Time:", event.get("UtcTime"))

    expected = {"SoundIentifier", "Disk Diag"}
    found = {
        name
        for event in matches
        for name in expected
        if name.lower() in event.get("CommandLine", "").lower()
    }

    assert len(matches) == 2, f"Expected 2 matches, got {len(matches)}"
    assert found == expected, f"Expected tasks {expected}, found {found}"
    print("\nPASS: Both expected scheduled-task events detected.")

if __name__ == "__main__":
    passed, total = run_regression_tests()
    if passed != total:
        raise SystemExit("Regression tests failed.")
    evaluate_dataset()
    print("\nAll Rule 12 tests passed.")
