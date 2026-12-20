import xml.etree.ElementTree as ET
from pathlib import Path

DATASET = Path("datasets/raw/windows-sysmon/windows-sysmon.log")
TARGET = r"\winevt\channels\microsoft-windows-sysmon/operational"

def matches_rule(image, target):
    return (
        (image or "").lower().endswith("\\powershell.exe")
        and TARGET in (target or "").lower()
    )

def run_tests():
    base = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Sysmon/Operational"
    cases = [
        ("Sysmon MaxSize modification", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", base + r"\MaxSize", True),
        ("Sysmon Retention modification", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", base + r"\Retention", True),
        ("Unrelated registry modification", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", r"HKLM\Software\Test\Application", False),
        ("Non-PowerShell Sysmon modification", r"C:\Windows\System32\reg.exe", base + r"\MaxSize", False),
    ]
    passed = 0
    print("===== RULE 8 REGRESSION TESTS =====")
    for name, image, target, expected in cases:
        actual = matches_rule(image, target)
        success = actual == expected
        print(f"{'PASS' if success else 'FAIL'} | {name} | expected={expected} actual={actual}")
        passed += success
    print(f"Regression result: {passed}/{len(cases)} passed")
    return passed, len(cases)

def evaluate_dataset():
    total = matches = 0
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    for line in DATASET.open(encoding="utf-8", errors="replace"):
        if "<Event" not in line:
            continue
        try:
            root = ET.fromstring(line)
        except ET.ParseError:
            continue
        if root.findtext(".//e:System/e:EventID", namespaces=ns) != "13":
            continue
        total += 1
        data = {
            item.attrib.get("Name", ""): item.text or ""
            for item in root.findall(".//e:EventData/e:Data", ns)
        }
        if matches_rule(data.get("Image"), data.get("TargetObject")):
            matches += 1
    print("\n===== DATASET EVALUATION =====")
    print("Sysmon Event ID 13 events:", total)
    print("Rule 8 matching events:", matches)

if __name__ == "__main__":
    passed, total = run_tests()
    evaluate_dataset()
    if passed != total:
        raise SystemExit("Regression tests failed.")
    print("\nAll Rule 8 regression tests passed.")
