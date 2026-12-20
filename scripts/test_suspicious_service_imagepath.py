import xml.etree.ElementTree as ET
from pathlib import Path

DATASET = Path("datasets/raw/windows-sysmon/windows-sysmon.log")

def matches_rule(image, target, details):
    image = (image or "").lower()
    target = (target or "").lower()
    details = (details or "").lower()

    return (
        image.endswith("\\services.exe")
        and "\\services\\" in target
        and target.endswith("\\imagepath")
        and (
            "\\appdata\\local\\temp\\" in details
            or "\\windows\\temp\\" in details
        )
    )

def run_regression_tests():
    cases = [
        ("WCESERVICE temporary executable", r"C:\Windows\System32\services.exe", r"HKLM\System\CurrentControlSet\Services\WCESERVICE\ImagePath", r"C:\Users\ADMINI~1\AppData\Local\Temp\sample.exe -S", True),
        ("Windows Temp executable", r"C:\Windows\System32\services.exe", r"HKLM\System\CurrentControlSet\Services\TestService\ImagePath", r"C:\Windows\Temp\service.exe", True),
        ("Splunk npf driver", r"C:\Windows\System32\services.exe", r"HKLM\System\CurrentControlSet\Services\npf\ImagePath", r"\??\C:\Program Files\SplunkUniversalForwarder\etc\apps\Splunk_TA_stream\windows_x86_64\bin\npf.sys", False),
        ("Unrelated registry value", r"C:\Windows\System32\services.exe", r"HKLM\System\CurrentControlSet\Services\TestService\Start", r"C:\Windows\Temp\service.exe", False),
        ("Non-services.exe process", r"C:\Windows\System32\reg.exe", r"HKLM\System\CurrentControlSet\Services\TestService\ImagePath", r"C:\Windows\Temp\service.exe", False),
    ]

    passed = 0
    print("===== RULE 9 REGRESSION TESTS =====")
    for name, image, target, details, expected in cases:
        actual = matches_rule(image, target, details)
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

        if matches_rule(
            data.get("Image"),
            data.get("TargetObject"),
            data.get("Details"),
        ):
            matches += 1
            print("\nDetected service:", data.get("TargetObject"))
            print("ImagePath:", data.get("Details"))

    print("\n===== DATASET EVALUATION =====")
    print("Sysmon Event ID 13 events:", total)
    print("Rule 9 matching events:", matches)

if __name__ == "__main__":
    passed, total = run_regression_tests()
    evaluate_dataset()
    if passed != total:
        raise SystemExit("Regression tests failed.")
    print("\nAll Rule 9 regression tests passed.")
