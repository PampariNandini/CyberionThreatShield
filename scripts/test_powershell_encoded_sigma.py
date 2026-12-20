from pathlib import Path
import xml.etree.ElementTree as ET

RULE_NAME = "PowerShell Encoded Command Execution"
DATASET = Path("datasets/raw/windows-sysmon/windows-sysmon.log")


def matches_rule(image, command):
    image = (image or "").lower()
    command = (command or "").lower()

    is_powershell = image.endswith("\\powershell.exe")
    has_encoded_argument = (
        "-encodedcommand" in command
        or "-enc " in command
    )
    return is_powershell and has_encoded_argument


def run_regression_tests():
    cases = [
        ("Full encoded argument", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -EncodedCommand QUJD", True),
        ("Short encoded argument", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -enc QUJD", True),
        ("Mixed-case argument", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -ENC QUJD", True),
        ("Ordinary PowerShell", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -NoProfile", False),
        ("Other executable", r"C:\Windows\System32\cmd.exe", "cmd.exe -EncodedCommand QUJD", False),
        ("Missing command line", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "", False),
        ("Missing image", "", "powershell.exe -EncodedCommand QUJD", False),
        ("Unrelated substring", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -encoding UTF8", False),
        ("WMI administrative query - analyst review", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -EncodedCommand V01J", True),
        ("Ansible restart - analyst review", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -EncodedCommand QU5TSUJMRQ==", True),
        ("NuGet installation - analyst review", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -EncodedCommand TlVHRVQ=", True),
    ]

    passed = 0
    print("===== SYNTHETIC REGRESSION TESTS =====")
    for name, image, command, expected in cases:
        actual = matches_rule(image, command)
        result = actual == expected
        print(f"{'PASS' if result else 'FAIL'} | {name} | expected={expected} actual={actual}")
        passed += result

    print(f"Regression result: {passed}/{len(cases)} passed")
    return passed, len(cases)


def evaluate_dataset():
    total = 0
    powershell = 0
    matches = 0

    if not DATASET.exists():
        print(f"Dataset unavailable: {DATASET}")
        return

    for line in DATASET.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            root = ET.fromstring(line)
        except ET.ParseError:
            continue

        if root.findtext(".//{*}EventID") != "1":
            continue

        total += 1
        data = {
            item.attrib.get("Name", ""): item.text or ""
            for item in root.findall(".//{*}EventData/{*}Data")
        }

        image = data.get("Image", "")
        command = data.get("CommandLine", "")

        if (image or "").lower().endswith("\\powershell.exe"):
            powershell += 1

        if matches_rule(image, command):
            matches += 1

    print("\n===== REAL DATASET EVALUATION =====")
    print("Total Sysmon process events:", total)
    print("PowerShell process events:", powershell)
    print("Encoded-command matches:", matches)
    print("Note: Match count is not a confirmed malicious-event count.")


if __name__ == "__main__":
    passed, total = run_regression_tests()
    evaluate_dataset()
    print("\nDetection rule:", RULE_NAME)
    if passed != total:
        raise SystemExit("Regression tests failed.")
    print("All synthetic regression tests passed.")
