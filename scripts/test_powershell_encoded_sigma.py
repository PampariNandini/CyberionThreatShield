from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")

total_process_events = 0
powershell_events = 0
matched_events = 0

for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
    try:
        root = ET.fromstring(line)
    except ET.ParseError:
        continue

    if root.findtext(".//{*}EventID") != "1":
        continue

    total_process_events += 1

    data = {
        item.attrib.get("Name", ""): item.text or ""
        for item in root.findall(".//{*}EventData/{*}Data")
    }

    image = data.get("Image", "").lower()
    command = data.get("CommandLine", "").lower()

    if image.endswith("\\powershell.exe"):
        powershell_events += 1

        if "-encodedcommand" in command or "-enc " in command:
            matched_events += 1

print("===== RULE 2 DATASET TEST =====")
print("Total Sysmon process events:", total_process_events)
print("PowerShell process events:", powershell_events)
print("Encoded-command matches:", matched_events)
print("Detection rule:", "PowerShell Encoded Command Execution")
print("Test completed.")
