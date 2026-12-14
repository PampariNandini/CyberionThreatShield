from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")

total = 0
powershell = 0
encoded = 0

for line_number, line in enumerate(
    path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
):
    try:
        root = ET.fromstring(line)
    except ET.ParseError:
        continue

    event_id = root.findtext(".//{*}EventID")

    if event_id != "1":
        continue

    total += 1
    data = {
        item.attrib.get("Name", ""): item.text or ""
        for item in root.findall(".//{*}EventData/{*}Data")
    }

    image = data.get("Image", "")
    command = data.get("CommandLine", "")

    if "powershell" in image.lower() or "powershell" in command.lower():
        powershell += 1

        if "-encodedcommand" in command.lower() or "-enc " in command.lower():
            encoded += 1

        print(f"\nLine: {line_number}")
        print("Image:", image)
        print("CommandLine:", command[:500])
        print("ParentImage:", data.get("ParentImage", ""))

print("\n===== SUMMARY =====")
print("Total Sysmon Event ID 1 events:", total)
print("PowerShell process events:", powershell)
print("PowerShell encoded-command events:", encoded)
