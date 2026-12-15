from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")

total_events = 0
rundll32_events = 0
matches = 0

for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
    try:
        root = ET.fromstring(line)
    except ET.ParseError:
        continue

    if root.findtext(".//{*}EventID") != "1":
        continue

    total_events += 1

    data = {
        item.attrib.get("Name", ""): item.text or ""
        for item in root.findall(".//{*}EventData/{*}Data")
    }

    image = data.get("Image", "").lower()
    command = data.get("CommandLine", "").lower()

    if image.endswith("\\rundll32.exe"):
        rundll32_events += 1

        if "comsvcs.dll" in command and "minidump" in command:
            matches += 1
            print("\nMATCH FOUND")
            print("Image:", data.get("Image"))
            print("CommandLine:", data.get("CommandLine"))
            print("ParentImage:", data.get("ParentImage"))
            print("User:", data.get("User"))

print("\n===== RULE 3 TEST RESULTS =====")
print("Total process events:", total_events)
print("Rundll32 process events:", rundll32_events)
print("Comsvcs MiniDump matches:", matches)
