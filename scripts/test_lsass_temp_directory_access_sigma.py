from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")

total_events = 0
matches = []

for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
    try:
        root = ET.fromstring(line)
    except ET.ParseError:
        continue

    if root.findtext(".//{*}EventID") != "10":
        continue

    data = {
        item.attrib.get("Name", ""): item.text or ""
        for item in root.findall(".//{*}EventData/{*}Data")
    }

    if not data.get("TargetImage", "").lower().endswith("\\lsass.exe"):
        continue

    total_events += 1

    source = data.get("SourceImage", "").lower()
    access = data.get("GrantedAccess", "").lower()

    if "\\appdata\\local\\temp\\" in source and access == "0x1fffff":
        matches.append(data)

print("===== RULE 6 DATASET TEST =====")
print("Total LSASS access events:", total_events)
print("Temporary-directory high-access matches:", len(matches))

for item in matches:
    print("\nSource:", item.get("SourceImage"))
    print("Target:", item.get("TargetImage"))
    print("Granted Access:", item.get("GrantedAccess"))

print("\nTest completed.")
