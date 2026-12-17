import xml.etree.ElementTree as ET
from pathlib import Path

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

total = 0
matches = []

for line in path.open(errors="replace"):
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

    image = data.get("Image", "").lower()
    target = data.get("TargetObject", "").lower()

    if image.endswith("\\powershell.exe") and \
       "\\winevt\\channels\\microsoft-windows-sysmon/operational\\" in target:
        matches.append(data)

print(f"Total Sysmon Event ID 13 events: {total}")
print(f"Rule 8 matching events: {len(matches)}")

for event in matches:
    print("\nTimestamp:", event.get("UtcTime"))
    print("Process:", event.get("Image"))
    print("Target:", event.get("TargetObject"))
    print("Change:", event.get("Details"))
