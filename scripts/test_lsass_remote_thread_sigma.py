from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")

total_events = 0
matches = 0
sources = set()

for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
    try:
        root = ET.fromstring(line)
    except ET.ParseError:
        continue

    if root.findtext(".//{*}EventID") != "8":
        continue

    total_events += 1

    data = {
        item.attrib.get("Name", ""): item.text or ""
        for item in root.findall(".//{*}EventData/{*}Data")
    }

    if data.get("TargetImage", "").lower().endswith("\\lsass.exe"):
        matches += 1
        sources.add(data.get("SourceImage", ""))

print("===== RULE 4 DATASET TEST =====")
print("Total Sysmon Event ID 8 events:", total_events)
print("LSASS remote-thread matches:", matches)
print("Unique source processes:", len(sources))

for source in sorted(sources):
    print("-", source)

print("Test completed.")
