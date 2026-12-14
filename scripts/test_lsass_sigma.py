import xml.etree.ElementTree as ET
from pathlib import Path

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

tools = (
    "procdump.exe",
    "procdump64.exe",
    "notprocdump.exe",
    "notprocdump64.exe",
    "outflank-dumpert.exe",
)

matched = []
total = 0

with path.open(encoding="utf-8", errors="replace") as f:
    for line in f:
        if not line.strip().startswith("<Event"):
            continue

        try:
            root = ET.fromstring(line)

            if root.findtext("e:System/e:EventID", namespaces=ns) != "10":
                continue

            data = {
                item.get("Name", ""): item.text or ""
                for item in root.findall(".//e:EventData/e:Data", ns)
            }

            target = data.get("TargetImage", "").lower()
            source = data.get("SourceImage", "").lower()

            if not target.endswith("\\lsass.exe"):
                continue

            total += 1

            if any(tool in source for tool in tools):
                matched.append(source)

        except ET.ParseError:
            continue

print("Total LSASS access events:", total)
print("Events matching known tool names:", len(matched))
print("Unique matching source processes:")
for source in sorted(set(matched)):
    print("-", source)
