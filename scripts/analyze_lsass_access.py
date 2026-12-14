import xml.etree.ElementTree as ET
from pathlib import Path
from collections import Counter

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")
ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

sources = Counter()
access_masks = Counter()
source_access = Counter()
examples = []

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

            if not target.endswith("\\lsass.exe"):
                continue

            source = data.get("SourceImage", "Unknown")
            mask = data.get("GrantedAccess", "Unknown")

            sources[source] += 1
            access_masks[mask] += 1
            source_access[(source, mask)] += 1

            if len(examples) < 10:
                examples.append({
                    "SourceImage": source,
                    "TargetImage": data.get("TargetImage"),
                    "GrantedAccess": mask,
                    "CallTrace": data.get("CallTrace", "")[:150]
                })

        except ET.ParseError:
            pass

print("===== LSASS ACCESS SUMMARY =====")
print("Total LSASS access events:", sum(sources.values()))

print("\nTop source processes:")
for source, count in sources.most_common():
    print(count, source)

print("\nAccess masks:")
for mask, count in access_masks.most_common():
    print(count, mask)

print("\nSource process + access mask combinations:")
for (source, mask), count in source_access.most_common(20):
    print(count, "|", mask, "|", source)

print("\nFirst 10 example records:")
for item in examples:
    print(item)

