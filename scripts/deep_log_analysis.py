import xml.etree.ElementTree as ET
from pathlib import Path
from collections import Counter
import re

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# 1. Deep analysis of Sysmon Event ID 10
path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")

targets = Counter()
sources = Counter()
access = Counter()
rule_names = Counter()
lsass_count = 0
event10_count = 0

with path.open(encoding="utf-8", errors="replace") as f:
    for line in f:
        if not line.strip().startswith("<Event"):
            continue

        try:
            root = ET.fromstring(line)
            eid = root.findtext("e:System/e:EventID", namespaces=NS)

            if eid != "10":
                continue

            event10_count += 1
            data = {}

            for item in root.findall(".//e:EventData/e:Data", NS):
                data[item.get("Name", "Unnamed")] = item.text or ""

            target = data.get("TargetImage", "Unknown")
            source = data.get("SourceImage", "Unknown")
            granted = data.get("GrantedAccess", "Unknown")

            targets[target] += 1
            sources[source] += 1
            access[granted] += 1
            rule_names[data.get("RuleName", "Unknown")] += 1

            if "lsass.exe" in target.lower():
                lsass_count += 1

        except ET.ParseError:
            continue

print("\n===== SYSMON EVENT ID 10 ANALYSIS =====")
print("Event ID 10 count:", event10_count)
print("Events targeting lsass.exe:", lsass_count)
print("Top target processes:")
for value, count in targets.most_common(15):
    print(count, value)

print("\nTop source processes:")
for value, count in sources.most_common(15):
    print(count, value)

print("\nGrantedAccess values:")
print(access.most_common(20))

print("\nRuleName values:")
print(rule_names.most_common(15))


# 2. Parse Windows text-export records
def analyze_text_export(name, filename):
    path = Path(filename)
    records = []
    current = {}

    with path.open(encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\n\r")

            if not line.strip():
                if current:
                    records.append(current)
                    current = {}
                continue

            match = re.match(r"^([^=]+)=(.*)$", line)

            if match:
                key = match.group(1).strip()
                value = match.group(2).strip()
                current[key] = value

        if current:
            records.append(current)

    codes = Counter()
    fields = Counter()

    for record in records:
        codes[record.get("EventCode", "Unknown")] += 1
        fields.update(record.keys())

    print(f"\n===== {name} TEXT EXPORT =====")
    print("Parsed records:", len(records))
    print("Event codes:", codes.most_common(20))
    print("Common fields:", fields.most_common(25))

    if records:
        print("First record field names:")
        print(sorted(records[0].keys()))

        for key in ("EventCode", "SourceName", "LogName",
                    "TaskCategory", "EventType"):
            if key in records[0]:
                print(f"{key}: {records[0][key]}")


analyze_text_export(
    "WINDOWS SECURITY",
    "datasets/raw/windows-security/windows-security.log"
)

analyze_text_export(
    "POWERSHELL",
    "datasets/raw/windows-powershell/windows-powershell.log"
)

print("\nDEEP LOG ANALYSIS COMPLETED")
