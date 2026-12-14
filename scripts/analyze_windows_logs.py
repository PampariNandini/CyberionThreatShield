import xml.etree.ElementTree as ET
from pathlib import Path
from collections import Counter
import re

FILES = {
    "Sysmon": "datasets/raw/windows-sysmon/windows-sysmon.log",
    "Windows Security": "datasets/raw/windows-security/windows-security.log",
    "PowerShell": "datasets/raw/windows-powershell/windows-powershell.log"
}

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

for name, filename in FILES.items():
    path = Path(filename)
    event_ids = Counter()
    providers = Counter()
    fields = Counter()
    parsed_xml = 0
    total_lines = 0

    print("\n" + "=" * 60)
    print(name)
    print("=" * 60)

    with path.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            total_lines += 1
            line = line.strip()

            if not line.startswith("<Event"):
                continue

            try:
                root = ET.fromstring(line)
                parsed_xml += 1

                event_id = root.findtext("e:System/e:EventID", namespaces=NS)
                provider = root.find("e:System/e:Provider", NS)
                timestamp = root.find("e:System/e:TimeCreated", NS)

                if event_id:
                    event_ids[event_id] += 1

                if provider is not None:
                    providers[provider.get("Name", "Unknown")] += 1

                for item in root.findall(".//e:EventData/e:Data", NS):
                    fields[item.get("Name", "Unnamed")] += 1

            except ET.ParseError:
                continue

    print("Total lines:", total_lines)
    print("Successfully parsed XML events:", parsed_xml)
    print("Event IDs:", event_ids.most_common(20))
    print("Providers:", providers.most_common(10))
    print("Event fields:", fields.most_common(25))

    if parsed_xml == 0:
        text = path.read_text(encoding="utf-8", errors="replace")
        ids = re.findall(r"EventID[=>:\s]+(\d+)", text, re.I)
        print("Event IDs found by text search:", Counter(ids).most_common(20))

    print("\nFirst 5 non-empty lines:")
    with path.open(encoding="utf-8", errors="replace") as file:
        shown = 0
        for line in file:
            line = line.strip()
            if line:
                print(line[:180])
                shown += 1
                if shown == 5:
                    break

print("\nWINDOWS LOG ANALYSIS COMPLETED")
