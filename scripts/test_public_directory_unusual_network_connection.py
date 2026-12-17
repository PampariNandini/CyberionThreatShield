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

    if root.findtext(".//e:System/e:EventID", namespaces=ns) != "3":
        continue

    total += 1
    data = {
        item.attrib.get("Name", ""): item.text or ""
        for item in root.findall(".//e:EventData/e:Data", ns)
    }

    image = data.get("Image", "").lower()
    if (
        image.endswith(r"\splunkd.exe")
        and data.get("DestinationIp") == "10.0.1.12"
        and data.get("DestinationPort") == "7010"
        and data.get("Initiated", "").lower() == "true"
    ):
        timestamp = root.find(".//e:System/e:TimeCreated", ns)
        matches.append((data, timestamp.attrib.get("SystemTime", "") if timestamp is not None else ""))

print("Total Sysmon Event ID 3 events:", total)
print("Rule 10 matching events:", len(matches))

for data, timestamp in matches:
    print("\nTimestamp:", timestamp)
    print("Process:", data.get("Image", ""))
    print("Destination:", data.get("DestinationIp", ""))
    print("Port:", data.get("DestinationPort", ""))
    print("Initiated:", data.get("Initiated", ""))

assert total == 31, f"Expected 31 network events, got {total}"
assert len(matches) == 1, f"Expected 1 matching event, got {len(matches)}"
print("\nPASS: Rule 10 matched the expected lab network event.")
