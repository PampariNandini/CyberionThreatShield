import xml.etree.ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
LOG = "datasets/raw/windows-sysmon/windows-sysmon.log"

matches = []
total = 0

with open(LOG, errors="replace") as f:
    for line in f:
        if "<Event" not in line:
            continue
        try:
            root = ET.fromstring(line)
        except ET.ParseError:
            continue

        eid = root.findtext(".//e:System/e:EventID", namespaces=NS)
        if eid != "11":
            continue
        total += 1

        data = {
            x.attrib.get("Name", ""): x.text or ""
            for x in root.findall(".//e:EventData/e:Data", NS)
        }

        image = data.get("Image", "").lower().replace("/", "\\")
        target = data.get("TargetFilename", "").lower().replace("/", "\\")

        if (
            image.endswith("\\powershell.exe")
            and target.startswith("c:\\users\\public\\")
            and target.endswith(".exe")
        ):
            time_node = root.find(".//e:System/e:TimeCreated", NS)
            timestamp = (
                time_node.attrib.get("SystemTime", "")
                if time_node is not None else ""
            )
            matches.append((timestamp, data.get("ProcessId", ""), target))

print(f"Sysmon Event ID 11 events examined: {total}")
print(f"Rule 11 matches: {len(matches)}")
for timestamp, pid, target in matches:
    print(f"{timestamp} | PID={pid} | File={target}")

expected = {
    "c:\\users\\public\\splunkd.exe",
    "c:\\users\\public\\sandcat.exe",
}
observed = {target for _, _, target in matches}

if len(matches) != 2 or observed != expected:
    raise SystemExit("FAIL: Expected exactly the two observed Public executable creations.")

print("PASS: Both expected executable-staging events detected.")
print("NOTE: File creation does not prove subsequent execution or compromise.")
