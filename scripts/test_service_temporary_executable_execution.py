import xml.etree.ElementTree as ET
from pathlib import Path

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")
total = 0
matches = []

for raw in path.open(encoding="utf-8", errors="replace"):
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        continue

    system = root.find("{*}System")
    if system is None or system.findtext("{*}EventID") != "1":
        continue

    total += 1
    data = root.find("{*}EventData")
    fields = {
        item.attrib.get("Name", ""): item.text or ""
        for item in data
    } if data is not None else {}

    parent = fields.get("ParentImage", "").lower()
    image = fields.get("Image", "").lower()

    if parent.endswith("\\services.exe") and (
        "\\appdata\\local\\temp\\" in image
        or "\\windows\\temp\\" in image
    ):
        matches.append(fields)

expected_hash = "7234C8F98B87593641BBDB594E34C94B9436986C4FB70E7DA5BCECFF147D14C3"

print("Total Event ID 1 events:", total)
print("Matching events:", len(matches))

for event in matches:
    print("\nTime:", event.get("UtcTime"))
    print("Image:", event.get("Image"))
    print("Parent:", event.get("ParentImage"))
    print("User:", event.get("User"))
    print("Command:", event.get("CommandLine"))
    print("Hashes:", event.get("Hashes"))

assert len(matches) == 1, f"Expected 1 match, found {len(matches)}"
assert expected_hash in matches[0].get("Hashes", ""), "Expected WCE hash not found"
assert matches[0].get("User") == "NT AUTHORITY\\SYSTEM"
print("\nPASS: Rule 13 detected the expected SYSTEM-level temporary executable.")
