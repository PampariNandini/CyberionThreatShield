import xml.etree.ElementTree as ET

path = "datasets/raw/windows-scheduled-task/windows-sysmon.log"
matches = []

for raw in open(path, encoding="utf-8", errors="replace"):
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        continue

    system = root.find("{*}System")
    if system is None or system.findtext("{*}EventID") != "1":
        continue

    data = root.find("{*}EventData")
    if data is None:
        continue

    fields = {x.attrib.get("Name", ""): x.text or "" for x in data}
    image = fields.get("Image", "").lower()
    command = fields.get("CommandLine", "")
    lower_command = command.lower()

    if (
        image.endswith("\\schtasks.exe")
        and "/create" in lower_command
        and "/tr" in lower_command
        and (
            "\\users\\public\\" in lower_command
            or "disk101.ini:" in lower_command
        )
    ):
        matches.append(fields)

print("===== RULE 12 DATASET TEST =====")
print("Total matching events:", len(matches))

for event in matches:
    print("\nTask command:", event.get("CommandLine"))
    print("User:", event.get("User"))
    print("Time:", event.get("UtcTime"))

expected = {"SoundIentifier", "Disk Diag"}
found = {
    name
    for event in matches
    for name in expected
    if name.lower() in event.get("CommandLine", "").lower()
}

assert len(matches) == 2, f"Expected 2 matches, got {len(matches)}"
assert found == expected, f"Expected tasks {expected}, found {found}"

print("\nPASS: Both expected scheduled-task creation events detected.")
