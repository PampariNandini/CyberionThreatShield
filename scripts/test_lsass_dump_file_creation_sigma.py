from pathlib import Path
import xml.etree.ElementTree as ET

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")

total_events = 0
matches = []

known_tools = (
    "\\procdump.exe",
    "\\procdump64.exe",
    "\\notprocdump.exe",
    "\\notprocdump64.exe",
    "\\outflank-dumpert.exe",
)

dump_extensions = (".dmp", ".mdmp", ".hdmp")

for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
    try:
        root = ET.fromstring(line)
    except ET.ParseError:
        continue

    if root.findtext(".//{*}EventID") != "11":
        continue

    total_events += 1

    data = {
        item.attrib.get("Name", ""): item.text or ""
        for item in root.findall(".//{*}EventData/{*}Data")
    }

    filename = data.get("TargetFilename", "").lower()
    image = data.get("Image", "").lower()

    lsass_dump = "lsass" in filename and filename.endswith(".dmp")
    known_tool_dump = (
        image.endswith(known_tools)
        and filename.endswith(dump_extensions)
    )

    if lsass_dump or known_tool_dump:
        matches.append(data)

print("===== UPDATED RULE 5 DATASET TEST =====")
print("Total Sysmon Event ID 11 events:", total_events)
print("Updated rule matches:", len(matches))

for item in matches:
    print("\\nFile:", item.get("TargetFilename"))
    print("Creating process:", item.get("Image"))

print("\\nTest completed.")
