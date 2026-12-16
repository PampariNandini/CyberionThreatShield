import xml.etree.ElementTree as ET
from pathlib import Path

path = Path("datasets/raw/windows-sysmon/windows-sysmon.log")

total_process_events = 0
public_directory_events = 0
matched_events = 0

for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
    try:
        root = ET.fromstring(line)
    except ET.ParseError:
        continue

    if root.findtext(".//{*}EventID") != "1":
        continue

    total_process_events += 1

    data = {
        item.attrib.get("Name", ""): item.text or ""
        for item in root.findall(".//{*}EventData/{*}Data")
    }

    image = data.get("Image", "")
    command = data.get("CommandLine", "")

    if image.lower().startswith("c:\\users\\public\\"):
        public_directory_events += 1

        if "-socket" in command.lower() and "-contact" in command.lower():
            matched_events += 1
            print("\n===== MATCHING EVENT =====")
            for key in ("UtcTime", "Image", "CommandLine", "User",
                        "ParentImage", "ParentCommandLine", "Hashes"):
                print(f"{key}: {data.get(key, 'Not available')}")

print("\n===== RULE 7 DATASET TEST =====")
print("Total Sysmon process events:", total_process_events)
print("Public directory process events:", public_directory_events)
print("Matching events:", matched_events)
print("Detection rule: Suspicious Network Agent Execution from Public Directory")
print("Test completed.")
