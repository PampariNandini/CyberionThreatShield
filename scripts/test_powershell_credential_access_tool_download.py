import re
import xml.etree.ElementTree as ET

LOG = "datasets/raw/windows-sysmon/windows-sysmon.log"

expected = {
    "wce_v1_41beta_universal.zip": "WCE",
    "procdump.zip": "ProcDump",
    "outflank-dumpert.exe": "Dumpert",
    "mimikatz_trunk.zip": "Mimikatz",
}

text = open(LOG, encoding="utf-8", errors="replace").read()
blocks = re.findall(r"<Event\b.*?</Event>", text, re.DOTALL)

total = 0
matches = []

for block in blocks:
    try:
        root = ET.fromstring(block)
    except ET.ParseError:
        continue

    if root.findtext(".//{*}EventID", "0") != "1":
        continue

    total += 1
    data = {
        item.attrib.get("Name", ""): item.text or ""
        for item in root.findall(".//{*}Data")
    }

    image = data.get("Image", "").lower().replace("/", "\\")
    command = data.get("CommandLine", "").lower()

    download = any(term in command for term in (
        "invoke-webrequest",
        "invoke-webrequestverifyhash",
        "downloadfile",
    ))

    if not image.endswith("\\powershell.exe") or not download:
        continue

    for indicator, tool in expected.items():
        if indicator in command:
            matches.append((
                tool,
                indicator,
                data.get("UtcTime", ""),
                data.get("User", ""),
                data.get("CommandLine", ""),
            ))

print("===== RULE 14: CREDENTIAL-ACCESS TOOL DOWNLOAD =====")
print("Sysmon Event ID 1 events examined:", total)
print("Matching downloads:", len(matches))

for tool, indicator, timestamp, user, command in matches:
    print(f"\nTool: {tool}")
    print("Indicator:", indicator)
    print("Time:", timestamp)
    print("User:", user)
    print("Command:", command)

observed = {indicator for _, indicator, _, _, _ in matches}
if len(matches) != 4 or observed != set(expected):
    raise SystemExit("FAIL: Expected exactly four distinct credential-access tool downloads.")

print("\nPASS: All four expected PowerShell download events detected.")
print("NOTE: Download evidence does not prove subsequent execution or compromise.")
