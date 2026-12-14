from pathlib import Path
import re
from collections import Counter

path = Path("datasets/raw/windows-powershell/windows-powershell.log")
text = path.read_text(encoding="utf-8", errors="replace")

patterns = {
    "EncodedCommand": r"(?i)-EncodedCommand\b",
    "FromBase64String": r"(?i)FromBase64String",
    "Invoke-Expression": r"(?i)\bInvoke-Expression\b",
    "DownloadFile": r"(?i)\bDownloadFile\b",
    "DownloadString": r"(?i)\bDownloadString\b",
}

print("===== POWERSHELL INDICATOR COUNTS =====")

for name, pattern in patterns.items():
    matches = re.findall(pattern, text)
    print(f"{name}: {len(matches)}")

print("\n===== ENCODED COMMAND CONTEXT =====")

lines = text.splitlines()
shown = 0

for index, line in enumerate(lines):
    if re.search(r"(?i)-EncodedCommand\b", line):
        print(f"\nLine {index + 1}:")
        print(line[:350])
        shown += 1

        if shown == 10:
            break

print("\n===== ANALYSIS COMPLETED =====")
