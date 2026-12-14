import json
from pathlib import Path
from collections import Counter

files = [
    Path("datasets/raw/windows-sysmon/windows-sysmon.log"),
    Path("datasets/raw/windows-security/windows-security.log"),
    Path("datasets/raw/windows-powershell/windows-powershell.log"),
]

for path in files:
    print("\n" + "=" * 65)
    print("FILE:", path)
    print("=" * 65)

    if not path.exists():
        print("ERROR: File missing")
        continue

    print("Size:", path.stat().st_size, "bytes")

    keys = Counter()
    formats = Counter()
    samples = []
    line_count = 0
    valid_json = 0

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line_count += 1
            line = line.strip()

            if not line:
                continue

            if len(samples) < 2:
                samples.append(line[:250])

            try:
                event = json.loads(line)
                valid_json += 1
                formats["JSON"] += 1

                if isinstance(event, dict):
                    keys.update(event.keys())
                elif isinstance(event, list):
                    formats["JSON arrays"] += 1
            except json.JSONDecodeError:
                if line.startswith("<"):
                    formats["XML/text"] += 1
                else:
                    formats["Plain text"] += 1

    print("Total lines:", line_count)
    print("Valid JSON lines:", valid_json)
    print("Detected formats:", dict(formats))
    print("Most common JSON fields:", keys.most_common(20))

    print("\nSample lines (first 250 characters):")
    for sample in samples:
        print(sample)

print("\nDATASET INSPECTION COMPLETED")
