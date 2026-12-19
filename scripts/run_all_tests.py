from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
TEST_DIR = ROOT / "scripts"
TESTS = sorted(
    p for p in TEST_DIR.glob("test_*.py")
    if p.name != Path(__file__).name
)

results = []
start_all = time.perf_counter()

print("=" * 72)
print("CYBERION THREATSHIELD - UNIFIED DETECTION TEST RUNNER")
print("=" * 72)
print("Test scripts discovered:", len(TESTS))

for index, test in enumerate(TESTS, 1):
    print(f"\n[{index}/{len(TESTS)}] Running {test.name}")
    start = time.perf_counter()

    try:
        result = subprocess.run(
            [sys.executable, str(test)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=180
        )
        duration = time.perf_counter() - start
        passed = result.returncode == 0

        if passed:
            status = "PASS"
        else:
            status = "FAIL"

        results.append((test.name, status, duration, result.returncode))

        print(f"Status: {status} | Exit code: {result.returncode} | Time: {duration:.2f}s")

        output = result.stdout.strip()
        if output:
            lines = output.splitlines()
            for line in lines[-8:]:
                print("  " + line)

        if result.stderr.strip():
            print("  STDERR:")
            for line in result.stderr.strip().splitlines()[-5:]:
                print("  " + line)

    except subprocess.TimeoutExpired:
        duration = time.perf_counter() - start
        results.append((test.name, "TIMEOUT", duration, -1))
        print(f"Status: TIMEOUT | Exceeded 180 seconds")

    except Exception as exc:
        duration = time.perf_counter() - start
        results.append((test.name, "ERROR", duration, -1))
        print(f"Status: ERROR | {type(exc).__name__}: {exc}")

elapsed = time.perf_counter() - start_all
passed = sum(status == "PASS" for _, status, _, _ in results)
failed = len(results) - passed

print("\n" + "=" * 72)
print("FINAL TEST SUMMARY")
print("=" * 72)

for name, status, duration, code in results:
    print(f"{status:7} | {duration:7.2f}s | {name}")

print("-" * 72)
print("Total tests :", len(results))
print("Passed      :", passed)
print("Failed      :", failed)
print(f"Duration    : {elapsed:.2f}s")
print(f"Execution success rate: {(passed / len(results) * 100) if results else 0:.1f}%")

if failed:
    print("\nRESULT: TEST SUITE FAILED")
    sys.exit(1)

print("\nRESULT: ALL TEST SCRIPTS EXECUTED SUCCESSFULLY")
