#!/usr/bin/env python3
"""Run the repository's offline diagnostic-tool suites without loading a module."""
import argparse
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SUITES = {
    "package-preflight": "kmi_preflight",
    "mount-plan": "mount_preview",
    "support-report": "support_report",
    "qemu-report": "qemu_smoke",
}


def suite_status(name):
    directory = ROOT / "tools" / SUITES[name]
    if not directory.is_dir():
        print(f"Missing test suite: {name}", file=sys.stderr)
        return 1
    tests = unittest.TestLoader().discover(str(directory), top_level_dir=str(directory))
    if not tests.countTestCases():
        print(f"No tests collected for {name}", file=sys.stderr)
        return 1
    result = unittest.TextTestRunner(verbosity=1).run(tests)
    if result.testsRun == len(result.skipped):
        print(f"No tests executed for {name}", file=sys.stderr)
        return 1
    return int(not result.wasSuccessful())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--suite", choices=SUITES, help="run one suite instead of all four")
    args = p.parse_args()
    if args.suite:
        return suite_status(args.suite)

    # Each suite gets a fresh interpreter and its own discovery path.
    # Always finish all suites so one failure doesn't hide the others.
    failed = []
    for name in SUITES:
        print(f"\n=== {name} ===", flush=True)
        result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--suite", name],
                                cwd=ROOT, check=False)
        if result.returncode:
            failed.append(name)
    print("\nOffline suites failed: " + ", ".join(failed) if failed
          else "\nAll four offline suites passed.")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
