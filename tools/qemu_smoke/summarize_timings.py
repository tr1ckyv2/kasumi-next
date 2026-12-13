#!/usr/bin/env python3
"""Summarize host-side wall time from stock ARM64 QEMU reports."""
import argparse
import json
import math
import statistics
from pathlib import Path

TARGET = "stock-arm64-qemu"
MIN_P95_SAMPLES = 20
CHECKS = {"guest_init", "fixture_read", "guest_end", "clean_shutdown", "kernel_fault_scan"}


def summarize(reports, label):
    times = []
    failed = 0
    for r in reports:
        if (not isinstance(r, dict) or r.get("schema") != 1 or r.get("target") != TARGET
                or r.get("kasumi_runtime") != "unmeasured"):
            raise ValueError("unrecognized or mixed report type")
        if r.get("status") == "failed":
            failed += 1
            continue
        duration = r.get("qemu_wall_ms")
        checks = r.get("checks")
        if (r.get("status") != "passed" or type(duration) is not int or duration < 0
                or not isinstance(checks, dict) or checks.keys() != CHECKS
                or any(value != "passed" for value in checks.values())):
            raise ValueError("successful run lacks complete timing evidence")
        times.append(duration)
    times.sort()
    n = len(times)
    return {
        "schema": 1, "target": TARGET, "label": label,
        "metric": "qemu_host_wall_ms",
        "samples_passed": n, "samples_failed": failed,
        "p50_ms": statistics.median(times) if n else None,
        "p95_ms": times[math.ceil(0.95 * n) - 1] if n >= MIN_P95_SAMPLES else None,
        "p95_min_samples": MIN_P95_SAMPLES,
        "kasumi_runtime": "unmeasured",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--label", required=True, help="runner/kernel configuration label")
    p.add_argument("--output", type=Path)
    p.add_argument("reports", type=Path, nargs="+")
    args = p.parse_args()
    try:
        paths = [path.resolve() for path in args.reports]
        if len(set(paths)) < len(paths):
            raise ValueError("the same input file was provided more than once")
        if args.output and args.output.resolve() in paths:
            raise ValueError("summary cannot overwrite an input report")
        summary = summarize([json.loads(path.read_text(encoding="utf-8")) for path in paths],
                            args.label)
        raw = json.dumps(summary, indent=2) + "\n"
        if args.output:
            args.output.write_text(raw, encoding="utf-8")
        else:
            print(raw, end="")
    except (OSError, ValueError) as exc:
        p.exit(2, f"Cannot summarize QEMU reports: {exc}\n")
    # A timing summary may exist even when a run failed; do not turn it green.
    return 1 if summary["samples_failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
