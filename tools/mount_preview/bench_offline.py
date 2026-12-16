#!/usr/bin/env python3
"""Measure the two Rust offline plan commands on deterministic synthetic reports."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
SIZES = (1_000, 5_000, 10_000)
BYTE_LIMIT = 1024 * 1024
TOOL = {"preview": "kasumi-mount-preview", "boot-result": "kasumi-boot-result"}
ORACLE = {"preview": "preview_legacy.py", "boot-result": "boot_result_oracle.py"}


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()


def fixture(work, size):
    entries = []
    observations = []
    for i in range(size):
        group, kind = divmod(i, 4)
        prefix = f"/synthetic/p{group:05d}"
        suffix = ("/same 💡", "/same 💡", "/ancestor", "/ancestor/child")[kind]
        row = {"module": ("qa-a", "qa-b", "qa-c", "qa-a")[kind], "target": prefix + suffix}
        entries.append(row)
        if i % 2 == 0:
            state, reason = (("failed", "io_error") if i % 6 == 0 else
                             ("skipped", "conflict") if i % 6 == 2 else ("applied", "verified"))
            observations.append(dict(row, state=state, reason=reason))
    raw = encode({"schema": 1, "operations": entries})
    evidence = encode({"schema": 1, "boot_id": "benchmark-boot",
                       "plan_sha256": hashlib.sha256(raw).hexdigest(), "observations": observations})
    if max(len(raw), len(evidence)) > BYTE_LIMIT:
        raise ValueError("synthetic fixture no longer fits the offline input contract")
    plan = work / "plan.json"
    result = work / "observations.json"
    plan.write_bytes(raw)
    result.write_bytes(evidence)
    return raw, (str(plan), str(result), "--boot-id", "benchmark-boot"), len(evidence)


def timed(command, stdin):
    started = time.perf_counter_ns()
    result = subprocess.run(command, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=False, timeout=20)
    elapsed = (time.perf_counter_ns() - started) / 1_000_000
    if result.returncode != 1:
        raise ValueError(f"unexpected exit status {result.returncode}; conflict and unknown are expected")
    return elapsed, result.stdout


def measure(commands, stdin, trials):
    timing = {label: [] for label in commands}
    for i in range(trials):
        labels = tuple(commands)
        if i % 2:
            labels = labels[::-1]
        outputs = {}
        for label in labels:
            elapsed, output = timed(commands[label], stdin)
            timing[label].append(elapsed)
            outputs[label] = output
        oracle = json.loads(outputs["python_oracle"])
        if oracle != json.loads(outputs["rust"]):
            raise ValueError("Rust report does not match the Python test oracle")
        if "previous_rust" in outputs and outputs["rust"] != outputs["previous_rust"]:
            raise ValueError("Rust report bytes differ from the previous Rust binary")
    return {
        "report_sha256": hashlib.sha256(encode(oracle)).hexdigest(),
        "median_ms": {label: round(statistics.median(samples), 3)
                      for label, samples in timing.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-bin-dir", type=Path, required=True, help="release binaries")
    parser.add_argument("--previous-rust-bin-dir", type=Path, help="baseline release binaries")
    parser.add_argument("--trials", default=9, type=int, help="alternating trials per size and command")
    args = parser.parse_args()
    if not 1 <= args.trials <= 25:
        parser.error("--trials must be 1–25")
    runs = []
    try:
        with tempfile.TemporaryDirectory(prefix="kasumi-plan-benchmark-") as directory:
            for size in SIZES:
                raw, files, observation_bytes = fixture(Path(directory), size)
                for kind in TOOL:
                    tail, stdin = ([], raw) if kind == "preview" else (list(files), b"")
                    commands = {
                        "python_oracle": [sys.executable, str(HERE / ORACLE[kind]), *tail],
                        "rust": [str(args.rust_bin_dir.resolve() / TOOL[kind]), *tail],
                    }
                    if args.previous_rust_bin_dir is not None:
                        commands["previous_rust"] = [
                            str(args.previous_rust_bin_dir.resolve() / TOOL[kind]), *tail,
                        ]
                    runs.append({"operations": size, "tool": kind, "plan_bytes": len(raw),
                                 "observation_bytes": observation_bytes if kind == "boot-result" else 0,
                                 **measure(commands, stdin, args.trials)})
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"Benchmark failed: {exc}\n")
    print(json.dumps({"trials": args.trials, "scope": "synthetic offline whole process",
                      "all_reports_match": True, "runs": runs}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
