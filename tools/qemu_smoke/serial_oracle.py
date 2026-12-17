"""Retired Python stock serial verdict, kept for parity fixtures only."""
from qemu_smoke import FAULT

MARKERS = ("KSN-SMOKE BEGIN", "KSN-SMOKE PASS fixture-read", "KSN-SMOKE END")

def verdict(output, returncode, timed_out=False):
    if timed_out:
        return "QEMU timed out"
    if returncode != 0:
        return f"QEMU exited with status {returncode}"
    if FAULT.search(output):
        return "kernel fault in serial output"
    observed = tuple(line.strip() for line in output.splitlines()
                     if line.strip().startswith("KSN-SMOKE "))
    if observed != MARKERS:
        return "missing, failed, repeated, or out-of-order guest checks"
    return None


def health_report(output="", returncode=None, timed_out=False, elapsed_ms=None,
                  setup_failed=False):
    """Describe witnessed checks without treating missing evidence as success."""
    lines = [line.strip() for line in output.splitlines()
             if line.strip().startswith("KSN-SMOKE ")]
    names = ("guest_init", "fixture_read", "guest_end")
    checks = {}
    for name, marker in zip(names, MARKERS):
        copies = lines.count(marker)
        checks[name] = "passed" if copies == 1 else "failed" if copies > 1 else "unmeasured"
    if "KSN-SMOKE FAIL fixture-read" in lines:
        checks["fixture_read"] = "failed"
    checks["clean_shutdown"] = (
        "failed" if timed_out or returncode not in (None, 0) or "KSN-SMOKE FAIL poweroff" in lines
        else "passed" if returncode == 0 and lines == list(MARKERS) and not FAULT.search(output)
        else "unmeasured"
    )
    checks["kernel_fault_scan"] = (
        "failed" if FAULT.search(output)
        else "passed" if returncode == 0 and lines == list(MARKERS) and not timed_out
        else "unmeasured"
    )
    problem = "guest setup failed" if setup_failed else verdict(output, returncode, timed_out)
    return {
        "schema": 1, "target": "stock-arm64-qemu", "status": "failed" if problem else "passed",
        "reason": problem, "checks": checks, "qemu_wall_ms": elapsed_ms,
        "kasumi_runtime": "unmeasured",
    }
