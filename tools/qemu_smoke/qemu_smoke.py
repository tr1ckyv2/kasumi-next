#!/usr/bin/env python3
"""Boot a stock ARM64 kernel and check a synthetic initramfs in isolation."""
import argparse
import gzip
import json
import re
import stat
import subprocess
import tempfile
import time
from pathlib import Path

MARKERS = ("KSN-SMOKE BEGIN", "KSN-SMOKE PASS fixture-read", "KSN-SMOKE END")
FAULT = re.compile(r"Kernel panic|\bOops:|Unable to handle kernel|BUG:|KASAN:|UBSAN:|CFI failure", re.I)
FIXTURE = b'{"fixture":"kasumi-next-smoke"}\n'
INIT = b"""#!/bin/busybox sh
echo 'KSN-SMOKE BEGIN'
result=$(/bin/busybox cat /fixtures/sample.json) || result=
if [ "$result" = '{"fixture":"kasumi-next-smoke"}' ]; then
    echo 'KSN-SMOKE PASS fixture-read'
else
    echo 'KSN-SMOKE FAIL fixture-read'
fi
echo 'KSN-SMOKE END'
/bin/busybox poweroff -f
echo 'KSN-SMOKE FAIL poweroff'
while :; do /bin/busybox sleep 60; done
"""


def cpio_entry(name, mode, data=b"", inode=1, rdev=(0, 0)):
    encoded = name.encode("ascii") + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, *rdev, len(encoded), 0)
    header = b"070701" + b"".join(f"{field:08x}".encode() for field in fields)
    prefix = header + encoded
    return prefix + b"\0" * (-len(prefix) % 4) + data + b"\0" * (-len(data) % 4)


def initramfs(busybox):
    # This binary must run without shared libraries in the disposable guest.
    if len(busybox) < 20 or busybox[:6] != b"\x7fELF\x02\x01" or busybox[18:20] != b"\xb7\0":
        raise ValueError("Provide a static ARM64 BusyBox binary.")
    entries = [
        ("bin", stat.S_IFDIR | 0o755, b"", (0, 0)),
        ("dev", stat.S_IFDIR | 0o755, b"", (0, 0)),
        ("fixtures", stat.S_IFDIR | 0o555, b"", (0, 0)),
        ("dev/console", stat.S_IFCHR | 0o600, b"", (5, 1)),
        ("bin/busybox", stat.S_IFREG | 0o755, busybox, (0, 0)),
        ("fixtures/sample.json", stat.S_IFREG | 0o444, FIXTURE, (0, 0)),
        ("init", stat.S_IFREG | 0o755, INIT, (0, 0)),
        ("TRAILER!!!", 0, b"", (0, 0)),
    ]
    return gzip.compress(b"".join(cpio_entry(name, mode, data, i, rdev)
                                  for i, (name, mode, data, rdev) in enumerate(entries, 1)), mtime=0)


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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True, help="ARM64 Linux Image (raw, gzip or zstd)")
    p.add_argument("--busybox", type=Path, required=True, help="static ARM64 BusyBox")
    p.add_argument("--log", type=Path, default=Path("qemu-smoke.log"))
    p.add_argument("--report", type=Path, default=Path("qemu-smoke.json"))
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--qemu", default="qemu-system-aarch64")
    args = p.parse_args()
    if args.timeout < 1:
        p.error("--timeout must be positive")
    if args.log.resolve() == args.report.resolve():
        p.error("--log and --report must use different files")

    def save_report(report):
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    started = None
    with tempfile.TemporaryDirectory(prefix="ksn-qemu-") as tmp:
        root = Path(tmp)
        initrd = root / "initramfs.cpio.gz"
        timeout = False
        code = 1
        try:
            initrd.write_bytes(initramfs(args.busybox.read_bytes()))
            kernel = args.kernel
            with kernel.open("rb") as src:
                magic = src.read(4)
            if magic[:2] == b"\x1f\x8b":
                kernel = root / "Image"
                with gzip.open(args.kernel, "rb") as src, kernel.open("wb") as dst:
                    while chunk := src.read(1024 * 1024):
                        dst.write(chunk)
            elif magic == b"\x28\xb5\x2f\xfd":
                kernel = root / "Image"
                subprocess.run(["zstd", "-d", "-q", str(args.kernel), "-o", str(kernel)], check=True)
            with args.log.open("wb") as log:
                started = time.monotonic()
                try:
                    code = subprocess.run([
                        args.qemu, "-machine", "virt", "-accel", "tcg", "-cpu", "cortex-a72",
                        "-m", "768", "-smp", "2", "-nodefaults", "-display", "none",
                        "-monitor", "none", "-serial", "stdio", "-no-reboot", "-nic", "none",
                        "-kernel", str(kernel), "-initrd", str(initrd),
                        "-append", "console=ttyAMA0 rdinit=/init panic=1",
                    ], stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                        timeout=args.timeout).returncode
                except subprocess.TimeoutExpired:
                    timeout = True
        except (ValueError, OSError, subprocess.CalledProcessError) as exc:
            save_report(health_report(setup_failed=True))
            p.exit(1, f"Smoke setup failed: {exc}\n")
        elapsed_ms = round((time.monotonic() - started) * 1000)
    result = health_report(args.log.read_text(encoding="utf-8", errors="replace"),
                           code, timeout, elapsed_ms)
    save_report(result)
    problem = result["reason"]
    if problem:
        p.exit(1, f"ARM64 smoke failed: {problem}. See {args.log}\n")
    print(f"ARM64 smoke passed. Serial output: {args.log}")


if __name__ == "__main__":
    main()
