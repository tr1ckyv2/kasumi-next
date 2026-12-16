#!/usr/bin/env python3
"""Boot a GKI kernel with Kasumi Next and verify uname spoof independence."""
import argparse
import gzip
import json
import shlex
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from qemu_smoke import FAULT, cpio_entry

ROOT = Path(__file__).resolve().parents[2]
GUEST_SOURCE = Path(__file__).resolve().parent / "uname_spoof_guest.c"
GUEST_INCLUDE = Path(__file__).resolve().parent / "guest_include"
UAPI_INCLUDE = ROOT / "src" / "include"

CHECKS = (
    "module-load",
    "control-fd",
    "vfs-mask-zero-before",
    "uname-off-before-switch",
    "set-override",
    "override-stored-switch-off",
    "enable-switch",
    "vfs-mask-still-zero",
    "hook-status-enabled",
    "uname-active-independent",
    "disable-switch",
    "hook-status-disabled",
    "uname-off-after-switch",
    "reenable-switch",
    "reenable-keeps-override",
)


def expected_lines():
    return (
        ["KSN-UNAME BEGIN"]
        + [f"KSN-UNAME PASS {name}" for name in CHECKS]
        + [f"KSN-UNAME SUMMARY checks={len(CHECKS)} failures=0", "KSN-UNAME RESULT PASS",
           "KSN-UNAME END"]
    )


def observed_lines(output):
    return [line.strip() for line in output.splitlines()
            if line.strip().startswith("KSN-UNAME ")]


def validate_elf(data, label):
    if len(data) < 20 or data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\xb7\0":
        raise ValueError(f"Provide a static ARM64 {label}.")


def build_initramfs(module_bytes, init_bytes):
    validate_elf(init_bytes, "guest init")
    validate_elf(module_bytes, "Kasumi Next module")
    entries = [
        ("dev", stat.S_IFDIR | 0o755, b"", (0, 0)),
        ("dev/console", stat.S_IFCHR | 0o600, b"", (5, 1)),
        ("init", stat.S_IFREG | 0o755, init_bytes, (0, 0)),
        ("kasumi_next_lkm.ko", stat.S_IFREG | 0o644, module_bytes, (0, 0)),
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
    if observed_lines(output) != expected_lines():
        return "missing, failed, repeated, or out-of-order guest checks"
    return None


def health_report(output="", returncode=None, timed_out=False, elapsed_ms=None,
                  setup_failed=False):
    lines = observed_lines(output)
    expected = expected_lines()
    checks = {}
    for name in CHECKS:
        passed = f"KSN-UNAME PASS {name}"
        failed = f"KSN-UNAME FAIL {name}"
        failures = sum(1 for line in lines if line == failed or line.startswith(failed + " "))
        copies = lines.count(passed)
        checks[name] = "failed" if failures else "passed" if copies == 1 else "unmeasured"
    clean = (returncode == 0 and not timed_out and lines == expected and
             not FAULT.search(output))
    checks["clean_shutdown"] = (
        "failed" if timed_out or returncode not in (None, 0) else
        "passed" if clean else "unmeasured"
    )
    checks["kernel_fault_scan"] = (
        "failed" if FAULT.search(output) else
        "passed" if returncode == 0 and not timed_out and lines == expected else "unmeasured"
    )
    if setup_failed:
        checks = dict.fromkeys(checks, "unmeasured")
    problem = "guest setup failed" if setup_failed else verdict(output, returncode, timed_out)
    return {
        "schema": 1, "target": "kasumi-next-uname-spoof-qemu",
        "status": "failed" if problem else "passed", "reason": problem,
        "checks": checks, "qemu_wall_ms": elapsed_ms, "kasumi_runtime": "uname-spoof",
    }


def compile_guest(cc, output):
    compiler = shlex.split(cc)
    if not compiler:
        raise ValueError("Provide a C compiler command.")
    command = compiler + [
        "-std=c11", "-nostdlib", "-static", "-fno-builtin", "-fno-stack-protector",
        "-O2", "-Werror", "-nostdinc", "-I", str(GUEST_INCLUDE), "-I", str(UAPI_INCLUDE),
        "-Wl,-e,_start", "-o", str(output), str(GUEST_SOURCE),
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(detail or "guest init compilation failed")


def prepare_kernel(kernel, root):
    with kernel.open("rb") as src:
        magic = src.read(4)
    if magic[:2] == b"\x1f\x8b":
        image = root / "Image"
        with gzip.open(kernel, "rb") as src, image.open("wb") as dst:
            while chunk := src.read(1024 * 1024):
                dst.write(chunk)
        return image
    if magic == b"\x28\xb5\x2f\xfd":
        image = root / "Image"
        subprocess.run(["zstd", "-d", "-q", str(kernel), "-o", str(image)], check=True)
        return image
    return kernel


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True, help="ARM64 GKI Image (raw, gzip or zstd)")
    p.add_argument("--module", type=Path, required=True, help="kasumi_next_lkm.ko for that kernel")
    p.add_argument("--cc", default="cc",
                   help="C compiler command for the static ARM64 guest init")
    p.add_argument("--log", type=Path, default=Path("qemu-uname-spoof.log"))
    p.add_argument("--report", type=Path, default=Path("qemu-uname-spoof.json"))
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
    with tempfile.TemporaryDirectory(prefix="ksn-uname-qemu-") as tmp:
        root = Path(tmp)
        initrd = root / "initramfs.cpio.gz"
        timeout = False
        code = 1
        try:
            init_binary = root / "init"
            compile_guest(args.cc, init_binary)
            initrd.write_bytes(build_initramfs(args.module.read_bytes(), init_binary.read_bytes()))
            kernel = prepare_kernel(args.kernel, root)
            with args.log.open("wb") as log:
                started = time.monotonic()
                try:
                    code = subprocess.run([
                        args.qemu, "-machine", "virt", "-accel", "tcg", "-cpu", "cortex-a72",
                        "-m", "768", "-smp", "2", "-nodefaults", "-display", "none",
                        "-monitor", "none", "-serial", "stdio", "-no-reboot", "-nic", "none",
                        "-kernel", str(kernel), "-initrd", str(initrd),
                        "-append", "console=ttyAMA0 earlycon=pl011,0x09000000 rdinit=/init panic=1",
                    ], stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                        timeout=args.timeout).returncode
                except subprocess.TimeoutExpired:
                    timeout = True
        except (ValueError, OSError, RuntimeError, subprocess.CalledProcessError) as exc:
            save_report(health_report(setup_failed=True))
            p.exit(1, f"Uname spoof QEMU setup failed: {exc}\n")
        elapsed_ms = round((time.monotonic() - started) * 1000)
    result = health_report(args.log.read_text(encoding="utf-8", errors="replace"),
                           code, timeout, elapsed_ms)
    save_report(result)
    problem = result["reason"]
    if problem:
        p.exit(1, f"Uname spoof QEMU regression failed: {problem}. See {args.log}\n")
    print(f"Uname spoof QEMU regression passed. Serial output: {args.log}")


if __name__ == "__main__":
    main()
