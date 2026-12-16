#!/usr/bin/env python3
"""Boot a stock ARM64 kernel and check a synthetic initramfs in isolation."""
import argparse
import gzip
import re
import subprocess
import tempfile
import time
from pathlib import Path

# Compatibility for existing non-stock harness importers.
FAULT = re.compile(r"Kernel panic|\bOops:|Unable to handle kernel|BUG:|KASAN:|UBSAN:|CFI failure", re.I)


def cpio_entry(name, mode, data=b"", inode=1, rdev=(0, 0)):
    encoded = name.encode("ascii") + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, *rdev, len(encoded), 0)
    header = b"070701" + b"".join(f"{field:08x}".encode() for field in fields)
    prefix = header + encoded
    return prefix + b"\0" * (-len(prefix) % 4) + data + b"\0" * (-len(data) % 4)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True, help="ARM64 Linux Image (raw, gzip or zstd)")
    p.add_argument("--busybox", type=Path, required=True, help="static ARM64 BusyBox")
    p.add_argument("--log", type=Path, default=Path("qemu-smoke.log"))
    p.add_argument("--report", type=Path, default=Path("qemu-smoke.json"))
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--qemu", default="qemu-system-aarch64")
    p.add_argument("--serial-checker", type=Path, help="prebuilt Rust stock serial checker")
    p.add_argument("--initramfs-builder", type=Path, help="prebuilt Rust stock initramfs generator")
    args = p.parse_args()
    if args.timeout < 1:
        p.error("--timeout must be positive")
    if args.log.resolve() == args.report.resolve():
        p.error("--log and --report must use different files")

    manifest = Path(__file__).resolve().parents[1] / "support_report/Cargo.toml"

    def rust_command(prebuilt, name):
        if prebuilt:
            return [str(prebuilt.resolve())]
        return ["cargo", "run", "--quiet", "--locked", "--offline", "--manifest-path",
                str(manifest), "--bin", name, "--"]

    def save_report(*flags):
        # Rust parses the stock serial log and writes the complete JSON report.
        # Publish it atomically; an invalid invocation must not replace a report.
        command = rust_command(args.serial_checker, "kasumi-qemu-serial")
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(dir=args.report.parent, prefix=".ksn-report-",
                                             delete=False) as output:
                temp_path = Path(output.name)
                result = subprocess.run([*command, *flags], stdin=subprocess.DEVNULL,
                                        stdout=output, stderr=subprocess.PIPE, text=True,
                                        check=False, timeout=60)
            if result.returncode not in (0, 1):
                raise ValueError("Rust serial checker did not produce a report")
            temp_path.replace(args.report)
            return result
        except (OSError, ValueError, subprocess.TimeoutExpired):
            p.exit(1, "Cannot generate stock health report with the Rust serial checker.\n")
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

    started = None
    with tempfile.TemporaryDirectory(prefix="ksn-qemu-") as tmp:
        root = Path(tmp)
        initrd = root / "initramfs.cpio.gz"
        timeout = False
        code = 1
        try:
            with initrd.open("wb") as output:
                generator = subprocess.run(
                    [*rust_command(args.initramfs_builder, "kasumi-stock-initramfs"),
                     "--busybox", str(args.busybox)], stdin=subprocess.DEVNULL,
                    stdout=output, stderr=subprocess.PIPE, timeout=60, check=False)
            if generator.returncode:
                raise ValueError("Cannot build the stock fixture initramfs.")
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
        except (ValueError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            save_report("--setup-failed")
            p.exit(1, f"Smoke setup failed: {exc}\n")
        elapsed_ms = round((time.monotonic() - started) * 1000)
    flags = ["--log", str(args.log), "--returncode", str(code), "--elapsed-ms", str(elapsed_ms)]
    if timeout:
        flags.append("--timed-out")
    result = save_report(*flags)
    if result.returncode:
        problem = result.stderr.strip() or "stock serial check failed"
        p.exit(1, f"ARM64 smoke failed: {problem}. See {args.log}\n")
    print(f"ARM64 smoke passed. Serial output: {args.log}")


if __name__ == "__main__":
    main()
