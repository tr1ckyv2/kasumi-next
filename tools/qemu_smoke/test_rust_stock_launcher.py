"""Run the native stock launch path with a fake QEMU process. No real guest."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from initramfs_oracle import initramfs

HERE = Path(__file__).resolve().parent
BIN = os.getenv("KASUMI_STOCK_SMOKE_BIN")
INIT = os.getenv("KASUMI_STOCK_INITRAMFS_BIN")
SERIAL = os.getenv("KASUMI_QEMU_SERIAL_BIN")
BUSYBOX = b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\x00" + bytes(70_000)
RAW_KERNEL = b"stock fixture image - mock only"
EXPECTED_ARGV = ["-machine","virt","-accel","tcg","-cpu","cortex-a72","-m","768","-smp","2",
                 "-nodefaults","-display","none","-monitor","none","-serial","stdio","-no-reboot",
                 "-nic","none","-kernel"]


@unittest.skipUnless(BIN, "set KASUMI_STOCK_SMOKE_BIN")
class NativeStockLauncherTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.busybox, self.kernel, self.log, self.report = (
            self.root / name for name in ("busybox", "kernel", "serial", "report")
        )
        self.busybox.write_bytes(BUSYBOX)
        self.kernel.write_bytes(RAW_KERNEL)
        self.marker = self.root / "launch.called"
        qemu = self.root / "mock-qemu"
        archive = hashlib.sha256(gzip.decompress(initramfs(BUSYBOX))).hexdigest()
        qemu.write_text(f"""#!/usr/bin/env python3
import gzip, hashlib, os, signal, sys, time
from pathlib import Path
a = sys.argv[1:]
assert a[:len({EXPECTED_ARGV!r})] == {EXPECTED_ARGV!r}
tail = a[len({EXPECTED_ARGV!r}):]
assert len(tail) == 5 and tail[1] == "-initrd" and tail[3:] == ["-append", "console=ttyAMA0 rdinit=/init panic=1"]
assert Path(tail[0]).read_bytes() == {RAW_KERNEL!r}
assert hashlib.sha256(gzip.decompress(Path(tail[2]).read_bytes())).hexdigest() == "{archive}"
Path({str(self.marker)!r}).write_text("called")
print("KSN-SMOKE BEGIN", flush=True)
if os.environ.get("FAKE_MODE") == "sleep":
    time.sleep(20)
if os.environ.get("FAKE_MODE") == "signal":
    os.kill(os.getpid(), signal.SIGTERM)
if os.environ.get("FAKE_MODE") == "bad":
    print("KASAN: fake kernel fault only", file=sys.stderr)
print("KSN-SMOKE PASS fixture-read")
print("KSN-SMOKE END")
""", encoding="utf-8")
        qemu.chmod(0o700)
        self.qemu = qemu

    def run_tool(self, program=None, *extra, mode="clean", timeout=2):
        cmd = list(program or [BIN])
        return subprocess.run([*cmd, "--kernel", str(self.kernel), "--busybox", str(self.busybox),
                               "--log", str(self.log), "--report", str(self.report), "--qemu",
                               str(self.qemu), "--timeout", str(timeout), *extra],
                              env={**os.environ, "FAKE_MODE": mode}, capture_output=True,
                              timeout=12, check=False)

    def compare_with_oracle(self, *, mode="clean", status=0):
        direct = self.run_tool(mode=mode)
        self.assertEqual(direct.returncode, status, direct.stderr)
        native = json.loads(self.report.read_bytes())
        if INIT and SERIAL:
            legacy = self.run_tool([sys.executable, str(HERE / "stock_launcher_oracle.py")],
                                   "--initramfs-builder", INIT, "--serial-checker", SERIAL, mode=mode)
            self.assertEqual(legacy.returncode, status, legacy.stderr)
            oracle = json.loads(self.report.read_bytes())
            self.assertIsInstance(native.pop("qemu_wall_ms"), int)
            self.assertIsInstance(oracle.pop("qemu_wall_ms"), int)
            self.assertEqual(native, oracle)
        return native

    def test_native_raw_gzip_and_zstd_kernel_inputs(self):
        self.compare_with_oracle()
        self.kernel.write_bytes(gzip.compress(RAW_KERNEL))
        self.compare_with_oracle()
        zstd = shutil.which("zstd")
        if zstd:
            encoded = subprocess.run([zstd, "-qc"], input=RAW_KERNEL, capture_output=True,
                                     timeout=3, check=True).stdout
            self.kernel.write_bytes(encoded)
            self.compare_with_oracle()
        self.assertTrue(self.marker.exists())

    def test_native_timeout_fault_and_signal_reports(self):
        self.assertEqual(self.compare_with_oracle(mode="bad", status=1)["reason"], "kernel fault in serial output")
        self.assertEqual(self.compare_with_oracle(mode="signal", status=1)["reason"], "QEMU exited with status -15")
        timed = self.run_tool(mode="sleep", timeout=1)
        self.assertEqual(timed.returncode, 1, timed.stderr)
        result = json.loads(self.report.read_bytes())
        self.assertEqual(result["reason"], "QEMU timed out")
        self.assertEqual(result["checks"]["fixture_read"], "unmeasured")
        self.assertIn(b"KSN-SMOKE BEGIN", self.log.read_bytes())

    def test_setup_fails_without_guest_and_inputs_cannot_be_overwritten(self):
        self.busybox.write_bytes(b"bad")
        failed = self.run_tool()
        self.assertEqual(failed.returncode, 1, failed.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(json.loads(self.report.read_bytes())["reason"], "guest setup failed")
        protected = self.kernel.read_bytes()
        collision = self.run_tool(None, "--log", str(self.kernel))
        self.assertEqual(collision.returncode, 2, collision.stderr)
        self.assertEqual(self.kernel.read_bytes(), protected)
        self.assertEqual(list(self.root.glob(".ksn-stock-*")), [])

    @unittest.skipUnless(shutil.which("cargo"), "historical command requires local Cargo")
    def test_historical_python_command_reaches_rust_with_same_stock_report(self):
        shim = [sys.executable, str(HERE / "qemu_smoke.py")]
        result = self.run_tool(shim)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.report.read_bytes())
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["kasumi_runtime"], "unmeasured")


if __name__ == "__main__":
    unittest.main()
