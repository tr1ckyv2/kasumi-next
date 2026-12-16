"""Byte parity and a mocked launcher for the stock-only Rust initramfs generator."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from initramfs_oracle import initramfs

INITRAMFS_BIN = os.getenv("KASUMI_STOCK_INITRAMFS_BIN")
SERIAL_BIN = os.getenv("KASUMI_QEMU_SERIAL_BIN")
HERE = Path(__file__).resolve().parent
HEADER = b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\0"


@unittest.skipUnless(INITRAMFS_BIN, "set KASUMI_STOCK_INITRAMFS_BIN")
class StockInitramfsCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.busybox = self.root / "PRIVATE_BUSYBOX"

    def invoke(self):
        return subprocess.run([INITRAMFS_BIN, "--busybox", str(self.busybox)], capture_output=True,
                              timeout=8, check=False)

    def test_exact_newc_parity_short_and_multiple_deflate_blocks(self):
        for length in (20, 21, 4096, 65_535, 65_536, 196_608):
            with self.subTest(length=length):
                size = length - len(HEADER)
                busybox = HEADER + (bytes(range(256)) * ((size + 255) // 256))[:size]
                self.busybox.write_bytes(busybox)
                rust = self.invoke()
                self.assertEqual(rust.returncode, 0, rust.stderr)
                self.assertEqual(rust.stdout[:3], b"\x1f\x8b\x08")
                self.assertEqual(rust.stdout[4:8], b"\0" * 4)
                self.assertEqual(gzip.decompress(rust.stdout), gzip.decompress(initramfs(busybox)))
                self.assertEqual(self.invoke().stdout, rust.stdout)

    def test_invalid_oversized_nonregular_files_are_refused_without_output(self):
        for data in (b"", HEADER[:18], HEADER[:-2] + b"\x3e\0", b"not elf"):
            self.busybox.write_bytes(data)
            result = self.invoke()
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"PRIVATE", result.stderr)
        with self.busybox.open("wb") as source:
            source.truncate(16 * 1024 * 1024 + 1)
        too_large = self.invoke()
        self.assertEqual(too_large.returncode, 2)
        self.assertEqual(too_large.stdout, b"")
        self.assertIn(b"16 MiB", too_large.stderr)
        self.busybox.unlink()
        os.mkfifo(self.busybox)
        refused = self.invoke()
        self.assertEqual(refused.returncode, 2)
        self.assertEqual(refused.stdout, b"")
        self.assertNotIn(b"PRIVATE", refused.stderr)

    @unittest.skipUnless(SERIAL_BIN, "set KASUMI_QEMU_SERIAL_BIN for the stock launcher")
    def test_mocked_launcher_receives_exact_fixture_and_never_runs_on_invalid_input(self):
        busybox = HEADER + bytes(70_000)
        self.busybox.write_bytes(busybox)
        expected = hashlib.sha256(gzip.decompress(initramfs(busybox))).hexdigest()
        fake = self.root / "fake-qemu"
        fake.write_text(f"""#!/usr/bin/env python3
from pathlib import Path
import gzip
import hashlib
import sys
archive = Path(sys.argv[sys.argv.index("-initrd") + 1]).read_bytes()
assert hashlib.sha256(gzip.decompress(archive)).hexdigest() == "{expected}"
Path({str(self.root / "qemu-called")!r}).touch()
print("KSN-SMOKE BEGIN")
print("KSN-SMOKE PASS fixture-read")
print("KSN-SMOKE END")
""", encoding="utf-8")
        fake.chmod(0o755)
        kernel = self.root / "kernel"
        kernel.write_bytes(b"mock")
        report = self.root / "report"
        command = [sys.executable, str(HERE / "stock_launcher_oracle.py"), "--qemu", str(fake),
                   "--serial-checker", SERIAL_BIN, "--initramfs-builder", INITRAMFS_BIN,
                   "--kernel", str(kernel), "--busybox", str(self.busybox),
                   "--log", str(self.root / "log"), "--report", str(report)]
        success = subprocess.run(command, capture_output=True, timeout=8)
        self.assertEqual(success.returncode, 0, success.stderr)
        self.assertEqual(json.loads(report.read_bytes())["status"], "passed")
        marker = self.root / "qemu-called"
        self.assertTrue(marker.exists())
        marker.unlink()
        self.busybox.write_bytes(b"invalid")
        failure = subprocess.run(command, capture_output=True, timeout=8)
        self.assertEqual(failure.returncode, 1, failure.stderr)
        self.assertEqual(json.loads(report.read_bytes())["reason"], "guest setup failed")
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
