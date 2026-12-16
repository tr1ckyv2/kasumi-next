"""Parity against the retired serial checker and mocked stock launcher only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from serial_oracle import MARKERS, health_report

BIN = os.getenv("KASUMI_QEMU_SERIAL_BIN")
HERE = Path(__file__).resolve().parent


@unittest.skipUnless(BIN, "set KASUMI_QEMU_SERIAL_BIN to the built Rust checker")
class RustSerialCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "PRIVATE_SERIAL"

    def compare(self, raw, code=0, timeout=False, setup=False):
        self.log.write_bytes(raw)
        args = ["--setup-failed"] if setup else [
            "--log", str(self.log), "--returncode", str(code), "--elapsed-ms", "420",
        ]
        if timeout:
            args.append("--timed-out")
        result = subprocess.run([BIN, *args], capture_output=True, timeout=6)
        if setup:
            expected = health_report(setup_failed=True)
        else:
            expected = health_report(raw.decode("utf-8", errors="replace"), code, timeout, 420)
        self.assertEqual(result.returncode, int(expected["status"] == "failed"), result.stderr)
        self.assertEqual(json.loads(result.stdout), expected)
        self.assertNotIn(b"PRIVATE", result.stdout + result.stderr)

    def test_parity_clean_missing_repeated_and_out_of_order(self):
        clean = "\n".join(MARKERS)
        for text in ("", clean, clean + "\n" + MARKERS[1], "\n".join(reversed(MARKERS)),
                     "\n".join((MARKERS[0], "KSN-SMOKE FAIL fixture-read", MARKERS[2])),
                     clean + "\nKSN-SMOKE FAIL poweroff", clean + "\nKSN-SMOKE OTHER",
                     "\r\n\u2028".join(MARKERS), clean.replace("PASS", "pass")):
            with self.subTest(text=text):
                self.compare(text.encode())

    def test_parity_faults_word_boundary_timeout_and_setup(self):
        clean = "\n".join(MARKERS).encode() + b"\n"
        for fault in (b"Kernel panic", b"OoPS:", b"xOops:", b"_Oops:", b"BUG:", b"KASAN:",
                      b"UBSAN:", b"CFI failure", "Kernel panıc".encode(), b"\xff private text"):
            with self.subTest(fault=fault):
                self.compare(clean + fault)
        self.compare(clean, -9)
        self.compare(clean, -9, True)
        self.compare(clean, 0, True)
        self.compare(b"not consumed", setup=True)

    def test_bounds_and_regular_inputs(self):
        with self.log.open("wb") as target:
            target.truncate(16 * 1024 * 1024 + 1)
        args = [BIN, "--log", str(self.log), "--returncode", "0", "--elapsed-ms", "420"]
        denied = subprocess.run(args, capture_output=True, timeout=6)
        self.assertEqual(denied.returncode, 1)
        report = json.loads(denied.stdout)
        self.assertEqual(report["reason"], "serial log exceeds 16 MiB")
        self.assertEqual(set(report["checks"].values()), {"unmeasured"})
        self.log.unlink()
        os.mkfifo(self.log)
        invalid = subprocess.run(args, capture_output=True, timeout=6)
        self.assertEqual(invalid.returncode, 2)
        self.assertEqual(invalid.stdout, b"")
        self.assertNotIn(b"PRIVATE", invalid.stderr)

    def test_mocked_stock_launcher_uses_actual_rust_report(self):
        fake = self.root / "fake-qemu"
        fake.write_text("#!/bin/sh\nprintf '%s\\n' " + " ".join(f"'{m}'" for m in MARKERS),
                        encoding="utf-8")
        fake.chmod(0o755)
        busybox, kernel, report = (self.root / name for name in ("busybox", "kernel", "result.json"))
        busybox.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\0")  # test-only ELF header
        kernel.write_bytes(b"mock")
        args = [sys.executable, str(HERE / "stock_launcher_oracle.py"), "--qemu", str(fake),
                "--serial-checker", BIN, "--kernel", str(kernel), "--busybox", str(busybox),
                "--log", str(self.log), "--report", str(report)]
        clean = subprocess.run(args, capture_output=True, timeout=6)
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(json.loads(report.read_bytes())["status"], "passed")
        fake.write_text("#!/bin/sh\nprintf '%s\\n' 'PRIVATE log'\nexit 7\n", encoding="utf-8")
        failed = subprocess.run(args, capture_output=True, timeout=6)
        self.assertEqual(failed.returncode, 1)
        parsed = json.loads(report.read_bytes())
        self.assertEqual(parsed["reason"], "QEMU exited with status 7")
        self.assertNotIn("PRIVATE", json.dumps(parsed))
        busybox.write_bytes(b"invalid")
        setup = subprocess.run(args, capture_output=True, timeout=6)
        self.assertEqual(setup.returncode, 1)
        self.assertEqual(json.loads(report.read_bytes())["reason"], "guest setup failed")
        self.assertEqual(list(self.root.glob(".ksn-report-*")), [])


if __name__ == "__main__":
    unittest.main()
