"""End-to-end parity against the retired Python test oracle."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from test_report import DEVICE, MATRIX, QEMU

ROOT = Path(__file__).resolve().parent


@unittest.skipUnless(os.environ.get("KASUMI_SUPPORT_REPORT_BIN") or shutil.which("cargo"),
                     "Rust CLI parity requires Cargo or KASUMI_SUPPORT_REPORT_BIN")
class RustParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        supplied = os.environ.get("KASUMI_SUPPORT_REPORT_BIN")
        if supplied:
            cls.binary = supplied
            return
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.binary = str(Path(temp.name, "debug", "kasumi-support-report"))
        subprocess.run(["cargo", "build", "--offline", "--locked",
                        "--manifest-path", str(ROOT / "Cargo.toml"),
                        "--target-dir", temp.name], capture_output=True, check=True, timeout=60)

    def invoke(self, binary, *args):
        argv = [binary] if binary else [sys.executable, str(ROOT / "report_oracle.py")]
        return subprocess.run([*argv, *args], capture_output=True, text=True, timeout=4)

    def compare(self, *args):
        for fmt in ("json", "text"):
            actual = self.invoke(self.binary, "--format", fmt, *args)
            expected = self.invoke(None, "--format", fmt, *args)
            self.assertEqual(actual.returncode, expected.returncode)
            if not expected.returncode:
                self.assertEqual(json.loads(actual.stdout) if fmt == "json" else actual.stdout,
                                 json.loads(expected.stdout) if fmt == "json" else expected.stdout)
            else:
                self.assertFalse(actual.stdout)
            self.assertNotIn("PRIVATE", actual.stdout + actual.stderr)

    def test_matrix_device_and_stock_qemu_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory, "PRIVATE-package")
            q = Path(directory, "PRIVATE-guest")
            for package in (DEVICE, MATRIX, {**DEVICE, "runtime_load": "passed"},
                            {**MATRIX, "counts": {"candidate_found": True}},
                            {**MATRIX, "targets": MATRIX["targets"] * 2},
                            {**DEVICE, "kernel_kmi": "android17-6.18", "vermagic_check": "failed"}):
                p.write_text(json.dumps({**package, "expected_member": "PRIVATE", "raw_nested": ["🐈"]}),
                             encoding="utf-8")
                self.compare("--kmi", str(p))
                for guest in (QEMU, {**QEMU, "status": "failed", "reason": "PRIVATE"}):
                    q.write_text(json.dumps(guest), encoding="utf-8")
                    self.compare("--kmi", str(p), "--qemu", str(q))
            self.compare("--qemu", str(q))

    def test_duplicates_binary_and_file_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory, "PRIVATE-file")
            for raw in (b'{"schema":1,"schema":1}', b'{"schema":1,"x":{"k":1,"\\u006b":2}}',
                        b" " * 65_537, b"\xff", b'{"schema":true}', b'{"schema":1}x'):
                p.write_bytes(raw)
                self.compare("--kmi", str(p))
            if hasattr(os, "mkfifo"):
                p.unlink()
                os.mkfifo(p)
                self.compare("--kmi", str(p))

    def test_deep_and_noninteroperable_json_is_rejected_without_echo(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory, "PRIVATE-file")
            for raw in (b"[" * 65 + b"0" + b"]" * 65,
                        b'{"schema":1,"PRIVATE":"\\ud800"}',
                        b'{"schema":1,"PRIVATE":NaN}'):
                p.write_bytes(raw)
                result = self.invoke(self.binary, "--kmi", str(p))
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "Cannot summarize invalid package report.\n")
