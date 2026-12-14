import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from text_report import format_preflight
from test_kmi_preflight import NAME, archive, elf


class TextReportTest(unittest.TestCase):
    def test_text_mode_has_one_row_per_target_and_preserves_exit_status(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.zip"
            path.write_bytes(archive((NAME, elf())).getvalue())
            script = Path(__file__).with_name("kmi_preflight.py")
            command = [sys.executable, str(script), "--package", str(path), "--matrix-only", "--verify-crc"]
            baseline = subprocess.run(command, capture_output=True, text=True)
            summary = subprocess.run(command + ["--format", "text"], capture_output=True, text=True)
            result = json.loads(baseline.stdout)
            self.assertEqual(summary.returncode, baseline.returncode)
            self.assertEqual(len([l for l in summary.stdout.splitlines() if l.startswith("android")]), 8)
            self.assertIn("android16-6.12: candidate found (label passed, ELF passed, CRC passed)", summary.stdout)
            self.assertIn("android17-6.18: missing", summary.stdout)
            self.assertNotIn("compatible", summary.stdout)
            self.assertEqual(result["counts"]["asset_missing"], 7)

    def test_no_device_result_is_implied_for_sha_failure(self):
        output = format_preflight({"status": "package_sha256_mismatch",
                                  "package_sha256_check": "failed", "package_sha256": "a" * 64})
        self.assertIn("ZIP SHA-256: failed", output)
        self.assertNotIn("ELF", output)
        self.assertIn("Device load: unmeasured", output)

    def test_comparison_text_preserves_classification(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "fixture.zip"
            p.write_bytes(archive((NAME, elf())).getvalue())
            script = Path(__file__).with_name("compare_packages.py")
            result = subprocess.run([sys.executable, str(script), str(p), str(p), "--format", "text"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            self.assertIn("android16-6.12: unchanged", result.stdout)
            self.assertIn("android17-6.18: absent both", result.stdout)
            self.assertIn("Device load: unmeasured", result.stdout)


if __name__ == "__main__":
    unittest.main()
