import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from report_oracle import InvalidReport, MAX_REPORT_BYTES, QEMU_CHECKS, load_report, package_summary, qemu_summary, render

DEVICE = {"schema": 1, "runtime_load": "unmeasured", "status": "candidate_found",
          "kernel_kmi": "android16-6.12", "label_match": "passed", "elf_header": "passed"}
QEMU = {"schema": 1, "target": "stock-arm64-qemu", "status": "passed",
        "kasumi_runtime": "unmeasured", "checks": dict.fromkeys(QEMU_CHECKS, "passed")}
MATRIX = {"schema": 1, "kind": "kasumi-kmi-package-matrix", "status": "matrix_incomplete",
          "runtime_load": "unmeasured", "counts": {"candidate_found": 1, "asset_missing": 1},
          "targets": [{"kernel_kmi": "android16-6.12", "status": "candidate_found"},
                      {"kernel_kmi": "android15-6.6", "status": "asset_missing"}]}


class SupportTests(unittest.TestCase):
    def test_valid_matrix_recounts_all_rows(self):
        self.assertEqual(package_summary(MATRIX)["counts"]["asset_missing"], 1)

    def test_matrix_identifies_problem_targets_without_raw_metadata(self):
        missing = {**MATRIX["targets"][1], "path": "PRIVATE_PATH"}
        result = package_summary({**MATRIX, "targets": [missing, MATRIX["targets"][0]]})
        self.assertEqual(result["attention"], [{"kmi": "android15-6.6", "status": "asset_missing"}])
        self.assertNotIn("PRIVATE_", json.dumps(result))
        text = render({"package": result, "stock_arm64_qemu": None})
        self.assertIn("android15-6.6: asset_missing", text)
        self.assertIn("Android device compatibility: unmeasured", text)

    def test_matrix_rejects_duplicate_targets_and_tampered_counts(self):
        for report in ({**MATRIX, "targets": [MATRIX["targets"][0]] * 2},
                       {**MATRIX, "counts": {"candidate_found": 2}},
                       {**MATRIX, "status": "matrix_complete"}):
            with self.subTest(report=report), self.assertRaises(InvalidReport):
                package_summary(report)

    def test_device_checks_remain_separate(self):
        result = package_summary({**DEVICE, "vermagic_check": "failed"})
        self.assertEqual(result["checks"]["vermagic_check"], "failed")
        self.assertEqual(result["checks"]["crc_integrity"], "unmeasured")

    def test_rejects_arbitrary_label_and_runtime_claims(self):
        for report in ({**DEVICE, "kernel_kmi": "/private/token"},
                       {**DEVICE, "runtime_load": "passed"},
                       {**DEVICE, "elf_header": "failed"}):
            with self.subTest(report=report), self.assertRaises(InvalidReport):
                package_summary(report)

    def test_qemu_failure_does_not_copy_raw_reason(self):
        result = qemu_summary({**QEMU, "status": "failed", "reason": "PRIVATE_SERIAL"})
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("PRIVATE_SERIAL", str(result))
        with self.assertRaises(InvalidReport):
            qemu_summary({**QEMU, "checks": {**QEMU["checks"], "guest_init": "unmeasured"}})

    def test_bounded_utf8_json_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "report")
            for raw in (b" " * (MAX_REPORT_BYTES + 1), b'{"schema":1,"schema":1}',
                        b'{"schema":true}', b'\xff'):
                with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                    path.write_bytes(raw)
                    load_report(path)

    def test_cli_does_not_echo_paths_reasons_or_hashes(self):
        script = Path(__file__).with_name("report_oracle.py")
        with tempfile.TemporaryDirectory() as directory:
            p, q = Path(directory, "PRIVATE_FILE"), Path(directory, "guest")
            p.write_text(json.dumps({**DEVICE, "expected_member": "PRIVATE_MEMBER",
                                     "package_sha256": "PRIVATE_HASH"}))
            q.write_text(json.dumps({**QEMU, "reason": "PRIVATE_REASON"}))
            for fmt in ("json", "text"):
                proc = subprocess.run([sys.executable, str(script), "--kmi", str(p),
                                       "--qemu", str(q), "--format", fmt], capture_output=True,
                                      text=True, timeout=4)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("unmeasured", proc.stdout)
                self.assertNotIn("PRIVATE_", proc.stdout)
            q.write_text("PRIVATE_INVALID")
            proc = subprocess.run([sys.executable, str(script), "--kmi", str(p), "--qemu", str(q)],
                                  capture_output=True, text=True, timeout=4)
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(proc.stdout, "")
            self.assertNotIn("PRIVATE_", proc.stderr)


if __name__ == "__main__":
    unittest.main()
