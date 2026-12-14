import json
from pathlib import Path
import subprocess
import sys
import unittest

from kmi_preflight import device_only

SCRIPT = Path(__file__).with_name("kmi_preflight.py")


class DeviceOnlyTests(unittest.TestCase):
    def test_listed_label_without_package_verdict(self):
        result = device_only("6.12.97-android16-7-g49288a0ab172-dirty-4k", "aarch64")
        self.assertEqual(result["status"], "known_catalog_label")
        self.assertEqual(result["kernel_kmi"], "android16-6.12")
        self.assertEqual(result["kernel_generation"], 7)
        self.assertEqual(result["package_check"], "not_requested")
        self.assertEqual(result["runtime_load"], "unmeasured")
        self.assertNotIn("expected_member", result)

    def test_qgki_is_recognized_but_never_converted_to_android_kmi(self):
        result = device_only("5.4.302-qgki-gd045affd2075", "aarch64")
        self.assertEqual(result["status"], "qgki_not_in_catalog")
        self.assertEqual(result["kernel_family"], "5.4")
        self.assertIsNone(result["kernel_kmi"])
        self.assertIsNone(result["kernel_generation"])

    def test_other_unsupported_labels_remain_distinct(self):
        for release, machine, expected in [
                ("5.4.302-android12-1", "aarch64", "unsupported_kmi_target"),
                ("6.12.97-android16-7", "x86_64", "unsupported_architecture"),
                ("5.4.302-qgki", "armv7l", "unsupported_architecture"),
                ("5.4.302-not-qgki", "aarch64", "unrecognized_kernel_release")]:
            with self.subTest(release=release, machine=machine):
                self.assertEqual(device_only(release, machine)["status"], expected)

    def test_cli_without_zip_can_emit_text_and_json(self):
        for release, verdict, exit_code in [
                ("6.12.97-android16-7", "known_catalog_label", 0),
                ("5.4.302-qgki-gd045affd2075", "qgki_not_in_catalog", 1)]:
            argv = [sys.executable, str(SCRIPT), "--device-only", "--kernel-release", release,
                    "--machine", "aarch64"]
            result = subprocess.run(argv, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, exit_code, result.stderr)
            self.assertEqual(json.loads(result.stdout)["status"], verdict)
            text = subprocess.run(argv + ["--format", "text"], capture_output=True, text=True, timeout=5)
            self.assertEqual(text.returncode, exit_code)
            self.assertIn("Package check: not requested. Device load: unmeasured.", text.stdout)
            self.assertNotIn("gd045affd2075", text.stdout)

    def test_cli_rejects_conflicting_options(self):
        start = [sys.executable, str(SCRIPT), "--device-only"]
        args = ["--kernel-release", "5.4.302-qgki", "--machine", "aarch64"]
        for extra in (["--package", "example.zip"], ["--verify-crc"], ["--matrix-only"],
                      ["--expected-sha256", "a" * 64], ["--check-vermagic"], ["--inspect-modinfo"]):
            with self.subTest(extra=extra):
                result = subprocess.run(start + args + extra, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2)
        self.assertEqual(subprocess.run(start, capture_output=True, timeout=5).returncode, 2)


if __name__ == "__main__":
    unittest.main()
