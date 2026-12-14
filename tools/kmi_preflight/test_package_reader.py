from pathlib import Path
import json
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from compare_packages import compare
from kmi_preflight import TARGETS, inspect_matrix, member_name
from package_reader import PackageBudgetError
from test_compare_packages import fixture
from test_kmi_preflight import archive, elf, synthetic_modinfo


class PackageReaderTest(unittest.TestCase):
    def test_index_budget_rejects_before_constructing_archive(self):
        data = archive(("one", b""), ("two", b""))
        with patch("package_reader.MAX_ARCHIVE_MEMBERS", 1), patch("package_reader.ZipFile") as constructor:
            with self.assertRaisesRegex(PackageBudgetError, "archive_members"):
                inspect_matrix(data)
            constructor.assert_not_called()
        with patch("package_reader.MAX_CENTRAL_DIRECTORY_BYTES", 1):
            with self.assertRaisesRegex(PackageBudgetError, "archive_index_bytes"):
                inspect_matrix(data)

    def test_archive_and_total_candidate_budgets(self):
        data = fixture([(target, elf()) for target in TARGETS])
        with patch("package_reader.MAX_PACKAGE_BYTES", 1):
            with self.assertRaisesRegex(PackageBudgetError, "archive_bytes"):
                inspect_matrix(data)
        with patch("package_reader.MAX_TOTAL_MEMBER_BYTES", 64):
            with self.assertRaisesRegex(PackageBudgetError, "selected_member_bytes"):
                inspect_matrix(data, verify_crc=True)

    def test_crc_and_modinfo_open_each_candidate_only_once(self):
        targets = sorted(TARGETS)
        data = fixture([(target, synthetic_modinfo(b"name=fixture\0")) for target in targets])
        opened = []
        original = ZipFile.open

        def tracked(archive_, name, *args, **kwargs):
            opened.append(name.filename)
            return original(archive_, name, *args, **kwargs)

        with patch.object(ZipFile, "open", tracked):
            result = inspect_matrix(data, verify_crc=True, inspect_modinfo=True)
        self.assertEqual(opened, [member_name(target) for target in targets])
        for row in result["targets"]:
            self.assertEqual(row["crc_integrity"], "passed")
            self.assertEqual(row["modinfo"]["name"], "fixture")

    def test_metadata_has_independent_evidence(self):
        target = sorted(TARGETS)[0]
        old = fixture([(target, synthetic_modinfo(b"name=one\0version=1\0"))])
        new = fixture([(target, synthetic_modinfo(b"name=one\0version=2\0"))])
        report = compare(old, new, inspect_modinfo=True, require_all=True)
        row = report["targets"][0]
        self.assertEqual(row["difference"], "changed")
        self.assertEqual(row["metadata_difference"], dict(
            name="unchanged", version="changed", vermagic="unmeasured", license="unmeasured"))
        self.assertEqual(report["regressed_targets"], 0)
        self.assertEqual(report["required_coverage"]["status"], "incomplete")

    def test_required_targets_cli_distinguishes_absent_both(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "partial.zip"
            path.write_bytes(fixture([]).getvalue())
            cmd = [sys.executable, str(Path(__file__).with_name("compare_packages.py")),
                   str(path), str(path)]
            baseline = subprocess.run(cmd, capture_output=True, check=True)
            self.assertNotIn("required_coverage", json.loads(baseline.stdout))
            checked = subprocess.run(cmd + ["--require-all-targets"], capture_output=True)
            self.assertEqual(checked.returncode, 1)
            report = json.loads(checked.stdout)
            self.assertEqual(report["required_coverage"]["unverified_targets"], sorted(TARGETS))
            self.assertEqual(report["regressed_targets"], 0)
            path.write_bytes(fixture([(target, elf()) for target in TARGETS]).getvalue())
            complete = subprocess.run(cmd + ["--require-all-targets"], capture_output=True, check=True)
            self.assertEqual(json.loads(complete.stdout)["required_coverage"]["status"], "complete")


if __name__ == "__main__":
    unittest.main()
