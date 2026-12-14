import io
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import warnings
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

from compare_packages import compare
from kmi_preflight import member_name
from test_kmi_preflight import elf


def fixture(entries, compression=ZIP_STORED):
    raw = io.BytesIO()
    with ZipFile(raw, "w", compression=compression) as z, warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        for target, content in entries:
            z.writestr(member_name(target), content)
    raw.seek(0)
    return raw


class PackageDiffTest(unittest.TestCase):
    def test_reports_actual_file_changes_not_container_compression(self):
        base = elf() + b"fixture body"
        fixed, updated, removed, added = (
            "android16-6.12", "android15-6.6", "android14-6.1", "android17-6.18")
        old = fixture([(fixed, base), (updated, base), (removed, base)], ZIP_STORED)
        new = fixture([(fixed, base), (updated, base + b"!"), (added, base)], ZIP_DEFLATED)
        result = compare(old, new)
        self.assertEqual(result["counts"], {"unchanged": 1, "changed": 1, "added": 1,
                                          "removed": 1, "absent_both": 4, "unmeasured": 0})
        self.assertEqual(result["runtime_load"], "unmeasured")
        self.assertEqual(result["regressed_targets"], 1)
        self.assertEqual(sum(row["regressed"] for row in result["targets"]), 1)
        row = next(r for r in result["targets"] if r["kernel_kmi"] == fixed)
        self.assertEqual(row["before"]["sha256"], row["after"]["sha256"])

    def test_ambiguous_or_invalid_member_is_not_called_removed(self):
        target = "android16-6.12"
        old = fixture([(target, elf()), (target, elf())])
        result = compare(old, fixture([]))
        self.assertEqual(result["counts"]["removed"], 0)
        self.assertEqual(result["counts"]["unmeasured"], 1)
        self.assertEqual(result["regressed_targets"], 0)
        over = compare(fixture([(target, elf())]), fixture([(target, elf(62))]))
        row = next(r for r in over["targets"] if r["kernel_kmi"] == target)
        self.assertEqual((row["difference"], row["after"]["status"]),
                         ("unmeasured", "invalid_elf_header"))

    def test_crc_error_is_unmeasured_and_cli_does_not_succeed(self):
        target = "android16-6.12"
        raw = fixture([(target, elf() + b"a" * 65536)])
        with ZipFile(raw) as z:
            name = member_name(target)
            offset = z.getinfo(name).header_offset + 30 + len(name)
        damaged = bytearray(raw.getvalue())
        damaged[offset + 50000] ^= 1
        data = compare(raw, io.BytesIO(damaged))
        row = next(r for r in data["targets"] if r["kernel_kmi"] == target)
        self.assertEqual((row["difference"], row["after"]["status"]),
                         ("unmeasured", "integrity_failed"))
        with TemporaryDirectory() as tmp:
            before, after = Path(tmp) / "before.zip", Path(tmp) / "after.zip"
            before.write_bytes(raw.getvalue())
            after.write_bytes(damaged)
            cmd = [sys.executable, str(Path(__file__).with_name("compare_packages.py")),
                   str(before), str(after)]
            self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 1)
            after.write_bytes(b"broken zip")
            self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 2)


if __name__ == "__main__":
    unittest.main()
