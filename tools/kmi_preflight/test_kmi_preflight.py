import io
import re
import stat
import struct
import unittest
import warnings
from pathlib import Path
from zipfile import ZipFile, ZipInfo

from kmi_preflight import TARGETS, inspect

NAME = "lkm/android16-6.12_arm64_kasumi_lkm.ko"
KERNEL = "6.12.97-android16-7-g49288a0ab172-dirty-4k"


def elf(machine=183):
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, 1, machine, 1)
    struct.pack_into("<H", header, 52, 64)
    return bytes(header)


def archive(*entries):
    result = io.BytesIO()
    with ZipFile(result, "w") as z, warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # duplicate-name fixture
        for name, body in entries:
            z.writestr(name, body)
    result.seek(0)
    return result


class PreflightTest(unittest.TestCase):
    def test_known_kernel_label_is_not_runtime_compatibility(self):
        result = inspect(archive((NAME, elf())), KERNEL, "aarch64")
        self.assertEqual(result["status"], "candidate_found")
        self.assertEqual(result["kernel_generation"], 7)
        self.assertEqual(result["label_match"], "passed")
        self.assertEqual(result["elf_header"], "passed")
        self.assertEqual(result["generation_compatibility"], "unmeasured")
        self.assertEqual(result["runtime_load"], "unmeasured")

    def test_unsupported_inputs_and_missing_asset(self):
        self.assertEqual(inspect(archive(), KERNEL, "arm64")["status"], "asset_missing")
        self.assertEqual(inspect(archive(), KERNEL, "x86_64")["status"], "unsupported_architecture")
        self.assertEqual(inspect(archive(), "6.12.97-vendor", "arm64")["status"],
                         "unrecognized_kernel_release")
        self.assertEqual(inspect(archive(), "6.12.97-android19-7", "arm64")["status"],
                         "unsupported_kmi_target")

    def test_wrong_header_duplicate_and_symbolic_entry(self):
        self.assertEqual(inspect(archive((NAME, elf(62))), KERNEL, "arm64")["status"],
                         "invalid_elf_header")
        self.assertEqual(inspect(archive((NAME, b"short")), KERNEL, "arm64")["status"],
                         "invalid_elf_header")
        self.assertEqual(inspect(archive((NAME, elf()), (NAME, elf())), KERNEL, "arm64")["status"],
                         "ambiguous_asset")
        info = ZipInfo(NAME)
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.assertEqual(inspect(archive((info, elf())), KERNEL, "arm64")["status"],
                         "invalid_elf_header")

    def test_matches_published_matrix(self):
        repo = Path(__file__).resolve().parents[2]
        workflow = (repo / ".github/workflows/build-lkm.yml").read_text()
        targets = set(re.findall(r"^\s+- (android[0-9]+-[0-9]+\.[0-9]+)\s*$", workflow, re.M))
        self.assertEqual(TARGETS, targets)


if __name__ == "__main__":
    unittest.main()
