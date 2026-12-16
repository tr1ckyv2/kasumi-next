import hashlib
import io
import json
import re
import stat
import struct
import subprocess
import sys
import unittest
import warnings
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo

from kmi_preflight import TARGETS, inspect, inspect_matrix, member_name
from kmi_preflight import add_vermagic_check
from kmi_preflight import MAX_VERIFIED_MEMBER_BYTES, inspect_member_crc

NAME = "lkm/android16-6.12_arm64_kasumi_next_lkm.ko"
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

    def test_complete_matrix_has_all_targets_in_stable_order(self):
        entries = [(member_name(target), elf()) for target in sorted(TARGETS, reverse=True)]
        entries += [("lkm/unrelated.ko", b"unrelated")]
        report = inspect_matrix(archive(*entries))
        self.assertEqual(report["status"], "matrix_complete")
        self.assertEqual(report["runtime_load"], "unmeasured")
        self.assertEqual(report["generation_compatibility"], "unmeasured")
        self.assertEqual(report["counts"], dict(candidate_found=8, asset_missing=0,
                                                ambiguous_asset=0, invalid_elf_header=0))
        self.assertEqual([row["kernel_kmi"] for row in report["targets"]], sorted(TARGETS))
        for row in report["targets"]:
            self.assertEqual(row["matching_members"], 1)
            self.assertEqual(row["expected_member"], member_name(row["kernel_kmi"]))
            self.assertEqual(row["status"], "candidate_found")

    def test_matrix_distinguishes_missing_duplicate_wrong_elf_and_symlink(self):
        wrong = member_name("android12-5.10")
        link = ZipInfo(member_name("android13-5.10"))
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        duplicate = member_name("android17-6.18")
        report = inspect_matrix(archive((NAME, elf()), (wrong, elf(62)), (link, elf()),
                                        (duplicate, elf()), (duplicate, b"bad"),
                                        ("wrong/path/" + member_name("android13-5.15"), elf())))
        self.assertEqual(report["status"], "matrix_incomplete")
        self.assertEqual(report["counts"], dict(candidate_found=1, asset_missing=4,
                                                ambiguous_asset=1, invalid_elf_header=2))
        rows = {row["kernel_kmi"]: row for row in report["targets"]}
        self.assertEqual(rows["android17-6.18"]["matching_members"], 2)
        self.assertEqual(rows["android17-6.18"]["elf_header"], "unmeasured")
        self.assertEqual(rows["android15-6.6"]["matching_members"], 0)
        self.assertEqual(rows["android15-6.6"]["elf_header"], "unmeasured")
        self.assertEqual(rows["android12-5.10"]["elf_header"], "failed")
        self.assertEqual(rows["android13-5.10"]["elf_header"], "failed")

    def test_matrix_and_device_cli_contracts(self):
        with TemporaryDirectory() as tmp:
            package = Path(tmp) / "test.zip"
            script = Path(__file__).with_name("kmi_preflight.py")

            def invoke(*args):
                return subprocess.run([sys.executable, str(script), "--package", str(package),
                                       *args], capture_output=True, text=True, check=False)

            complete = archive(*[(member_name(target), elf()) for target in TARGETS])
            package.write_bytes(complete.getvalue())
            result = invoke("--matrix-only")
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)["status"], "matrix_complete")
            package.write_bytes(archive((NAME, elf())).getvalue())
            result = invoke("--matrix-only")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)["status"], "matrix_incomplete")
            result = invoke("--kernel-release", KERNEL, "--machine", "aarch64")
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)["status"], "candidate_found")
            for args in [(), ("--kernel-release", KERNEL), ("--matrix-only", "--machine", "arm64")]:
                self.assertEqual(invoke(*args).returncode, 2)
            package.write_bytes(b"not a ZIP")
            result = invoke("--matrix-only")
            self.assertEqual(result.returncode, 2)
            self.assertIn("Cannot read", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_matches_published_matrix(self):
        repo = Path(__file__).resolve().parents[2]
        workflow = (repo / ".github/workflows/build-lkm.yml").read_text()
        targets = set(re.findall(r"^\s+- (android[0-9]+-[0-9]+\.[0-9]+)\s*$", workflow, re.M))
        self.assertEqual(TARGETS, targets)


class ArchiveCrcTest(unittest.TestCase):
    def test_damaged_tail_fails_only_after_full_read(self):
        source = archive((NAME, elf() + b"a" * 65536))
        with ZipFile(source) as z:
            offset = z.getinfo(NAME).header_offset + 30 + len(NAME)
        damaged = bytearray(source.getvalue())
        damaged[offset + 50000] ^= 1
        self.assertEqual(inspect(io.BytesIO(damaged), KERNEL, "arm64")["status"],
                         "candidate_found")
        result = inspect(io.BytesIO(damaged), KERNEL, "arm64", verify_crc=True)
        self.assertEqual(result["elf_header"], "passed")
        self.assertEqual(result["crc_integrity"], "failed")
        self.assertEqual(result["status"], "asset_integrity_failed")
        matrix = inspect_matrix(io.BytesIO(damaged), verify_crc=True)
        self.assertEqual(matrix["counts"]["asset_integrity_failed"], 1)
        self.assertEqual(matrix["counts"]["asset_missing"], 7)

    def test_clean_crc_and_size_limit(self):
        result = inspect(archive((NAME, elf() + b"body")), KERNEL, "arm64", verify_crc=True)
        self.assertEqual(result["crc_integrity"], "passed")
        info = ZipInfo(NAME)
        info.file_size = MAX_VERIFIED_MEMBER_BYTES + 1
        with ZipFile(archive()) as z:
            result = inspect_member_crc(z, [info])
        self.assertEqual(result["status"], "asset_size_limit")
        self.assertEqual(result["crc_integrity"], "unmeasured")


class PackageSha256Test(unittest.TestCase):
    def test_cli_accepts_match_and_refuses_to_parse_mismatch(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.zip"
            data = archive((NAME, elf())).getvalue()
            path.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            cmd = [sys.executable, str(Path(__file__).with_name("kmi_preflight.py")),
                   "--package", str(path), "--kernel-release", KERNEL, "--machine", "arm64",
                   "--expected-sha256"]
            good = subprocess.run(cmd + [digest.upper()], capture_output=True, text=True)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(json.loads(good.stdout)["package_sha256_check"], "passed")
            path.write_bytes(b"not even a zip")
            bad = subprocess.run(cmd + [digest], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1)
            report = json.loads(bad.stdout)
            self.assertEqual(report["status"], "package_sha256_mismatch")
            self.assertNotIn("elf_header", report)
            malformed = subprocess.run(cmd + ["too short"], capture_output=True, text=True)
            self.assertEqual(malformed.returncode, 2)
            self.assertIn("64 hexadecimal digits", malformed.stderr)


def synthetic_modinfo(data):
    names = b"\0.shstrtab\0.modinfo\0"
    header = bytearray(elf())
    section_start = len(header) + len(names) + len(data)
    struct.pack_into("<Q", header, 40, section_start)
    struct.pack_into("<HHH", header, 58, 64, 3, 1)
    def section(name, kind, start, size):
        return struct.pack("<IIQQQQIIQQ", name, kind, 0, 0, start, size, 0, 0, 1, 0)
    return (bytes(header) + names + data + bytes(64)
            + section(1, 3, len(header), len(names))
            + section(11, 1, len(header) + len(names), len(data)))


class ModinfoTest(unittest.TestCase):
    def test_reads_allowlisted_fields_and_does_not_certify_device(self):
        body = synthetic_modinfo(b"name=kasumi_next_lkm\0vermagic=6.12.97 SMP modversions \0"
                                 b"license=GPL\0unrelated=sensitive-fixture\0")
        result = inspect(archive((NAME, body)), KERNEL, "arm64", inspect_modinfo=True)
        self.assertEqual(result["modinfo_state"], "observed")
        self.assertEqual(result["modinfo"], {"name": "kasumi_next_lkm",
                                              "vermagic": "6.12.97 SMP modversions", "license": "GPL"})
        self.assertEqual(result["runtime_load"], "unmeasured")
        self.assertNotIn("modinfo", inspect(archive((NAME, body)), KERNEL, "arm64"))

    def test_missing_invalid_and_matrix_ambiguity_are_distinct(self):
        result = inspect(archive((NAME, elf())), KERNEL, "arm64", inspect_modinfo=True)
        self.assertEqual(result["modinfo_state"], "missing")
        body = synthetic_modinfo(b"name=first\0name=second\0")
        result = inspect(archive((NAME, body)), KERNEL, "arm64", inspect_modinfo=True)
        self.assertEqual(result["modinfo_state"], "malformed")
        self.assertNotIn("modinfo", result)
        matrix = inspect_matrix(archive((NAME, body), (NAME, body)), inspect_modinfo=True)
        row = next(item for item in matrix["targets"] if item["expected_member"] == NAME)
        self.assertEqual((row["status"], row["modinfo_state"]), ("ambiguous_asset", "unmeasured"))


class VermagicCheckTest(unittest.TestCase):
    @staticmethod
    def check_archive(release):
        data = b"vermagic=" + release.encode("ascii") + b" SMP modversions\0"
        return add_vermagic_check(inspect(archive((NAME, synthetic_modinfo(data))), KERNEL,
                                           "arm64", inspect_modinfo=True))

    def test_matching_device_metadata_is_not_runtime_verification(self):
        report = self.check_archive("6.12.97-android16-7")
        self.assertEqual(report["vermagic_check"], "passed")
        self.assertEqual(report["runtime_load"], "unmeasured")
        self.assertEqual(report["generation_compatibility"], "unmeasured")

    def test_generation_and_kmi_disagreement_are_separate(self):
        other_generation = self.check_archive("6.12.97-android16-8")
        self.assertEqual(other_generation["vermagic_label_check"], "passed")
        self.assertEqual(other_generation["vermagic_generation_check"], "failed")
        other_target = self.check_archive("6.12.97-android17-7")
        self.assertEqual(other_target["vermagic_label_check"], "failed")
        self.assertEqual(other_target["vermagic_generation_check"], "unmeasured")
        self.assertEqual(self.check_archive("6.12.97-vendor")["vermagic_check"], "unmeasured")

    def test_strict_cli_rejects_missing_or_mislabeled_metadata(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.zip"
            cmd = [sys.executable, str(Path(__file__).with_name("kmi_preflight.py")),
                   "--package", str(path), "--kernel-release", KERNEL, "--machine", "arm64"]
            for body, expected in (
                (elf(), "unmeasured"),
                (synthetic_modinfo(b"vermagic=6.12.97-android17-7 SMP\0"), "failed"),
                (synthetic_modinfo(b"vermagic=6.12.97-android16-7 SMP\0"), "passed"),
            ):
                path.write_bytes(archive((NAME, body)).getvalue())
                result = subprocess.run(cmd + ["--check-vermagic"], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0 if expected == "passed" else 1)
                self.assertEqual(json.loads(result.stdout)["vermagic_check"], expected)
            result = subprocess.run([sys.executable, cmd[1], "--package", str(path),
                                     "--matrix-only", "--check-vermagic"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)["vermagic_counts"],
                             {"passed": 1, "failed": 0, "unmeasured": 7})


if __name__ == "__main__":
    unittest.main()
