import json
import re
import os
from pathlib import Path
import subprocess
import unittest

from kmi_preflight import RELEASE, TARGETS
from text_report import readable

QGKI_RELEASE = re.compile(
    r"(?P<family>[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,6}"
    r"-qgki(?:[-+][A-Za-z0-9+._-]+)?", re.ASCII
)


def classify_label(release, machine, include_qgki=False):
    fields = {"kernel_kmi": None, "kernel_generation": None, "kernel_family": None}
    arm64 = machine.strip().lower() in {"aarch64", "arm64"}
    match = RELEASE.fullmatch(release.strip())
    if match:
        family = match["family"]
        target = f"android{match['android']}-{family}"
        fields.update(kernel_kmi=target, kernel_generation=int(match["gen"]), kernel_family=family)
        if not arm64:
            return dict(fields, status="unsupported_architecture")
        status = "known_catalog_label" if target in TARGETS else "unsupported_kmi_target"
        return dict(fields, status=status)
    if include_qgki and (match := QGKI_RELEASE.fullmatch(release.strip())):
        fields["kernel_family"] = match["family"]
        return dict(fields, status="qgki_not_in_catalog" if arm64 else "unsupported_architecture")
    return dict(fields, status="unrecognized_kernel_release")


def device_only(release, machine):
    return {"schema": 1, "kind": "kasumi-kmi-device-label",
            **classify_label(release, machine, include_qgki=True),
            "package_check": "not_requested", "generation_compatibility": "unmeasured",
            "runtime_load": "unmeasured"}



def legacy_text(report):
    def value(v):
        return 'unmeasured' if v is None else readable(str(v))
    return ("Kasumi Next | Offline kernel label check\n"
            f"Result: {value(report['status'])}\n"
            f"Kernel family: {value(report['kernel_family'])}\n"
            f"Device KMI: {value(report['kernel_kmi'])}\n"
            f"Device generation: {value(report['kernel_generation'])}\n\n"
            "Package check: not requested. Device load: unmeasured.\n")


@unittest.skipUnless(os.environ.get("KASUMI_KMI_DEVICE_LABEL_BIN"),
                     "set KASUMI_KMI_DEVICE_LABEL_BIN to the built Rust CLI")
class DeviceOnlyParityTests(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run([os.environ["KASUMI_KMI_DEVICE_LABEL_BIN"], *args],
                              capture_output=True, text=True, timeout=5)

    def test_formats_and_verdicts_match_old_device_only_mode(self):
        releases = (
            "6.12.97-android16-7-g49288a0ab172-dirty-4k", " 6.12.97-android16-0007+ ",
            "5.4.302-qgki-gd045affd2075", "5.4.302-qgki+", "5.4.302-qgki",
            "5.4.302-android12-1", "5.4.302-not-qgki", "",
            "005.04.000302-android001-9999999999-", "5.4.302-android12-10000000000",
            "5.4.302-android12-1+utfé", "5.4.302-qgki+foo._-",
            "5.4.302-qgki+🐈", "5.4.302-qgki-",
        )
        for release in releases:
            for machine in ("aarch64", " ARM64 ", "x86_64", ""):
                with self.subTest(release=release, machine=machine):
                    expected = device_only(release, machine)
                    status = int(expected["status"] != "known_catalog_label")
                    args = ("--kernel-release", release, "--machine", machine)
                    result = self.invoke(*args)
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertEqual(json.loads(result.stdout), expected)
                    result = self.invoke(*args, "--format", "text")
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertEqual(result.stdout, legacy_text(expected))

    def test_cli_rejects_conflicting_options(self):
        args = ("--kernel-release", "5.4.302-qgki", "--machine", "aarch64")
        for extra in (("--package", "example.zip"), ("--verify-crc",), ("--matrix-only",),
                      ("--expected-sha256", "a" * 64), ("--check-vermagic",),
                      ("--inspect-modinfo",), ("--format", "bad")):
            self.assertEqual(self.invoke(*args, *extra).returncode, 2)
        self.assertEqual(self.invoke().returncode, 2)


if __name__ == "__main__":
    unittest.main()
