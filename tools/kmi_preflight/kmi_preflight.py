#!/usr/bin/env python3
"""Read-only Kasumi Next package check. No extraction, root, or module loading."""
import argparse
import json
from pathlib import Path
import re
import stat
import struct
import sys
from zipfile import BadZipFile, ZipFile

TARGETS = {
    "android12-5.10", "android13-5.10", "android13-5.15", "android14-5.15",
    "android14-6.1", "android15-6.6", "android16-6.12", "android17-6.18",
}
RELEASE = re.compile(
    r"(?P<family>[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,6}"
    r"-android(?P<android>[0-9]{1,3})-(?P<gen>[0-9]{1,10})(?:[-+][A-Za-z0-9+._-]*)?"
)


def is_arm64_module(info, header):
    kind = stat.S_IFMT(info.external_attr >> 16)
    if info.is_dir() or kind not in (0, stat.S_IFREG) or len(header) != 64:
        return False
    if header[:7] != b"\x7fELF\x02\x01\x01":
        return False
    objtype, machine, version = struct.unpack_from("<HHI", header, 16)
    size, = struct.unpack_from("<H", header, 52)
    return (objtype, machine, version, size) == (1, 183, 1, 64)  # ET_REL, EM_AARCH64


def inspect(package, release, machine):
    result = {
        "schema": 1,
        "label_match": "unmeasured",
        "elf_header": "unmeasured",
        "generation_compatibility": "unmeasured",
        "runtime_load": "unmeasured",
        "kernel_kmi": None,
        "kernel_generation": None,
        "expected_member": None,
    }
    match = RELEASE.fullmatch(release.strip())
    if not match:
        return dict(result, status="unrecognized_kernel_release")
    target = f"android{match['android']}-{match['family']}"
    result.update(kernel_kmi=target, kernel_generation=int(match["gen"]))
    if machine.strip().lower() not in {"aarch64", "arm64"}:
        return dict(result, status="unsupported_architecture")
    if target not in TARGETS:
        return dict(result, status="unsupported_kmi_target")
    member = f"lkm/{target}_arm64_kasumi_lkm.ko"
    result["expected_member"] = member
    with ZipFile(package) as archive:
        matches = [info for info in archive.infolist() if info.filename == member]
        if not matches:
            return dict(result, status="asset_missing", label_match="failed")
        if len(matches) != 1:
            return dict(result, status="ambiguous_asset", label_match="failed")
        result["label_match"] = "passed"
        with archive.open(matches[0]) as module:
            valid = is_arm64_module(matches[0], module.read(64))
    return dict(result, status="candidate_found" if valid else "invalid_elf_header",
                elf_header="passed" if valid else "failed")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--package", type=Path, required=True, help="Kasumi Next LKM ZIP")
    p.add_argument("--kernel-release", required=True, help="target device uname -r")
    p.add_argument("--machine", required=True, help="target device uname -m")
    args = p.parse_args()
    try:
        result = inspect(args.package, args.kernel_release, args.machine)
    except (OSError, BadZipFile, RuntimeError, NotImplementedError):
        print("Cannot read the supplied ZIP or module entry.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "candidate_found" else 1


if __name__ == "__main__":
    raise SystemExit(main())
