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


def member_name(target):
    return f"lkm/{target}_arm64_kasumi_lkm.ko"


def inspect_member(archive, matches):
    if not matches:
        return {"status": "asset_missing", "label_match": "failed", "elf_header": "unmeasured"}
    if len(matches) != 1:
        return {"status": "ambiguous_asset", "label_match": "failed", "elf_header": "unmeasured"}
    info = matches[0]
    kind = stat.S_IFMT(info.external_attr >> 16)
    valid = False
    if not info.is_dir() and kind in (0, stat.S_IFREG):
        with archive.open(info) as module:
            valid = is_arm64_module(info, module.read(64))
    return {"status": "candidate_found" if valid else "invalid_elf_header",
            "label_match": "passed", "elf_header": "passed" if valid else "failed"}


def inspect_matrix(package):
    targets = sorted(TARGETS)
    entries = {member_name(target): [] for target in targets}
    with ZipFile(package) as archive:
        for info in archive.infolist():
            if info.filename in entries:
                entries[info.filename].append(info)
        rows = []
        for target in targets:
            member = member_name(target)
            matches = entries[member]
            rows.append(dict(kernel_kmi=target, expected_member=member,
                             matching_members=len(matches), **inspect_member(archive, matches)))
    counts = {status: 0 for status in ("candidate_found", "asset_missing",
                                      "ambiguous_asset", "invalid_elf_header")}
    for row in rows:
        counts[row["status"]] += 1
    return {
        "schema": 1,
        "kind": "kasumi-kmi-package-matrix",
        "status": "matrix_complete" if counts["candidate_found"] == len(targets)
        else "matrix_incomplete",
        "generation_compatibility": "unmeasured",
        "runtime_load": "unmeasured",
        "counts": counts,
        "targets": rows,
    }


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
    member = member_name(target)
    result["expected_member"] = member
    with ZipFile(package) as archive:
        matches = [info for info in archive.infolist() if info.filename == member]
        result.update(inspect_member(archive, matches))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--package", type=Path, required=True, help="Kasumi Next LKM ZIP")
    p.add_argument("--matrix-only", action="store_true", help="check all published KMI ZIP members")
    p.add_argument("--kernel-release", help="target device uname -r")
    p.add_argument("--machine", help="target device uname -m")
    args = p.parse_args()
    if args.matrix_only:
        if args.kernel_release is not None or args.machine is not None:
            p.error("--matrix-only cannot be combined with --kernel-release or --machine")
    elif args.kernel_release is None or args.machine is None:
        p.error("--kernel-release and --machine are required without --matrix-only")
    try:
        result = (inspect_matrix(args.package) if args.matrix_only
                  else inspect(args.package, args.kernel_release, args.machine))
    except (OSError, BadZipFile, RuntimeError, NotImplementedError):
        print("Cannot read the supplied ZIP or module entry.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["status"] in {"candidate_found", "matrix_complete"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
