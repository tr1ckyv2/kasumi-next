#!/usr/bin/env python3
"""Read-only Kasumi Next package check. No extraction, root, or module loading."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import sys
import zlib

from text_report import format_preflight
from zipfile import BadZipFile
from package_reader import PackageBudgetError, open_package, package_stream

from elf_modinfo import read_modinfo

MAX_VERIFIED_MEMBER_BYTES = 16 * 1024 * 1024
CRC_CHUNK = 64 * 1024
MAX_HASHED_PACKAGE_BYTES = 256 * 1024 * 1024
SHA256_PATTERN = re.compile(r"[0-9a-fA-F]{64}")
def load_targets(path):
    with path.open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise ValueError("KMI target catalog exceeds local limit")
    data = json.loads(raw)
    if (not isinstance(data, dict) or set(data) != {"schema", "targets"}
            or type(data["schema"]) is not int or data["schema"] != 1):
        raise ValueError("unsupported KMI target catalog")
    targets = data["targets"]
    if (not isinstance(targets, list) or not 1 <= len(targets) <= 64
            or not all(isinstance(target, str) and re.fullmatch(r"android[0-9]{2}-[0-9]{1,2}\.[0-9]{1,2}", target)
                       for target in targets)
            or targets != sorted(set(targets))):
        raise ValueError("expected sorted unique KMI targets")
    return frozenset(targets)


TARGETS = load_targets(Path(__file__).with_name("kmi_targets.json"))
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
    return f"lkm/{target}_arm64_kasumi_next_lkm.ko"


def inspect_member(archive, matches, verify_crc=False):
    if verify_crc:
        return inspect_member_crc(archive, matches)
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


def inspect_member_crc(archive, matches):
    if len(matches) != 1:
        return dict(inspect_member(archive, matches), crc_integrity="unmeasured")
    info = matches[0]
    result = {"label_match": "passed", "elf_header": "unmeasured",
              "crc_integrity": "unmeasured"}
    if info.file_size > MAX_VERIFIED_MEMBER_BYTES:
        return dict(result, status="asset_size_limit")
    kind = stat.S_IFMT(info.external_attr >> 16)
    if info.is_dir() or kind not in (0, stat.S_IFREG):
        return dict(result, status="invalid_elf_header", elf_header="failed")
    try:
        with archive.open(info) as module:
            header = module.read(64)
            if not is_arm64_module(info, header):
                return dict(result, status="invalid_elf_header", elf_header="failed")
            result["elf_header"] = "passed"
            # ZipFile checks the stored CRC when a member is read to EOF.
            while module.read(CRC_CHUNK):
                pass
    except (BadZipFile, EOFError, zlib.error):
        return dict(result, status="asset_integrity_failed", crc_integrity="failed")
    except (OSError, RuntimeError, NotImplementedError):
        return dict(result, status="asset_unreadable")
    return dict(result, status="candidate_found", crc_integrity="passed")



def inspect_entry(archive, matches, verify_crc, inspect_modinfo):
    if verify_crc and inspect_modinfo and len(matches) == 1:
        # One member open/decompression instead of a full CRC stream followed
        # by a second read for metadata. Read to EOF before accepting either.
        return inspect_verified_metadata(archive, matches[0])
    result = inspect_member(archive, matches, verify_crc)
    if not inspect_modinfo:
        return result
    if result["status"] != "candidate_found":
        return dict(result, modinfo_state="unmeasured")
    info = matches[0]
    if info.file_size > MAX_VERIFIED_MEMBER_BYTES:
        return dict(result, modinfo_state="size_limit")
    try:
        with archive.open(info) as module:
            blob = module.read(MAX_VERIFIED_MEMBER_BYTES + 1)
    except (OSError, BadZipFile, EOFError, RuntimeError, NotImplementedError, zlib.error):
        return dict(result, modinfo_state="unreadable")
    return with_modinfo(result, blob)


def with_modinfo(result, blob):
    state, fields = read_modinfo(blob)
    return dict(result, modinfo_state=state, **({"modinfo": fields} if fields else {}))


def inspect_verified_metadata(archive, info):
    result = {"label_match": "passed", "elf_header": "unmeasured",
              "crc_integrity": "unmeasured", "modinfo_state": "unmeasured"}
    if info.file_size > MAX_VERIFIED_MEMBER_BYTES:
        return dict(result, status="asset_size_limit")
    if info.is_dir() or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG):
        return dict(result, status="invalid_elf_header", elf_header="failed")
    try:
        with archive.open(info) as module:
            header = module.read(64)
            if not is_arm64_module(info, header):
                return dict(result, status="invalid_elf_header", elf_header="failed")
            result["elf_header"] = "passed"
            blob = module.read(MAX_VERIFIED_MEMBER_BYTES - len(header))
            if len(blob) + len(header) != info.file_size or module.read(1):
                return dict(result, status="asset_integrity_failed", crc_integrity="failed")
    except (BadZipFile, EOFError, zlib.error):
        return dict(result, status="asset_integrity_failed", crc_integrity="failed")
    except (OSError, RuntimeError, NotImplementedError):
        return dict(result, status="asset_unreadable")
    return with_modinfo(dict(result, status="candidate_found", crc_integrity="passed"), header + blob)


def inspect_matrix(package, verify_crc=False, inspect_modinfo=False):
    targets = sorted(TARGETS)
    with open_package(package, map(member_name, targets), MAX_VERIFIED_MEMBER_BYTES) as (archive, entries):
        rows = []
        for target in targets:
            member = member_name(target)
            matches = entries[member]
            rows.append(dict(kernel_kmi=target, expected_member=member,
                             matching_members=len(matches),
                             **inspect_entry(archive, matches, verify_crc, inspect_modinfo)))
    counts = {status: 0 for status in ("candidate_found", "asset_missing",
                                      "ambiguous_asset", "invalid_elf_header")}
    if verify_crc:
        counts.update(asset_size_limit=0, asset_integrity_failed=0, asset_unreadable=0)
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


def inspect(package, release, machine, verify_crc=False, inspect_modinfo=False):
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
    if verify_crc:
        result["crc_integrity"] = "unmeasured"
    if inspect_modinfo:
        result["modinfo_state"] = "unmeasured"
    label = classify_label(release, machine)
    result.update(kernel_kmi=label["kernel_kmi"], kernel_generation=label["kernel_generation"])
    if label["status"] != "known_catalog_label":
        return dict(result, status=label["status"])
    member = member_name(label["kernel_kmi"])
    result["expected_member"] = member
    with open_package(package, (member,), MAX_VERIFIED_MEMBER_BYTES) as (archive, entries):
        result.update(inspect_entry(archive, entries[member], verify_crc, inspect_modinfo))
    return result


def check_package_sha256(package, expected, inspect_zip):
    """Check a stable file and inspect the same open file if verification passes."""
    digest = hashlib.sha256()
    total = 0
    with package_stream(package) as source:
        while chunk := source.read(CRC_CHUNK):
            total += len(chunk)
            if total > MAX_HASHED_PACKAGE_BYTES:
                return {"schema": 1, "status": "package_sha256_size_limit",
                        "package_sha256_check": "unmeasured", "runtime_load": "unmeasured"}
            digest.update(chunk)
        actual = digest.hexdigest()
        if actual != expected.lower():
            return {"schema": 1, "status": "package_sha256_mismatch", "package_sha256": actual,
                    "package_sha256_check": "failed", "runtime_load": "unmeasured"}
        source.seek(0)
        return dict(inspect_zip(source), package_sha256=actual, package_sha256_check="passed")


def vermagic_evidence(row, device_generation=None):
    # Compare metadata, not Android runtime behavior. Do not infer a match if
    # the kernel release prefix is missing or uses an undocumented format.
    raw = row.get("modinfo", {}).get("vermagic", "")
    fields = raw.split(maxsplit=1)
    release = RELEASE.fullmatch(fields[0]) if fields else None
    evidence = {"vermagic_label_check": "unmeasured"}
    if device_generation is not None:
        evidence["vermagic_generation_check"] = "unmeasured"
    if release is None:
        return evidence
    target = f"android{release['android']}-{release['family']}"
    generation = int(release["gen"])
    evidence.update(vermagic_kmi=target, vermagic_generation=generation,
                    vermagic_label_check="passed" if target == row["kernel_kmi"] else "failed")
    if device_generation is not None and evidence["vermagic_label_check"] == "passed":
        evidence["vermagic_generation_check"] = "passed" if generation == device_generation else "failed"
    return evidence


def add_vermagic_check(report):
    if "targets" in report:
        counts = dict.fromkeys(("passed", "failed", "unmeasured"), 0)
        for row in report["targets"]:
            row.update(vermagic_evidence(row))
            counts[row["vermagic_label_check"]] += 1
        report["vermagic_counts"] = counts
        report["vermagic_check"] = ("failed" if counts["failed"] else
                                    "unmeasured" if counts["unmeasured"] else "passed")
    else:
        report.update(vermagic_evidence(report, report.get("kernel_generation")))
        checks = (report["vermagic_label_check"],
                  report.get("vermagic_generation_check", "unmeasured"))
        report["vermagic_check"] = ("failed" if "failed" in checks else
                                    "unmeasured" if "unmeasured" in checks else "passed")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--package", type=Path, help="Kasumi Next LKM ZIP")
    mode.add_argument("--device-only", action="store_true",
                      help="classify the supplied kernel label without reading a ZIP")
    p.add_argument("--matrix-only", action="store_true", help="check all published KMI ZIP members")
    p.add_argument("--kernel-release", help="target device uname -r")
    p.add_argument("--machine", help="target device uname -m")
    p.add_argument("--verify-crc", action="store_true",
                   help="read eligible ZIP members to EOF and verify stored CRC")
    p.add_argument("--check-vermagic", action="store_true",
                   help="require matching embedded KMI metadata; check generation in device mode")
    p.add_argument("--inspect-modinfo", action="store_true",
                   help="read allowlisted module metadata without loading a module")
    p.add_argument("--expected-sha256", help="trusted 64-digit SHA-256 of the entire ZIP")
    p.add_argument("--format", choices=("json", "text"), default="json",
                   help="output JSON (default) or a readable text report")
    args = p.parse_args()
    if args.device_only:
        if (args.matrix_only or args.verify_crc or args.check_vermagic or
                args.inspect_modinfo or args.expected_sha256 is not None):
            p.error("--device-only cannot be combined with package checks")
        if args.kernel_release is None or args.machine is None:
            p.error("--device-only requires --kernel-release and --machine")
        result = device_only(args.kernel_release, args.machine)
        print(format_preflight(result) if args.format == "text" else json.dumps(result, indent=2))
        return int(result["status"] != "known_catalog_label")
    if args.expected_sha256 is not None and not SHA256_PATTERN.fullmatch(args.expected_sha256):
        p.error("--expected-sha256 must be exactly 64 hexadecimal digits")
    if args.matrix_only:
        if args.kernel_release is not None or args.machine is not None:
            p.error("--matrix-only cannot be combined with --kernel-release or --machine")
    elif args.kernel_release is None or args.machine is None:
        p.error("--kernel-release and --machine are required without --matrix-only")
    try:
        def inspect_zip(package):
            with_metadata = args.inspect_modinfo or args.check_vermagic
            if args.matrix_only:
                report = inspect_matrix(package, args.verify_crc, with_metadata)
            else:
                report = inspect(package, args.kernel_release, args.machine, args.verify_crc,
                                 with_metadata)
            return add_vermagic_check(report) if args.check_vermagic else report

        result = (check_package_sha256(args.package, args.expected_sha256, inspect_zip)
                  if args.expected_sha256 is not None else inspect_zip(args.package))
    except PackageBudgetError as error:
        result = {"schema": 1, "status": "package_budget_exceeded", "reason": error.reason,
                  "runtime_load": "unmeasured"}
        print(format_preflight(result) if args.format == "text" else json.dumps(result))
        return 1
    except (OSError, BadZipFile, RuntimeError, NotImplementedError, EOFError, zlib.error):
        print("Cannot read the supplied ZIP or module entry.", file=sys.stderr)
        return 2
    print(format_preflight(result) if args.format == "text" else json.dumps(result, indent=2))
    if args.check_vermagic and result.get("vermagic_check") != "passed":
        return 1
    return 0 if result["status"] in {"candidate_found", "matrix_complete"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
