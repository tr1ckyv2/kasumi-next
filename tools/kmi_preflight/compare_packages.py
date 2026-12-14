#!/usr/bin/env python3
"""Compare ARM64 KMI module bytes in two existing ZIPs, without extracting them."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from zipfile import BadZipFile

from elf_modinfo import read_modinfo
from package_reader import PackageBudgetError, open_package
import zlib

from text_report import format_comparison

from kmi_preflight import CRC_CHUNK, MAX_VERIFIED_MEMBER_BYTES, TARGETS, is_arm64_module, member_name


def describe_member(archive, matches, inspect_modinfo=False):
    if not matches:
        return {"status": "missing"}
    if len(matches) != 1:
        return {"status": "ambiguous"}
    info = matches[0]
    if info.file_size > MAX_VERIFIED_MEMBER_BYTES:
        return {"status": "size_limit"}
    try:
        with archive.open(info) as source:
            header = source.read(64)
            if not is_arm64_module(info, header):
                return {"status": "invalid_elf_header"}
            digest = hashlib.sha256(header)
            blob = bytearray(header) if inspect_modinfo else None
            total = len(header)
            while chunk := source.read(CRC_CHUNK):
                total += len(chunk)
                if total > MAX_VERIFIED_MEMBER_BYTES or total > info.file_size:
                    return {"status": "size_limit"}
                digest.update(chunk)
                if blob is not None:
                    blob.extend(chunk)
            if total != info.file_size:
                return {"status": "integrity_failed"}
    except (BadZipFile, EOFError, zlib.error):
        return {"status": "integrity_failed"}
    except (OSError, RuntimeError, NotImplementedError):
        return {"status": "unreadable"}
    result = {"status": "verified_bytes", "sha256": digest.hexdigest(), "size_bytes": info.file_size}
    if blob is not None:
        state, fields = read_modinfo(blob)
        result["modinfo_state"] = state
        if fields:
            result["modinfo"] = fields
    return result


def inventory(path, inspect_modinfo=False):
    known = {target: member_name(target) for target in sorted(TARGETS)}
    with open_package(path, known.values(), MAX_VERIFIED_MEMBER_BYTES) as (archive, entries):
        return {target: describe_member(archive, entries[name], inspect_modinfo)
                for target, name in known.items()}


def compare_metadata(old, new):
    statuses = {}
    for key in ("name", "version", "vermagic", "license"):
        before = old.get("modinfo", {}).get(key)
        after = new.get("modinfo", {}).get(key)
        statuses[key] = ("unmeasured" if before is None or after is None else
                         "unchanged" if before == after else "changed")
    return statuses


def change(old, new):
    a, b = old["status"], new["status"]
    if a not in {"verified_bytes", "missing"} or b not in {"verified_bytes", "missing"}:
        return "unmeasured"
    if a == b == "missing":
        return "absent_both"
    if a == "missing":
        return "added"
    if b == "missing":
        return "removed"
    return "unchanged" if old["sha256"] == new["sha256"] else "changed"


def compare(before, after, *, inspect_modinfo=False, require_all=False):
    old, new = (inventory(path, inspect_modinfo) for path in (before, after))
    rows = []
    counts = dict.fromkeys(("unchanged", "changed", "added", "removed", "absent_both", "unmeasured"), 0)
    for target in sorted(TARGETS):
        status = change(old[target], new[target])
        counts[status] += 1
        rows.append({"kernel_kmi": target, "difference": status,
                     "before": old[target], "after": new[target],
                     "regressed": old[target]["status"] == "verified_bytes" and
                                  new[target]["status"] != "verified_bytes"})
    if inspect_modinfo:
        for row in rows:
            row["metadata_difference"] = compare_metadata(row["before"], row["after"])
    result = {"schema": 1, "kind": "kasumi-kmi-package-diff", "counts": counts,
              "runtime_load": "unmeasured", "targets": rows,
              "regressed_targets": sum(row["regressed"] for row in rows)}
    if require_all:
        incomplete = [row["kernel_kmi"] for row in rows
                      if row["after"]["status"] != "verified_bytes"]
        result["required_coverage"] = {"status": "incomplete" if incomplete else "complete",
                                       "unverified_targets": incomplete}
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    p.add_argument("--format", choices=("json", "text"), default="json",
                   help="output JSON (default) or a readable text report")
    p.add_argument("--inspect-modinfo", action="store_true",
                   help="compare embedded metadata without reopening verified members")
    p.add_argument("--require-all-targets", action="store_true",
                   help="require all catalog targets in the newer ZIP independently of regressions")
    args = p.parse_args()
    try:
        result = compare(args.before, args.after, inspect_modinfo=args.inspect_modinfo,
                         require_all=args.require_all_targets)
    except PackageBudgetError as error:
        if args.format == "json":
            print(json.dumps({"schema": 1, "status": "package_budget_exceeded",
                              "reason": error.reason, "runtime_load": "unmeasured"}))
        else:
            print(f"Package analysis unmeasured: {error.reason}")
        return 1
    except (OSError, BadZipFile, UnicodeError, NotImplementedError):
        print("Cannot read one of the supplied ZIP archives.", file=sys.stderr)
        return 2
    print(format_comparison(result) if args.format == "text" else json.dumps(result, indent=2))
    return int(bool(result["counts"]["unmeasured"]) or
               result.get("required_coverage", {}).get("status") == "incomplete")


if __name__ == "__main__":
    raise SystemExit(main())
