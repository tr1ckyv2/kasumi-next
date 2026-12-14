#!/usr/bin/env python3
"""Compare ARM64 KMI module bytes in two existing ZIPs, without extracting them."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from zipfile import BadZipFile, ZipFile
import zlib

from text_report import format_comparison

from kmi_preflight import CRC_CHUNK, MAX_VERIFIED_MEMBER_BYTES, TARGETS, is_arm64_module, member_name


def describe_member(archive, matches):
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
            while chunk := source.read(CRC_CHUNK):
                digest.update(chunk)
    except (BadZipFile, EOFError, zlib.error):
        return {"status": "integrity_failed"}
    except (OSError, RuntimeError, NotImplementedError):
        return {"status": "unreadable"}
    return {"status": "verified_bytes", "sha256": digest.hexdigest(), "size_bytes": info.file_size}


def inventory(path):
    known = {target: member_name(target) for target in sorted(TARGETS)}
    entries = {name: [] for name in known.values()}
    with ZipFile(path) as archive:
        for member in archive.infolist():
            if member.filename in entries:
                entries[member.filename].append(member)
        return {target: describe_member(archive, entries[name]) for target, name in known.items()}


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


def compare(before, after):
    old, new = inventory(before), inventory(after)
    rows = []
    counts = dict.fromkeys(("unchanged", "changed", "added", "removed", "absent_both", "unmeasured"), 0)
    for target in sorted(TARGETS):
        status = change(old[target], new[target])
        counts[status] += 1
        rows.append({"kernel_kmi": target, "difference": status,
                     "before": old[target], "after": new[target],
                     "regressed": old[target]["status"] == "verified_bytes" and
                                  new[target]["status"] != "verified_bytes"})
    return {"schema": 1, "kind": "kasumi-kmi-package-diff", "counts": counts,
            "runtime_load": "unmeasured", "targets": rows,
            "regressed_targets": sum(row["regressed"] for row in rows)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    p.add_argument("--format", choices=("json", "text"), default="json",
                   help="output JSON (default) or a readable text report")
    args = p.parse_args()
    try:
        result = compare(args.before, args.after)
    except (OSError, BadZipFile, UnicodeError, NotImplementedError):
        print("Cannot read one of the supplied ZIP archives.", file=sys.stderr)
        return 2
    print(format_comparison(result) if args.format == "text" else json.dumps(result, indent=2))
    return 1 if result["counts"]["unmeasured"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
