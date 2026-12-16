#!/usr/bin/env python3
"""Summarize offline package and stock QEMU evidence without copying raw values."""
import argparse
import json
import os
import re
import stat

MAX_REPORT_BYTES = 64 * 1024
CHECK_VALUES = frozenset({"passed", "failed", "unmeasured"})
PACKAGE_ROWS = (
    "candidate_found", "asset_missing", "ambiguous_asset", "invalid_elf_header",
    "asset_size_limit", "asset_integrity_failed", "asset_unreadable",
)
DEVICE_STATES = PACKAGE_ROWS + (
    "unrecognized_kernel_release", "unsupported_architecture", "unsupported_kmi_target",
    "package_sha256_size_limit", "package_sha256_mismatch",
)
QEMU_CHECKS = ("guest_init", "fixture_read", "guest_end", "clean_shutdown", "kernel_fault_scan")
KMI_LABEL = re.compile(r"android[0-9]{1,3}-[0-9]{1,3}\.[0-9]{1,3}")


class InvalidReport(ValueError):
    """A supplied report does not match the known evidence schema."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidReport()
        result[key] = value
    return result


def load_report(path):
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise InvalidReport()
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise InvalidReport()
        raw = source.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise InvalidReport()
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        raise InvalidReport()
    return data


def choice(value, allowed):
    if not isinstance(value, str) or value not in allowed:
        raise InvalidReport()
    return value


def checks_for(data, names):
    return {key: choice(data.get(key, "unmeasured"), CHECK_VALUES) for key in names}


def package_summary(data):
    if data.get("runtime_load") != "unmeasured":
        raise InvalidReport()
    common = checks_for(data, ("package_sha256_check", "vermagic_check"))
    if data.get("kind") == "kasumi-kmi-package-matrix":
        counts = data.get("counts")
        if not isinstance(counts, dict):
            raise InvalidReport()
        totals = {key: counts.get(key, 0) for key in PACKAGE_ROWS}
        if any(type(n) is not int or not 0 <= n <= 256 for n in totals.values()):
            raise InvalidReport()
        rows = data.get("targets")
        if not isinstance(rows, list) or not 1 <= len(rows) <= 256:
            raise InvalidReport()
        seen = set()
        derived = dict.fromkeys(PACKAGE_ROWS, 0)
        attention = []
        for row in rows:
            label = row.get("kernel_kmi") if isinstance(row, dict) else None
            if not isinstance(label, str) or not KMI_LABEL.fullmatch(label) or label in seen:
                raise InvalidReport()
            seen.add(label)
            state = choice(row.get("status"), PACKAGE_ROWS)
            derived[state] += 1
            if state != "candidate_found":
                attention.append({"kmi": label, "status": state})
        complete = derived["candidate_found"] == len(rows)
        if totals != derived or data.get("status") != ("matrix_complete" if complete else "matrix_incomplete"):
            raise InvalidReport()
        return {"scope": "matrix", "status": data["status"], "counts": totals, "checks": common,
                "attention": sorted(attention, key=lambda row: row["kmi"])}
    if data.get("kind") is not None:
        raise InvalidReport()
    status = choice(data.get("status"), DEVICE_STATES)
    label = data.get("kernel_kmi")
    if label is not None and (not isinstance(label, str) or not KMI_LABEL.fullmatch(label)):
        raise InvalidReport()
    common.update(checks_for(data, ("label_match", "elf_header", "crc_integrity")))
    if status == "candidate_found" and (
            label is None or common["label_match"] != "passed" or common["elf_header"] != "passed"):
        raise InvalidReport()
    return {"scope": "device_label", "status": status, "kmi": label, "checks": common}


def qemu_summary(data):
    if data.get("target") != "stock-arm64-qemu" or data.get("kasumi_runtime") != "unmeasured":
        raise InvalidReport()
    status = choice(data.get("status"), ("passed", "failed"))
    raw = data.get("checks")
    if not isinstance(raw, dict) or not set(QEMU_CHECKS).issubset(raw):
        raise InvalidReport()
    checks = checks_for(raw, QEMU_CHECKS)
    if status == "passed" and any(value != "passed" for value in checks.values()):
        raise InvalidReport()
    return {"status": status, "checks": checks}


def render(report):
    lines = ["Kasumi Next | Offline support summary", ""]
    p = report["package"]
    if p is None:
        lines.append("Package checks: not supplied")
    else:
        scope = "matrix" if p["scope"] == "matrix" else "device label"
        kmi = f" ({p['kmi']})" if p.get("kmi") else ""
        lines.append(f"Package ({scope}){kmi}: {p['status']}")
        if "counts" in p:
            lines.extend(f"  {key}: {count}" for key, count in p["counts"].items() if count)
        lines.extend(f"  {key}: {value}" for key, value in p["checks"].items())
        lines.extend(f"  {row['kmi']}: {row['status']}" for row in p.get("attention", ()))
    q = report["stock_arm64_qemu"]
    lines.append("Stock ARM64 QEMU: " + (q["status"] if q else "not supplied"))
    if q:
        lines.extend(f"  {key}: {value}" for key, value in q["checks"].items())
    lines.extend(("", "Kasumi runtime and Android device compatibility: unmeasured",
                  "Supplied reports are not authenticated by this tool."))
    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kmi", metavar="REPORT")
    p.add_argument("--qemu", metavar="REPORT")
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args()
    if args.kmi is None and args.qemu is None:
        p.error("provide --kmi, --qemu, or both")
    report = {"schema": 1, "evidence": "supplied_offline_reports",
              "package": None, "stock_arm64_qemu": None, "kasumi_runtime": "unmeasured",
              "android_device_compatibility": "unmeasured"}
    for path, summarize, field in ((args.kmi, package_summary, "package"),
                                    (args.qemu, qemu_summary, "stock_arm64_qemu")):
        if path is not None:
            try:
                report[field] = summarize(load_report(path))
            except (ValueError, OSError, RecursionError):
                # Do not echo any contents, local paths, parser keys, or reasons.
                p.exit(2, f"Cannot summarize invalid {field} report.\n")
    print(json.dumps(report, indent=2) if args.format == "json" else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
