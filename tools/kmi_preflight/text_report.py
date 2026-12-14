"""Terminal-friendly output. The JSON interface remains the default."""
STATUS = {
    "asset_missing": "missing",
    "ambiguous_asset": "duplicate entries",
    "asset_integrity_failed": "CRC/integrity failed",
    "asset_unreadable": "unreadable",
    "candidate_found": "candidate found",
    "matrix_complete": "matrix complete",
    "matrix_incomplete": "matrix incomplete",
    "package_sha256_mismatch": "ZIP SHA-256 mismatch",
    "known_catalog_label": "KMI label listed in the package catalog",
    "qgki_not_in_catalog": "QGKI label not in the package catalog",
}


def readable(value):
    return STATUS.get(value, value.replace("_", " "))


def line(label, value):
    return f"{label}: {'unmeasured' if value is None else readable(str(value))}"


def format_preflight(result):
    if result.get("kind") == "kasumi-kmi-device-label":
        return "\n".join([
            "Kasumi Next | Offline kernel label check", line("Result", result["status"]),
            line("Kernel family", result["kernel_family"]), line("Device KMI", result["kernel_kmi"]),
            line("Device generation", result["kernel_generation"]), "",
            "Package check: not requested. Device load: unmeasured.",
        ])
    lines = ["Kasumi Next | Offline package preflight", line("Result", result["status"])]
    if "reason" in result:
        lines.append(line("Reason", result["reason"]))
    if "package_sha256_check" in result:
        lines.append(line("ZIP SHA-256", result["package_sha256_check"]))
    if "package_sha256" in result:
        lines.append(f"ZIP digest: {result['package_sha256']}")
    if "vermagic_check" in result:
        lines.append(line("Embedded metadata check", result["vermagic_check"]))
    checked = (("label_match", "label"), ("elf_header", "ELF"), ("crc_integrity", "CRC"),
               ("vermagic_label_check", "vermagic label"),
               ("vermagic_generation_check", "vermagic generation"), ("modinfo_state", "metadata"))
    if "targets" in result:
        lines.append("")
        for row in result["targets"]:
            details = ", ".join(f"{label} {readable(row[key])}"
                                for key, label in checked if key in row)
            lines.append(f"{row['kernel_kmi']}: {readable(row['status'])} ({details})")
    elif "kernel_kmi" in result:
        lines += [line("Device KMI", result["kernel_kmi"]),
                  line("Device generation", result["kernel_generation"])]
        lines += [line(label, result[key]) for key, label in checked if key in result]
        if "vermagic_kmi" in result:
            lines += [line("Embedded KMI", result["vermagic_kmi"]),
                      line("Embedded generation", result["vermagic_generation"])]
        if "vermagic" in result.get("modinfo", {}):
            lines.append(f"vermagic: {result['modinfo']['vermagic']}")
    lines += ["", "Device load: unmeasured. No module was loaded."]
    return "\n".join(lines)


def format_comparison(result):
    lines = ["Kasumi Next | Offline package comparison"]
    lines.extend(line(key.capitalize().replace("_", " "), count)
                 for key, count in result["counts"].items())
    lines.append(line("Regressed targets", result.get("regressed_targets", 0)))
    coverage = result.get("required_coverage")
    if coverage:
        lines.append(line("Required coverage", coverage["status"]))
        if coverage["unverified_targets"]:
            lines.append("Unverified targets: " + ", ".join(coverage["unverified_targets"]))
    lines.append("")
    for row in result["targets"]:
        detail = (f" (before: {readable(row['before']['status'])}; "
                  f"after: {readable(row['after']['status'])})")
        lines.append(f"{row['kernel_kmi']}: {readable(row['difference'])}{detail}")
        if row.get("metadata_difference"):
            lines.append("  Metadata: " + ", ".join(
                f"{key} {readable(value)}" for key, value in row["metadata_difference"].items()))
    lines += ["", "Device load: unmeasured. No module was loaded."]
    return "\n".join(lines)
