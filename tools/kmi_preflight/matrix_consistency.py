#!/usr/bin/env python3
"""Check that the static build matrix, package checker, and docs agree on KMI labels."""
import argparse
import json
from pathlib import Path
import re

from kmi_preflight import TARGETS

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = ".github/workflows/build-lkm.yml"
GUIDE_PATH = "docs/compatibility-evidence.md"
GUIDE_HEADING = "## KMI labels checked by the package tool"
LABEL = r"android[0-9]{2}-[0-9]{1,2}\.[0-9]{1,2}"


class MatrixFormatError(ValueError):
    pass


def checked_labels(labels, name):
    values = set(labels)
    if not values:
        raise MatrixFormatError(f"{name}: target list is empty")
    if len(values) != len(labels):
        raise MatrixFormatError(f"{name}: duplicate KMI labels")
    return values


def children(lines, indent, key):
    # This checks the repository's static block list, not arbitrary YAML.
    pattern = re.compile(rf"^ {{{indent}}}{re.escape(key)}:\s*(?:#.*)?$")
    found = [i for i, line in enumerate(lines) if pattern.fullmatch(line)]
    if len(found) != 1:
        raise MatrixFormatError(f"workflow: expected a single block for {key!r}")
    block = []
    for line in lines[found[0] + 1:]:
        if line.strip() and not line.lstrip().startswith("#"):
            if len(line) - len(line.lstrip(" ")) <= indent:
                break
            block.append(line)
    return block


def workflow_labels(raw):
    segment = raw.splitlines()
    for indent, key in enumerate(("jobs", "build-lkm", "strategy", "matrix", "kmi")):
        segment = children(segment, indent * 2, key)
    pattern = re.compile(rf"""^ {{10}}-\s+(?P<quote>['"]?)(?P<label>{LABEL})(?P=quote)\s*(?:#.*)?$""")
    labels = []
    for line in segment:
        match = pattern.fullmatch(line)
        if match is None:
            raise MatrixFormatError("workflow: malformed KMI entry (expected static block list)")
        labels.append(match["label"])
    return checked_labels(labels, "workflow")


def documented_labels(raw):
    lines = raw.splitlines()
    found = [i for i, line in enumerate(lines) if line == GUIDE_HEADING]
    if len(found) != 1:
        raise MatrixFormatError("guide: expected a single KMI labels heading")
    labels = []
    pattern = re.compile(rf"^- \x60({LABEL})\x60\s*$")
    for line in lines[found[0] + 1:]:
        if re.match(r"^#{1,2}(?:\s|$)", line):
            break
        if not line.startswith("-"):
            continue
        match = pattern.fullmatch(line)
        if match is None:
            raise MatrixFormatError("guide: malformed KMI entry")
        labels.append(match[1])
    return checked_labels(labels, "guide")


def compare_matrix(build, guide, package_targets=TARGETS):
    sources = {"build_matrix": build, "package_preflight": package_targets, "guide": guide}
    combined = set().union(*sources.values())
    common = set.intersection(*(set(values) for values in sources.values()))
    details = {name: {"count": len(values), "missing": sorted(combined - values),
                     "only_here": sorted(values - set().union(
                         *(other for key, other in sources.items() if key != name)))}
               for name, values in sources.items()}
    return {"schema": 1, "status": "in_sync" if combined == common else "drift",
            "common_targets": sorted(common), "sources": details}


def audit(root):
    build = workflow_labels((root / WORKFLOW_PATH).read_text(encoding="utf-8"))
    guide = documented_labels((root / GUIDE_PATH).read_text(encoding="utf-8"))
    return compare_matrix(build, guide)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--emit", choices=("workflow", "guide"))
    emit = args.parse_args().emit
    if emit == "workflow":
        print("        kmi:")
        for target in sorted(TARGETS):
            print(f"          - {target}")
        return 0
    if emit == "guide":
        print(GUIDE_HEADING + "\n")
        for target in sorted(TARGETS):
            print(f"- `{target}`")
        return 0
    try:
        result = audit(ROOT)
    except (OSError, ValueError) as exc:
        print(json.dumps({"schema": 1, "status": "invalid_source", "error": str(exc)}))
        return 2
    print(json.dumps(result, indent=2))
    return int(result["status"] != "in_sync")


if __name__ == "__main__":
    raise SystemExit(main())
