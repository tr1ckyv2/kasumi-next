#!/usr/bin/env python3
"""Report conflicts between declared file targets without accessing them."""
import argparse
import json
import os
import re
import stat
import sys
import unicodedata

MAX_BYTES = 1024 * 1024
MAX_OPERATIONS = 10_000
MAX_TARGET_BYTES = 4095
MAX_COMPONENTS = 128
MODULE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


class InvalidPlan(ValueError):
    """An input plan cannot be compared without guessing."""


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InvalidPlan("duplicate JSON key")
        obj[key] = value
    return obj


def reject_constant(_value):
    raise InvalidPlan("non-standard JSON number")


def validate_target(target):
    if not isinstance(target, str) or not target.startswith("/"):
        return False
    if any(unicodedata.category(char).startswith("C") for char in target):
        return False
    parts = target[1:].split("/")
    return (len(target.encode("utf-8")) <= MAX_TARGET_BYTES
            and len(parts) <= MAX_COMPONENTS
            and all(part not in ("", ".", "..") for part in parts))


def analyze(raw):
    if len(raw) > MAX_BYTES:
        raise InvalidPlan("plan exceeds 1 MiB")
    try:
        plan = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    except InvalidPlan:
        raise
    except (ValueError, RecursionError) as exc:
        raise InvalidPlan("invalid UTF-8 JSON plan") from exc

    if (not isinstance(plan, dict) or plan.keys() != {"schema", "operations"}
            or type(plan["schema"]) is not int or plan["schema"] != 1
            or not isinstance(plan["operations"], list)):
        raise InvalidPlan("expected schema 1 and an operations array")
    if len(plan["operations"]) > MAX_OPERATIONS:
        raise InvalidPlan("too many operations")

    targets = {}
    for index, entry in enumerate(plan["operations"]):
        if not isinstance(entry, dict) or entry.keys() != {"module", "target"}:
            raise InvalidPlan(f"operation {index}: expected module and target")
        module, target = entry["module"], entry["target"]
        if not isinstance(module, str) or not MODULE_ID.fullmatch(module):
            raise InvalidPlan(f"operation {index}: invalid module ID")
        if not validate_target(target):
            raise InvalidPlan(f"operation {index}: invalid absolute file target")
        owners = targets.setdefault(target, set())
        if module in owners:
            raise InvalidPlan(f"operation {index}: repeated module and target")
        owners.add(module)

    exact = []
    ancestors = {}
    for target, owners in sorted(targets.items()):
        if len(owners) > 1:
            exact.append({"target": target, "modules": sorted(owners)})
        # Emit the nearest declared file ancestor, not every possible pair.
        cut = target.rfind("/")
        while cut > 0:
            parent = target[:cut]
            if parent in targets:
                ancestors.setdefault(parent, []).append(
                    {"target": target, "modules": sorted(owners)})
                break
            cut = target.rfind("/", 0, cut)
    return {"schema": 1, "status": "conflicts_found" if exact or ancestors else
            "no_declared_conflicts", "operation_count": len(plan["operations"]),
            "exact_conflicts": exact, "file_ancestor_conflicts": [
                {"ancestor": parent, "ancestor_modules": sorted(targets[parent]),
                 "descendants": descendants}
                for parent, descendants in sorted(ancestors.items())],
            "live_mounts": "not_inspected"}


def conflict_index(report):
    entries = {("exact", row["target"]): row for row in report["exact_conflicts"]}
    entries.update({("file_ancestor", row["ancestor"]): row
                    for row in report["file_ancestor_conflicts"]})
    return entries


def compare(baseline, current):
    old, new = conflict_index(baseline), conflict_index(current)
    changes = {"new": [], "resolved": [], "changed": []}
    unchanged = 0
    for kind, path in sorted(old.keys() | new.keys()):
        key = (kind, path)
        if key not in old:
            outcome = "new"
        elif key not in new:
            outcome = "resolved"
        elif old[key] != new[key]:
            outcome = "changed"
        else:
            unchanged += 1
            continue
        changes[outcome].append({"kind": kind, "target": path})
    return dict(changes, unchanged=unchanged)


def read_baseline(path):
    # Do not wait on a pipe or read a device when a regular plan was expected.
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise InvalidPlan("expected a regular baseline plan file")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise InvalidPlan("expected a regular baseline plan file")
        return stream.read(MAX_BYTES + 1)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Read the current JSON plan from standard input.")
    parser.add_argument("--baseline", metavar="PLAN",
                        help="compare against an earlier JSON plan file")
    args = parser.parse_args()
    stage = "baseline" if args.baseline is not None else "current"
    try:
        baseline = analyze(read_baseline(args.baseline)) if stage == "baseline" else None
        stage = "current"
        report = analyze(sys.stdin.buffer.read(MAX_BYTES + 1))
        if baseline is not None:
            report["comparison"] = compare(baseline, report)
    except (InvalidPlan, OSError) as exc:
        error = {"schema": 1, "status": "invalid_plan",
                 "error": exc.strerror if isinstance(exc, OSError) else str(exc),
                 "live_mounts": "not_inspected"}
        if args.baseline is not None:
            error["input"] = stage
        print(json.dumps(error))
        return 2
    print(json.dumps(report, indent=2))
    return 1 if report["status"] == "conflicts_found" else 0


if __name__ == "__main__":
    sys.exit(main())
