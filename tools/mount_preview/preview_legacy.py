#!/usr/bin/env python3
"""Report conflicts between declared file targets without accessing them."""
import argparse
from hashlib import sha256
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
ASCII_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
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
    if len(target) > MAX_TARGET_BYTES:
        return False
    # ASCII length is already the byte length, and only C0/DEL are "C".
    # Keep the full Unicode category and byte checks for non-ASCII paths.
    if target.isascii():
        if ASCII_CONTROL.search(target):
            return False
    elif (any(unicodedata.category(char).startswith("C") for char in target)
          or len(target.encode("utf-8")) > MAX_TARGET_BYTES):
        return False
    parts = target[1:].split("/")
    return (len(parts) <= MAX_COMPONENTS
            and all(part not in ("", ".", "..") for part in parts))


def read_targets(raw):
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
    return targets



def semantic_fingerprint(targets):
    """Hash the schema-1 unordered set of validated (target, module) declarations."""
    digest = sha256(b"kasumi-mount-plan-schema-1\0")
    for target in sorted(targets):
        # NUL is excluded by both field validators. Paths are not normalized.
        encoded = target.encode("utf-8")
        for module in sorted(targets[target]):
            digest.update(encoded)
            digest.update(b"\0")
            digest.update(module.encode("ascii"))
            digest.update(b"\0")
    return digest.hexdigest()


def declaration_delta(baseline, current):
    """The plan describes declarations, not priorities or actual mount state."""
    # Count overlap without flattening either plan or allocating per-target sets.
    shared = 0
    for target, owners in current.items():
        previous = baseline.get(target)
        if previous is not None:
            small, large = (owners, previous) if len(owners) <= len(previous) else (previous, owners)
            shared += sum(module in large for module in small)
    added = sum(map(len, current.values())) - shared
    removed = sum(map(len, baseline.values())) - shared
    return {"added": added, "removed": removed, "equal": added == 0 and removed == 0}


def analyze_targets(targets):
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
            "no_declared_conflicts", "operation_count": sum(map(len, targets.values())),
            "exact_conflicts": exact, "file_ancestor_conflicts": [
                {"ancestor": parent, "ancestor_modules": sorted(targets[parent]),
                 "descendants": descendants}
                for parent, descendants in sorted(ancestors.items())],
            "live_mounts": "not_inspected"}


def analyze(raw):
    return analyze_targets(read_targets(raw))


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


def find_regressions(baseline_targets, current):
    """Report conflict groups that contain a declaration absent from baseline."""
    def added(path, modules):
        previous = baseline_targets.get(path, ())
        return any(module not in previous for module in modules)

    regressions = [
        {"kind": "exact", "target": row["target"]}
        for row in current["exact_conflicts"] if added(row["target"], row["modules"])
    ]
    for row in current["file_ancestor_conflicts"]:
        if (added(row["ancestor"], row["ancestor_modules"])
                or any(added(child["target"], child["modules"])
                       for child in row["descendants"])):
            regressions.append({"kind": "file_ancestor", "target": row["ancestor"]})
    return regressions


def read_regular_input(path, label):
    # Do not wait on a pipe or read a device when a regular plan was expected.
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise InvalidPlan(f"expected a regular {label} file")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise InvalidPlan(f"expected a regular {label} file")
        return stream.read(MAX_BYTES + 1)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Read the current JSON plan from standard input.")
    parser.add_argument("--baseline", metavar="PLAN",
                        help="compare against an earlier JSON plan file")
    parser.add_argument("--fail-on-regression", action="store_true",
                        help="exit 1 only when a new declaration participates in a conflict")
    args = parser.parse_args()
    if args.fail_on_regression and args.baseline is None:
        parser.error("--fail-on-regression requires --baseline")
    stage = "baseline" if args.baseline is not None else "current"
    try:
        baseline_targets = read_targets(read_regular_input(args.baseline, "baseline plan")) if stage == "baseline" else None
        stage = "current"
        current_targets = read_targets(sys.stdin.buffer.read(MAX_BYTES + 1))
        report = analyze_targets(current_targets)
        report["plan_semantic_sha256"] = semantic_fingerprint(current_targets)
        if baseline_targets is not None:
            report["comparison"] = compare(analyze_targets(baseline_targets), report)
            report["declaration_delta"] = declaration_delta(baseline_targets, current_targets)
            if args.fail_on_regression:
                report["regressions"] = find_regressions(baseline_targets, report)
    except (InvalidPlan, OSError) as exc:
        error = {"schema": 1, "status": "invalid_plan",
                 "error": exc.strerror if isinstance(exc, OSError) else str(exc),
                 "live_mounts": "not_inspected"}
        if args.baseline is not None:
            error["input"] = stage
        print(json.dumps(error))
        return 2
    print(json.dumps(report, indent=2))
    if args.fail_on_regression:
        return int(bool(report["regressions"]))
    return 1 if report["status"] == "conflicts_found" else 0


if __name__ == "__main__":
    sys.exit(main())
