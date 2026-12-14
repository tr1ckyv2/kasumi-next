#!/usr/bin/env python3
"""Compare a declared file plan with explicit observations for one boot."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from preview import (
    InvalidPlan, MAX_BYTES, MAX_OPERATIONS, MODULE_ID, read_targets,
    reject_constant, unique_object, validate_target,
)

STATES = ("applied", "skipped", "failed")
REASONS = {
    "applied": ("verified",),
    "skipped": ("disabled", "conflict", "unsupported", "not_attempted"),
    "failed": ("io_error", "permission_denied", "verification_failed", "timeout"),
}


def read_bounded(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise InvalidPlan("input exceeds 1 MiB")
    return raw


def report(plan, observations, boot_id):
    targets = read_targets(plan)
    if len(observations) > MAX_BYTES:
        raise InvalidPlan("observations exceed 1 MiB")
    try:
        incoming = json.loads(observations.decode("utf-8"), object_pairs_hook=unique_object,
                              parse_constant=reject_constant)
    except (ValueError, RecursionError) as exc:
        raise InvalidPlan("invalid observations JSON") from exc
    digest = sha256(plan).hexdigest()
    if (not isinstance(incoming, dict)
            or incoming.keys() != {"schema", "boot_id", "plan_sha256", "observations"}
            or type(incoming["schema"]) is not int or incoming["schema"] != 1):
        raise InvalidPlan("expected schema 1 boot observations")
    if incoming["boot_id"] != boot_id or incoming["plan_sha256"] != digest:
        raise InvalidPlan("observations refer to a different boot or plan")
    rows = incoming["observations"]
    if not isinstance(rows, list) or len(rows) > MAX_OPERATIONS:
        raise InvalidPlan("invalid observations array")
    results = {}
    for row in rows:
        if not isinstance(row, dict) or row.keys() != {"module", "target", "state", "reason"}:
            raise InvalidPlan("invalid observation fields")
        module, target, state, reason = (row[key] for key in ("module", "target", "state", "reason"))
        if not isinstance(module, str) or not MODULE_ID.fullmatch(module) or not validate_target(target):
            raise InvalidPlan("invalid observation module or target")
        if not isinstance(state, str) or state not in STATES or reason not in REASONS[state]:
            raise InvalidPlan("invalid state or reason")
        key = (module, target)
        if module not in targets.get(target, ()) or key in results:
            raise InvalidPlan("unexpected or duplicate observation")
        results[key] = (state, reason)
    totals = dict.fromkeys((*STATES, "unknown"), 0)
    operations = []
    for target, modules in sorted(targets.items()):
        for module in sorted(modules):
            state, reason = results.get((module, target), ("unknown", "not_observed"))
            totals[state] += 1
            operations.append({"module": module, "target": target, "state": state, "reason": reason})
    return {"schema": 1, "kind": "mount-boot-result", "boot_id": boot_id,
            "plan_sha256": digest, "totals": totals, "operations": operations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan")
    parser.add_argument("observations")
    parser.add_argument("--boot-id", required=True, help="expected boot ID supplied by the caller")
    args = parser.parse_args()
    try:
        if not MODULE_ID.fullmatch(args.boot_id):
            raise InvalidPlan("invalid expected boot ID")
        result = report(read_bounded(args.plan), read_bounded(args.observations), args.boot_id)
    except (OSError, InvalidPlan) as exc:
        print(f"Cannot compare mount results: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True))
    return int(result["totals"]["failed"] > 0 or result["totals"]["unknown"] > 0)


if __name__ == "__main__":
    sys.exit(main())
