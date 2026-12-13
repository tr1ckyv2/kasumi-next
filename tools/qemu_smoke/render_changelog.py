#!/usr/bin/env python3
"""Render commits since the previous successful QEMU workflow on this branch."""
import argparse
import json
from pathlib import Path
import re
import subprocess

SHA = re.compile(r"[0-9a-f]{40}")


def git(*args):
    return subprocess.check_output(["git", *args], text=True, encoding="utf-8", errors="replace").strip()


def ancestor(candidate, head):
    result = subprocess.run(["git", "merge-base", "--is-ancestor", candidate, head],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return result.returncode == 0


def select_baseline(runs, branch, number, head, is_ancestor, prior_branch=None):
    candidates = (run for run in runs
                  if run.get("head_branch") in ({branch, prior_branch} - {None}) and run.get("conclusion") == "success"
                  and run.get("event") in ("push", "workflow_dispatch")
                  and type(run.get("run_number")) is int and run["run_number"] < number
                  and SHA.fullmatch(run.get("head_sha") or ""))
    for run in sorted(candidates, key=lambda row: row["run_number"], reverse=True):
        sha = run["head_sha"]
        if is_ancestor(sha, head):
            return sha, f"successful run #{run['run_number']}"
    return None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runs", type=Path, required=True, help="successful runs JSON from GitHub")
    p.add_argument("--branch", required=True)
    p.add_argument("--run-number", type=int, required=True)
    p.add_argument("--default-ref", default="origin/main")
    p.add_argument("--prior-branch", help="previous QEMU branch during a migration")
    p.add_argument("--output", type=Path, default=Path("qemu-changelog.txt"))
    p.add_argument("--github-output", type=Path)
    args = p.parse_args()
    head = git("rev-parse", "HEAD")
    records = json.loads(args.runs.read_text(encoding="utf-8"))["workflow_runs"]
    base, note = select_baseline(records, args.branch, args.run_number, head, ancestor, args.prior_branch) or (
        git("merge-base", args.default_ref, head),
        f"merge base with {args.default_ref}; no prior successful ancestor in run history",
    )
    entries = git("log", "--reverse", "--topo-order", "--format=%h  %s", f"{base}..{head}", "--")
    report = (f"ARM64 QEMU test build #{args.run_number}\nBranch: {args.branch}\n"
              f"Base: {base} ({note})\nHead: {head}\n\n"
              f"{entries or 'No new commits.'}\n")
    args.output.write_text(report, encoding="utf-8")
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as out:
            out.write(f"has_commits={str(bool(entries)).lower()}\n")


if __name__ == "__main__":
    main()
