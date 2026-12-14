# Offline support summary

Make one small, copyable report for a support issue from existing
[package preflight JSON](../kmi_preflight/README.md) and/or
[stock ARM64 QEMU health JSON](../qemu_smoke/README.md).

```sh
python3 tools/support_report/report.py --kmi package-check.json --qemu qemu-smoke.json
python3 -m unittest discover -s tools/support_report
```

Either input is optional, but at least one is required. Use `--format json`
for a machine-readable summary. The tool emits check names, fixed verdicts,
matrix counts, and an Android KMI label when available. It does not copy raw
logs, timings, kernel release strings, file paths, ZIP hashes, or error text.
It accepts at most 64 KiB per regular input file and does not read the device.

A successful conversion does **not** mean a successful test: exit 0 means the
supplied reports could be parsed. Invalid input exits 2 without emitting a
partial summary. The utility does not authenticate reports or infer Kasumi
execution or Android device compatibility from stock QEMU.

## Design references

[NoMount](https://github.com/maxsteeel/nomount/blob/HEAD/.github/workflows/build-lkm.yml)
uses explicit per-KMI checks; [NoMount Suite](https://github.com/Bouteillepleine/NoMount-Suite/blob/HEAD/.github/ISSUE_TEMPLATE/bug_report.md)
asks for a focused report in issues; [ZeroMount](https://github.com/Enginex0/zeromount/blob/HEAD/src/logging/rotating.rs)
bounds persistent diagnostic output. This utility combines those ideas as a
bounded, offline summary. It does not copy any kernel or boot behavior.

Matrix summaries list the KMI label and standardized status of each target
that did not yield a package candidate. These are offline package findings,
not evidence of a successful or failed device load.
