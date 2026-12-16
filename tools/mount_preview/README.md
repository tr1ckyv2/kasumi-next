# Offline mount target preview

Compare declared **file** targets before submitting a module plan. This prototype
reads only the supplied JSON. It never touches the target paths, checks live
mounts, talks to the kernel, or changes module priority. The supported preview and boot comparison commands run directly in Rust.

```json
{
  "schema": 1,
  "operations": [
    {"module": "qa-alpha", "target": "/synthetic/etc/sample.json"},
    {"module": "qa-beta", "target": "/synthetic/etc/sample.json"}
  ]
}
```

Save the example as `plan.json` and run:

```sh
cargo build --locked --release --manifest-path tools/mount_preview/rust/Cargo.toml
tools/mount_preview/rust/target/release/kasumi-mount-preview < plan.json
python3 -m unittest discover -s tools/mount_preview
```

- `exact_conflicts` groups different modules declaring the same file target.
- `file_ancestor_conflicts` groups affected targets by their nearest declared file
  ancestor. Sharing a parent directory alone is not a conflict.
- Exit **0**: no conflicts in these declarations; **1**: at least one conflict;
  **2**: invalid or unreadable input. All verdicts use JSON.
- Input limits: 1 MiB, 10,000 operations, 128 path components per target.
  Duplicate operation rows, relative or ambiguous paths, and unknown schema
  fields are rejected. Paths are case-sensitive and are not normalized.

Directories, symlinks, aliases, Android namespaces and live rules are out of
scope. A clean result is not a guarantee that a mount can be applied. There
is no automatic conflict resolution or Kagami WebUI integration in this prototype.

## Compare two plans

```sh
tools/mount_preview/rust/target/release/kasumi-mount-preview --baseline before.json < after.json
```

The report still describes the current plan. Its optional `comparison` lists
new and resolved conflict groups, groups whose owning modules or descendants
changed, and a count of unchanged groups. Exact conflicts are tracked per
file; file/directory conflicts are tracked per declared file ancestor. Input
order does not affect the comparison.

Both inputs use the same limits. If either cannot be validated, the command
returns exit 2 and names the invalid input without reporting a partial
comparison. The other exit codes still describe the **current** plan: an
unchanged conflict still returns 1, while a fully resolved plan returns 0.

## Fail CI only for new conflicting declarations

```sh
tools/mount_preview/rust/target/release/kasumi-mount-preview --baseline before.json --fail-on-regression < after.json
```

This optional mode returns **1** if a file/module declaration absent from the
baseline now participates in an exact or file/directory conflict, and lists its
conflict group in `regressions`. Return **0** allows unchanged conflicts and
removals to stay visible without failing the check. Removing a file ancestor can
change which existing files are grouped together without introducing a regression.
Invalid input still returns **2**. Use a trusted baseline, such as the checked-in
plan from the target branch, rather than replacing it with the incoming plan.

Without the flag, the exit code still reflects all conflicts in the current plan.
The check does not activate rules or start a build on its own.

## Compare planned targets with boot observations

```sh
tools/mount_preview/rust/target/release/kasumi-boot-result \
  plan.json observations.json --boot-id boot-123 > boot-result.json
```

Supply observations from a trusted QA capture, not from the declarations alone:
```json
{
  "schema": 1,
  "boot_id": "boot-123",
  "plan_sha256": "<SHA-256 of the exact plan.json bytes>",
  "observations": [{
    "module": "qa-alpha",
    "target": "/synthetic/etc/sample.json",
    "state": "applied",
    "reason": "verified"
  }]
}
```

Codes accepted for explicit outcomes:

- `applied`: `verified`
- `skipped`: `disabled`, `conflict`, `unsupported`, `not_attempted`
- `failed`: `io_error`, `permission_denied`, `verification_failed`, `timeout`

Missing observations become `unknown`, never a success or skip. Plan hash or
boot mismatch, unexpected/duplicate entries, and malformed input are rejected
rather than producing partial output. A 0 exit means all operations have an
explicit applied/skipped result, 1 means there are failed/unknown entries, and
2 means input rejected. This tool never reads or writes the declared paths,
queries the kernel, or changes a mount. It does not collect observations on
the device. The matching Kagami WebUI preview can open `boot-result.json`
locally; imported reports are clearly separate from live and boot indicators.

### Comparing declarations, not formatting

The schema-1 preview emits `plan_semantic_sha256` over the unordered set of
validated declarations. JSON whitespace and declaration order do not affect it;
module IDs and target text are hashed exactly, without path or Unicode
normalization. With a baseline, `declaration_delta` counts added and removed
(module, target) pairs, including changes that did not introduce a conflict.

Boot comparison still requires the SHA-256 of the **exact** plan bytes. Its
reported semantic fingerprint never authorizes accepting another plan for an
observation. Both fingerprints are local correlation values, not proof of
authenticity, runtime compatibility or application. Do not include raw
fingerprints or paths in public support summaries.

Both file-plan tools now run directly in Rust and share the plan parser,
validation and semantic fingerprint. Python survives only as a test oracle.
Neither command opens declared target paths. The two boot evidence inputs
must be regular files; each is capped at 1 MiB. Filename characters are checked
against a pinned Unicode table.

The first build fetches the pinned [SHA-256 crate](https://github.com/cavemanloverboy/sha2-const-stable)
and [Unicode category tables](https://github.com/yeslogic/unicode-general-category).
A cached checkout can build with `--offline`.

```sh
KASUMI_MOUNT_PREVIEW_BIN="$PWD/tools/mount_preview/rust/target/release/kasumi-mount-preview" \
KASUMI_BOOT_RESULT_BIN="$PWD/tools/mount_preview/rust/target/release/kasumi-boot-result" \
  python3 -m unittest discover -s tools/mount_preview
```

### Reproduce the offline plan benchmark

Build and run the Rust benchmark for 1,000, 5,000 and 10,000 synthetic
declarations. No Python interpreter is required for this benchmark or its
Rust integration tests.

```sh
cargo build --locked --offline --release --manifest-path tools/mount_preview/rust/Cargo.toml
tools/mount_preview/rust/target/release/kasumi-plan-bench \
  --rust-bin-dir tools/mount_preview/rust/target/release --trials 11
cargo test --locked --offline --manifest-path tools/mount_preview/rust/Cargo.toml
```

The benchmark times the actual preview and boot-result processes, requires
the expected conflict and unknown exit codes, and verifies byte-identical
output across trials. The Rust integration test also checks each output
against its reference digest. Add `--previous-rust-bin-dir` with release
binaries from an earlier revision for a byte-for-byte comparison on every
trial and separate measurements; execution order alternates. The matrix
combines each input size with mixed, deeply nested, Unicode, and dense
conflict fixtures and runs both CLI commands. Medians and nearest-rank
p95 include startup, validation, exit sampling and output capture to a private
temporary file. Use at least 20 trials when interpreting the tail metric.
On 64-bit x86 or ARM Linux, peak RSS in KiB comes from the kernel's per-child
exit record and is the maximum across trials (null if not available).
This is not Android runtime performance or actual mount behavior.

The Cargo integration test `exact_binding` validates the raw and semantic
digest contract without Python. It checks reordered fields and rows, escaped
Unicode, an actual declaration change, exact-plan acceptance, and rejection of
observations from different plan bytes or a different boot.

The Python-free Cargo integration test `input_bounds` exercises both
existing CLI entry points with exact byte boundaries, invalid UTF-8 and
Unicode escapes, duplicate JSON keys, excessive nesting, and path and
operation limits. These tests do not change accepted inputs or exit codes.

#### Local reference run

On one x86-64 Linux host, release builds at `a7f3c9a` (before the
declaration ownership change) and `4ef8f85` produced byte-identical reports
in all 504 paired trials (21 trials per scenario, size and CLI). This run
measured comparisons at 1k, 5k and 10k; the table shows 10k only.

| Scenario | CLI | p95, ms (before → after) | Peak RSS, KiB (before → after) |
| --- | --- | ---: | ---: |
| mixed | mount-preview | 37.6 → 30.5 | 13252 → 10796 |
| mixed | boot-result | 60.9 → 47.8 | 15588 → 14988 |
| deep | mount-preview | 39.2 → 53.6 | 13888 → 11520 |
| deep | boot-result | 58.4 → 52.8 | 16424 → 16100 |
| unicode | mount-preview | 33.1 → 31.8 | 13116 → 10728 |
| unicode | boot-result | 57.0 → 49.9 | 15224 → 14844 |
| dense | mount-preview | 25.4 → 24.3 | 11072 → 9752 |
| dense | boot-result | 41.7 → 70.0 | 13284 → 13092 |

Tail latency varied across cases; treat this as one host run, not a
general speedup or an Android measurement.

#### Nearest declared parent lookup

Large, deep file plans build a temporary lookup index of borrowed existing
declarations. Small or shallow plans still use the original ordered map.
Parent lookup still stops at the closest declared file along a path segment
boundary; report ordering and the underlying declaration map are unchanged.

Two x86-64 Linux runs against `c226ee5` matched output bytes in all 1,008
paired comparisons. For the 10,000-row deep preview, median whole-process
time changed from 32.3 to 29.3 ms and from 37.0 to 31.9 ms. Tail timings
varied between runs; the second run's peak RSS was 11,472 → 11,600 KiB.
These are synthetic host measurements.

When comparing two offline plans, the Rust reporter now walks their ordered
conflict groups directly. It does not allocate a separate combined key set.
Existing exact-target and file-ancestor groups, ordering, regression-only
exit behavior and the `not_inspected` live-mount marker remain unchanged.
