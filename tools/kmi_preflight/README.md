# Offline KMI package preflight

This read-only check compares an ARM64 Android device's kernel release label to
a Kasumi Next LKM ZIP. It does not need root, extract files, or load a module.

```sh
python3 tools/kmi_preflight/kmi_preflight.py --package kasumi-lkm.zip \
  --kernel-release '6.12.97-android16-7-g49288a0ab172-dirty-4k' --machine aarch64
```

Use **the target device's** `uname -r` and `uname -m`, not the build machine's.
The example identifies `android16-6.12` and generation `7`. The generation is
reported for reference: the current asset filename does not encode it.

- `candidate_found`: the expected member appears exactly once and its header
  identifies a little-endian, relocatable AArch64 ELF.
- A missing, duplicated, or malformed member is not a match. An unknown kernel
  release or architecture is reported without guessing.
- No checks here establish kernel-generation compatibility, signature validity,
  symbol compatibility, or that the module can load on the device.
- Exit status: `0` candidate found, `1` no candidate, `2` invalid input or
  unreadable archive.

## Check all published targets

To audit a multi-target ZIP without device information:

```sh
python3 tools/kmi_preflight/kmi_preflight.py --package kasumi-lkm.zip --matrix-only
```

The report lists all eight published KMI targets in sorted order, even when
they are missing. Each row gives the exact expected path, the number of matches
and one of `candidate_found`, `asset_missing`, `ambiguous_asset`, or
`invalid_elf_header`. Unrelated ZIP entries do not count. A valid header does
not verify the rest of the file, signature, generation, or runtime loading.
Missing and duplicate entries have no ELF verdict; runtime loading and
generation compatibility remain unmeasured throughout.

Exit status: `0` if all eight candidates pass the header check, `1` if any
target is missing, ambiguous, or invalid, and `2` for unreadable input. Do
not combine `--matrix-only` with device arguments.

Run the synthetic tests with `python3 -m unittest discover -s tools/kmi_preflight`.

## Optional full-member integrity check

Add `--verify-crc` to either mode to stream each eligible ZIP member and compare
its stored CRC. The default remains a fast header check. Members declaring more
than 16 MiB uncompressed are not read in full and yield `asset_size_limit`.
Corrupt members are listed separately in matrix mode; no files are extracted.
A passing CRC detects storage corruption, not authenticity, kernel compatibility,
or successful loading. Device mode still exits 1 for a failed check, and matrix
mode exits 1 if any expected target cannot be checked successfully.

## Compare the entire ZIP against a trusted checksum

Pass `--expected-sha256 <64-hex-digits>` with either device or matrix mode.
Use a digest obtained from a trusted source independently of the ZIP. This
checks the entire archive (up to 256 MiB), not just the selected member.
A mismatch stops before ZIP parsing and exits 1. A malformed digest exits 2.
The structured report distinguishes a matching checksum from CRC, ELF header,
and unmeasured device compatibility. Keep the input file unchanged while
checking it; matching a supplied digest is not a signature verification.

## Inspect module metadata without loading

Add `--inspect-modinfo` to either mode to read only `name`, `version`,
`vermagic`, and `license` if present in the ELF `.modinfo` section.
Missing, unsupported, unreadable, and malformed metadata have distinct states.
The 16 MiB member limit applies. No extraction or use of modinfo contents as
commands occurs. A displayed vermagic string is evidence from the ZIP, not
a guarantee of symbol compatibility, a matching KMI generation, or loading.
This supplemental field does not change the existing candidate exit status.

## Compare two packages by KMI

```sh
python3 tools/kmi_preflight/compare_packages.py old.zip new.zip
```

Compare the verified bytes of each of the eight expected module entries.
Repacking or changing ZIP compression does not count as a module change.
The report distinguishes unchanged, changed, added, removed, absent on both
sides, and unmeasured (for example duplicate, corrupt, or oversized entries).
It does not extract files, load modules, or establish device compatibility.

Exit status: 0 when all differences could be classified, 1 when a target
could not be measured, and 2 for an unreadable archive. Use matrix mode
separately to check that a package contains all required KMI targets.

## Check embedded vermagic against the KMI label

Add `--check-vermagic` to either mode to read the module's embedded Android
kernel release. It must identify the same Android version and kernel family as
the ZIP member label. Device mode also compares the reported KMI generation;
matrix mode has no device generation to compare.

If metadata is missing, unrecognized or different, the strict check returns
exit 1 with `unmeasured` or `failed` as appropriate. A match confirms only
metadata consistency: it does not verify device loading, symbols, signatures,
or runtime support.

## Save a readable report in Termux

JSON remains the default for scripts. Add `--format text` to the preflight
or package comparison to save a readable report without changing exit codes.
For example, when Termux already has access to Downloads:

```sh
python3 tools/kmi_preflight/kmi_preflight.py \
  --package /sdcard/Download/kasumi-lkm.zip --matrix-only --verify-crc --format text \
  > /sdcard/Download/kasumi-package-check.txt
```

Optional SHA-256 and vermagic results are included only when requested.
Neither format implies that a device can load the module.

## Keep the target lists in sync

```sh
cargo run --locked --offline --manifest-path tools/kmi_preflight/device_label/Cargo.toml \
  --bin kasumi-kmi-audit -- --root .
```

This read-only check compares the static KMI build matrix, package preflight
labels, and compatibility guide. Exit **1** flags drift and names which lists
are missing targets; exit **2** flags an unreadable or malformed source.
Run it from the repository root, or select a local checkout with `--root`.
The Python comparison implementation is test-only.
It does not run a build or establish kernel compatibility.

To test the Rust audit CLI against the previous implementation and drift/error
fixtures:
```sh
cargo build --locked --offline --manifest-path tools/kmi_preflight/device_label/Cargo.toml
python3 tools/kmi_preflight/test_rust_matrix_cli.py \
  tools/kmi_preflight/device_label/target/debug/kasumi-kmi-audit
```

## Check a kernel label without a ZIP

```sh
cargo run --locked --offline --manifest-path tools/kmi_preflight/device_label/Cargo.toml -- \
  --format text \
  --kernel-release "$(uname -r)" --machine "$(uname -m)"
```

Run this on the target device or substitute its captured values. This Rust
entry point replaces the Python tool's former `--device-only` mode; the
Python entry point still handles ZIP/package checks. A known label
means it is listed in this project's package catalog, not that a package was
checked or that a module will load. QGKI-tagged releases are reported separately;
the tool does not infer an Android KMI generation or a matching asset from an
OEM suffix. Exit **0** means a listed label, **1** means no listed label, and
**2** means invalid arguments. Package flags are not accepted by the Rust CLI.

To run against the retained Python test oracle:

```sh
cargo build --locked --offline --manifest-path tools/kmi_preflight/device_label/Cargo.toml
KASUMI_KMI_DEVICE_LABEL_BIN="$PWD/tools/kmi_preflight/device_label/target/debug/kasumi-kmi-device-label" \
  python3 -m unittest discover -s tools/kmi_preflight -p 'test_device_only.py'
```

Package comparison marks a target as regressed when previously verified bytes
are now missing or cannot be verified. This does not measure device loading,
ABI compatibility, or release authenticity. The version-1 JSON includes
`regressed` per target and the aggregate `regressed_targets`.

## Offline release provenance

Create one JSON map of every supported KMI label to its exact 40-character
lowercase kernel source commit. Obtain the revisions from the actual build
inputs, not from the ZIP filename. The Rust creator directly hashes the package
and writes the same canonical schema 1 or 2 manifest. It does not sign, inspect
ZIP members, or load anything. Sign the exact bytes with a separately maintained
Ed25519 release key (OpenSSL 3):

```sh
rust_tools=tools/mount_preview/rust
cargo build --locked --release --manifest-path "$rust_tools/Cargo.toml" \
  --bin kasumi-release-manifest-create
"$rust_tools/target/release/kasumi-release-manifest-create" release.zip \
  --source-commit "$SOURCE_COMMIT" --kernel-revisions kernels.json > release.manifest.json
openssl pkeyutl -sign -rawin -inkey "$RELEASE_PRIVATE_KEY" \
  -in release.manifest.json -out release.manifest.sig
python3 tools/kmi_preflight/release_manifest.py verify release.zip release.manifest.json \
  --public-key trusted-release-key.pem --signature release.manifest.sig
```

Use a public key obtained through an independently trusted channel; a key
bundled beside an untrusted package is not evidence of publisher identity.
For intentionally unsigned comparisons use `--allow-unsigned`, which verifies
only the ZIP byte hash. Manifest creation is deterministic; identifying paths
and timestamps are not included. Successful verification authenticates the
signed claims against the supplied key and binds them to the package bytes.
It does not independently prove how the package was built, inspect its kernel
modules, or measure runtime compatibility.

### Bounded package inventory and comparison

The regular-file ZIP inputs are inspected without extraction. The preflight and
comparison tools cap the input at 256 MiB, the conventional central directory at
1 MiB and 2,048 entries, and eligible distinct target members at 96 MiB total
(16 MiB per fully verified member). ZIP64 indexes are not accepted; a small ZIP
can still contain a member with a ZIP64 local header. Budget refusals return
status `package_budget_exceeded` and never report a runtime verdict.

For a combined matrix, CRC and embedded-label check:

```sh
python3 tools/kmi_preflight/kmi_preflight.py --package current.zip --matrix-only \
  --verify-crc --check-vermagic
```

Use an independently trusted `--expected-sha256` to also check the ZIP digest.
Hashing the original ZIP is separate from reading its decompressed members;
CRC and metadata share each member stream. For a richer diff:

```sh
python3 tools/kmi_preflight/compare_packages.py previous.zip current.zip \
  --inspect-modinfo --require-all-targets --format text
```

Metadata is optional and reports a missing field as unmeasured. Required
coverage concerns the newer ZIP independently of regressions: a target absent
from both is not a regression, but still causes the strict check to return 1.
None of these checks establishes device runtime compatibility.

Edit the canonical target list in `kmi_targets.json` before changing the
published catalog. Append `--emit workflow` or
`--emit guide` to produce checked snippets; run the unqualified command to
audit that the two checked-in definitions match. It does not edit a workflow
or trigger a build.

### Local trust policies and external build records

Signed verification reports the SHA-256 of the canonical DER Ed25519 public
key as `signing_key_sha256`. To enforce key rotation, optionally provide a trust
policy maintained **outside** the package, for example:

```json
{"schema":1,"keys":{"<64-lowercase-hex-key-id>":"active","<old-key-id>":"retired"}}
```

Use `verify ... --public-key maintainer.pem --signature release.sig
--trust-policy local-trust.json`. A mathematically valid signature with a
retired or unknown key has separate trust status and does not pass the policy.
Without a policy the explicit PEM remains the operator's trust decision.
A PEM or trust policy supplied by the same untrusted ZIP is not independent.

For a build record obtained separately, `create ... --build-record record.json`
creates a signable schema 2 manifest that binds the hash of the exact record bytes. The record
must be a JSON object with `schema: 1`, `kind: "kasumi-offline-build-record"`,
`package_sha256`, `source_commit`, `kernel_revisions`, `toolchain_sha256`, and
`inputs_sha256`. The package digest, source and kernel revisions must match the
manifest; the other fields are lower-case SHA-256 digests of the recorded
inputs. `verify ... --trusted-build-record record.json` checks this evidence
separately from the ZIP and signature. Matching means the supplied bytes match
the signed claim; this does not independently prove the build occurred with
those inputs or produce a record in CI. Existing schema 1 manifests still work.

### Offline device label report, schema 2

The Rust device-label CLI keeps its original JSON and text behavior by default
(`--schema 1`). Use `--schema 2` to distinguish empty inputs
(`missing_kernel_release` or `missing_architecture`), malformed release
strings (`malformed_kernel_release`), and a numeric kernel version with
no recognized Android KMI label (`no_recognized_kmi_label`). A vendor
suffix does not establish whether a kernel is GKI. The existing QGKI,
unsupported architecture, absent catalog entry and listed catalog entry
results remain separate. Exit codes are unchanged: 0 for a catalog match,
1 for other classified results, and 2 for invalid command-line use.

Neither schema checks an installed package or tests a kernel module load.
Generation compatibility and runtime load remain `unmeasured` even
when the catalog contains the label. Python is not required:

```sh
cargo test --locked --offline --manifest-path tools/kmi_preflight/device_label/Cargo.toml
```

Run the documented kernel label by itself, without reading a ZIP or contacting
a device:

```sh
cargo run --locked --offline --manifest-path tools/kmi_preflight/device_label/Cargo.toml -- \
  --kernel-release '6.12.97-android16-7-g49288a0ab172-dirty-4k' --machine aarch64 --format text
```

This identifies `android16-6.12` and displays generation `7`. The final
line explicitly says that no package check was requested and device load
is unmeasured. The Python-free Cargo contract tests cover this example,
the catalog families, and both JSON and text reports.

The Python-free `catalog_contract` test covers the shared sorted/unique label
rules, empty/duplicate/reordered lists, malformed inputs and size boundaries.
It also exercises the Rust static audit against synthetic workflow and guide
text without running a workflow. The Rust reader intentionally expects the
checked-in catalog's canonical field order and unescaped ASCII labels; the
Python package reader remains a general JSON reader.
