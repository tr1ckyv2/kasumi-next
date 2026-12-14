# Kasumi Next compatibility evidence

**A green CI run does not mean a specific Android device is compatible.** Record
the check, the exact commit or ZIP, and the result separately.

## What each check proves

| Check | What a pass means | What it does not prove |
| --- | --- | --- |
| Offline KMI matrix | Each listed target has one candidate with a valid ARM64 ELF header | Device support, module signatures, or runtime loading |
| Optional CRC and SHA-256 | CRC checks ZIP member integrity; SHA-256 compares the ZIP to a separately trusted digest | Module signature validity or device support |
| Strict vermagic check | The embedded Android kernel label matches; device mode also checks the reported KMI generation | Kernel symbols, signature policy, or runtime loading |
| API 19 compile-only check | The checked C/C++ layout assertions compile | A live API exchange or kernel behavior |
| Stock ARM64 QEMU smoke | The stock guest starts, reads a synthetic fixture, and shuts down | Loading the Kasumi module, testing Android GKI, or measuring phone performance |

## KMI labels checked by the package tool

- `android12-5.10`
- `android13-5.10`
- `android13-5.15`
- `android14-5.15`
- `android14-6.1`
- `android15-6.6`
- `android16-6.12`
- `android17-6.18`

These are package targets, not a list of tested devices. No device compatibility
verdict is inferred from the label alone.

## Triaging package reports

- **`asset_missing` or `ambiguous_asset`:** The ZIP has no exact matching entry
  or more than one. Do not treat another target's entry as a substitute.
- **`asset_integrity_failed` or `package_sha256_mismatch`:** The bytes did not
  pass the requested check. Compare against a trusted source before drawing
  conclusions about the device.
- **`vermagic_check: failed` or `unmeasured`:** Metadata disagrees or is
  insufficient. Neither result establishes compatibility.
- **`candidate_found` or `matrix_complete`:** The requested checks passed to
  the extent indicated in the report. Keep `runtime_load: unmeasured`
  separate from all package results.

When reporting a problem, include the ZIP filename or CI run link, the exact
commit if known, the target device's kernel release and architecture, and the
relevant verdicts. Do not include serial numbers or credentials.

[Offline package check options](../tools/kmi_preflight/README.md) ·
[QEMU checks and artifacts](../tools/qemu_smoke/README.md) ·
[Offline support summary](../tools/support_report/README.md)

## Verify the offline tools

Run `python3 tools/offline_checks.py` from the checkout to verify package
preflight, mount-plan comparison, the support summary, and QEMU report parsing.
Each suite runs in isolation; a failed or missing suite is reported without
preventing the others from running. Use `--suite` to select a single suite.
This step does not start QEMU, build or load Kasumi, or contact an Android device.
The manually triggered ARM64 guest smoke workflow runs this same step first.
