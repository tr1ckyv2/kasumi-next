# Kasumi Next Rust migration

This branch replaces eligible existing userspace implementations in Rust. It is not a translation layer and not a release branch.

First replacement: the offline, read-only KMI kernel-label classifier. Keep fixture-based parity for the report schema, exit codes, malformed inputs, and existing resource limits. Do not switch callers until the Rust implementation meets the same contract. Then evaluate the ordinary offline package inspector and redacted support-report processing separately.

Kernel hooks, concealment, detection evasion, spoofing, privileged control and existing kernel/module packaging are outside scope. Do not build or publish the LKM from this branch. The default branch and release workflows stay unchanged.

The former Python no-ZIP mode is now the standalone `kasumi-kmi-device-label` Rust CLI. The Python ZIP path and shared archive classification stay unchanged; the old no-ZIP classifier is retained only in the comparison test. See the [offline preflight guide](../tools/kmi_preflight/README.md#check-a-kernel-label-without-a-zip).

The offline support summary now uses the Rust `kasumi-support-report` executable, replacing the Python entry point. Rust validates bounded existing JSON reports and emits an allow-listed summary; the Python implementation remains only as a test oracle. No archive access or live checks were added.

The offline boot comparison now runs through the Rust `kasumi-boot-result` executable. It shares the existing Rust file-plan validator and semantic fingerprint, and still binds each observation to the SHA-256 of the exact plan bytes and caller-supplied boot ID. Missing observations remain unknown. Python remains only as a parity oracle; evidence collection and live device state are not part of this tool.

The stock ARM64 smoke harness delegates serial verdict and health JSON generation
directly to the Rust `kasumi-qemu-serial` executable. The stock test launcher
and disposable fixture are unchanged; the previous parser is only a test
oracle. No real guest or Android device run is needed for CLI parity fixtures.

The stock fixture initramfs generator is now the Rust `kasumi-stock-initramfs`
executable and is selected directly by the existing stock launcher. The old
Python generator remains as a test oracle only. Gzip uses stored blocks; the
decompressed fixed-fixture cpio stream is checked byte for byte. No actual
guest boot, kernel build, or module validation was performed.

The stock guest orchestration now runs in `kasumi-stock-smoke`, sharing the
Rust stock archive and serial analysis directly. The compatibility Python
command only execs the Rust binary; the previous Python runtime path is a
test oracle. Raw, gzip and zstd inputs and timeouts are checked through a
mock launcher. The separate non-stock harness and workflows are not changed.

The offline plan parser now moves its decoded module and target strings into
the final plan rather than allocating and copying them again (roadmap #61).
The deterministic CLI benchmark exercises 1k/5k/10k declarations against both
Python test oracles and optionally the previous Rust binaries (roadmap #64,
plan preview and boot result only). No runtime or Android performance
guarantees follow from these synthetic whole-process measurements.
