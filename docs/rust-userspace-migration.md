# Kasumi Next Rust migration

This branch replaces eligible existing userspace implementations in Rust. It is not a translation layer and not a release branch.

First replacement: the offline, read-only KMI kernel-label classifier. Keep fixture-based parity for the report schema, exit codes, malformed inputs, and existing resource limits. Do not switch callers until the Rust implementation meets the same contract. Then evaluate the ordinary offline package inspector and redacted support-report processing separately.

Kernel hooks, concealment, detection evasion, spoofing, privileged control and existing kernel/module packaging are outside scope. Do not build or publish the LKM from this branch. The default branch and release workflows stay unchanged.

The former Python no-ZIP mode is now the standalone `kasumi-kmi-device-label` Rust CLI. The Python ZIP path and shared archive classification stay unchanged; the old no-ZIP classifier is retained only in the comparison test. See the [offline preflight guide](../tools/kmi_preflight/README.md#check-a-kernel-label-without-a-zip).

The offline support summary now uses the Rust `kasumi-support-report` executable, replacing the Python entry point. Rust validates bounded existing JSON reports and emits an allow-listed summary; the Python implementation remains only as a test oracle. No archive access or live checks were added.
