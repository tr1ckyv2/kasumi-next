# Kasumi Next Rust migration

This branch replaces eligible existing userspace implementations in Rust. It is not a translation layer and not a release branch.

First target: the offline, read-only KMI compatibility checks. Keep fixture-based parity for the report schema, exit codes, malformed inputs, and existing resource limits. Do not switch callers until the Rust implementation meets the same contract. Then evaluate the ordinary offline package inspector and redacted support-report processing separately.

Kernel hooks, concealment, detection evasion, spoofing, privileged control and existing kernel/module packaging are outside scope. Do not build or publish the LKM from this branch. The default branch and release workflows stay unchanged.
