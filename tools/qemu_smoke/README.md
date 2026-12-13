# ARM64 guest smoke

This is a baseline for boot and serial-test infrastructure. It boots a **stock
ARM64 Linux** kernel under QEMU, without networking or disk mounts. Its initramfs
contains only static BusyBox, an init script and a synthetic JSON file. The
guest must read that file and shut down before the deadline. Missing or repeated
markers, a guest check failure, a kernel fault, a nonzero QEMU exit, or a timeout
fail the run.

A separate compile-only check asserts the API 19 transaction-result layout and
state values with both C and C++ compilers. Keep the expected offsets fixed:
if the ABI changes intentionally, review the version and compatibility before
updating these assertions.

The smoke test does **not** load Kasumi, exercise the KSMN API at runtime, establish Android
GKI/KMI compatibility, or verify behavior on a phone.

## Run locally

Use Python 3.9+, `qemu-system-aarch64`, a stock ARM64 Linux Image with initramfs,
serial and PSCI power-off support, and a **statically linked ARM64 BusyBox**.
Install `zstd` only if the kernel Image is zstd compressed. Host and guest
architectures may differ; the runner uses TCG.

```sh
python3 -m unittest discover -s tools/qemu_smoke
cc -std=c11 -Wall -Wextra -Werror -fsyntax-only -Isrc/include tools/qemu_smoke/api19_layout.c
c++ -std=c++17 -Wall -Wextra -Werror -fsyntax-only -x c++ -Isrc/include tools/qemu_smoke/api19_layout.c
python3 tools/qemu_smoke/qemu_smoke.py \
  --kernel /path/to/arm64/Image --busybox /path/to/arm64/busybox \
  --log qemu-smoke.log
```

On GitHub Actions the workflow archives the guest serial output even on
failure, when it was produced. The existing LKM packaging workflow is unchanged.
