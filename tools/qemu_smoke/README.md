# ARM64 guest smoke

This is a baseline for boot and serial-test infrastructure. It boots a **stock
ARM64 Linux** kernel under QEMU, without networking or disk mounts. Its initramfs
contains only static BusyBox, an init script and a synthetic JSON file. The
guest must read that file and shut down before the deadline. Missing or repeated
markers, a guest check failure, a kernel fault, a nonzero QEMU exit, or a timeout
fail the run.

A separate compile-only check asserts the API 20 transaction-result layout and
state values with both C and C++ compilers. Keep the expected offsets fixed:
if the ABI changes intentionally, review the version and compatibility before
updating these assertions.

The stock smoke test does **not** load Kasumi, exercise the KSMN API at runtime, establish Android
GKI/KMI compatibility, or verify behavior on a phone.

## Uname spoof independence regression

`uname_spoof_qemu.py` is a separate persistent QEMU regression test. It boots a
matching ARM64 GKI Image, loads `kasumi_next_lkm.ko`, and checks that uname
spoof can be enabled, disabled and re-enabled while the VFS feature mask stays
zero. It also checks that the override fields survive disable/enable and that
GET_HOOKS reports the independent uname state. The guest init is compiled from
`uname_spoof_guest.c` against the real UAPI headers and small freestanding
headers in `guest_include/`.

The kernel and module must match; build the module against the selected GKI
kernel first. Pass a compiler that emits static ARM64 binaries. On an ARM64
host `cc` works; on another host pass a cross compiler command.

```sh
python3 tools/qemu_smoke/uname_spoof_qemu.py \
  --kernel /path/to/gki/Image \
  --module /path/to/kasumi_next_lkm.ko \
  --cc "clang --target=aarch64-linux-gnu" \
  --log qemu-uname-spoof.log
```

It writes `qemu-uname-spoof.json` by default. A missing marker, failed guest
check, kernel fault, nonzero exit or timeout fails the run. Unit tests for this
runner run inside `python3 tools/offline_checks.py`.

## Run locally

Use Rust and Cargo, `qemu-system-aarch64`, a stock ARM64 Linux Image with
initramfs, serial and PSCI power-off support, and a **statically linked ARM64
BusyBox**. Install `gzip` or `zstd` only for an Image with that compression.
Host and guest architectures may differ; the runner uses TCG.

```sh
python3 -m unittest discover -s tools/qemu_smoke
cc -std=c11 -Wall -Wextra -Werror -fsyntax-only -Isrc/include tools/qemu_smoke/api20_layout.c
c++ -std=c++17 -Wall -Wextra -Werror -fsyntax-only -x c++ -Isrc/include tools/qemu_smoke/api20_layout.c
cargo run --locked --offline --manifest-path tools/support_report/Cargo.toml \
  --bin kasumi-stock-smoke -- \
  --kernel /path/to/arm64/Image --busybox /path/to/arm64/busybox \
  --log qemu-smoke.log
```

On GitHub Actions the workflow archives the guest serial output even on
failure, when it was produced. The existing LKM packaging workflow is unchanged.

The stock runner assembles the fixture and analyzes the resulting log through
its Rust library in the same process. The historical Python script remains an
exec-only compatibility entry point (and exports two helpers for the separate
harness); its old orchestration is retained only as a test oracle. The
runner writes `qemu-smoke.json` by default. Each check is marked
`passed`, `failed`, or `unmeasured`. The versioned report contains no host
paths or raw serial text; that text remains in the separate log. The reported
`qemu_wall_ms` is the host elapsed time for the entire guest run, including
boot and shutdown. It is **not** a Kasumi latency or Android performance
measurement.

## Compare repeated runs

Group reports from the same host type, stock kernel, QEMU version and VM settings.
The label documents the group; the tool cannot verify those conditions.

```sh
cargo run --locked --offline --manifest-path tools/support_report/Cargo.toml \
  --bin kasumi-qemu-timing -- --label arm64-stock-ubuntu runs/*/qemu-smoke.json
```

The Rust timing CLI is the same entry point used by the stock guest workflow.
It only reads existing stock-guest JSON (up to 1,024 reports, 64 KiB each);
it does not start QEMU or load a module. The Python code is a test oracle.


p50 is the median successful wall time. p95 uses the nearest rank and stays
unreported until there are at least 20 successful samples. Failed runs are
counted separately and make the summary command exit nonzero. A normal CI run
boots once, exports a one-sample summary, and makes no p95 or speedup claim.

## QEMU changelog

Run **ARM64 guest smoke** manually from Actions on `main`. The workflow publishes `qemu-changelog.txt` as an Actions
artifact after a passing smoke job. If the repository has `TELEGRAM_BOT_TOKEN`
and `TELEGRAM_CHAT_ID`, it also sends **only plain changelog text** to Telegram;
`KPM_MESSAGE_THREAD_ID` is optional for a forum topic. It sends no ZIP or module.

The range starts at the most recent successful ancestor whose Telegram step succeeded on `main` or on the former
QEMU test branch. If none appears in recent history, it starts at the branding
commit immediately before the QEMU tests were added. Failed or skipped posts do not advance that
base. Only the first attempt of each run can publish; the next
new run can include the missed commits. If a multipart Telegram post fails
partway through, a later run may repeat the already delivered parts rather
than silently omitting commits.

To verify the timing summary with synthetic saved reports, without Python or QEMU:

```sh
cargo test --locked --offline --manifest-path tools/support_report/Cargo.toml \
  --test stock_timing_cli
```

### Stock serial analysis in Rust

The native launcher uses the same Rust library as the independent
`kasumi-qemu-serial` executable for stock serial analysis and health JSON.
There is no runtime Python verdict fallback.

The checker only opens the supplied regular serial log, caps it at 16 MiB,
and writes allow-listed checks to stdout. An oversized log cannot report a pass
or valid fixture markers. No serial text, path, or parser exception is included
in the JSON. This is stock guest evidence only, not a Kasumi runtime verdict.

To run the serial-parity and mocked stock-launcher tests without booting QEMU:

```sh
cargo test --locked --offline --manifest-path tools/support_report/Cargo.toml \
  --test stock_serial_cli --test stock_launcher
```

### Stock fixture archive in Rust

The native launcher constructs the archive using the same Rust library as the
standalone `kasumi-stock-initramfs` executable. There is no runtime Python
archive fallback.

The generator reads a regular ARM64 BusyBox file of up to 16 MiB and uses the
existing ELF header check, which does not prove static linkage. It writes
deterministic gzip using stored DEFLATE blocks: the compressed bytes can be
larger and differ from Python's, but the extracted `newc` cpio stream,
headers, padding and fixture bytes match. The tool cannot read declared
guest paths or produce a kernel/device result on its own.

```sh
cargo test --locked --offline --manifest-path tools/support_report/Cargo.toml \
  --test stock_initramfs
```


### Test native orchestration without a guest

```sh
cargo test --locked --offline --manifest-path tools/support_report/Cargo.toml \
  --test stock_launcher
```

This Rust test uses inert synthetic inputs and mock programs for QEMU and
decompression. It requires neither Python nor a real guest image and covers
raw/gzip/zstd dispatch, missing or failed helpers, serial faults, signals,
timeouts and output path collisions. It does not test real decompression,
kernel boot, Android compatibility or module loading.

The historical Python oracle comparison is still available separately:

```sh
cargo build --locked --offline --manifest-path tools/support_report/Cargo.toml \
  --bin kasumi-stock-smoke --bin kasumi-stock-initramfs --bin kasumi-qemu-serial
KASUMI_STOCK_SMOKE_BIN="$PWD/tools/support_report/target/debug/kasumi-stock-smoke" \
KASUMI_STOCK_INITRAMFS_BIN="$PWD/tools/support_report/target/debug/kasumi-stock-initramfs" \
KASUMI_QEMU_SERIAL_BIN="$PWD/tools/support_report/target/debug/kasumi-qemu-serial" \
  python3 -m unittest discover -s tools/qemu_smoke -p 'test_rust_stock_launcher.py'
```

To regenerate the stock-QEMU changelog locally from saved run metadata:

```sh
cargo run --locked --offline --manifest-path tools/support_report/Cargo.toml \
  --bin kasumi-qemu-changelog -- --runs confirmed.json --branch main --run-number 42
```

This only reads the local Git history and saves the same changelog text.
It does not fetch run metadata, launch QEMU, or send the text.
