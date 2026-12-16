# OnePlus 9 Pro (lemonade) Linux 5.4 built-in integration

This branch adds built-in support for non-GKI kernels. The first target is
OnePlus 9 Pro on Linux 5.4 (Sakura.MTX kernel tree).

## Confirm the Sakura base first

Do not assume the GitHub branch tip, the Telegram ZIP source, the device
configuration, and the toolchain are the same. Record these before a test:

- Sakura kernel repository commit and the ZIP source commit.
- Exact device defconfig used for OnePlus 9 Pro (`lemonade`).
- Exact toolchain and build command.

After `olddefconfig`, check the final build `.config`. The defconfig alone does
not prove that module support is off.

## Trial 1: built-in smoke driver with module support off

Install only the minimal built-in driver. It prints one line at init and does
not touch filesystems, Hosts, or KernelSU.

```sh
scripts/integrate-kernel-tree.sh --kernel /path/to/op9-kernel --smoke
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT sakura_defconfig
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT olddefconfig
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT -j$(nproc) Image
grep -E '^(CONFIG_MODULES=|# CONFIG_MODULES is not set)' ../SAKURA_OUT/.config
test -s ../SAKURA_OUT/arch/arm64/boot/Image
```

Expected final `.config` line: `# CONFIG_MODULES is not set`. Smoke mode does
not change `CONFIG_MODULES` or `CONFIG_KPROBES`. If the final `.config` has
`CONFIG_MODULES=y`, stop and clarify the Sakura base before flashing.

Keep a known-good boot image for rollback. Flash the smoke image and check:

```sh
dmesg | grep -i 'built-in boot smoke'
```

Expected: `Kasumi Next: built-in boot smoke driver initialized`.

Success means the built-in init path runs. It does not prove Kasumi 5.4
compatibility. Remove smoke mode by reverting `drivers/Kconfig`,
`drivers/Makefile`, and the defconfig, then deleting
`drivers/kasumi_boot_smoke`.

After the smoke test, run the full integration. The final `.config` must keep
`# CONFIG_MODULES is not set` and `CONFIG_KPROBES=y`. If `olddefconfig` turns
`CONFIG_MODULES` back on, the kernel tree is not patched correctly or the
defconfig still sets it.

## Full built-in core: later trial

## What the kernel needs

- `CONFIG_ARM64=y`
- `# CONFIG_MODULES is not set` (no loadable module support)
- `CONFIG_KPROBES=y`
- `# CONFIG_KPROBE_EVENTS is not set`
- `CONFIG_KALLSYMS=y`
- `CONFIG_KALLSYMS_ALL=y`
- `CONFIG_KASUMI_NEXT=y`
- `CONFIG_FANOTIFY` is optional; fanotify relay stays disabled without it.
- `CONFIG_FTRACE` / dynamic ftrace are optional; VFS hooks fall back to kprobes.
- A root provider such as KernelSU or APatch for the userspace manager.

Linux 5.4 `KPROBES` depends on `MODULES` by default. The integration script
applies `scripts/kprobes-no-modules.patch`, which removes that dependency and
makes `kernel/kprobes.c` compile and link with `CONFIG_MODULES=n`.

The kernel still resolves unexported VFS symbols at runtime. `KALLSYMS_ALL`
is required so those symbols are visible. Module conflict checks and module
sysfs hiding are disabled when `CONFIG_MODULES` is off.

## Integrate into the kernel tree

From this repository:

```sh
scripts/integrate-kernel-tree.sh --kernel /path/to/op9-kernel
```

The script copies `src/` into `drivers/kasumi`, adds the Kconfig source and
the `drivers/Makefile` object line, applies the `KPROBES` no-modules patch,
and sets `# CONFIG_MODULES is not set` plus the required configs in
`arch/arm64/configs/sakura_defconfig`. Use `--smoke` for the first boot trial.
Re-run it after changing Kasumi Next.

Then build the kernel with the same toolchain as the Sakura.MTX tree:

```sh
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT sakura_defconfig
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT olddefconfig
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT -j$(nproc) Image
```

## Built-in behavior

- `module_init()` runs as a normal initcall; no `.ko` is loaded or signed.
- `kasumi_module_sysfs_hide()` and module exit are skipped for built-in code.
- `kasumi_module_refcount()` returns 0 for the NULL module pointer.
- Runtime built-in detection uses the control API and reports `builtin` in
  Kagami diagnostics.
- The userspace module package still contains the 8 GKI `.ko` files until the
  separate no-LKM package option is added in Kagami.
- Check `dmesg | grep -i kasumi` for `Kasumi Next: === INIT START` and feature
  installation errors.

## Porting notes found on 5.4

- Linux 5.4 has no `fops->iterate`; only `iterate_shared` exists. The Makefile
  probes `include/linux/fs.h` and sets `KASUMI_HAS_ITERATE_FOP` only when the
  legacy field is present.
- `cancel_work()` is unavailable before 5.10 in this tree; quiesce paths use
  `cancel_work_sync()` on older kernels.
- Linux 5.4 uses the old `fsnotify_ops.handle_event()` signature and a 3-arg
  `fsnotify_parent()`. Parent and inode watchers are dispatched through
  `fsnotify_path()`.

## Not yet verified

- Full kernel `Image` link from the built-in core with `CONFIG_MODULES=n`.
- Full kernel boot and runtime behavior on OnePlus 9 Pro hardware.
- KernelSU / APatch manager interaction with the built-in core.
- All hiding and evasion subsystems on 5.4 (fanotify is absent in this tree).
- Kagami embedded detection, no-LKM operation, and embedded rule application.

Earlier compile evidence on Sakura.MTX 5.4.305 showed that the in-tree objects
compile (`drivers/kasumi/built-in.a`) with `CONFIG_MODULES=y`. The no-modules
kprobes patch and built-in guards have not been compile-tested yet. That is not
boot or runtime evidence.
