# OnePlus 9 Pro (lemonade) Linux 5.4 built-in integration

This branch adds built-in support for non-GKI kernels. The first target is
OnePlus 9 Pro on Linux 5.4 (Sakura.MTX kernel tree).

## What the kernel needs

- `CONFIG_ARM64=y`
- `CONFIG_MODULES=y` (Linux 5.4 `KPROBES` depends on it)
- `CONFIG_KPROBES=y`
- `CONFIG_KALLSYMS=y`
- `CONFIG_KALLSYMS_ALL=y`
- `CONFIG_KASUMI_NEXT=y`
- `CONFIG_FANOTIFY` is optional; fanotify relay stays disabled without it.
- `CONFIG_FTRACE` / dynamic ftrace are optional; VFS hooks fall back to kprobes.
- A root provider such as KernelSU or APatch for the userspace manager.

The kernel still resolves unexported VFS symbols at runtime. `KALLSYMS_ALL`
is required so the `module_mutex` and `modules` symbols are visible.

## Integrate into the kernel tree

From this repository:

```sh
scripts/integrate-kernel-tree.sh --kernel /path/to/op9-kernel
```

The script copies `src/` into `drivers/kasumi`, adds the Kconfig source and
the `drivers/Makefile` object line, and appends the required configs to
`arch/arm64/configs/sakura_defconfig`. Re-run it after changing Kasumi Next.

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

- Full kernel boot and runtime behavior on OnePlus 9 Pro hardware.
- KernelSU / APatch manager interaction with the built-in core.
- All hiding and evasion subsystems on 5.4 (fanotify is absent in this tree).
