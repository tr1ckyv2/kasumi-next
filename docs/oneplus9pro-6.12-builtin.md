# OnePlus 9 Pro (lemonadep) Linux 6.12 built-in integration

This branch adds built-in support for the OnePlus 9 Pro on the
`Sakura.MTX-OP9-Pro` branch `sakura-beyond` (Linux 6.12).

## Confirm the Sakura base first

Do not assume the GitHub branch tip, the Telegram ZIP source, the device
configuration, and the toolchain are the same. Record these before a test:

- Sakura kernel repository commit and the ZIP source commit.
- Exact device defconfig used for OnePlus 9 Pro (`lemonadep_defconfig`).
- Exact toolchain and build command.

After `olddefconfig`, check the final build `.config`. The defconfig alone does
not prove that module support is off.

## Kprobes without CONFIG_MODULES

Linux 6.12 `KPROBES` no longer depends on `MODULES`. It selects `EXECMEM` for
executable allocations, and `kernel/kprobes.c` and `kernel/trace/trace_kprobe.c`
already guard module-only code with `CONFIG_MODULES`. The integration script
checks this and stops if a tree still makes `KPROBES` depend on `MODULES`.

Some Sakura 6.12 vendor drivers still use module internals without a
`CONFIG_MODULES` guard: Gunyah `vm_mgr.c`, the QTI minidump log, and
debug-kinfo. The script applies `scripts/sakura-6.12-nomodules.patch` to
guard those paths when `CONFIG_MODULES` is off.

## Trial 1: built-in smoke driver with module support off

Install only the minimal built-in driver. It prints one line at init and does
not touch filesystems, Hosts, or KernelSU.

```sh
scripts/integrate-kernel-tree.sh --kernel /path/to/op9-kernel --smoke
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT lemonadep_defconfig
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT olddefconfig
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT -j$(nproc) Image
grep -E '^(CONFIG_MODULES=|# CONFIG_MODULES is not set)' ../SAKURA_OUT/.config
test -s ../SAKURA_OUT/arch/arm64/boot/Image
```

Expected final `.config` line: `# CONFIG_MODULES is not set`. Smoke mode does
not change `CONFIG_MODULES` or `CONFIG_KPROBES`.

Keep a known-good boot image for rollback. Flash the smoke image and check:

```sh
dmesg | grep -i 'built-in boot smoke'
```

Expected: `Kasumi Next: built-in boot smoke driver initialized`.

Success means the built-in init path runs. It does not prove Kasumi 6.12
compatibility. Remove smoke mode by reverting `drivers/Kconfig`,
`drivers/Makefile`, and the defconfig, then deleting
`drivers/kasumi_boot_smoke`.

## Full built-in core: later trial

## What the kernel needs

- `CONFIG_ARM64=y`
- `# CONFIG_MODULES is not set` (no loadable module support)
- `CONFIG_KPROBES=y`
- `CONFIG_KALLSYMS=y`
- `CONFIG_KALLSYMS_ALL=y`
- `CONFIG_KASUMI_NEXT=y`
- `CONFIG_EXECMEM=y` (selected by `CONFIG_KPROBES`)
- `CONFIG_FANOTIFY` is optional; fanotify relay stays disabled without it.
- A root provider such as KernelSU or APatch for the userspace manager.

The kernel resolves unexported VFS symbols at runtime. `KALLSYMS_ALL` is
required so those symbols are visible. Module conflict checks, module sysfs
hiding, and Tr1Hook module-load defaults are disabled when `CONFIG_MODULES` is
off.

## Integrate into the kernel tree

From this repository:

```sh
scripts/integrate-kernel-tree.sh --kernel /path/to/op9-kernel
```

The script copies `src/` into `drivers/kasumi`, adds the Kconfig source and
the `drivers/Makefile` object line, and sets `# CONFIG_MODULES is not set` plus
the required configs in `arch/arm64/configs/lemonadep_defconfig`. Use `--smoke`
for the first boot trial. Re-run it after changing Kasumi Next.

Then build the kernel with the same toolchain as the Sakura Beyond tree:

```sh
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT lemonadep_defconfig
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT olddefconfig
make ARCH=arm64 LLVM=1 O=../SAKURA_OUT -j$(nproc) Image
```

Check that the final `.config` keeps `# CONFIG_MODULES is not set` and
`CONFIG_KPROBES=y`. If `olddefconfig` turns `CONFIG_MODULES` back on, the
defconfig still sets it.

## Built-in behavior

- `module_init()` runs as a normal initcall; no `.ko` is loaded or signed.
- `kasumi_module_sysfs_hide()` and module exit are skipped for built-in code.
- `kasumi_module_refcount()` returns 0 for the NULL module pointer.
- Runtime built-in detection uses the control API and reports `builtin` in
  Kagami diagnostics.
- The userspace module package still contains the GKI `.ko` files until the
  separate no-LKM package option is added in Kagami.
- Check `dmesg | grep -i kasumi` for `Kasumi Next: === INIT START` and feature
  installation errors.

## Not yet verified

- Full kernel `Image` build and link from the built-in core with
  `CONFIG_MODULES=n` on the Linux 6.12 tree.
- Full kernel boot and runtime behavior on OnePlus 9 Pro hardware.
- KernelSU / APatch manager interaction with the built-in core.
- All hiding and evasion subsystems on 6.12.
- Kagami embedded detection, no-LKM operation, and embedded rule application.
