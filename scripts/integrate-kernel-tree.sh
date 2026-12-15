#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Copy the Kasumi Next core into a kernel tree as drivers/kasumi and wire it
# into Kconfig, Kbuild and the selected arm64 defconfig for a built-in build.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL_DIR=""
DEFCONFIG="arch/arm64/configs/sakura_defconfig"
SMOKE=0

usage() {
	cat <<'USAGE'
Usage: scripts/integrate-kernel-tree.sh --kernel <kernel-dir> [options]

  --kernel <dir>       Kernel source tree to patch (required)
  --smoke              Install only the minimal built-in boot smoke driver.
                       It does not change CONFIG_MODULES or KPROBES.
  --defconfig <path>   Defconfig relative to the kernel tree
                       (default: arch/arm64/configs/sakura_defconfig)
  --no-defconfig       Do not edit a defconfig; only patch Kconfig/Kbuild
  -h, --help           Show this help

The default mode copies src/ to drivers/kasumi and enables the full built-in
core. That mode sets CONFIG_MODULES=y because Linux 5.4 KPROBES depends on it.
Use --smoke for the first boot test, where Sakura module support stays off.
Run the script again after updating Kasumi Next to refresh the sources.
USAGE
}

SET_DEFCONFIG=1
while [ "$#" -gt 0 ]; do
	case "$1" in
	--kernel)
		[ "$#" -ge 2 ] || { usage >&2; exit 2; }
		KERNEL_DIR="$2"
		shift 2
		;;
	--smoke)
		SMOKE=1
		shift
		;;
	--defconfig)
		[ "$#" -ge 2 ] || { usage >&2; exit 2; }
		DEFCONFIG="$2"
		shift 2
		;;
	--no-defconfig)
		SET_DEFCONFIG=0
		shift
		;;
	-h|--help)
		usage
		exit 0
		;;
	*)
		echo "Unknown argument: $1" >&2
		usage >&2
		exit 2
		;;
	esac
done

[ -n "$KERNEL_DIR" ] || { usage >&2; exit 2; }
[ -d "$KERNEL_DIR" ] || { echo "Kernel directory not found: $KERNEL_DIR" >&2; exit 1; }
KERNEL_DIR="$(cd "$KERNEL_DIR" && pwd)"
[ -f "$KERNEL_DIR/Makefile" ] && [ -f "$KERNEL_DIR/drivers/Kconfig" ] && \
	[ -f "$KERNEL_DIR/drivers/Makefile" ] || {
	echo "Not a kernel source tree: $KERNEL_DIR" >&2
	exit 1
}

if [ "$SMOKE" -eq 1 ]; then
	DEST="$KERNEL_DIR/drivers/kasumi_boot_smoke"
	SRC="$ROOT/smoke"
	KCONFIG_LINE='drivers/kasumi_boot_smoke/Kconfig'
	MAKE_LINE='obj-$(CONFIG_KASUMI_BOOT_SMOKE)\t+= kasumi_boot_smoke/'
	MAKE_MATCH='CONFIG_KASUMI_BOOT_SMOKE.*kasumi_boot_smoke/'
	CONFIGS="CONFIG_KASUMI_BOOT_SMOKE=y"
else
	DEST="$KERNEL_DIR/drivers/kasumi"
	SRC="$ROOT/src"
	KCONFIG_LINE='drivers/kasumi/Kconfig'
	MAKE_LINE='obj-$(CONFIG_KASUMI_NEXT)\t+= kasumi/'
	MAKE_MATCH='CONFIG_KASUMI_NEXT.*kasumi/'
	CONFIGS="CONFIG_MODULES=y
CONFIG_KPROBES=y
CONFIG_KALLSYMS=y
CONFIG_KALLSYMS_ALL=y
CONFIG_KASUMI_NEXT=y"
fi

mkdir -p "$DEST"
(
	cd "$SRC"
	find . -type f \( -name '*.c' -o -name '*.h' -o -name 'Makefile' -o -name 'Kconfig' -o -name '*.md' \) \
		! -path './.git/*' -print0 |
		tar --null -cf - -T -
) | tar -C "$DEST" -xf -

if ! grep -q "$KCONFIG_LINE" "$KERNEL_DIR/drivers/Kconfig"; then
	sed -i '$a source "'"$KCONFIG_LINE"'"' "$KERNEL_DIR/drivers/Kconfig"
fi
if ! grep -q "$MAKE_MATCH" "$KERNEL_DIR/drivers/Makefile"; then
	printf '\n%b\n' "$MAKE_LINE" >> "$KERNEL_DIR/drivers/Makefile"
fi

if [ "$SET_DEFCONFIG" -eq 1 ]; then
	DEFCONFIG_PATH="$KERNEL_DIR/$DEFCONFIG"
	if [ ! -f "$DEFCONFIG_PATH" ]; then
		echo "Defconfig not found, skipped: $DEFCONFIG_PATH" >&2
	else
		while IFS= read -r cfg; do
			[ -n "$cfg" ] || continue
			key="${cfg%%=*}"
			if grep -q "^${key}=" "$DEFCONFIG_PATH"; then
				sed -i "s/^${key}=.*/${cfg}/" "$DEFCONFIG_PATH"
			elif ! grep -q "^# ${key} is not set$" "$DEFCONFIG_PATH"; then
				printf '%s\n' "$cfg" >> "$DEFCONFIG_PATH"
			else
				sed -i "s/^# ${key} is not set$/${cfg}/" "$DEFCONFIG_PATH"
			fi
		done <<EOF
$CONFIGS
EOF
	fi
fi

echo "Installed $([ "$SMOKE" -eq 1 ] && echo 'Kasumi Next boot smoke driver' || echo 'Kasumi Next')" \
	"into $DEST"
if [ "$SMOKE" -eq 1 ]; then
	echo "Smoke mode does not change CONFIG_MODULES or CONFIG_KPROBES."
else
	echo "Full mode enables CONFIG_MODULES=y because Linux 5.4 KPROBES depends on it."
fi
echo "Next steps:"
echo "  make ARCH=arm64 LLVM=1 O=<out> <defconfig>"
echo "  make ARCH=arm64 LLVM=1 O=<out> olddefconfig"
echo "  make ARCH=arm64 LLVM=1 O=<out> -j\$(nproc) Image"
