#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Copy the Kasumi Next core into a kernel tree as drivers/kasumi and wire it
# into Kconfig, Kbuild and the selected arm64 defconfig for a built-in build.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL_DIR=""
DEFCONFIG="arch/arm64/configs/sakura_defconfig"

usage() {
	cat <<'USAGE'
Usage: scripts/integrate-kernel-tree.sh --kernel <kernel-dir> [--defconfig <path>]

  --kernel <dir>       Kernel source tree to patch (required)
  --defconfig <path>   Defconfig relative to the kernel tree
                       (default: arch/arm64/configs/sakura_defconfig)
  --no-defconfig       Do not edit a defconfig; only patch Kconfig/Kbuild
  -h, --help           Show this help

The script copies src/ to drivers/kasumi, adds the Kconfig source and the
Kbuild object line, and appends the configs needed by the built-in build.
Run it again after updating Kasumi Next to refresh drivers/kasumi.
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

DEST="$KERNEL_DIR/drivers/kasumi"
mkdir -p "$DEST"
(
	cd "$ROOT/src"
	find . -type f \( -name '*.c' -o -name '*.h' -o -name 'Makefile' -o -name 'Kconfig' -o -name '*.md' \) \
		! -path './.git/*' -print0 |
		tar --null -cf - -T -
) | tar -C "$DEST" -xf -

if ! grep -q 'drivers/kasumi/Kconfig' "$KERNEL_DIR/drivers/Kconfig"; then
	sed -i '$i source "drivers/kasumi/Kconfig"' "$KERNEL_DIR/drivers/Kconfig"
fi
if ! grep -q 'CONFIG_KASUMI_NEXT.*kasumi/' "$KERNEL_DIR/drivers/Makefile"; then
	printf '\nobj-$(CONFIG_KASUMI_NEXT)\t+= kasumi/\n' >> "$KERNEL_DIR/drivers/Makefile"
fi

if [ "$SET_DEFCONFIG" -eq 1 ]; then
	DEFCONFIG_PATH="$KERNEL_DIR/$DEFCONFIG"
	if [ ! -f "$DEFCONFIG_PATH" ]; then
		echo "Defconfig not found, skipped: $DEFCONFIG_PATH" >&2
	else
		for cfg in \
			CONFIG_MODULES=y \
			CONFIG_KPROBES=y \
			CONFIG_KALLSYMS=y \
			CONFIG_KALLSYMS_ALL=y \
			CONFIG_KASUMI_NEXT=y; do
			key="${cfg%%=*}"
			if grep -q "^${key}=" "$DEFCONFIG_PATH"; then
				sed -i "s/^${key}=.*/${cfg}/" "$DEFCONFIG_PATH"
			elif ! grep -q "^# ${key} is not set$" "$DEFCONFIG_PATH"; then
				printf '%s\n' "$cfg" >> "$DEFCONFIG_PATH"
			else
				sed -i "s/^# ${key} is not set$/${cfg}/" "$DEFCONFIG_PATH"
			fi
		done
	fi
fi

echo "Installed Kasumi Next into $DEST"
echo "Next steps:"
echo "  make ARCH=arm64 LLVM=1 O=<out> <defconfig>"
echo "  make ARCH=arm64 LLVM=1 O=<out> olddefconfig"
echo "  make ARCH=arm64 LLVM=1 O=<out> -j\$(nproc) Image"
