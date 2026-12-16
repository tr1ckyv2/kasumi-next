#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
# Copy the Kasumi Next core into a kernel tree as drivers/kasumi and wire it
# into Kconfig, Kbuild and the selected arm64 defconfig for a built-in build.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL_DIR=""
DEFCONFIG="arch/arm64/configs/lemonadep_defconfig"
SMOKE=0

usage() {
	cat <<'USAGE'
Usage: scripts/integrate-kernel-tree.sh --kernel <kernel-dir> [options]

  --kernel <dir>       Kernel source tree to patch (required)
  --smoke              Install only the minimal built-in boot smoke driver.
                       It does not change CONFIG_MODULES or KPROBES.
  --defconfig <path>   Defconfig relative to the kernel tree
                       (default: arch/arm64/configs/lemonadep_defconfig)
  --no-defconfig       Do not edit a defconfig; only patch Kconfig/Kbuild
  -h, --help           Show this help

The default mode copies src/ to drivers/kasumi and enables the full built-in
core with CONFIG_MODULES off. Linux 6.12 KPROBES already builds without module
support. On Linux 5.4 the script applies scripts/kprobes-no-modules.patch.
Use --smoke for the first boot test. Run the script again after updating
Kasumi Next to refresh the sources.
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

KPATCH_NEEDED=0
if awk '
	/^config KPROBES$/ { in_kprobes = 1; next }
	in_kprobes && /^config / { exit }
	in_kprobes && /^[[:space:]]*depends on .*MODULES/ { found = 1 }
	END { exit !found }
' "$KERNEL_DIR/arch/Kconfig"; then
	KPATCH_NEEDED=1
fi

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
	CONFIGS="# CONFIG_MODULES is not set
CONFIG_KPROBES=y
CONFIG_KALLSYMS=y
CONFIG_KALLSYMS_ALL=y
CONFIG_KASUMI_NEXT=y"
	if [ "$KPATCH_NEEDED" -eq 1 ]; then
		# Old trace_kprobe code uses module_mutex and struct module.
		CONFIGS="$CONFIGS"$'\n# CONFIG_KPROBE_EVENTS is not set'
	fi
fi

mkdir -p "$DEST"
(
	cd "$SRC"
	find . -type f \( -name '*.c' -o -name '*.h' -o -name 'Makefile' -o -name 'Kconfig' -o -name '*.md' \) \
		! -path './.git/*' -print0 |
		tar --null -cf - -T -
) | tar -C "$DEST" -xf -

apply_kprobes_patch() {
	local patch_file="$ROOT/scripts/kprobes-no-modules.patch"

	[ -f "$patch_file" ] || {
		echo "KPROBES patch not found: $patch_file" >&2
		exit 1
	}
	if git -C "$KERNEL_DIR" rev-parse --git-dir >/dev/null 2>&1; then
		if git -C "$KERNEL_DIR" apply --reverse --check "$patch_file" 2>/dev/null; then
			echo "KPROBES no-modules patch is already applied."
		elif git -C "$KERNEL_DIR" apply --check "$patch_file" 2>/dev/null; then
			git -C "$KERNEL_DIR" apply "$patch_file"
			echo "Applied KPROBES no-modules patch."
		else
			echo "KPROBES no-modules patch does not apply cleanly." >&2
			exit 1
		fi
	else
		if patch -d "$KERNEL_DIR" -p1 -R --dry-run -s < "$patch_file" >/dev/null 2>&1; then
			echo "KPROBES no-modules patch is already applied."
		elif patch -d "$KERNEL_DIR" -p1 --dry-run -s < "$patch_file" >/dev/null 2>&1; then
			patch -d "$KERNEL_DIR" -p1 -s < "$patch_file"
			echo "Applied KPROBES no-modules patch."
		else
			echo "KPROBES no-modules patch does not apply cleanly." >&2
			exit 1
		fi
	fi
}

if [ "$SMOKE" -eq 0 ] && [ "$KPATCH_NEEDED" -eq 1 ]; then
	apply_kprobes_patch
elif [ "$SMOKE" -eq 0 ]; then
	echo "Kernel KPROBES already builds without MODULES; skipping patch."
fi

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
			if [[ "$cfg" == "# "*" is not set" ]]; then
				key="${cfg#\# }"
				key="${key% is not set}"
				if grep -q "^${key}=" "$DEFCONFIG_PATH"; then
					sed -i "s/^${key}=.*/${cfg}/" "$DEFCONFIG_PATH"
				elif ! grep -q "^# ${key} is not set$" "$DEFCONFIG_PATH"; then
					printf '%s\n' "$cfg" >> "$DEFCONFIG_PATH"
				fi
			else
				key="${cfg%%=*}"
				if grep -q "^${key}=" "$DEFCONFIG_PATH"; then
					sed -i "s/^${key}=.*/${cfg}/" "$DEFCONFIG_PATH"
				elif grep -q "^# ${key} is not set$" "$DEFCONFIG_PATH"; then
					sed -i "s/^# ${key} is not set$/${cfg}/" "$DEFCONFIG_PATH"
				else
					printf '%s\n' "$cfg" >> "$DEFCONFIG_PATH"
				fi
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
	if [ "$KPATCH_NEEDED" -eq 1 ]; then
		echo "Full mode keeps CONFIG_MODULES off and patches KPROBES to build without it."
	else
		echo "Full mode keeps CONFIG_MODULES off; kernel KPROBES already supports this."
	fi
fi
echo "Next steps:"
echo "  make ARCH=arm64 LLVM=1 O=<out> <defconfig>"
echo "  make ARCH=arm64 LLVM=1 O=<out> olddefconfig"
echo "  make ARCH=arm64 LLVM=1 O=<out> -j\$(nproc) Image"
