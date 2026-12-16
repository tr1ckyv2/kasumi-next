#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
# Read the final kernel configuration without modifying the build tree.
set -eu

if [ "$#" -ne 1 ] || [ ! -f "$1" ] || [ ! -r "$1" ]; then
    printf 'Usage: sh smoke/check-config.sh /path/to/final/.config\n' >&2
    exit 2
fi

LC_ALL=C awk '
function record(key, value) {
    count[key]++
    option[key] = value
}
/^CONFIG_(ARM64|MODULES|KASUMI_BOOT_SMOKE|KASUMI_NEXT)=/ {
    split($0, parts, "=")
    record(parts[1], substr($0, length(parts[1]) + 2))
}
/^# CONFIG_(ARM64|MODULES|KASUMI_BOOT_SMOKE|KASUMI_NEXT) is not set$/ {
    record($2, "n")
}
function expect(key, value, optional) {
    if (optional && !count[key]) return
    if (count[key] != 1 || option[key] != value) {
        printf "Expected exactly one %s state: %s\n", key, value
        failed = 1
    }
}
END {
    expect("CONFIG_ARM64", "y", 0)
    expect("CONFIG_MODULES", "n", 0)
    expect("CONFIG_KASUMI_BOOT_SMOKE", "y", 0)
    expect("CONFIG_KASUMI_NEXT", "n", 1)
    if (failed) exit 1
    print "Boot-only smoke configuration verified (no kernel image checked)."
}
' < "$1"
