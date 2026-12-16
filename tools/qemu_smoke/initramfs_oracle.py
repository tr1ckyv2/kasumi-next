"""Retired Python stock initramfs generator, for comparison tests only."""
import gzip
import stat

from qemu_smoke import cpio_entry

FIXTURE = b'{"fixture":"kasumi-next-smoke"}\n'
INIT = b"""#!/bin/busybox sh
echo 'KSN-SMOKE BEGIN'
result=$(/bin/busybox cat /fixtures/sample.json) || result=
if [ "$result" = '{"fixture":"kasumi-next-smoke"}' ]; then
    echo 'KSN-SMOKE PASS fixture-read'
else
    echo 'KSN-SMOKE FAIL fixture-read'
fi
echo 'KSN-SMOKE END'
/bin/busybox poweroff -f
echo 'KSN-SMOKE FAIL poweroff'
while :; do /bin/busybox sleep 60; done
"""


def initramfs(busybox):
    # This binary must run without shared libraries in the disposable guest.
    if len(busybox) < 20 or busybox[:6] != b"\x7fELF\x02\x01" or busybox[18:20] != b"\xb7\0":
        raise ValueError("Provide a static ARM64 BusyBox binary.")
    entries = [
        ("bin", stat.S_IFDIR | 0o755, b"", (0, 0)),
        ("dev", stat.S_IFDIR | 0o755, b"", (0, 0)),
        ("fixtures", stat.S_IFDIR | 0o555, b"", (0, 0)),
        ("dev/console", stat.S_IFCHR | 0o600, b"", (5, 1)),
        ("bin/busybox", stat.S_IFREG | 0o755, busybox, (0, 0)),
        ("fixtures/sample.json", stat.S_IFREG | 0o444, FIXTURE, (0, 0)),
        ("init", stat.S_IFREG | 0o755, INIT, (0, 0)),
        ("TRAILER!!!", 0, b"", (0, 0)),
    ]
    return gzip.compress(b"".join(cpio_entry(name, mode, data, i, rdev)
                                  for i, (name, mode, data, rdev) in enumerate(entries, 1)), mtime=0)
