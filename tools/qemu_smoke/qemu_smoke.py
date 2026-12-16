#!/usr/bin/env python3
"""Compatibility imports and legacy command name for the Rust stock launcher."""
import os
from pathlib import Path
import re
import sys

# Compatibility for existing non-stock harness importers.
FAULT = re.compile(r"Kernel panic|\bOops:|Unable to handle kernel|BUG:|KASAN:|UBSAN:|CFI failure", re.I)


def cpio_entry(name, mode, data=b"", inode=1, rdev=(0, 0)):
    encoded = name.encode("ascii") + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, *rdev, len(encoded), 0)
    header = b"070701" + b"".join(f"{field:08x}".encode() for field in fields)
    prefix = header + encoded
    return prefix + b"\0" * (-len(prefix) % 4) + data + b"\0" * (-len(data) % 4)


def main():
    manifest = Path(__file__).resolve().parents[1] / "support_report/Cargo.toml"
    command = ["cargo", "run", "--quiet", "--locked", "--offline", "--manifest-path",
               str(manifest), "--bin", "kasumi-stock-smoke", "--", *sys.argv[1:]]
    try:
        os.execvp(command[0], command)
    except OSError:
        sys.exit("Cannot start the Rust stock smoke launcher.")


if __name__ == "__main__":
    main()
