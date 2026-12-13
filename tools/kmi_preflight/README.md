# Offline KMI package preflight

This read-only check compares an ARM64 Android device's kernel release label to
a Kasumi Next LKM ZIP. It does not need root, extract files, or load a module.

```sh
python3 tools/kmi_preflight/kmi_preflight.py --package kasumi-lkm.zip \
  --kernel-release '6.12.97-android16-7-g49288a0ab172-dirty-4k' --machine aarch64
```

Use **the target device's** `uname -r` and `uname -m`, not the build machine's.
The example identifies `android16-6.12` and generation `7`. The generation is
reported for reference: the current asset filename does not encode it.

- `candidate_found`: the expected member appears exactly once and its header
  identifies a little-endian, relocatable AArch64 ELF.
- A missing, duplicated, or malformed member is not a match. An unknown kernel
  release or architecture is reported without guessing.
- No checks here establish kernel-generation compatibility, signature validity,
  symbol compatibility, or that the module can load on the device.
- Exit status: `0` candidate found, `1` no candidate, `2` invalid input or
  unreadable archive.

Run the synthetic tests with `python3 -m unittest discover -s tools/kmi_preflight`.
