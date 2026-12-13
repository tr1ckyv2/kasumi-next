import unittest
import gzip
from qemu_smoke import FIXTURE, MARKERS, initramfs, verdict


class SmokeTest(unittest.TestCase):
    def test_verdict(self):
        clean = "\r\n".join(MARKERS)
        self.assertIsNone(verdict(clean, 0))
        cases = [
            (clean, 1, False), (clean, 0, True), (clean + "\nKernel panic", 0, False),
            (clean + "\nOops: 0000", 0, False), (clean + "\n" + MARKERS[1], 0, False),
            ("\n".join(MARKERS[::-1]), 0, False),
            ("\n".join(MARKERS[:2]), 0, False),
            (clean.replace("PASS", "FAIL"), 0, False),
        ]
        for output, code, timed_out in cases:
            with self.subTest(output=output, code=code, timed_out=timed_out):
                self.assertIsNotNone(verdict(output, code, timed_out))

    def test_initramfs_paths_modes_and_alignment(self):
        with self.assertRaisesRegex(ValueError, "ARM64"):
            initramfs(b"wrong architecture")
        elf = b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\0"
        first = initramfs(elf)
        self.assertEqual(first, initramfs(elf))
        data = gzip.decompress(first)
        entries = {}
        i = 0
        while i < len(data):
            self.assertEqual(data[i:i+6], b"070701")
            fields = [int(data[j:j+8], 16) for j in range(i+6, i+110, 8)]
            i += 110
            name = data[i:i+fields[11]-1].decode()
            i = (i + fields[11] + 3) & ~3
            entries[name] = (fields[1], fields[9:11], data[i:i+fields[6]])
            i = (i + fields[6] + 3) & ~3
        self.assertEqual(list(entries)[-1], "TRAILER!!!")
        self.assertEqual(entries["fixtures/sample.json"], (0o100444, [0, 0], FIXTURE))
        self.assertEqual(entries["dev/console"][:2], (0o20600, [5, 1]))
        self.assertEqual(entries["init"][0], 0o100755)
        self.assertEqual(entries["bin/busybox"][2], elf)


if __name__ == "__main__":
    unittest.main()
