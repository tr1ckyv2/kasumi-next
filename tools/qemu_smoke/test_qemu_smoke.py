import unittest
import gzip
from initramfs_oracle import FIXTURE, initramfs
from serial_oracle import MARKERS, health_report, verdict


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

    def test_health_report_never_promotes_missing_evidence(self):
        ok = health_report("\n".join(MARKERS), 0, elapsed_ms=420)
        self.assertEqual(ok["status"], "passed")
        self.assertEqual(set(ok["checks"].values()), {"passed"})
        self.assertEqual(ok["qemu_wall_ms"], 420)
        self.assertEqual(ok["kasumi_runtime"], "unmeasured")
        partial = health_report(MARKERS[0], -1, timed_out=True)
        self.assertEqual(partial["checks"], {
            "guest_init": "passed", "fixture_read": "unmeasured",
            "guest_end": "unmeasured", "clean_shutdown": "failed",
            "kernel_fault_scan": "unmeasured",
        })
        self.assertEqual(partial["status"], "failed")
        failed = health_report("\n".join((MARKERS[0], "KSN-SMOKE FAIL fixture-read", MARKERS[2])), 0)
        self.assertEqual(failed["checks"]["fixture_read"], "failed")
        setup = health_report(setup_failed=True)
        self.assertEqual(set(setup["checks"].values()), {"unmeasured"})
        self.assertEqual(setup["reason"], "guest setup failed")
        self.assertIsNone(setup["qemu_wall_ms"])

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
