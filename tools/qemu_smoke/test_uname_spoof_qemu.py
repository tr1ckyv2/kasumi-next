import gzip
import unittest

from uname_spoof_qemu import CHECKS, build_initramfs, health_report, verdict


def clean_output():
    return "\r\n".join(
        ["KSN-UNAME BEGIN"]
        + [f"KSN-UNAME PASS {name}" for name in CHECKS]
        + [f"KSN-UNAME SUMMARY checks={len(CHECKS)} failures=0", "KSN-UNAME RESULT PASS",
           "KSN-UNAME END"]
    )


class UnameSpoofQemuTest(unittest.TestCase):
    def test_verdict(self):
        clean = clean_output()
        self.assertIsNone(verdict(clean, 0))
        cases = [
            (clean, 1, False), (clean, 0, True), (clean + "\nKernel panic", 0, False),
            (clean + "\nOops: 0000", 0, False), (clean + "\nKSN-UNAME PASS module-load", 0, False),
            ("\n".join(clean.splitlines()[::-1]), 0, False),
            (clean.replace("PASS module-load", "FAIL module-load detail=-2"), 0, False),
            (clean.replace("KSN-UNAME PASS control-fd\r\n", ""), 0, False),
        ]
        for output, code, timed_out in cases:
            with self.subTest(output=output, code=code, timed_out=timed_out):
                self.assertIsNotNone(verdict(output, code, timed_out))

    def test_health_report_never_promotes_missing_evidence(self):
        ok = health_report(clean_output(), 0, elapsed_ms=420)
        self.assertEqual(ok["status"], "passed")
        self.assertEqual(ok["kasumi_runtime"], "uname-spoof")
        self.assertEqual(set(ok["checks"].values()), {"passed"})
        partial = health_report("KSN-UNAME BEGIN", -1, timed_out=True)
        self.assertEqual(partial["checks"]["module-load"], "unmeasured")
        self.assertEqual(partial["checks"]["clean_shutdown"], "failed")
        self.assertEqual(partial["status"], "failed")
        failed = health_report(
            clean_output().replace("KSN-UNAME PASS control-fd",
                                   "KSN-UNAME FAIL control-fd detail=-2"), 0)
        self.assertEqual(failed["checks"]["control-fd"], "failed")
        setup = health_report(setup_failed=True)
        self.assertEqual(set(setup["checks"].values()), {"unmeasured"})
        self.assertEqual(setup["reason"], "guest setup failed")

    def test_initramfs_contains_guest_init_and_module(self):
        with self.assertRaisesRegex(ValueError, "guest init"):
            build_initramfs(b"wrong", b"wrong")
        elf = b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\0" + b"payload"
        with self.assertRaisesRegex(ValueError, "module"):
            build_initramfs(b"wrong", elf)
        first = build_initramfs(elf, elf)
        self.assertEqual(first, build_initramfs(elf, elf))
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
        self.assertEqual(entries["init"][:2], (0o100755, [0, 0]))
        self.assertEqual(entries["kasumi_next_lkm.ko"][:2], (0o100644, [0, 0]))
        self.assertEqual(entries["dev/console"][:2], (0o20600, [5, 1]))


if __name__ == "__main__":
    unittest.main()
