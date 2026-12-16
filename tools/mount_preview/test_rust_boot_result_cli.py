"""End-to-end comparison of Rust boot evidence against the retired Python CLI."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(os.getenv("KASUMI_BOOT_RESULT_BIN"), "set KASUMI_BOOT_RESULT_BIN")
class BootResultCliParity(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.plan = self.root / "PRIVATE_PLAN.json"
        self.incoming = self.root / "PRIVATE_EVIDENCE.json"
        self.bin = [os.environ["KASUMI_BOOT_RESULT_BIN"]]
        self.oracle = [sys.executable, str(Path(__file__).with_name("boot_result_oracle.py"))]
        self.rows = [
            {"module": "qa-a", "target": "/synthetic/私 🐈"},
            {"module": "qa-b", "target": "/synthetic/私 🐈"},
            {"module": "qa-b", "target": "/synthetic/a"},
            {"module": "qa-c", "target": "/synthetic/b"},
        ]

    def write(self, rows, statuses, *, indent=None):
        raw = json.dumps({"schema": 1, "operations": rows}, ensure_ascii=False,
                         indent=indent).encode()
        self.plan.write_bytes(raw)
        self.evidence = {"schema": 1, "boot_id": "boot-123",
                         "plan_sha256": hashlib.sha256(raw).hexdigest(),
                         "observations": [dict(row, state=s, reason=r)
                                          for row, (s,r) in zip(rows, statuses)]}
        self.incoming.write_text(json.dumps(self.evidence), encoding="utf-8")

    def run_cli(self, binary, *, boot="boot-123", plan=None, evidence=None):
        return subprocess.run([*binary, str(plan or self.plan), str(evidence or self.incoming),
                               "--boot-id", boot], capture_output=True, timeout=5, check=False)

    def compare(self, status, **opts):
        actual = self.run_cli(self.bin, **opts)
        reference = self.run_cli(self.oracle, **opts)
        self.assertEqual((actual.returncode, reference.returncode), (status, status), actual.stderr)
        if status == 2:
            self.assertEqual(actual.stdout, b"")
            self.assertNotIn(b"PRIVATE", actual.stderr)
            return None
        result = json.loads(actual.stdout)
        self.assertEqual(result, json.loads(reference.stdout))
        return result

    def test_applied_skipped_failed_and_unknown(self):
        self.write(self.rows, [("applied", "verified"), ("skipped", "disabled"),
                               ("failed", "io_error")])
        result = self.compare(1)
        self.assertEqual(result["totals"], dict(applied=1, skipped=1, failed=1, unknown=1))
        self.write(self.rows, [("skipped", "not_attempted")] * len(self.rows))
        self.compare(0)
        self.write([], [])
        self.compare(0)

    def test_raw_binding_is_stricter_than_semantic_hash(self):
        self.write(self.rows, [])
        first = self.compare(1)
        evidence = self.incoming.read_bytes()
        self.write(self.rows[::-1], [], indent=2)
        second = self.compare(1)
        self.assertNotEqual(first["plan_sha256"], second["plan_sha256"])
        self.assertEqual(first["plan_semantic_sha256"], second["plan_semantic_sha256"])
        self.incoming.write_bytes(evidence)
        self.compare(2)

    def test_invalid_inputs_never_produce_partial_output(self):
        statuses = [("applied", "verified")]
        self.write(self.rows, statuses)
        self.compare(2, boot="other")
        self.compare(2, boot="/PRIVATE")
        good = self.evidence
        row = good["observations"][0]
        for changes in (
            {"observations": [row, row]}, {"observations": [dict(row, target="/PRIVATE")]},
            {"observations": [dict(row, reason="timeout")]},
            {"observations": [dict(row, reason=[])]},
            {"observations": [{"module":"qa"}]}, {"schema": True},
            {"observations": {}}, {"extra": "PRIVATE"}, {"plan_sha256": "0" * 64},
        ):
            with self.subTest(changes=changes):
                self.incoming.write_text(json.dumps({**good, **changes}), encoding="utf-8")
                self.compare(2)
        for raw in (b"\xff", b'{"schema":1,"schema":1}', b" " * (1_048_576 + 1)):
            self.incoming.write_bytes(raw)
            self.compare(2)

    def test_regular_files_only_and_no_declared_path_reads(self):
        self.write(self.rows, [])
        pipe = self.root / "PRIVATE_FIFO"
        os.mkfifo(pipe)
        self.compare(2, plan=pipe)
        self.compare(2, evidence=pipe)
        self.compare(2, evidence=self.root)
        self.write([{"module":"qa-a", "target":str(pipe)}], [("applied", "verified")])
        self.compare(0)
