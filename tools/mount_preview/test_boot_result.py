import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from boot_result_oracle import report
from preview_legacy import InvalidPlan


class BootResultTest(unittest.TestCase):
    def setUp(self):
        self.plan = json.dumps({"schema": 1, "operations": [
            {"module": "qa", "target": "/synthetic/b"},
            {"module": "qa", "target": "/synthetic/a"},
            {"module": "qa", "target": "/synthetic/c"},
            {"module": "qa", "target": "/synthetic/d"},
        ]}).encode()
        self.evidence = {"schema": 1, "boot_id": "boot-a", "plan_sha256": hashlib.sha256(self.plan).hexdigest(),
                         "observations": [{"module": "qa", "target": "/synthetic/b", "state": "applied", "reason": "verified"},
                                          {"module": "qa", "target": "/synthetic/c", "state": "skipped", "reason": "conflict"},
                                          {"module": "qa", "target": "/synthetic/a", "state": "failed", "reason": "io_error"}]}

    def compare(self):
        return report(self.plan, json.dumps(self.evidence).encode(), "boot-a")

    def test_separates_explicit_results_from_missing_evidence(self):
        result = self.compare()
        self.assertEqual(result["totals"], dict(applied=1, skipped=1, failed=1, unknown=1))
        self.assertEqual([row["state"] for row in result["operations"]], ["failed", "applied", "skipped", "unknown"])

    def test_semantic_fingerprint_does_not_replace_exact_boot_binding(self):
        first = self.compare()
        doc = json.loads(self.plan)
        doc["operations"].reverse()
        second_bytes = json.dumps(doc, indent=2).encode()
        with self.assertRaises(InvalidPlan):
            report(second_bytes, json.dumps(self.evidence).encode(), "boot-a")
        self.evidence["plan_sha256"] = hashlib.sha256(second_bytes).hexdigest()
        second = report(second_bytes, json.dumps(self.evidence).encode(), "boot-a")
        self.assertNotEqual(first["plan_sha256"], second["plan_sha256"])
        self.assertEqual(first["plan_semantic_sha256"], second["plan_semantic_sha256"])

    def test_rejects_wrong_boot_or_plan(self):
        for key in ("boot_id", "plan_sha256"):
            with self.subTest(key=key):
                original = self.evidence[key]
                self.evidence[key] = "different"
                with self.assertRaises(InvalidPlan):
                    self.compare()
                self.evidence[key] = original

    def test_rejects_duplicates_and_unplanned_observations(self):
        self.evidence["observations"].append(dict(self.evidence["observations"][0]))
        with self.assertRaises(InvalidPlan):
            self.compare()
        self.evidence["observations"][-1]["target"] = "/unknown"
        with self.assertRaises(InvalidPlan):
            self.compare()

    def test_rejects_reason_for_different_state(self):
        self.evidence["observations"][0]["reason"] = "timeout"
        with self.assertRaises(InvalidPlan):
            self.compare()

    def test_cli_rejects_non_regular_inputs_without_waiting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan = root / "plan.json"
            plan.write_bytes(self.plan)
            evidence = root / "observations.json"
            evidence.write_text(json.dumps(self.evidence), encoding="utf-8")
            pipe = root / "pipe"
            os.mkfifo(pipe)
            for paths in ((pipe, evidence), (plan, pipe), (plan, root)):
                with self.subTest(paths=paths):
                    run = subprocess.run(
                        [sys.executable, str(Path(__file__).with_name("boot_result_oracle.py")),
                         *map(str, paths), "--boot-id", "boot-a"],
                        capture_output=True, text=True, timeout=3, check=False,
                    )
                    self.assertEqual(run.returncode, 2)
                    self.assertEqual(run.stdout, "")
                    self.assertIn("expected a regular", run.stderr)

    def test_rejects_invalid_caller_boot_id(self):
        self.evidence["boot_id"] = None
        with self.assertRaises(InvalidPlan):
            report(self.plan, json.dumps(self.evidence).encode(), None)


if __name__ == "__main__":
    unittest.main()
