import hashlib
import json
import unittest

from boot_result import report
from preview import InvalidPlan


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


if __name__ == "__main__":
    unittest.main()
