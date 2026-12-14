import json
from pathlib import Path
import subprocess
import sys
import unittest

from preview import analyze, InvalidPlan, MAX_BYTES


def plan(*pairs):
    return json.dumps({"schema": 1, "operations": [
        {"module": m, "target": t} for m, t in pairs]}).encode()


class PreviewTests(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(analyze(plan())["status"], "no_declared_conflicts")

    def test_shared_directory_and_similar_prefix_do_not_conflict(self):
        result = analyze(plan(("a", "/test/x"), ("b", "/test/y"), ("c", "/test/xyz/z")))
        self.assertEqual(result["status"], "no_declared_conflicts")
        self.assertEqual(result["live_mounts"], "not_inspected")

    def test_exact_grouping_is_order_independent(self):
        entries = [("b", "/test/x"), ("c", "/test/x"), ("a", "/test/x")]
        report = analyze(plan(*entries))
        self.assertEqual(report, analyze(plan(*reversed(entries))))
        self.assertEqual(report["exact_conflicts"], [
            {"target": "/test/x", "modules": ["a", "b", "c"]}])

    def test_reports_nearest_file_ancestor_even_in_same_module(self):
        rows = analyze(plan(("a", "/t/x/y"), ("a", "/t/x"), ("b", "/t")))[
            "file_ancestor_conflicts"]
        self.assertEqual([(r["ancestor"], r["descendants"][0]["target"]) for r in rows],
                         [("/t", "/t/x"), ("/t/x", "/t/x/y")])
        self.assertEqual(rows[1]["ancestor_modules"], ["a"])

    def test_groups_descendants_without_repeating_ancestor_owners(self):
        rows = analyze(plan(("a", "/t"), ("b", "/t"), ("c", "/t/x"), ("d", "/t/y")))[
            "file_ancestor_conflicts"]
        self.assertEqual(rows, [{"ancestor": "/t", "ancestor_modules": ["a", "b"],
                                "descendants": [{"target": "/t/x", "modules": ["c"]},
                                                {"target": "/t/y", "modules": ["d"]}]}])

    def test_bad_paths_are_rejected(self):
        for path in ["relative", "/", "/t/", "/t//x", "/t/../x", "/t/./x",
                     "/t/\x00x", "/t/\u202ex", "/t/\ud800", "/" + "x" * 4095]:
            with self.subTest(path=path), self.assertRaises(InvalidPlan):
                analyze(plan(("test", path)))

    def test_bad_schema_keys_and_constants(self):
        for raw in [b'{"schema": true, "operations":[]}',
                    b'{"schema": 1, "schema": 1, "operations":[]}',
                    b'{"schema": 1, "operations":[],"extra":NaN}', b'\xff',
                    b'[' * 2000, b'[]', b'{}']:
            with self.subTest(raw=raw[:80]), self.assertRaises(InvalidPlan):
                analyze(raw)

    def test_duplicate_and_invalid_module(self):
        for raw in [plan(("a", "/t"), ("a", "/t")), plan(("-a", "/t"))]:
            with self.assertRaises(InvalidPlan):
                analyze(raw)

    def test_bounded_input(self):
        with self.assertRaises(InvalidPlan):
            analyze(b" " * (MAX_BYTES + 1))
        with self.assertRaisesRegex(InvalidPlan, "too many operations"):
            analyze(plan(*(("a", f"/t/{n}") for n in range(10_001))))

    def test_cli_exit_codes_with_nonexistent_targets(self):
        script = Path(__file__).with_name("preview.py")
        for raw, code, status in [
                (plan(("a", "/synthetic-never-accessed/one")), 0, "no_declared_conflicts"),
                (plan(("a", "/synthetic/t"), ("b", "/synthetic/t")), 1, "conflicts_found"),
                (b"bad", 2, "invalid_plan")]:
            with self.subTest(status=status):
                proc = subprocess.run([sys.executable, str(script)], input=raw,
                                      capture_output=True, timeout=5)
                self.assertEqual(proc.returncode, code)
                self.assertEqual(json.loads(proc.stdout)["status"], status)


if __name__ == "__main__":
    unittest.main()
