import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from preview_legacy import analyze, compare, find_regressions, InvalidPlan, MAX_BYTES, read_targets, validate_target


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

    def test_ascii_fast_path_matches_original_character_policy(self):
        for code in range(128):
            with self.subTest(code=code):
                path = "/safe/left" + chr(code) + "right"
                self.assertEqual(validate_target(path), 32 <= code < 127)

    def test_unicode_and_exact_utf8_byte_limits(self):
        self.assertTrue(validate_target("/test/résumé"))
        self.assertTrue(validate_target("/" + "é" * 2047))
        self.assertFalse(validate_target("/" + "é" * 2048))
        self.assertTrue(validate_target("/" + "x" * 4094))
        self.assertFalse(validate_target("/" + "x" * 4095))
        for char in ("\u0085", "\u200d", "\ud800", "\ue000"):
            with self.subTest(char=char):
                self.assertFalse(validate_target("/test/" + char))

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

    def test_comparison_distinguishes_new_resolved_changed_and_unchanged(self):
        shared = (("a", "/stable"), ("b", "/stable"))
        baseline = analyze(plan(*shared, ("a", "/gone"), ("b", "/gone"),
                                ("a", "/parent"), ("b", "/parent/old")))
        current = analyze(plan(("b", "/new"), ("a", "/new"), *reversed(shared),
                               ("a", "/parent"), ("c", "/parent/other")))
        self.assertEqual(compare(baseline, current), {
            "new": [{"kind": "exact", "target": "/new"}],
            "resolved": [{"kind": "exact", "target": "/gone"}],
            "changed": [{"kind": "file_ancestor", "target": "/parent"}],
            "unchanged": 1,
        })

    def test_exact_and_ancestor_at_same_path_stay_separate(self):
        baseline = analyze(plan(("a", "/t"), ("b", "/t"), ("c", "/t/x")))
        current = analyze(plan(("a", "/t"), ("c", "/t/x")))
        self.assertEqual(compare(baseline, current), {
            "new": [], "resolved": [{"kind": "exact", "target": "/t"}],
            "changed": [{"kind": "file_ancestor", "target": "/t"}], "unchanged": 0,
        })

    def test_regression_detects_only_conflicting_added_declarations(self):
        old = read_targets(plan(("a", "/shared"), ("b", "/shared"), ("c", "/shared"),
                                ("a", "/tree"), ("b", "/tree/old")))
        reduced = plan(("a", "/shared"), ("b", "/shared"),
                       ("a", "/tree"), ("b", "/tree/old"), ("c", "/unrelated"))
        self.assertEqual(find_regressions(old, analyze(reduced)), [])
        expanded = plan(("a", "/shared"), ("b", "/shared"), ("d", "/shared"),
                        ("a", "/tree"), ("b", "/tree/old"), ("c", "/tree/new"))
        self.assertEqual(find_regressions(old, analyze(expanded)), [
            {"kind": "exact", "target": "/shared"},
            {"kind": "file_ancestor", "target": "/tree"},
        ])

    def test_removing_nearest_ancestor_does_not_count_as_regression(self):
        initial = plan(("a", "/t"), ("b", "/t/middle"), ("c", "/t/middle/child"))
        current = analyze(plan(("a", "/t"), ("c", "/t/middle/child")))
        self.assertTrue(compare(analyze(initial), current)["changed"])
        self.assertEqual(find_regressions(read_targets(initial), current), [])

    def test_adding_parent_above_existing_files_is_a_regression(self):
        baseline = read_targets(plan(("a", "/test/one"), ("b", "/test/two")))
        current = analyze(plan(("a", "/test/one"), ("b", "/test/two"), ("c", "/test")))
        self.assertEqual(find_regressions(baseline, current), [
            {"kind": "file_ancestor", "target": "/test"},
        ])

    def test_cli_regression_mode_is_opt_in_and_requires_baseline(self):
        script = Path(__file__).with_name("preview_legacy.py")
        invalid = subprocess.run([sys.executable, str(script), "--fail-on-regression"],
                                 input=plan(), capture_output=True, timeout=5)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn(b"requires --baseline", invalid.stderr)
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory, "baseline.json")
            baseline.write_bytes(plan(("a", "/t"), ("b", "/t")))
            cmd = [sys.executable, str(script), "--baseline", str(baseline), "--fail-on-regression"]
            for raw, status, count in [(baseline.read_bytes(), 0, 0),
                                       (plan(("a", "/t"), ("b", "/t"), ("c", "/t")), 1, 1),
                                       (plan(), 0, 0), (b"bad JSON", 2, None)]:
                with self.subTest(status=status, count=count):
                    proc = subprocess.run(cmd, input=raw, capture_output=True, timeout=5)
                    self.assertEqual(proc.returncode, status)
                    report = json.loads(proc.stdout)
                    if count is None:
                        self.assertNotIn("regressions", report)
                    else:
                        self.assertEqual(len(report["regressions"]), count)

    def test_formatting_order_and_real_declaration_edits(self):
        from preview_legacy import declaration_delta, semantic_fingerprint

        source = plan(("qa", "/file"), ("qa2", "/file"), ("qa", "/é"))
        reordered = b"  " + plan(("qa", "/é"), ("qa2", "/file"), ("qa", "/file")) + b"\n"
        changed = plan(("qa", "/file"), ("qa2", "/file"), ("qa", "/e\u0301"))
        targets = read_targets(source)
        self.assertEqual(semantic_fingerprint(targets), semantic_fingerprint(read_targets(reordered)))
        self.assertNotEqual(semantic_fingerprint(targets), semantic_fingerprint(read_targets(changed)))
        self.assertEqual(declaration_delta(targets, read_targets(reordered)),
                         {"added": 0, "removed": 0, "equal": True})
        self.assertEqual(declaration_delta(targets, read_targets(changed)),
                         {"added": 1, "removed": 1, "equal": False})

    def test_cli_comparison_exit_codes_and_invalid_inputs(self):
        script = Path(__file__).with_name("preview_legacy.py")
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory, "baseline.json")
            def run(path, current):
                proc = subprocess.run([sys.executable, str(script), "--baseline", str(path)],
                                      input=current, capture_output=True, timeout=5)
                return proc.returncode, json.loads(proc.stdout)

            baseline.write_bytes(plan(("a", "/t"), ("b", "/t")))
            code, result = run(baseline, plan())
            self.assertEqual(code, 0)
            self.assertEqual(result["comparison"]["resolved"], [{"kind": "exact", "target": "/t"}])
            code, result = run(baseline, baseline.read_bytes())
            self.assertEqual(code, 1)
            self.assertEqual(result["comparison"]["unchanged"], 1)
            code, result = run(baseline, b"bad JSON")
            self.assertEqual((code, result["input"]), (2, "current"))
            self.assertNotIn("comparison", result)
            baseline.write_bytes(b"bad JSON")
            code, result = run(baseline, plan())
            self.assertEqual((code, result["input"]), (2, "baseline"))
            code, result = run(Path(directory, "missing.json"), plan())
            self.assertEqual((code, result["input"]), (2, "baseline"))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX named pipes")
    def test_baseline_named_pipe_is_rejected_without_waiting(self):
        script = Path(__file__).with_name("preview_legacy.py")
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory, "not-a-plan")
            os.mkfifo(fifo)
            proc = subprocess.run([sys.executable, str(script), "--baseline", str(fifo)],
                                  input=plan(), capture_output=True, timeout=5)
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["input"], "baseline")

    def test_cli_exit_codes_with_nonexistent_targets(self):
        script = Path(__file__).with_name("preview_legacy.py")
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
