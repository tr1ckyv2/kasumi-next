"""Compare Rust's declared-path report with the former standalone Python CLI."""
import json
import os
from pathlib import Path
import random
import subprocess
import tempfile
import unittest

CLI = os.environ.get("KASUMI_MOUNT_PREVIEW_BIN")
ORACLE = Path(__file__).with_name("preview_legacy.py")


def raw(ops):
    return json.dumps({"schema": 1, "operations": [
        {"module": module, "target": path} for module, path in ops
    ]}).encode()


def invoke(binary, data, *flags):
    command = [binary] if binary else ["python3", ORACLE]
    return subprocess.run([*command, *flags], input=data, capture_output=True, timeout=5)


@unittest.skipUnless(CLI, "set KASUMI_MOUNT_PREVIEW_BIN to the built Rust command")
class RustPreviewCli(unittest.TestCase):
    def test_declared_path_conflicts_and_hash_match_python(self):
        variants = [
            [], [("A", "/not-a-real-directory/one")],
            [("A", "/系统/👋"), ("B", "/系统/👋"), ("B", "/系统/👋/two")],
            [("A", "/a"), ("B", "/a/b"), ("B", "/a/b/c"), ("C", "/a/b/c")],
            [("dot", "/x/leading and trailing /y"), ("quote", '/"x/\\"'), ("case", "/X")],
        ]
        for entries in variants:
            for ops in (entries, list(reversed(entries))):
                actual = invoke(CLI, raw(ops))
                want = invoke(None, raw(ops))
                self.assertEqual(actual.returncode, want.returncode)
                self.assertEqual(json.loads(actual.stdout), json.loads(want.stdout))

    def test_delta_and_regression_parity(self):
        rng = random.Random(501)
        universe = [(m, path) for m in ("A", "B", "C") for path in ("/a", "/a/b", "/a/b/c", "/a/d", "/z")]
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "before.json"
            for _ in range(24):
                file.write_bytes(raw(rng.sample(universe, rng.randrange(len(universe)))))
                after = raw(rng.sample(universe, rng.randrange(len(universe))))
                for extra in ([], ["--fail-on-regression"]):
                    actual = invoke(CLI, after, "--baseline", file, *extra)
                    want = invoke(None, after, "--baseline", file, *extra)
                    self.assertEqual(actual.returncode, want.returncode)
                    self.assertEqual(json.loads(actual.stdout), json.loads(want.stdout))

    def test_rejects_ambiguous_evidence_and_reports_input_stage(self):
        invalid = [
            b'{"schema":1,"schema":1,"operations":[]}', b'{"schema":true,"operations":[]}',
            b'\xff', b'{}', b'[' * 70 + b']' * 70, b'x' * (1024 * 1024 + 1),
            raw([("A", "/a"), ("A", "/a")]), raw([("A", "/a/../b")]),
            raw([("A", "/a/\u200f")]), raw([("A", "/a/\ue000")]), raw([("A", "/a//b")]),
            raw([("A", "/" + "A" * 4095)]), raw([("A", "/" + "a/" * 128 + "b")]),
        ]
        for data in invalid:
            result = invoke(CLI, data)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)["status"], "invalid_plan")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "before.json"
            path.write_bytes(b"{}")
            result = invoke(CLI, raw([]), "--baseline", path)
            self.assertEqual(json.loads(result.stdout)["input"], "baseline")
            path.write_bytes(raw([]))
            result = invoke(CLI, b"{}", "--baseline", path)
            self.assertEqual(json.loads(result.stdout)["input"], "current")
            pipe = Path(tmp) / "fifo"
            os.mkfifo(pipe)
            self.assertEqual(invoke(CLI, raw([]), "--baseline", pipe).returncode, 2)
