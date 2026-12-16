"""Stock report fixtures only: no guest launch, module build, or device access."""
import json
import os
from pathlib import Path
import subprocess
import unittest
from tempfile import TemporaryDirectory

from summarize_timings_oracle import CHECKS, summarize

CLI = os.environ.get("KASUMI_QEMU_TIMING_BIN")
LABEL = 'host "\\ 🐈\nARM'


def invoke(*args):
    return subprocess.run(
        [CLI, "--label", LABEL, *args], capture_output=True, timeout=10, check=False,
    )


def record(duration=10, **changes):
    return dict(schema=1, target="stock-arm64-qemu", kasumi_runtime="unmeasured", status="passed",
                qemu_wall_ms=duration, checks={key: "passed" for key in CHECKS}) | changes


@unittest.skipUnless(CLI, "set KASUMI_QEMU_TIMING_BIN to the built Rust CLI")
class TimingCli(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, reports):
        paths = [self.root / f"{i}.json" for i in range(len(reports))]
        for path, data in zip(paths, reports):
            path.write_text(json.dumps(data))
        return paths

    def test_oracle_parity_at_sample_boundaries(self):
        for n in (1, 2, 19, 20, 21, 40):
            rows = [record(i) for i in reversed(range(n))]
            returned = invoke(*self.write(rows))
            self.assertEqual(returned.returncode, 0, returned.stderr)
            self.assertEqual(json.loads(returned.stdout), summarize(rows, LABEL))

    def test_failed_sample_keeps_summary_and_exit_one(self):
        rows = [record(status="failed"), record(1)]
        dest = self.root / "out.json"
        returned = invoke("--output", dest, *self.write(rows))
        self.assertEqual(returned.returncode, 1, returned.stderr)
        self.assertFalse(returned.stdout)
        self.assertEqual(json.loads(dest.read_bytes()), summarize(rows, LABEL))

    def test_invalid_or_mixed_input_does_not_replace_output(self):
        dest = self.root / "out.json"
        dest.write_text("unchanged")
        bad = [
            json.dumps(record(-1)), json.dumps(record(True)), json.dumps(record(1.2)),
            json.dumps(record(checks={})), json.dumps(record(target="other")),
            json.dumps(record(kasumi_runtime="measured")), '{"schema":1,"schema":1}',
            "x" * (64 * 1024 + 1),
        ]
        path = self.root / "bad.json"
        for text in bad:
            path.write_text(text)
            result = invoke("--output", dest, path)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(dest.read_text(), "unchanged")
            self.assertFalse(result.stdout)

    def test_input_cycle_duplicate_or_output_alias_is_rejected(self):
        path, = self.write([record()])
        orig = path.read_bytes()
        alias = self.root / "alias.json"
        alias.symlink_to(path)
        self.assertEqual(invoke(path, alias).returncode, 2)
        self.assertEqual(invoke("--output", alias, path).returncode, 2)
        self.assertEqual(path.read_bytes(), orig)
