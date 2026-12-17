"""Exercise the real Rust offline audit CLI against fixtures and the Python oracle."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from matrix_consistency_oracle import ROOT, WORKFLOW_PATH, GUIDE_PATH, audit
from test_matrix_consistency import WORKFLOW, GUIDE

CLI = None
CATALOG = Path("tools/kmi_preflight/kmi_targets.json")


def run(root, *args):
    return subprocess.run(
        [CLI, "--root", root, *args], capture_output=True, check=False, timeout=5,
    )


@unittest.skipUnless(__name__ == "__main__", "run with a built kasumi-kmi-audit binary")
class MatrixRustCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in (WORKFLOW_PATH, GUIDE_PATH, CATALOG):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
        (self.root / WORKFLOW_PATH).write_text(WORKFLOW)
        (self.root / GUIDE_PATH).write_text(GUIDE)
        shutil.copyfile(ROOT / CATALOG, self.root / CATALOG)

    def test_real_checkout_and_drift_match_reference(self):
        for path, code in ((ROOT, 0), (self.root, 1)):
            result = run(path)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(json.loads(result.stdout), audit(path))

    def test_bad_sources_fail_as_invalid_not_drift(self):
        for name, bad in (
            (WORKFLOW_PATH, WORKFLOW.replace('"android13-5.15"', "'android12-5.10'")),
            (WORKFLOW_PATH, WORKFLOW.replace("        kmi:", "        kmi: [android12-5.10]")),
            (WORKFLOW_PATH, "x" * (1024 * 1024 + 1)),
            (GUIDE_PATH, GUIDE.replace("android13-5.15", "invalid")),
            (GUIDE_PATH, GUIDE + "\n" + GUIDE),
            (CATALOG, '{"schema":1,"targets":["android12-5.10","android12-5.10"]}'),
        ):
            with self.subTest(name=name, size=len(bad)):
                path = self.root / name
                saved = path.read_bytes()
                try:
                    path.write_text(bad)
                    result = run(self.root)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(json.loads(result.stdout)["status"], "invalid_source")
                finally:
                    path.write_bytes(saved)

    def test_emit_stdout_and_no_file_writes(self):
        files = [self.root / name for name in (WORKFLOW_PATH, GUIDE_PATH, CATALOG)]
        before = [path.read_bytes() for path in files]
        for flavor in ("guide", "workflow"):
            result = run(self.root, "--emit", flavor)
            oracle = subprocess.run(
                ["python3", ROOT / "tools/kmi_preflight/matrix_consistency_oracle.py",
                 "--emit", flavor], capture_output=True, check=True,
            )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, oracle.stdout)
        self.assertEqual(before, [path.read_bytes() for path in files])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    CLI = parser.parse_args().binary.resolve()
    unittest.main(argv=[__file__])
