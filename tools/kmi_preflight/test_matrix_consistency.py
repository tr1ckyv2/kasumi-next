import unittest

from matrix_consistency_oracle import (
    ROOT, MatrixFormatError, audit, compare_matrix, documented_labels, workflow_labels,
)

WORKFLOW = """jobs:
  build-lkm:
    strategy:
      matrix:
        arch:
          - arm64
        kmi:
          - android12-5.10
          - "android13-5.15" # explicit option
    uses: ./.github/workflows/ddk-lkm.yml
"""
GUIDE = """## KMI labels checked by the package tool

- `android12-5.10`
- `android13-5.15`

## Example
- `android16-6.12`
"""


class MatrixConsistencyTests(unittest.TestCase):
    def test_actual_checkout_lists_match(self):
        result = audit(ROOT)
        self.assertEqual(result["status"], "in_sync", result["sources"])

    def test_reads_only_the_target_blocks(self):
        labels = {"android12-5.10", "android13-5.15"}
        self.assertEqual(workflow_labels(WORKFLOW), labels)
        self.assertEqual(documented_labels(GUIDE), labels)

    def test_pinpoints_each_list_that_omits_a_target(self):
        a, b, c = "android12-5.10", "android13-5.15", "android16-6.12"
        result = compare_matrix({a, c}, {a}, {a, b})
        self.assertEqual(result["status"], "drift")
        self.assertEqual(result["sources"]["guide"]["missing"], [b, c])
        self.assertEqual(result["sources"]["build_matrix"]["only_here"], [c])
        self.assertEqual(result["sources"]["package_preflight"]["only_here"], [b])
        self.assertEqual(result["common_targets"], [a])

    def test_duplicates_and_unexpected_syntax_fail_closed(self):
        for bad in [
            WORKFLOW.replace("android13-5.15", "android12-5.10"),
            WORKFLOW.replace("        kmi:", "        kmi: [android12-5.10]"),
            WORKFLOW.replace("android12-5.10", "not-a-kmi"),
            WORKFLOW.replace("        kmi:", "        other:"),
        ]:
            with self.subTest(bad=bad), self.assertRaises(MatrixFormatError):
                workflow_labels(bad)
        with self.assertRaises(MatrixFormatError):
            documented_labels(GUIDE.replace("android13-5.15", "android12-5.10"))


if __name__ == "__main__":
    unittest.main()
