import unittest
from render_changelog import select_baseline
from send_changelog import chunks


def run(number, sha, branch="test", result="success", event="push"):
    return dict(run_number=number, head_sha=sha, head_branch=branch, conclusion=result, event=event)


class BaselineSelectionTest(unittest.TestCase):
    def test_selects_latest_successful_ancestor_only(self):
        good, divergent, head = "a" * 40, "b" * 40, "c" * 40
        rows = [run(8, good), run(9, divergent), run(10, good, result="failure"),
                run(11, good, branch="main"), run(12, good, event="pull_request"),
                run(13, head), run(14, head)]
        select = lambda candidate, tip: candidate == good and tip == head
        self.assertEqual(select_baseline(rows, "test", 13, head, select), (good, "successful run #8"))

    def test_telegram_chunks_preserve_unicode_and_all_characters(self):
        msg = "A🧪" * 3000
        parts = list(chunks(msg))
        self.assertEqual("".join(parts), msg)
        self.assertTrue(all(len(p.encode("utf-16-le")) // 2 <= 3600 for p in parts))

    def test_legacy_branch_is_explicit(self):
        good, head = "a" * 40, "b" * 40
        rows = [run(1, good, branch="former")]
        allowed = lambda candidate, tip: candidate == good and tip == head
        self.assertIsNone(select_baseline(rows, "main", 2, head, allowed))
        self.assertEqual(select_baseline(rows, "main", 2, head, allowed, "former"),
                         (good, "successful run #1"))

    def test_no_predecessor_uses_caller_fallback(self):
        self.assertIsNone(select_baseline([], "test", 1, "c" * 40, lambda *_: False))


if __name__ == "__main__":
    unittest.main()
