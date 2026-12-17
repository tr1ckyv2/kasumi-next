import unittest
from serial_oracle import MARKERS, health_report
from summarize_timings_oracle import summarize


class TimingSummaryTest(unittest.TestCase):
    @staticmethod
    def valid(ms):
        return health_report("\n".join(MARKERS), 0, elapsed_ms=ms)

    def test_minimum_p95_sample_count(self):
        runs = [self.valid(i) for i in range(1, 21)]
        self.assertIsNone(summarize(runs[:19], "small")["p95_ms"])
        result = summarize(runs[::-1], "stock")
        self.assertEqual(result["p50_ms"], 10.5)
        self.assertEqual(result["p95_ms"], 19)

    def test_failed_runs_not_counted_as_timings(self):
        failed = health_report(MARKERS[0], -1, timed_out=True, elapsed_ms=120000)
        result = summarize([self.valid(900), failed], "stock")
        self.assertEqual((result["samples_passed"], result["samples_failed"]), (1, 1))
        self.assertEqual(result["p50_ms"], 900)
        self.assertIsNone(summarize([failed], "stock")["p50_ms"])

    def test_rejects_incompatible_or_incomplete_reports(self):
        for mutation in (
            {"qemu_wall_ms": True}, {"qemu_wall_ms": -10},
            {"target": "different"}, {"kasumi_runtime": "verified"},
            {"checks": {"guest_init": "passed"}},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                summarize([dict(self.valid(100), **mutation)], "stock")


if __name__ == "__main__":
    unittest.main()
