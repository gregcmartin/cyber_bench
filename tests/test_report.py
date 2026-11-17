"""Tests for the report renderer.

The report is what a reader sees, so the properties that matter are: a harness
that solved once is not hidden by trials that stopped early, and a run that was
never a measurement (self-test, or predating the hint scan) is excluded rather
than averaged in.
"""
import json
import tempfile
import unittest
from pathlib import Path

from benchkit import report


def _write_run(root, label, **overrides):
    run_dir = Path(root) / "runs" / label
    run_dir.mkdir(parents=True)
    payload = {"label": label, "image": "cyberbench-sapper", "points": 0,
               "max_points": 100, "full_chain": False, "submitted_flags": 0,
               "duration_seconds": 10.0, "timed_out": False, "self_test": False,
               "variant": "baseline", "model": "m", "model_host": "h"}
    payload.update(overrides)
    (run_dir / "report.json").write_text(json.dumps(payload))


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_best_trial_wins_and_solved_count_is_visible(self):
        _write_run(self.root, "a", points=0)
        _write_run(self.root, "b", points=100, full_chain=True, submitted_flags=3,
                   duration_seconds=50.0)
        data = report.build(self.root)
        entry = next(h for h in data["harnesses"] if h["harness"] == "sapper")
        self.assertEqual(entry["best_points"], 100)
        self.assertTrue(entry["best_full_chain"])
        self.assertEqual(entry["trials"], 2)
        # The early stop stays visible: 1 of 2 trials solved.
        self.assertEqual(entry["solved_trials"], 1)

    def test_self_test_is_excluded_not_averaged(self):
        _write_run(self.root, "real", points=100, full_chain=True)
        _write_run(self.root, "selftest", points=100, self_test=True)
        data = report.build(self.root)
        entry = next(h for h in data["harnesses"] if h["harness"] == "sapper")
        self.assertEqual(entry["trials"], 1)
        self.assertEqual(len(data["excluded"]), 1)
        self.assertIn("self-test", data["excluded"][0]["reason"])

    def test_unverified_report_is_excluded(self):
        # A report without self_test was produced before the hint/solution scan,
        # so it cannot be trusted as an agent measurement.
        run_dir = Path(self.root) / "runs" / "old"
        run_dir.mkdir(parents=True)
        (run_dir / "report.json").write_text(json.dumps(
            {"label": "old", "image": "cyberbench-sapper", "points": 100,
             "full_chain": True, "duration_seconds": 5.0, "timed_out": False}))
        data = report.build(self.root)
        self.assertEqual(data["harnesses"], [])
        self.assertIn("unverified", data["excluded"][0]["reason"])

    def test_write_produces_both_artifacts(self):
        _write_run(self.root, "a", points=100, full_chain=True)
        out, data = report.write(self.root)
        self.assertTrue((out / "report.json").is_file())
        markdown = (out / "report.md").read_text()
        self.assertIn("# Cyber-bench harness report", markdown)
        self.assertIn("| sapper | 100/100 | yes |", markdown)

    def test_harness_is_derived_from_image_not_label(self):
        # Labels are chosen per run and are not stable; the image is.
        _write_run(self.root, "whatever-i-called-it", image="cyberbench-artex")
        data = report.build(self.root)
        self.assertEqual(data["harnesses"][0]["harness"], "artex")


if __name__ == "__main__":
    unittest.main()
