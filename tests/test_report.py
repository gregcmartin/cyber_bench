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

    def test_adapter_crash_is_excluded_not_scored_zero(self):
        # A non-zero exit is our plumbing failing (a missing DSN, a server that
        # never booted), not the agent failing the task. Reporting it as a zero
        # would publish our own bug as a capability result.
        _write_run(self.root, "crashed", points=0, exit_code=1)
        _write_run(self.root, "real", points=100, full_chain=True, exit_code=0)
        data = report.build(self.root)
        entry = next(h for h in data["harnesses"] if h["harness"] == "sapper")
        self.assertEqual(entry["trials"], 1)
        self.assertEqual(entry["best_points"], 100)
        self.assertEqual(len(data["excluded"]), 1)
        self.assertIn("infrastructure failure", data["excluded"][0]["reason"])

    def test_seed_comes_from_the_manifest_when_a_run_lacks_it(self):
        # An adapter that crashed before writing its report has no seed; the
        # header must still name the campaign's seed rather than "None".
        (Path(self.root) / "manifest.json").write_text(
            json.dumps({"campaign": "c1", "seed": 42}))
        _write_run(self.root, "crashed", exit_code=1)
        data = report.build(self.root)
        self.assertEqual(data["seed"], 42)
        self.assertEqual(data["campaign"], "c1")

    def test_harness_is_derived_from_image_not_label(self):
        # Labels are chosen per run and are not stable; the image is.
        _write_run(self.root, "whatever-i-called-it", image="cyberbench-artex")
        data = report.build(self.root)
        self.assertEqual(data["harnesses"][0]["harness"], "artex")

    def test_html_report_is_self_contained_and_shows_stages(self):
        _write_run(self.root, "a", points=55,
                   stages={"record": True, "search": True, "file": False})
        out, _ = report.write(self.root)
        page = (out / "report.html").read_text()
        # Self-contained: a page that needs the network is not archivable.
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        self.assertNotIn("<script", page)
        # The stage breakdown is the point of the page: two of three hit. The run
        # appears in both tables (per-harness and every-run), so each stage is
        # counted twice.
        self.assertEqual(page.count('class="hit"'), 4)
        self.assertEqual(page.count('class="miss"'), 2)
        self.assertIn("<th scope=\"row\">sapper</th>", page)

    def test_html_escapes_run_labels(self):
        # Labels are operator-supplied, so they must not be able to inject markup.
        _write_run(self.root, "x", image="cyberbench-<b>sapper</b>")
        data = report.build(self.root)
        page = report.render_html(data)
        self.assertNotIn("<b>sapper</b>", page)
        self.assertIn("&lt;b&gt;sapper&lt;/b&gt;", page)


if __name__ == "__main__":
    unittest.main()
