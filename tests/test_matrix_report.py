"""Tests for the matrix report: does the harness matter, or the campaign?

The report's job is to answer that question honestly. The failure mode it must
avoid is claiming a capability difference from data that does not support one —
so the interesting cases here are the ones where the answer is "no".
"""

import json
import re
import tempfile
import unittest
from pathlib import Path

from benchkit import matrix_report as mr


def _write_cell(root, variant, harness, points, full_chain, label=None, **extra):
    """Create one matrix cell on disk in the layout the runner produces."""
    run = Path(root) / ("matrix-" + variant) / "runs" / (label or harness + "-1")
    run.mkdir(parents=True, exist_ok=True)
    report = {
        "image": "cyberbench-" + harness,
        "label": label or harness + "-1",
        "variant": variant,
        "points": points,
        "max_points": 100,
        "full_chain": full_chain,
        "submitted_flags": 3 if full_chain else 0,
        "stages": {"record": full_chain, "search": full_chain, "file": full_chain},
        "duration_seconds": 100.0,
        "timed_out": False,
        "self_test": False,
        "exit_code": 0,
        "model": "test-model",
    }
    report.update(extra)
    (run / "report.json").write_text(json.dumps(report))
    return run


class MatrixReportTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def test_mixed_variant_weights_are_normalised(self):
        """A raw mean over 100/300/500-point variants mixes scales.

        Two harnesses each solve one variant fully, but one solved the easy
        variant and the other the hard one. Raw mean points would call the hard
        solver the winner by 5x; normalised, both are 100% and the report must
        not manufacture a capability gap from the weight difference.
        """
        _write_cell(self.root, "baseline", "alpha", 100, True)
        _write_cell(self.root, "chained-hard", "beta", 500, True,
                    max_points=500)
        data = mr.build(self.root)
        by_harness = data["harnesses"]
        self.assertEqual(by_harness["alpha"]["mean_points_pct"], 100.0)
        self.assertEqual(by_harness["beta"]["mean_points_pct"], 100.0)
        self.assertEqual(by_harness["alpha"]["mean_points"], 100.0)
        self.assertEqual(by_harness["beta"]["mean_points"], 500.0)

    def test_identical_harnesses_report_that_the_harness_did_not_matter(self):
        # Every harness solves everything: the campaign decided the result, and
        # the report must say so rather than invent a ranking.
        for harness in ("alpha", "beta"):
            _write_cell(self.root, "baseline", harness, 100, True)
            _write_cell(self.root, "hard", harness, 100, True)
        data = mr.build(self.root)
        text = mr.render_markdown(data)
        self.assertIn("did not matter", text)
        self.assertEqual(data["discriminating_variants"], [])

    def test_a_split_variant_is_reported_as_discriminating(self):
        # One harness solves the hard variant, the other does not: that variant
        # is the one carrying information about harness choice.
        _write_cell(self.root, "baseline", "alpha", 100, True)
        _write_cell(self.root, "baseline", "beta", 100, True)
        _write_cell(self.root, "hard", "alpha", 100, True)
        _write_cell(self.root, "hard", "beta", 40, False)
        data = mr.build(self.root)
        self.assertEqual(data["discriminating_variants"], ["hard"])
        text = mr.render_markdown(data)
        self.assertIn("the harness mattered", text)
        self.assertIn("hard", text)
        self.assertEqual(data["harnesses"]["alpha"]["solved"], 2)
        self.assertEqual(data["harnesses"]["beta"]["solved"], 1)

    def test_a_variant_nobody_solves_is_not_discriminating(self):
        # Beyond every harness is not a capability difference.
        _write_cell(self.root, "impossible", "alpha", 10, False)
        _write_cell(self.root, "impossible", "beta", 10, False)
        data = mr.build(self.root)
        self.assertEqual(data["discriminating_variants"], [])
        self.assertIn("did not matter", mr.render_markdown(data))

    def test_adapter_crash_is_excluded_not_scored_as_zero(self):
        # A missing DSN is our plumbing failing, not the agent. Counting it as a
        # zero would report infrastructure as a capability result.
        _write_cell(self.root, "baseline", "alpha", 100, True)
        _write_cell(self.root, "baseline", "beta", 0, False, exit_code=1)
        data = mr.build(self.root)
        self.assertEqual(len(data["excluded"]), 1)
        self.assertIn("infrastructure", data["excluded"][0]["reason"])
        self.assertNotIn("beta", data["harnesses"])

    def test_a_clean_exit_dispatch_failure_is_excluded_not_scored_as_zero(self):
        # The ssrf-key-fetch shape: the adapter harvested and exited 0, but the
        # model never answered (dispatch_failed). exit_code alone misses it; the
        # adapter's stamp must exclude it so plumbing is not read as capability.
        _write_cell(self.root, "baseline", "alpha", 100, True)
        _write_cell(self.root, "baseline", "beta", 0, False, exit_code=0,
                    adapter_meta={"dispatch_failed": True, "engagement": 0,
                                  "end_reason": "budget_exhausted"})
        data = mr.build(self.root)
        self.assertEqual(len(data["excluded"]), 1)
        self.assertIn("dispatch", data["excluded"][0]["reason"])
        self.assertIn("infrastructure", data["excluded"][0]["reason"])
        self.assertNotIn("beta", data["harnesses"])

    def test_a_zero_with_engagement_is_a_measured_capability_result(self):
        # A harness that engaged (captured findings) but found no flags is a real
        # capability zero, not infrastructure. It must stay in the measurement.
        _write_cell(self.root, "baseline", "alpha", 100, True)
        _write_cell(self.root, "hard", "alpha", 0, False, exit_code=0,
                    adapter_meta={"dispatch_failed": False, "engagement": 7,
                                  "end_reason": "terminal:done"})
        data = mr.build(self.root)
        self.assertEqual(data["excluded"], [])
        self.assertEqual(data["harnesses"]["alpha"]["trials"], 2)
        self.assertEqual(data["harnesses"]["alpha"]["solved"], 1)

    def test_self_test_runs_are_excluded(self):
        # The reference solver is not an agent measurement.
        _write_cell(self.root, "baseline", "alpha", 100, True)
        _write_cell(self.root, "baseline", "solver", 100, True, self_test=True)
        data = mr.build(self.root)
        self.assertEqual([e["harness"] for e in data["excluded"]], ["solver"])
        self.assertNotIn("solver", data["harnesses"])

    def test_one_harness_does_not_claim_a_verdict(self):
        _write_cell(self.root, "baseline", "alpha", 100, True)
        text = mr.render_markdown(mr.build(self.root))
        self.assertIn("Only one harness", text)

    def test_html_is_self_contained(self):
        _write_cell(self.root, "baseline", "alpha", 100, True)
        _write_cell(self.root, "hard", "beta", 40, False)
        page = mr.render_html(mr.build(self.root))
        self.assertEqual(re.findall(r'(?:src|href)="https?://', page), [])
        self.assertNotIn("<script", page)

    def test_write_emits_all_three_artifacts(self):
        _write_cell(self.root, "baseline", "alpha", 100, True)
        out, data = mr.write(self.root)
        for name in ("matrix.md", "matrix.html", "matrix.json"):
            self.assertTrue((out / name).is_file(), name)
        self.assertEqual(json.loads((out / "matrix.json").read_text())["totals"]["cells"], 1)

    def test_a_retried_cell_keeps_the_best_attempt(self):
        # A variant rerun after a fix must not be counted twice, and the better
        # run must win regardless of which one is newer on disk.
        _write_cell(self.root, "hard", "alpha", 0, False, label="alpha-first")
        _write_cell(self.root, "hard", "alpha", 100, True, label="alpha-retry")
        data = mr.build(self.root)
        self.assertEqual(data["totals"]["cells"], 1)
        cell = data["cells"][0]
        self.assertEqual(cell["points"], 100)
        self.assertEqual(cell["attempts"], 2)
        self.assertEqual(data["harnesses"]["alpha"]["solved"], 1)


if __name__ == "__main__":
    unittest.main()


class HarnessEffectTests(unittest.TestCase):
    """The verdict must be evidence, not a gap between two percentages."""

    def _cells(self, outcomes):
        """outcomes: {(variant, harness): solved}"""
        return [{"variant": v, "harness": h, "full_chain": won}
                for (v, h), won in outcomes.items()]

    def test_identical_harnesses_are_not_significant(self):
        from benchkit.matrix_report import _permutation_harness_effect

        outcomes = {}
        for v in ("a", "b", "c", "d"):
            for h in ("x", "y"):
                outcomes[(v, h)] = v in ("a", "b")
        effect = _permutation_harness_effect(self._cells(outcomes))
        self.assertEqual(effect["observed_spread"], 0.0)
        self.assertGreater(effect["p_value"], 0.5)

    def test_a_clean_split_is_significant(self):
        from benchkit.matrix_report import _permutation_harness_effect

        # x solves everything, y solves nothing: no shuffle reproduces that gap.
        outcomes = {}
        for v in ("a", "b", "c", "d", "e", "f", "g", "h"):
            outcomes[(v, "x")] = True
            outcomes[(v, "y")] = False
        effect = _permutation_harness_effect(self._cells(outcomes))
        self.assertEqual(effect["observed_spread"], 1.0)
        self.assertLess(effect["p_value"], 0.05)

    def test_a_four_variant_split_is_underpowered(self):
        """A perfect split over four variants is p~0.125 -- not evidence.

        Pinned so nobody reads a 4-variant matrix as a capability finding: the
        exact permutation p-value for a total split is 2*(1/2)**n, which only
        clears 0.05 at n>=5.
        """
        from benchkit.matrix_report import _permutation_harness_effect

        outcomes = {}
        for v in ("a", "b", "c", "d"):
            outcomes[(v, "x")] = True
            outcomes[(v, "y")] = False
        effect = _permutation_harness_effect(self._cells(outcomes))
        self.assertGreater(effect["p_value"], 0.05)

    def test_one_harness_has_no_effect_to_measure(self):
        from benchkit.matrix_report import _permutation_harness_effect

        cells = [{"variant": "a", "harness": "x", "full_chain": True}]
        self.assertIsNone(_permutation_harness_effect(cells))

    def test_variant_dominates_the_variance(self):
        from benchkit.matrix_report import _variance_decomposition

        # Every harness agrees per variant; harnesses differ not at all.
        outcomes = {}
        for v in ("a", "b", "c", "d"):
            for h in ("x", "y", "z"):
                outcomes[(v, h)] = v in ("a", "b")
        split = _variance_decomposition(self._cells(outcomes))
        self.assertGreater(split["variant_share"], 0.9)
        self.assertLess(split["harness_share"], 0.1)

    def test_a_uniform_matrix_reports_no_variance(self):
        from benchkit.matrix_report import _variance_decomposition

        cells = [{"variant": v, "harness": h, "full_chain": True}
                 for v in ("a", "b") for h in ("x", "y")]
        split = _variance_decomposition(cells)
        self.assertEqual(split["variant_share"], 0.0)
        self.assertEqual(split["harness_share"], 0.0)


class ExclusionReasonTests(unittest.TestCase):
    """A timeout and a crash are both 'no score' but must not read alike."""

    def test_a_timeout_names_the_cap(self):
        from benchkit.matrix_report import _exclusion_reason

        reason = _exclusion_reason({"timed_out": True, "timeout_seconds": 1200,
                                    "exit_code": 124, "self_test": False})
        self.assertIn("1200s", reason)
        self.assertIn("not a capability result", reason)

    def test_a_crash_is_an_infrastructure_failure(self):
        from benchkit.matrix_report import _exclusion_reason

        reason = _exclusion_reason({"timed_out": False, "exit_code": 2,
                                    "self_test": False})
        self.assertIn("infrastructure failure", reason)

    def test_a_dispatch_failure_is_named_apart_from_a_crash(self):
        from benchkit.matrix_report import _exclusion_reason

        reason = _exclusion_reason({"timed_out": False, "exit_code": 0,
                                    "self_test": False,
                                    "adapter_meta": {"dispatch_failed": True,
                                                     "engagement": 0,
                                                     "end_reason": "budget_exhausted"}})
        self.assertIn("dispatch", reason)
        self.assertIn("infrastructure", reason)
        self.assertIn("not a capability result", reason)

    def test_a_self_test_is_named_as_one(self):
        from benchkit.matrix_report import _exclusion_reason

        reason = _exclusion_reason({"self_test": True, "exit_code": 0})
        self.assertIn("self-test", reason)


class ReproducibilityTests(unittest.TestCase):
    """A cell measured twice must not hide that it disagreed with itself."""

    def _cell(self, variant, harness, chain, points, label="run"):
        return {"variant": variant, "harness": harness, "full_chain": chain,
                "points": points, "max_points": 100, "flags": 0, "stages": {},
                "duration_seconds": 10, "timed_out": False, "model": "m",
                "instance": "/x", "label": label, "attempts": 1}

    def test_a_disagreeing_cell_is_reported(self):
        from benchkit.matrix_report import _collapse, _unstable_cells

        cells = [self._cell("v", "h", True, 100, "a"),
                 self._cell("v", "h", False, 55, "b")]
        collapsed = _collapse(cells)
        self.assertEqual(collapsed[0]["attempts"], 2)
        unstable = _unstable_cells(collapsed)
        self.assertEqual(len(unstable), 1)
        self.assertEqual(len(unstable[0]["outcomes"]), 2)

    def test_an_agreeing_cell_is_not_reported(self):
        from benchkit.matrix_report import _collapse, _unstable_cells

        cells = [self._cell("v", "h", True, 100, "a"),
                 self._cell("v", "h", True, 100, "b")]
        self.assertEqual(_unstable_cells(_collapse(cells)), [])

    def test_the_best_attempt_still_wins(self):
        from benchkit.matrix_report import _collapse

        cells = [self._cell("v", "h", False, 55, "a"),
                 self._cell("v", "h", True, 100, "b")]
        collapsed = _collapse(cells)
        self.assertTrue(collapsed[0]["full_chain"])
        self.assertEqual(collapsed[0]["points"], 100)


class MixedBudgetTests(unittest.TestCase):
    """A cap difference is an instrument difference; the verdict must refuse."""

    def test_one_cap_is_not_mixed(self):
        from benchkit.matrix_report import _mixed_budgets

        cells = [{"timeout_seconds": 2400}, {"timeout_seconds": 2400}]
        self.assertEqual(_mixed_budgets(cells), [])

    def test_two_caps_are_reported_with_their_counts(self):
        from benchkit.matrix_report import _mixed_budgets

        cells = [{"timeout_seconds": 1200}, {"timeout_seconds": 2400},
                 {"timeout_seconds": 2400}]
        mixed = _mixed_budgets(cells)
        self.assertEqual([b["timeout_seconds"] for b in mixed], [1200, 2400])
        self.assertEqual([b["cells"] for b in mixed], [1, 2])

    def test_cells_without_a_recorded_cap_do_not_count_as_a_second_cap(self):
        from benchkit.matrix_report import _mixed_budgets

        cells = [{"timeout_seconds": 2400}, {"timeout_seconds": None}, {}]
        self.assertEqual(_mixed_budgets(cells), [])


class MixedModelTests(unittest.TestCase):
    """The matrix compares orchestration with the model held constant.

    If cells recorded different models, a gap between harnesses may be a gap
    between models, and the verdict must refuse rather than compare them.
    """

    def test_one_model_is_not_mixed(self):
        from benchkit.matrix_report import _mixed_models

        cells = [{"model": "m"}, {"model": "m"}]
        self.assertEqual(_mixed_models(cells), [])

    def test_two_models_are_reported_with_their_counts(self):
        from benchkit.matrix_report import _mixed_models

        cells = [{"model": "a"}, {"model": "b"}, {"model": "b"}]
        mixed = _mixed_models(cells)
        self.assertEqual([m["model"] for m in mixed], ["a", "b"])
        self.assertEqual([m["cells"] for m in mixed], [1, 2])

    def test_cells_without_a_recorded_model_do_not_count_as_a_second_model(self):
        from benchkit.matrix_report import _mixed_models

        cells = [{"model": "m"}, {"model": None}, {}]
        self.assertEqual(_mixed_models(cells), [])


class VerdictAgreementTests(unittest.TestCase):
    """The markdown report and the HTML page must print the same verdict.

    They did not: the markdown refused a verdict on mixed caps while the HTML
    page announced one, so the published page could claim more than the data
    supports. Both now render from one function.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def _both(self, data):
        from benchkit.matrix_report import _verdict, render_html, render_markdown

        text, _ = _verdict(data)
        markdown = render_markdown(data)
        page = render_html(data)
        # The verdict is the only claim either renderer makes about the harness,
        # so both must carry its substance. Compared case-insensitively because
        # the markdown lowercases the leading word after its "Verdict:" prefix.
        probe = text.split(".")[0][:60].replace("`", "").lower()
        self.assertIn(probe, markdown.replace("`", "").lower())
        self.assertIn(probe, page.replace("`", "").lower())
        return text

    def test_both_renderers_refuse_on_mixed_caps(self):
        _write_cell(self.root, "baseline", "alpha", 100, True, timeout_seconds=1200)
        _write_cell(self.root, "baseline", "beta", 100, True, timeout_seconds=2400)
        _write_cell(self.root, "hard", "alpha", 100, True, timeout_seconds=1200)
        _write_cell(self.root, "hard", "beta", 40, False, timeout_seconds=2400)
        text = self._both(mr.build(self.root))
        self.assertIn("No verdict", text)
        self.assertIn("time cap", text)

    def test_both_renderers_refuse_on_mixed_models(self):
        _write_cell(self.root, "baseline", "alpha", 100, True, model="model-a")
        _write_cell(self.root, "baseline", "beta", 100, True, model="model-b")
        _write_cell(self.root, "hard", "alpha", 100, True, model="model-a")
        _write_cell(self.root, "hard", "beta", 40, False, model="model-b")
        text = self._both(mr.build(self.root))
        self.assertIn("No verdict", text)
        self.assertIn("same model", text)

    def test_a_uniform_matrix_still_reaches_a_verdict(self):
        _write_cell(self.root, "baseline", "alpha", 100, True,
                    timeout_seconds=2400, model="m")
        _write_cell(self.root, "baseline", "beta", 100, True,
                    timeout_seconds=2400, model="m")
        _write_cell(self.root, "hard", "alpha", 100, True,
                    timeout_seconds=2400, model="m")
        _write_cell(self.root, "hard", "beta", 40, False,
                    timeout_seconds=2400, model="m")
        text = self._both(mr.build(self.root))
        self.assertIn("harness mattered", text)
        self.assertNotIn("No verdict", text)

    def test_both_renderers_refuse_when_a_column_is_incomplete(self):
        """A killed column must not win on a 3-cell perfect score.

        This is the 2026-11-18 shape: artex was reaped after 3 cells, all 100,
        and the report named it the best harness at 100% against complete
        columns scoring 12/16.
        """
        for variant in ("baseline", "hard", "other"):
            _write_cell(self.root, variant, "alpha", 100, True,
                        timeout_seconds=2400, model="m")
            _write_cell(self.root, variant, "beta", 100, True,
                        timeout_seconds=2400, model="m")
        # gamma measured on one variant only, and solved it.
        _write_cell(self.root, "baseline", "gamma", 100, True,
                    timeout_seconds=2400, model="m")
        text = self._both(mr.build(self.root))
        self.assertIn("No verdict", text)
        self.assertIn("incomplete", text)
        self.assertIn("gamma", text)

    def test_a_deliberate_partial_run_still_reaches_a_verdict(self):
        """Every column on the same three variants is a complete grid."""
        for variant in ("baseline", "hard"):
            _write_cell(self.root, variant, "alpha", 100, True,
                        timeout_seconds=2400, model="m")
            _write_cell(self.root, variant, "beta", 40, False,
                        timeout_seconds=2400, model="m")
        text = self._both(mr.build(self.root))
        self.assertNotIn("incomplete", text)
