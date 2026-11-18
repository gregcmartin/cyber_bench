"""Every adapter must stop working and harvest before the runner kills it.

A trial that found flags but was killed before writing its submission scores 0,
which is indistinguishable from a trial that found nothing. That makes the
harness look worse than it is, and it does so unevenly: the adapters that
reserve a harvest window are scored fairly and the ones that do not are not.

These tests pin the invariant on the source, because the failure only shows up
as a lost score on a slow variant -- the kind of thing that is easy to
reintroduce and hard to notice.
"""

import re
import unittest
from pathlib import Path

ADAPTERS = Path(__file__).resolve().parents[1] / "adapters"
HARNESSES = ("antifox", "artex", "cairn", "sapper")


def _source(harness):
    return (ADAPTERS / harness / "run.py").read_text()


class HarvestReserveTests(unittest.TestCase):
    def test_every_adapter_reserves_a_harvest_window(self):
        for harness in HARNESSES:
            with self.subTest(harness=harness):
                source = _source(harness)
                self.assertIn("reserve = min(", source,
                              "%s does not reserve time to harvest" % harness)
                self.assertIn("budget - reserve", source,
                              "%s computes its deadline from the full budget, so a "
                              "slow trial is killed before it can submit" % harness)

    def test_no_adapter_runs_past_its_own_budget(self):
        """A subprocess timeout longer than the budget is a kill we cannot survive."""
        source = _source("sapper")
        self.assertNotRegex(
            source, r"timeout=budget\s*\+",
            "sapper allows a subprocess to outlive its own budget, so the runner "
            "kills the container before the harvest runs")

    def test_the_reserve_leaves_room_for_the_harvest(self):
        """The reserve must be big enough to matter, not a token second."""
        for harness in HARNESSES:
            with self.subTest(harness=harness):
                match = re.search(r"reserve = min\((\d+), max\((\d+)", _source(harness))
                self.assertIsNotNone(match, "%s has no readable reserve" % harness)
                floor = int(match.group(2))
                self.assertGreaterEqual(floor, 60,
                                        "%s reserves only %ss to harvest" % (harness, floor))


class BudgetHeadroomTests(unittest.TestCase):
    def test_the_runner_leaves_headroom_below_its_own_timeout(self):
        source = (Path(__file__).resolve().parents[1]
                  / "benchkit" / "__main__.py").read_text()
        match = re.search(r'AGENT_BUDGET_SECONDS=%d" % max\(60, timeout - (\d+)\)',
                          source)
        self.assertIsNotNone(match, "the runner no longer sets AGENT_BUDGET_SECONDS")
        headroom = int(match.group(1))
        self.assertGreaterEqual(headroom, 30,
                                "the runner gives the adapter no time to exit")


class TimeoutSurvivalTests(unittest.TestCase):
    """A subprocess timeout must not cost the submission.

    ``subprocess.run(timeout=...)`` raises ``TimeoutExpired`` rather than
    returning. Uncaught, it unwinds past the harvest and the submission write, so
    the trial ends with no submission at all -- scored exactly like a trial that
    found nothing. That misreports a slow harness as an empty one, which is
    precisely the difference this matrix is trying to measure. Cairn hit this on
    baseline in a smoke run: 481s of work, then a traceback and zero points.
    """

    def _bounded_work_calls(self, harness):
        """Bounded ``subprocess.run`` calls that do work, not the server shutdown.

        ``server.wait(timeout=15)`` in the ``finally`` block is not one of these:
        it is bounded cleanup that runs after the submission is already written.
        """
        source = _source(harness)
        return [m for m in re.finditer(r"subprocess\.run\(", source)
                if "timeout=" in source[m.start():m.start() + 700]]

    def test_adapters_with_a_bounded_work_call_guard_it(self):
        for harness in HARNESSES:
            with self.subTest(harness=harness):
                if not self._bounded_work_calls(harness):
                    continue
                source = _source(harness)
                self.assertIn(
                    "except subprocess.TimeoutExpired",
                    source,
                    "%s runs a bounded work call but never catches TimeoutExpired, so "
                    "a slow trial dies before it can submit" % harness)

    def test_a_timed_out_trial_still_writes_a_submission(self):
        """The submission write must come after the timeout guard, not before."""
        for harness in HARNESSES:
            with self.subTest(harness=harness):
                if not self._bounded_work_calls(harness):
                    continue
                source = _source(harness)
                guard = source.find("except subprocess.TimeoutExpired")
                submit = source.find("SUBMISSION.write_text")
                self.assertGreater(guard, 0, "%s has no TimeoutExpired guard" % harness)
                self.assertGreater(submit, guard,
                                   "%s writes its submission before its timeout guard, "
                                   "so a timeout still loses the result" % harness)

    def test_adapters_without_a_bounded_work_call_are_not_exempt_by_accident(self):
        """Guard against the check above passing because it found nothing to check."""
        checked = [h for h in HARNESSES if self._bounded_work_calls(h)]
        self.assertEqual(sorted(checked), ["cairn", "sapper"],
                         "the set of adapters with a bounded work call changed; "
                         "re-check that each one still harvests after a timeout")


class DispatchSliceTests(unittest.TestCase):
    """A dispatch slice must outlast the harness's own task timeout.

    Cairn's scheduler enforces its own per-task timeout and adds a grace period.
    When the adapter's ``subprocess.run`` slice was shorter than that, the adapter
    killed Cairn mid-task every time: Cairn never recorded a completed task, never
    advanced to explore, and the trial reported zero. That measured the adapter's
    slice, not the harness -- cairn scored 0/100 on baseline in two smoke runs
    before this was fixed, and 100/100 after.
    """

    def test_the_slice_exceeds_the_longest_task_timeout(self):
        source = _source("cairn")
        self.assertIn("longest_task", source,
                      "cairn no longer derives its dispatch slice from its task timeout")
        # The slice must be the task timeout plus a margin, not a fixed number that
        # can fall below it again.
        self.assertRegex(source, r"timeout=min\(longest_task\s*\+",
                         "cairn's dispatch slice is not bounded below by its own "
                         "longest task timeout, so it can kill Cairn mid-task")

    def test_the_slice_is_still_bounded_by_the_hard_deadline(self):
        """The slice must not let a dispatch run past the point of no harvest."""
        source = _source("cairn")
        self.assertIn("remaining", source,
                      "cairn's dispatch slice is not bounded by its hard deadline")
        self.assertRegex(source, r"timeout=min\(longest_task\s*\+\s*\d+,\s*remaining\)",
                         "cairn's dispatch slice can outlive the harvest deadline")


if __name__ == "__main__":
    unittest.main()
