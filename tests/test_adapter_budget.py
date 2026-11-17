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


if __name__ == "__main__":
    unittest.main()
