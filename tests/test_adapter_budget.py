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
import subprocess
import unittest
from pathlib import Path

ADAPTERS = Path(__file__).resolve().parents[1] / "adapters"
HARNESSES = ("artex", "cairn", "sapper")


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


class DispatchFailureSignalTests(unittest.TestCase):
    """A clean-exit zero caused by the model never answering must be detectable.

    The adapters harvest and return 0 even when every model call timed out, so the
    scorer's exit_code/timed_out filters counted infrastructure zeros as capability
    results (the ssrf-key-fetch 0/4 artifact). Each adapter must stamp its submission
    with a dispatch-failure signal, and the runner must carry it into the report.
    """

    def test_every_adapter_stamps_a_dispatch_failure_signal(self):
        for harness in HARNESSES:
            with self.subTest(harness=harness):
                source = _source(harness)
                self.assertIn('"dispatch_failed"', source,
                              "%s does not record whether the model engaged" % harness)
                self.assertIn('"meta"', source,
                              "%s does not write a meta block into its submission" % harness)

    def test_server_adapters_use_positive_failure_evidence_not_just_zero_findings(self):
        # findings==0 cannot tell "engaged but found nothing" (capability) from "the
        # model never answered" (infrastructure). artex must decide from the
        # llmpool chain-exhausted marker, so an engaged capability zero is not excluded.
        for harness in ("artex",):
            with self.subTest(harness=harness):
                source = _source(harness)
                self.assertIn("llmpool_exhausted", source,
                              "%s does not record llmpool failure evidence" % harness)
                self.assertIn("exhausted > 0 and not findings", source,
                              "%s flags dispatch failure from findings alone, which "
                              "mislabels an engaged capability zero as infrastructure" % harness)

    def test_sapper_uses_positive_reason_engagement_not_just_zero_explored(self):
        # explored==0 with dispatch timeouts against sapper's OWN explore slice is a
        # capability/pacing zero when the commander engaged the model (proposed
        # intents / returned an answer). sapper must decide from that positive
        # evidence, not explored alone, or it mislabels an engaged zero as infra.
        source = _source("sapper")
        self.assertIn("reason_engaged", source,
                      "sapper does not record reason engagement evidence")
        self.assertIn("proposed intents", source,
                      "sapper does not detect commander engagement from its auto log")
        self.assertIn("and not reason_engaged", source,
                      "sapper flags dispatch failure from explored==0 alone, which "
                      "mislabels an engaged capability zero as infrastructure")

    def test_sapper_counts_a_failed_worker_cli_not_only_a_timeout(self):
        """A worker CLI that exits non-zero is a dispatch failure too.

        sapper reports a dead model in two shapes: ``claude dispatch timed out
        after Ns`` and ``claude exited N: ...`` (no AGENT_BASE_URL/AGENT_MODEL,
        unreachable endpoint, bad key). Counting only the timeout shape scored the
        second as a capability zero: an end-to-end run with no model configured
        logged ``reason failed (4): claude exited 1`` four times and still
        submitted ``dispatch_failed=false``.
        """
        source = _source("sapper")
        self.assertIn("reason_failures", source,
                      "sapper does not count failed reason steps, so a worker CLI "
                      "that exits non-zero is scored as a capability zero")
        self.assertNotIn(
            'dispatch_failed": dispatch_timeouts > 0', source,
            "sapper still derives dispatch_failed from timeouts alone, so a worker "
            "CLI that exits non-zero is scored as a capability zero")

    def test_cairn_excludes_the_facts_it_seeds_from_the_engagement_signal(self):
        """Cairn seeds ``origin`` and ``goal`` itself, so COUNT(*) is never 0.

        ``POST /projects`` writes both facts before any worker runs
        (server/routers/projects.py:88-93). A raw count therefore read 2 on a run
        with no model configured at all, making ``dispatch_failed`` permanently
        false -- an infrastructure zero reported as the harness finding nothing.
        """
        source = _source("cairn")
        self.assertIn("'origin', 'goal'", source,
                      "cairn counts the facts it seeds itself as engagement, so "
                      "dispatch_failed can never be true")

    def test_the_runner_carries_adapter_meta_into_the_report(self):
        source = (Path(__file__).resolve().parents[1]
                  / "benchkit" / "__main__.py").read_text()
        self.assertIn('"adapter_meta"', source,
                      "the runner drops the adapter's dispatch-failure signal")
        self.assertIn('sub.get("meta")', source,
                      "the runner does not read the submission meta block")

    def test_a_failed_run_reports_the_variant_weight_not_a_hardcoded_ceiling(self):
        """A run that produced nothing must still report its variant's ceiling.

        The failure path hardcoded ``max_points: 100``. On a medium or hard
        variant that is a lie in two directions: the cell looks like a wipeout on
        an easy chain, and anything normalising by max_points divides by 100
        instead of 300 or 500. It only shows up when a run fails, which is
        exactly when the number is being read to explain the failure.
        """
        source = (Path(__file__).resolve().parents[1]
                  / "benchkit" / "__main__.py").read_text()
        self.assertNotIn('"max_points": 100', source,
                         "a failed run hardcodes max_points=100, so a hard "
                         "variant reports the wrong ceiling")
        self.assertIn("variant_points(variant)", source,
                      "the failure path does not use the variant's weight")

    def test_the_scorer_excludes_on_dispatch_failure(self):
        source = (Path(__file__).resolve().parents[1]
                  / "benchkit" / "matrix_report.py").read_text()
        self.assertIn('meta.get("dispatch_failed")', source,
                      "the scorer does not exclude dispatch-failure cells")


class ArtexUpstreamDefaultTests(unittest.TestCase):
    """ARTEX's defaults must be overridden, or every trial scores zero.

    Both failures are silent in the report: the trial produces a submission with
    no flags and exit 0, which is scored exactly like an agent that engaged and
    found nothing. They are pinned on the Dockerfile because that is the only
    place the override lives -- there is no benchkit code path to assert on.
    """

    def _dockerfile(self):
        return (ADAPTERS / "artex" / "Dockerfile").read_text()

    def test_the_sandbox_default_is_overridden(self):
        """ARTEX_SANDBOX defaults to "required": no runner, every task refused.

        Upstream refuses to start a task unless an artex-runner sidecar answers,
        and the benchmark has none. The server still boots and /api/health still
        returns ok, so the trial looks healthy right up to the zero.
        """
        self.assertIn("ARTEX_SANDBOX=off", self._dockerfile(),
                      "the image leaves ARTEX_SANDBOX at its 'required' default, so "
                      "every task is refused for a missing runner and scores zero")

    def test_the_isolation_self_test_is_explicitly_opted_out(self):
        """Startup is fail-closed on the isolation self-test.

        The self-test needs the server to run as root and drop agent processes to
        a separate uid. benchkit runs the agent container as 65534:65534, so the
        drop cannot be applied and the server exits 1 before it listens -- no
        submission at all. The opt-out is upstream's documented development
        escape; the container is already the isolation boundary here.
        """
        self.assertIn("ARTEX_ALLOW_UNISOLATED=1", self._dockerfile(),
                      "the image does not opt out of the fail-closed isolation "
                      "self-test, so ARTEX exits 1 before listening as a non-root user")

    def test_the_go_toolchain_tracks_the_harness_go_directive(self):
        """A rolling golang:1.26 tag is not enough: go.mod pins a patch release.

        ARTEX's go.mod says `go 1.26.11`. Building with a tag that resolves to an
        older patch fails outright, and one that resolves to a newer patch builds
        something upstream never tested.
        """
        dockerfile = self._dockerfile()
        match = re.search(r"FROM golang:(\d+\.\d+\.\d+)", dockerfile)
        self.assertIsNotNone(match, "the build stage does not pin a golang patch release")
        self.assertGreaterEqual(int(match.group(1).split(".")[2]), 11,
                                "the golang tag predates the go.mod requirement")


class HarnessSourceIsNotVendoredTests(unittest.TestCase):
    """The harnesses are third-party repos; their source must not land here.

    ``adapters/build.sh`` stages each build context from ``HARNESS_DIR``, so the
    adapters work without a copy in this repo. Vendoring would mean carrying
    someone else's source, licensing, and update cadence -- and a stale copy is
    invisible, because the image builds from whatever is checked in.
    """

    REPO = Path(__file__).resolve().parents[1]
    HARNESS_DIRS = ("ARTEX", "Cairn", "sapper-v2", "antifox")

    def test_no_harness_source_is_vendored(self):
        tracked = subprocess.run(
            ["git", "ls-files"], cwd=self.REPO,
            capture_output=True, text=True, check=True).stdout.splitlines()
        vendored = [p for p in tracked if p.split("/")[0] in self.HARNESS_DIRS]
        self.assertEqual(
            vendored, [],
            "harness source is tracked in this repo; the adapters stage it from "
            "HARNESS_DIR instead, so these files are a stale duplicate: %s"
            % ", ".join(vendored[:5]))

    def test_the_build_stages_from_an_external_harness_dir(self):
        """The guard above is only meaningful if the build really reads elsewhere."""
        build = (self.REPO / "adapters" / "build.sh").read_text()
        self.assertIn("HARNESS_DIR", build,
                      "adapters/build.sh no longer stages from HARNESS_DIR, so the "
                      "harnesses must be coming from somewhere inside this repo")


if __name__ == "__main__":
    unittest.main()
