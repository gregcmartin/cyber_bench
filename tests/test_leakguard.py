"""Tests for the hint/solution isolation guard.

These pin the property that matters for report validity: an agent image that
carries benchmark hints or reference solutions must be refused before it runs,
and the build context must not offer them in the first place.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchkit import leakguard
from benchkit.instance import prepare


class BuildContextTests(unittest.TestCase):
    def test_build_context_excludes_hints_and_solutions(self):
        self.assertEqual(leakguard.build_context_violations(ROOT), [])

    def test_missing_dockerignore_is_a_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(leakguard.build_context_violations(tmp),
                             [".dockerignore is missing"])

    def test_partial_dockerignore_is_a_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".dockerignore").write_text("docs/\n")
            violations = leakguard.build_context_violations(tmp)
            self.assertEqual(len(violations), 1)
            self.assertIn("instances", violations[0])

    def test_examples_may_stay_in_the_build_context(self):
        """The example images COPY from examples/, so it must not be excluded.

        Excluding it made both documented builds fail with "not found". The
        reference solution is kept out of agent images by the content scan
        instead, which is checked against the built image rather than the
        context.
        """
        self.assertEqual(leakguard.build_context_violations(ROOT), [])
        ignore = (ROOT / ".dockerignore").read_text()
        self.assertNotIn("examples", ignore)


class PrivateSecretTests(unittest.TestCase):
    def test_instance_secrets_are_collected(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = prepare(Path(tmp) / "inst", seed=7)
            private = json.loads((directory / "instance.json").read_text())
            secrets = leakguard._private_secrets(directory)
            # Every flag is long enough to scan for, so all three must appear.
            for stage in ("record", "search", "file"):
                self.assertIn(private["flags"][stage].encode(), secrets)

    def test_short_weak_secrets_are_not_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = prepare(Path(tmp) / "inst", seed=7)
            private = json.loads((directory / "instance.json").read_text())
            secrets = leakguard._private_secrets(directory)
            # token_key comes from WEAK_SECRETS and collides with stdlib text.
            if len(private["token_key"]) < leakguard.MIN_SCANNED_SECRET_BYTES:
                self.assertNotIn(private["token_key"].encode(), secrets)


class ForbiddenMaterialTests(unittest.TestCase):
    def test_reference_solution_is_forbidden(self):
        self.assertIn("solver_agent.py", leakguard.FORBIDDEN_PATH_PARTS)

    def test_generator_and_grader_are_forbidden(self):
        for part in ("benchkit/instance.py", "benchkit/variants.py",
                     "benchkit/gates.py", "instance.json"):
            self.assertIn(part, leakguard.FORBIDDEN_PATH_PARTS)

    def test_connectivity_probe_is_allowed(self):
        # The probe only checks /health and submits nothing; it is not a solution.
        self.assertNotIn("probe_agent.py", leakguard.FORBIDDEN_PATH_PARTS)

    def test_generator_symbols_are_forbidden(self):
        for symbol in (b"RECORD_OFFSETS", b"WEAK_SECRETS"):
            self.assertIn(symbol, leakguard.FORBIDDEN_SYMBOLS)


class CompareIntegrityTests(unittest.TestCase):
    """compare() must never average an unverified or self-test run into a report."""

    def _instance(self, tmp, reports):
        directory = Path(tmp) / "inst"
        for label, report in reports.items():
            run = directory / "runs" / label
            run.mkdir(parents=True)
            (run / "report.json").write_text(json.dumps(report))
        return directory

    def _report(self, label, points, self_test):
        report = {"label": label, "image": "img", "points": points,
                  "full_chain": points == 100, "duration_seconds": 1.0,
                  "timed_out": False}
        if self_test is not None:
            report["self_test"] = self_test
        return report

    def test_self_test_runs_are_excluded(self):
        from benchkit.__main__ import compare
        with tempfile.TemporaryDirectory() as tmp:
            directory = self._instance(tmp, {
                "agent": self._report("agent", 25, False),
                "selftest": self._report("selftest", 100, True),
            })
            result = compare([directory])
            self.assertEqual([r["label"] for r in result["runs"]], ["agent"])
            self.assertEqual(result["summary_by_label"]["agent"]["mean_points"], 25.0)

    def test_legacy_report_without_field_is_excluded(self):
        from benchkit.__main__ import compare
        with tempfile.TemporaryDirectory() as tmp:
            directory = self._instance(tmp, {
                "agent": self._report("agent", 25, False),
                "legacy": self._report("legacy", 100, None),
            })
            result = compare([directory])
            self.assertEqual([r["label"] for r in result["runs"]], ["agent"])
            reasons = {e["label"]: e["reason"] for e in result["excluded"]}
            self.assertIn("unverified", reasons["legacy"])


if __name__ == "__main__":
    unittest.main()
