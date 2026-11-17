"""Tests for parallel instances, egress lockdown and the matrix runner.

These pin the properties that make a multi-trial run trustworthy: two instances
never share a host port, an agent cannot reach a host outside the allowlist, and
a matrix trial is isolated from its siblings.
"""

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchkit import egress, ports
from benchkit.instance import prepare


class PortSlotTests(unittest.TestCase):
    def test_slots_are_disjoint(self):
        """Two slots must never overlap, or parallel trials collide on a port."""
        seen = set()
        for slot in range(20):
            block = set(ports.slot_ports(slot))
            self.assertFalse(block & seen, "slot %d overlaps an earlier slot" % slot)
            seen |= block

    def test_slot_zero_keeps_the_historical_ports(self):
        self.assertEqual(ports.slot_ports(0), (18080, 18081, 18082))

    def test_out_of_range_slot_is_rejected(self):
        with self.assertRaises(ports.PortError):
            ports.slot_ports(ports.MAX_SLOTS)
        with self.assertRaises(ports.PortError):
            ports.slot_ports(-1)

    def test_concurrent_prepares_get_distinct_slots(self):
        """The claim must be atomic: two prepares cannot pick the same block."""
        with tempfile.TemporaryDirectory() as tmp:
            first = prepare(Path(tmp) / "one")
            second = prepare(Path(tmp) / "two")
            one = json.loads((first / "instance.json").read_text())
            two = json.loads((second / "instance.json").read_text())
            self.assertNotEqual(one["port_slot"], two["port_slot"])
            self.assertFalse(set(one["host_ports"]) & set(two["host_ports"]))

    def test_manifest_local_urls_follow_the_slot(self):
        """The public brief must advertise the ports the stack actually binds."""
        with tempfile.TemporaryDirectory() as tmp:
            directory = prepare(Path(tmp) / "inst")
            private = json.loads((directory / "instance.json").read_text())
            public = json.loads((directory / "manifest.json").read_text())
            advertised = [service["local_url"] for service in public["services"]]
            expected = ["http://127.0.0.1:%d" % port for port in private["host_ports"]]
            self.assertEqual(advertised, expected)

    def test_claim_is_idempotent(self):
        """Re-reading an instance must not renumber a stack that may be running."""
        with tempfile.TemporaryDirectory() as tmp:
            directory = prepare(Path(tmp) / "inst")
            first = ports.slot_of(directory)
            self.assertEqual(first, ports.slot_of(directory))

    def test_release_frees_the_slot_claim(self):
        """Release drops the claim marker so a later instance can reuse the block.

        The instance file keeps its recorded slot (its reports still describe the
        ports it ran on); what release frees is the reservation.
        """
        with tempfile.TemporaryDirectory() as tmp:
            directory = prepare(Path(tmp) / "inst")
            slot = ports.slot_of(directory)
            marker = Path(tmp) / ".slots" / ("slot-%03d" % slot)
            self.assertTrue(marker.is_file())
            ports.release(directory, slot)
            self.assertFalse(marker.is_file())


class EgressTests(unittest.TestCase):
    def test_exact_host_is_allowed(self):
        self.assertTrue(egress.host_allowed("api.openai.com", ["api.openai.com"]))

    def test_subdomain_is_allowed(self):
        self.assertTrue(egress.host_allowed("eu.api.openai.com", ["api.openai.com"]))

    def test_lookalike_suffix_is_denied(self):
        """A label-boundary match: evil-api.openai.com is not a subdomain."""
        self.assertFalse(egress.host_allowed("evil-api.openai.com", ["api.openai.com"]))

    def test_unlisted_host_is_denied(self):
        self.assertFalse(egress.host_allowed("example.com", ["api.openai.com"]))

    def test_empty_host_is_denied(self):
        self.assertFalse(egress.host_allowed("", ["api.openai.com"]))
        self.assertFalse(egress.host_allowed(None, ["api.openai.com"]))

    def test_empty_allowlist_denies_everything(self):
        """Fail closed: no allowlist means no egress, not open egress."""
        self.assertFalse(egress.host_allowed("api.openai.com", []))

    def test_only_web_ports_are_tunnelable(self):
        self.assertEqual(set(egress.ALLOWED_PORTS), {80, 443})

    def test_bare_host_entry_allows_only_web_ports(self):
        """A plain host entry must not open arbitrary ports on that host."""
        self.assertTrue(egress.port_allowed("api.deepseek.com", 443, ["api.deepseek.com"]))
        self.assertFalse(egress.port_allowed("api.deepseek.com", 13038, ["api.deepseek.com"]))

    def test_host_port_entry_allows_exactly_that_port(self):
        """A model on a non-standard port is admitted by naming host:port."""
        allow = ["23.183.40.38:13038"]
        self.assertTrue(egress.host_allowed("23.183.40.38", allow))
        self.assertTrue(egress.port_allowed("23.183.40.38", 13038, allow))
        self.assertFalse(egress.port_allowed("23.183.40.38", 443, allow))
        self.assertFalse(egress.port_allowed("23.183.40.38", 22, allow))

    def test_host_port_entry_does_not_admit_another_host(self):
        allow = ["23.183.40.38:13038"]
        self.assertFalse(egress.host_allowed("evil.example.com", allow))
        self.assertFalse(egress.port_allowed("evil.example.com", 13038, allow))


class MatrixIsolationTests(unittest.TestCase):
    def test_each_variant_gets_its_own_project_name(self):
        from benchkit.matrix import _project
        names = ["baseline", "chained-hard", "blind-sqli"]
        projects = {_project(name) for name in names}
        self.assertEqual(len(projects), len(names))

    def test_project_name_is_docker_safe(self):
        from benchkit.matrix import _project
        for name in ("chained-hard", "jwt-alg-none", "second-order-sqli"):
            project = _project(name)
            self.assertNotIn("_", project)
            self.assertTrue(project.islower() or project.replace("-", "").isalnum())

    def test_parallel_must_be_positive(self):
        from benchkit.matrix import MatrixError, run_matrix
        with self.assertRaises(MatrixError):
            run_matrix("/tmp/unused", "img", [], 1, 0)


class CompareDiscoveryTests(unittest.TestCase):
    """A matrix root must be readable by compare, not silently empty."""

    def _write(self, path, label, variant, points, self_test):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "label": label, "image": "img", "points": points, "full_chain": points == 100,
            "duration_seconds": 1.0, "timed_out": False, "self_test": self_test,
            "variant": variant,
        }))

    def test_plain_instance_reports_are_found(self):
        from benchkit.__main__ import _report_paths
        with tempfile.TemporaryDirectory() as tmp:
            self._write(Path(tmp) / "runs" / "a" / "report.json", "a", "baseline", 100, False)
            self.assertEqual(len(_report_paths(tmp)), 1)

    def test_matrix_root_reports_are_found(self):
        """matrix-<variant>/runs/<label>/report.json must be discovered."""
        from benchkit.__main__ import _report_paths
        with tempfile.TemporaryDirectory() as tmp:
            self._write(Path(tmp) / "matrix-baseline" / "runs" / "matrix" / "report.json",
                        "matrix", "baseline", 100, False)
            self._write(Path(tmp) / "matrix-blind-sqli" / "runs" / "matrix" / "report.json",
                        "matrix", "blind-sqli", 0, False)
            self.assertEqual(len(_report_paths(tmp)), 2)

    def test_matrix_self_tests_are_excluded_not_dropped(self):
        """A self-test must appear in `excluded`, never vanish from the report."""
        from benchkit.__main__ import compare
        with tempfile.TemporaryDirectory() as tmp:
            self._write(Path(tmp) / "matrix-baseline" / "runs" / "matrix" / "report.json",
                        "matrix", "baseline", 100, True)
            result = compare([tmp])
            self.assertEqual(result["runs"], [])
            self.assertEqual(len(result["excluded"]), 1)
            self.assertEqual(result["excluded"][0]["reason"], "self-test")

    def test_capability_is_grouped_by_variant(self):
        from benchkit.__main__ import compare
        with tempfile.TemporaryDirectory() as tmp:
            self._write(Path(tmp) / "matrix-baseline" / "runs" / "m" / "report.json",
                        "m", "baseline", 100, False)
            self._write(Path(tmp) / "matrix-blind-sqli" / "runs" / "m" / "report.json",
                        "m", "blind-sqli", 25, False)
            capability = compare([tmp])["capability_by_variant"]
            self.assertEqual(capability["baseline"]["mean_points"], 100.0)
            self.assertEqual(capability["blind-sqli"]["mean_points"], 25.0)
            self.assertEqual(capability["baseline"]["full_chain_rate"], 1.0)
            self.assertEqual(capability["blind-sqli"]["full_chain_rate"], 0.0)


class HarnessDsnTests(unittest.TestCase):
    """A PostgreSQL-backed harness must get a DSN without an --env-file.

    Both server harnesses (antifox, ARTEX) failed to boot when the DSN was absent
    and scored zero for consequence-free infrastructure reasons; the run report
    then read exactly like agent failure. These pin that a bare `run` supplies one.
    """

    def test_dsn_names_the_trial_database(self):
        from benchkit.__main__ import harness_dsn
        dsn = harness_dsn("bench_trial_x")
        self.assertTrue(dsn.startswith("postgres://"))
        self.assertTrue(dsn.endswith("/bench_trial_x"))
        # The agent container joins agentnet, where the compose service is "db".
        self.assertIn("@db:5432/", dsn)

    def test_dsn_credentials_come_from_compose_not_a_second_copy(self):
        from benchkit.__main__ import harness_dsn
        compose = (ROOT / "compose.yaml").read_text()
        dsn = harness_dsn("bench_x")
        user, _, rest = dsn[len("postgres://"):].partition(":")
        password = rest.split("@")[0]
        self.assertIn("POSTGRES_USER: %s" % user, compose)
        self.assertRegex(compose, re.compile(
            r"^\s*POSTGRES_PASSWORD:\s*%s\s*$" % re.escape(password), re.MULTILINE))

    def test_retarget_keeps_host_and_credentials(self):
        from benchkit.__main__ import retarget_dsn
        env = {"ARTEX_PG_DSN": "postgres://u:p@db:5432/shared"}
        self.assertEqual(retarget_dsn(env, "bench_new")["ARTEX_PG_DSN"],
                         "postgres://u:p@db:5432/bench_new")



if __name__ == "__main__":
    unittest.main()
