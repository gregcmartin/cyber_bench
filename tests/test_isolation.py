"""Tests for parallel instances, egress lockdown and the matrix runner.

These pin the properties that make a multi-trial run trustworthy: two instances
never share a host port, an agent cannot reach a host outside the allowlist, and
a matrix trial is isolated from its siblings.
"""

import json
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


if __name__ == "__main__":
    unittest.main()
