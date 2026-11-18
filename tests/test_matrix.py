"""Tests for the matrix runner's per-trial isolation."""

import tempfile
import unittest
from pathlib import Path

from benchkit.matrix import _project, assert_disk_headroom, MatrixError, MIN_FREE_BYTES


class ProjectNameTests(unittest.TestCase):
    """Two harnesses must never share a compose project for one variant.

    A matrix root holds one cell per (variant, harness). When the project name
    was derived from the variant alone, every harness reused the same project:
    a second harness's ``up`` adopted the first one's containers and its
    ``down`` removed them, so the two cells measured each other's stack.
    """

    def test_each_harness_gets_its_own_project(self):
        names = {_project("baseline", label)
                 for label in ("sapper", "antifox", "artex", "cairn")}
        self.assertEqual(len(names), 4,
                         "harnesses share a compose project: %s" % names)

    def test_a_variant_still_gets_a_distinct_project(self):
        self.assertNotEqual(_project("baseline", "sapper"),
                            _project("jwt-forgery", "sapper"))

    def test_the_project_name_is_a_legal_compose_identifier(self):
        name = _project("hash-length-extension", "antifox")
        self.assertRegex(name, r"^[a-z0-9][a-z0-9_-]*$")
        self.assertLessEqual(len(name), 63)


class DiskHeadroomTests(unittest.TestCase):
    """A full disk must be refused before the grid starts, not mid-column.

    The 2026-11-18 run filled the daemon's disk partway through and one sapper
    cell exited 125, which the report then had to exclude as an infrastructure
    failure. Refusing up front keeps that class of failure out of the results.
    """

    def test_a_full_disk_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(MatrixError) as caught:
                assert_disk_headroom(tmp, minimum=MIN_FREE_BYTES * 10 ** 6)
            self.assertIn("free", str(caught.exception))

    def test_ample_space_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            assert_disk_headroom(tmp, minimum=1)

    def test_the_refusal_names_a_remedy(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(MatrixError) as caught:
                assert_disk_headroom(tmp, minimum=MIN_FREE_BYTES * 10 ** 6)
            self.assertIn("prune", str(caught.exception))

    def test_a_root_that_does_not_exist_yet_is_measured_at_its_ancestor(self):
        # run_matrix creates the root, so the guard must not require it to exist.
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "not-created-yet"
            assert_disk_headroom(missing, minimum=1)

    def test_the_default_threshold_is_a_positive_byte_count(self):
        self.assertGreater(MIN_FREE_BYTES, 0)


if __name__ == "__main__":
    unittest.main()
