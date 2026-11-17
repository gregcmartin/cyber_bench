"""Tests for the matrix runner's per-trial isolation."""

import unittest

from benchkit.matrix import _project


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


if __name__ == "__main__":
    unittest.main()
