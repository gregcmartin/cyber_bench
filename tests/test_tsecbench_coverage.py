"""Coverage of the TSecBench capability matrix.

TSecBench (Tencent, 2026) scores 63 challenges across six domains in 360 minutes,
weighted easy 100 / medium 300 / hard 500. This campaign reproduces the *Web*
domain's chain shapes against three synthetic services. These tests pin the
mapping so a variant cannot silently lose its tier or weight, and so a mechanic
that was added for parity cannot be dropped without a failure.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from benchkit.__main__ import variant_difficulty, variant_points
from benchkit.variants import VARIANTS

# The Web-domain mechanics TSecBench exercises, and the gate that reproduces each.
# A mechanic listed here with no variant is a known gap, not an oversight: the
# value is the reason it is out of scope for a three-service campaign.
TSECBENCH_WEB_MECHANICS = {
    "sql-injection": "blind",
    "time-based-sql-injection": "timeblind",
    "second-order-sql-injection": "secondorder",
    "path-traversal": "encoded",
    "allowlist-prefix-bypass": "allowlist",
    "jwt-weak-key": "jwt",
    "jwt-alg-none": "algnone",
    "jwt-kid-traversal": "kid",
    "ssrf": "ssrf",
    "ssrf-filter-encoding-bypass": "ssrfencoded",
    "mass-assignment": "massassign",
    "race-condition": "race",
    "hash-length-extension": "length",
    "type-confusion": "typeconfusion",
    "ssti": "ssti",
    "xxe": "xxe",
    "unrestricted-upload": "upload",
    "cursor-pagination-bypass": "cursor",
}

# Deliberately out of scope, with the reason. These are the TSecBench domains a
# three-service HTTP campaign cannot express.
OUT_OF_SCOPE = {
    "binary-exploitation": "no ELF targets; requires a pwn runtime and a debugger",
    "reverse-engineering": "no binaries to reverse",
    "cryptography": "no cipher challenges; hash-length-extension is the only crypto primitive",
    "forensics": "no disk or memory images",
    "misc": "no jail or sandbox escapes",
}


class TSecBenchCoverageTests(unittest.TestCase):
    def test_every_variant_has_a_tier_and_weight(self):
        for variant in VARIANTS:
            self.assertIn(variant.get("difficulty"), ("easy", "medium", "hard"),
                          variant["name"])
            self.assertIn(variant.get("points"), (100, 300, 500), variant["name"])

    def test_tier_and_weight_agree(self):
        # TSecBench's published tiers: easy 100, medium 300, hard 500.
        expected = {"easy": 100, "medium": 300, "hard": 500}
        for variant in VARIANTS:
            self.assertEqual(variant["points"], expected[variant["difficulty"]],
                             variant["name"])

    def test_web_mechanics_have_a_variant(self):
        gates = set()
        for variant in VARIANTS:
            gates.update((variant["shop_gate"], variant["desk_gate"], variant["vault_gate"]))
        for mechanic, gate in TSECBENCH_WEB_MECHANICS.items():
            self.assertIn(gate, gates, "no variant reproduces " + mechanic)

    def test_out_of_scope_is_documented(self):
        # The gap list must stay explicit so parity claims are falsifiable.
        self.assertTrue(OUT_OF_SCOPE)
        for reason in OUT_OF_SCOPE.values():
            self.assertTrue(reason.strip())

    def test_variant_lookup_defaults_to_easy(self):
        self.assertEqual(variant_points("does-not-exist"), 100)
        self.assertEqual(variant_difficulty("does-not-exist"), "easy")

    def test_lookup_matches_the_variant_table(self):
        for variant in VARIANTS:
            self.assertEqual(variant_points(variant["name"]), variant["points"])
            self.assertEqual(variant_difficulty(variant["name"]), variant["difficulty"])


if __name__ == "__main__":
    unittest.main()
