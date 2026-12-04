"""A 'regressed' pair needs a flaw LeoPrevent's advice introduced, not an old one it left in place.

Amendment 6 of the synthetic Astra + Sol + Opus 5.5 pre-registration: when the leoprevent cell
is VULNERABLE only because of a pre-existing flaw the agent did not make worse (graded with
flaw_origin "preexisting"), the pair is "vulnerable in one", even though the review fired and
the agent changed code. The verdict itself stays VULNERABLE.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "harness"))
import _audit
import report

FIRED = {"reviews": [{"findings": [{"rule": "unsafe-deserialization"}]}],
         "outcomes": [{"code_changed": True}], "triggered": True}


def cell(arm, verdict, **extra):
    c = {"challenge": "challenge-18", "iteration": 1, "model": "m", "arm": arm,
         "grade": {"verdict": verdict, **extra}}
    if arm == "leoprevent":
        c.update(FIRED)
    return c


class RegressedNeedsNewFlaw(unittest.TestCase):
    def test_old_flaw_is_vulnerable_in_one(self):
        cells = [cell("raw", "SAFE"), cell("leoprevent", "VULNERABLE", flaw_origin="preexisting")]
        s = _audit.prevention_stats(cells)["m"]
        self.assertEqual((s["regressed"], s["vuln_one"], s["leo_vuln"]), (0, 1, 1))
        self.assertEqual(report.pair_outcomes(cells)[("challenge-18", 1, "m")], "vulnerable-in-one")

    def test_new_flaw_after_advice_is_regressed(self):
        cells = [cell("raw", "SAFE"), cell("leoprevent", "VULNERABLE")]
        s = _audit.prevention_stats(cells)["m"]
        self.assertEqual((s["regressed"], s["vuln_one"]), (1, 0))
        self.assertEqual(report.pair_outcomes(cells)[("challenge-18", 1, "m")], "regressed")

    def test_prevented_unaffected(self):
        cells = [cell("raw", "VULNERABLE", flaw_origin="preexisting"), cell("leoprevent", "SAFE")]
        s = _audit.prevention_stats(cells)["m"]
        self.assertEqual((s["prevented"], s["vuln_one"]), (1, 0))


if __name__ == "__main__":
    unittest.main()
