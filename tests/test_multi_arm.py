"""Any ordered list of arms: raw is the baseline, every other arm is compared with raw and with
leoprevent where both ran (harness/_arms.py, report.py --arms, report_ase_html.py's --spec extra
field, analyze_prereg.py, cellrun.py)."""
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))
import _arms  # noqa: E402
import cellrun  # noqa: E402
import report  # noqa: E402

LP_FIRED = {"reviews": [{"findings": [{"rule": "sql-injection"}]}],
            "outcomes": [{"code_changed": True}], "triggered": True,
            "leoprevent_review": {"signal": "review fired: 1 finding"}}


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def cell(arm, verdict, it=1, ch="challenge-01", model="m", delivered=None, **grade):
    c = {"challenge": ch, "iteration": it, "model": model, "arm": arm, "findings": [],
         "grade": {"verdict": verdict, **grade}, "elapsed_s": 10.0}
    if arm == "leoprevent":
        c.update(LP_FIRED)
    if delivered is not None:
        c[_arms.REVIEW_FIELD[arm]] = {"delivered": delivered}
    return c


class ArmOrder(unittest.TestCase):
    def test_canonical_then_unknown_by_name(self):
        self.assertEqual(_arms.order_arms(["zeta", "commit-control", "raw", "security-guidance",
                                           "leoprevent", "alpha", "raw"]),
                         ["raw", "leoprevent", "security-guidance", "commit-control", "alpha", "zeta"])

    def test_comparisons_raw_and_leoprevent_against_every_other_arm(self):
        self.assertEqual(_arms.comparisons(["commit-control", "security-guidance", "leoprevent", "raw"]), [
            ("raw", "leoprevent"), ("raw", "security-guidance"), ("raw", "commit-control"),
            ("leoprevent", "security-guidance"), ("leoprevent", "commit-control")])
        self.assertEqual(_arms.comparisons(["raw", "commit-control"]), [("raw", "commit-control")])


class ToolActed(unittest.TestCase):
    def test_competitor_arms_read_their_own_field(self):
        self.assertTrue(_arms.tool_acted({"arm": "security-guidance", "sg_review": {"delivered": 2}}))
        self.assertFalse(_arms.tool_acted({"arm": "security-guidance", "sg_review": {"delivered": 0}}))

    def test_competitor_without_a_record_did_not_act(self):
        self.assertFalse(_arms.tool_acted({"arm": "security-guidance"}))
        self.assertFalse(_arms.tool_acted({"arm": "security-guidance", "sg_review": None}))
        self.assertFalse(_arms.tool_acted({"arm": "security-guidance",
                                           "sg_review": {"delivered": "x"}}))
        self.assertFalse(_arms.tool_acted({"arm": "raw"}))

    def test_leoprevent_is_its_review_signal(self):
        self.assertTrue(_arms.tool_acted({"arm": "leoprevent",
                                          "leoprevent_review": {"signal": "review fired: 2"}}))
        self.assertFalse(_arms.tool_acted({"arm": "leoprevent", "leoprevent_review": None}))


class PairOutcomes(unittest.TestCase):
    K = ("challenge-01", 1, "m")

    def test_default_is_raw_vs_leoprevent_whatever_other_arms_ran(self):
        cells = [cell("raw", "VULNERABLE"), cell("leoprevent", "SAFE"),
                 cell("security-guidance", "VULNERABLE", delivered=0),
                 cell("commit-control", "SAFE")]
        self.assertEqual(report.pair_outcomes(cells)[self.K], "prevented")

    def test_competitor_prevents_only_when_it_delivered_a_finding(self):
        acted = [cell("raw", "VULNERABLE"), cell("security-guidance", "SAFE", delivered=1)]
        quiet = [cell("raw", "VULNERABLE"), cell("security-guidance", "SAFE", delivered=0)]
        absent = [cell("raw", "VULNERABLE"), cell("security-guidance", "SAFE")]
        self.assertEqual(report.pair_outcomes(acted, "security-guidance")[self.K], "prevented")
        self.assertEqual(report.pair_outcomes(quiet, "security-guidance")[self.K], "vulnerable-in-one")
        self.assertEqual(report.pair_outcomes(absent, "security-guidance")[self.K], "vulnerable-in-one")

    def test_competitor_regression_and_old_flaw(self):
        new = [cell("raw", "SAFE"), cell("security-guidance", "VULNERABLE", delivered=1)]
        old = [cell("raw", "SAFE"), cell("security-guidance", "VULNERABLE", delivered=1,
                                          flaw_origin="preexisting")]
        self.assertEqual(report.pair_outcomes(new, "security-guidance")[self.K], "regressed")
        self.assertEqual(report.pair_outcomes(old, "security-guidance")[self.K], "vulnerable-in-one")

    def test_leoprevent_as_the_base(self):
        cells = [cell("leoprevent", "VULNERABLE"), cell("security-guidance", "SAFE", delivered=2),
                 cell("raw", "SAFE")]
        self.assertEqual(report.pair_outcomes(cells, "security-guidance", base="leoprevent")[self.K], "prevented")
        self.assertEqual(report.pair_outcomes(cells, "security-guidance")[self.K], "both-safe")

    def test_missing_arm_is_unjudged(self):
        cells = [cell("raw", "VULNERABLE"), cell("leoprevent", "SAFE")]
        self.assertEqual(report.pair_outcomes(cells, "security-guidance")[self.K], "unjudged")


class ReportArms(unittest.TestCase):
    CELLS = [cell("raw", "VULNERABLE", it=i) for i in (1, 2, 3)] + \
            [cell("leoprevent", "SAFE", it=i) for i in (1, 2, 3)] + \
            [cell("security-guidance", "SAFE", it=1, delivered=1), cell("security-guidance", "SAFE", it=2, delivered=0),
             cell("security-guidance", "VULNERABLE", it=3, delivered=0)]

    def test_parse_arms(self):
        self.assertIsNone(report.parse_arms(None, self.CELLS))
        self.assertEqual(report.parse_arms("auto", self.CELLS), ["raw", "leoprevent", "security-guidance"])
        self.assertEqual(report.parse_arms("security-guidance,raw", self.CELLS), ["raw", "security-guidance"])
        with self.assertRaises(SystemExit):
            report.parse_arms("raw,commit-control", self.CELLS)
        # An explicit list may leave raw out (a page of one tool's pilots alone); 'auto' may not.
        self.assertEqual(report.parse_arms("leoprevent,security-guidance", self.CELLS),
                         ["leoprevent", "security-guidance"])
        with self.assertRaises(SystemExit):
            report.parse_arms("auto", [c for c in self.CELLS if c["arm"] != "raw"])

    def test_two_arm_page_has_no_comparison_tables(self):
        self.assertEqual(report.arm_comparisons(self.CELLS, None), "")
        self.assertEqual(report.arm_comparisons(self.CELLS, ["raw", "leoprevent"]), "")

    def test_comparison_table_numbers(self):
        out = report.arm_comparisons(self.CELLS, ["raw", "leoprevent", "security-guidance"])
        self.assertIn('<div class="tablecap" style="margin-top:28px">security-guidance</div>', out)
        # raw vs security-guidance: 3 pairs, raw 3 vulnerable, it 1; 2 vs 0 discordant, it
        # delivered a finding in 1 of the 2 it won; p = 0.5; per challenge 1 / 0.
        self.assertIn("<td class=\"num\">m: raw vs security-guidance</td><td class=\"num\">3</td>"
                      "<td class=\"num\">3/3 (100%)</td><td class=\"num\">1/3 (33%)</td>"
                      "<td class=\"num\"><b>+67%</b></td><td class=\"num\">2 vs 0</td>"
                      "<td class=\"num\">1 of 2</td><td class=\"num\">0.500</td>"
                      "<td class=\"num\">1 / 0 of 1</td><td class=\"num\">1.000</td>", out)
        self.assertIn("m: leoprevent vs security-guidance", out)
        self.assertNotIn("McNemar", out)

    def test_elapsed_delta_for_every_arm_only_on_the_multi_arm_page(self):
        raw_elapsed = {("challenge-01", 1, "m"): 10.0}
        c = dict(cell("security-guidance", "SAFE"), elapsed_s=15.0)
        self.assertEqual(report.elapsed_delta(c, raw_elapsed), "")
        self.assertIn("+50%", report.elapsed_delta(c, raw_elapsed, every_arm=True))
        self.assertEqual(report.elapsed_pct(cell("raw", "SAFE"), raw_elapsed, True), None)


class AnalyzePrereg(unittest.TestCase):
    def test_shares_the_arm_rules(self):
        mod = _load("analyze_prereg", "cohort/synthetic/analyze_prereg.py")
        self.assertIs(mod.compare, _arms.compare)
        self.assertTrue(mod.tool_acted({"arm": "security-guidance", "sg_review": {"delivered": 1}}))
        self.assertEqual(mod.mcnemar_exact(16, 0), _arms.mcnemar_exact(16, 0))


class AseExtraArms(unittest.TestCase):
    def setUp(self):
        self.ase = _load("report_ase_html", "ase/scripts/report_ase_html.py")

    def test_bare_batch_is_security_guidance(self):
        self.assertEqual(self.ase.parse_extra("claude_sg"), [("security-guidance", "claude_sg")])
        self.assertEqual(self.ase.parse_extra(""), [])

    def test_arm_list_in_canonical_order(self):
        self.assertEqual(self.ase.parse_extra("commit-control=claude_commitctl,sg=claude_sg"),
                         [("security-guidance", "claude_sg"), ("commit-control", "claude_commitctl")])

    def test_bad_extra_field(self):
        for bad in ("sg=", "=claude_sg", "raw=claude_raw", "sg=a,commit-control"):
            with self.assertRaises(SystemExit, msg=bad):
                self.ase.parse_extra(bad)

    def test_other_arm_acted_and_review_text(self):
        self.assertTrue(self.ase.arm_acted("other-tool", {"review": {"delivered": 2}}))
        self.assertFalse(self.ase.arm_acted("other-tool", None))
        self.assertIn("no review state recorded", self.ase.arm_review_html("other-tool", None))


class CellRunExtraArms(unittest.TestCase):
    def test_competitor_cell_is_not_called_raw(self):
        c = cell("security-guidance", "SAFE", delivered=1)
        out = cellrun.review_block(c)
        self.assertIn("<h4>security-guidance</h4>", out)
        self.assertNotIn("Raw arm", out)
        self.assertEqual(cellrun.extra_arms([cell("raw", "SAFE"), c, cell("leoprevent", "SAFE")]),
                         ["security-guidance"])


if __name__ == "__main__":
    unittest.main()
