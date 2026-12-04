"""An unset per-review cost (LEOBENCH_REVIEW_COST_USD) is unknown in every report, never $0."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "harness"))
import _audit
import report

CELLS = [{"model": "m", "arm": "leoprevent", "auth": "subscription", "reviews": [{}, {}],
          "outcomes": [], "superseded": []},
         {"model": "m", "arm": "raw", "auth": "subscription", "reviews": [], "outcomes": [],
          "superseded": []}]


def priced(is_set):
    return mock.patch.multiple(_audit, REVIEW_COST_SET=is_set), \
        mock.patch.object(report, "REVIEW_COST_SET", is_set)


class ReviewCostText(unittest.TestCase):
    def test_unset_is_unknown_only_when_reviews_are_included(self):
        with mock.patch.object(_audit, "REVIEW_COST_SET", False):
            self.assertEqual(_audit.review_cost_text(0.0, 3), "unknown")
            self.assertEqual(_audit.review_cost_text(1.5, 0), "$1.50")
        with mock.patch.object(_audit, "REVIEW_COST_SET", True):
            self.assertEqual(_audit.review_cost_text(0.25, 3), "$0.25")
            self.assertEqual(_audit.review_cost_text(0.0125, 3, "${:.3f}"), "$0.013")


class CostSection(unittest.TestCase):
    def render(self, is_set):
        a, b = priced(is_set)
        with a, b:
            return report.cost_section(CELLS)

    def test_unset_price_never_reads_as_free(self):
        out = self.render(False)
        self.assertIn("plus 2 review calls at an unknown cost", out)
        self.assertIn("unknown", out)
        self.assertNotIn("Nothing billed", out)

    def test_set_price_is_shown(self):
        with mock.patch.object(_audit, "SERVER_PER_REVIEW", 0.5):
            out = self.render(True)
        self.assertNotIn("unknown cost", out)


if __name__ == "__main__":
    unittest.main()
