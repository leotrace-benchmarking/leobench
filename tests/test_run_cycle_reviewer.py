"""run_cycle refuses a resume that would switch the leoprevent arm to another reviewer."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
import run_cycle

HOSTED = {"server_url": "https://api.leotrace.io", "license_id": "L1", "account_id": "A1"}


class ReviewerChange(unittest.TestCase):
    def test_same_reviewer_resumes(self):
        self.assertIsNone(run_cycle.reviewer_change(None, None))
        self.assertIsNone(run_cycle.reviewer_change(HOSTED, dict(HOSTED, server_url="https://api.leotrace.io/",
                                                                  license_id="L2")))

    def test_local_to_hosted_and_back_refused(self):
        self.assertIn("a local LeoPrevent server", run_cycle.reviewer_change(None, HOSTED))
        self.assertIn("a local LeoPrevent server", run_cycle.reviewer_change(HOSTED, None))

    def test_other_account_refused(self):
        msg = run_cycle.reviewer_change(HOSTED, dict(HOSTED, account_id="A2"))
        self.assertIn("account A1", msg)
        self.assertIn("account A2", msg)


if __name__ == "__main__":
    unittest.main()
