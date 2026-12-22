import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "harness"))
import _limits


def _probe(windows):
    line = json.dumps({"type": "rate_limit_event",
                       "rate_limit_info": {"unifiedWindows": windows}})
    return mock.Mock(stdout=line + "\n")


class ClaudeReadingTests(unittest.TestCase):
    def test_week_only_account_is_read(self):
        """A verified Ultra account reports no 5-hour window; the reading must not be None,
        or the gate holds every cell forever."""
        week = {"seven_day": {"utilization": 0.25, "resetsAt": 1794949200}}
        with mock.patch.object(_limits.subprocess, "run", return_value=_probe(week)):
            r = _limits.claude_reading("tok")
        self.assertEqual(set(r), {"week"})
        self.assertAlmostEqual(r["week"][0], 25.0)

    def test_both_windows_are_read(self):
        both = {"five_hour": {"utilization": 0.5, "resetsAt": 1794900000},
                "seven_day": {"utilization": 0.1, "resetsAt": 1794949200}}
        with mock.patch.object(_limits.subprocess, "run", return_value=_probe(both)):
            r = _limits.claude_reading("tok")
        self.assertEqual(set(r), {"5h", "week"})
        self.assertAlmostEqual(r["5h"][0], 50.0)

    def test_a_refusing_or_overage_window_is_spent_not_unreadable(self):
        # As Claude Code 2.1.322 prints it for an account on paid overage.
        line = json.dumps({"type": "rate_limit_event", "rate_limit_info": {
            "status": "rejected", "rateLimitType": "five_hour", "isUsingOverage": True, "unifiedWindows": {
                "five_hour": {"utilization": 1.04, "resetsAt": 1794900000},
                "seven_day": {"utilization": 0.4, "resetsAt": 1794949200}}}})
        for text, want in ((line, 100.0), (line.replace("1.04", "0.6"), 100.0),
                           (line.replace("rejected", "allowed").replace("1.04", "0.6"), 60.0)):
            with mock.patch.object(_limits.subprocess, "run", return_value=mock.Mock(stdout=text)):
                r = _limits.claude_reading("tok")
            self.assertEqual((r["5h"][0], r["week"][0]), (want, 40.0))

    def test_no_weekly_window_is_no_reading(self):
        five = {"five_hour": {"utilization": 0.5, "resetsAt": 1794900000}}
        with mock.patch.object(_limits.subprocess, "run", return_value=_probe(five)):
            self.assertIsNone(_limits.claude_reading("tok"))

    def test_week_only_reading_gates_on_the_week(self):
        week = {"week": (97.0, 0)}
        with mock.patch.object(_limits, "claude_reading", return_value=week), \
                mock.patch.dict(os.environ, {"LEOBENCH_LIMITS_AGENTS": "claude"}, clear=False):
            _limits._cache.clear()
            ok, why = _limits.state(["claude"])
        self.assertFalse(ok)
        self.assertIn("week 3% left", why)


if __name__ == "__main__":
    unittest.main()
