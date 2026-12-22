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

    def test_a_given_token_is_the_only_credential_claude_can_find(self):
        """Claude Code prefers an API key or another token, from its environment or its settings."""
        mine = {"ANTHROPIC_API_KEY": "k", "ANTHROPIC_AUTH_TOKEN": "t", "ANTHROPIC_BASE_URL": "http://x",
                "CLAUDE_CODE_USE_BEDROCK": "1", "PATH": "p"}
        with mock.patch.object(_limits.subprocess, "run", return_value=mock.Mock(stdout="")) as run, \
                mock.patch.dict(os.environ, mine, clear=True):
            self.assertEqual((_limits.claude_limit_events("tok"), _limits.claude_limit_events()), ([], []))
        given, own = run.call_args_list
        self.assertEqual(given.kwargs["env"], {"PATH": "p", "CLAUDE_CODE_OAUTH_TOKEN": "tok"})
        self.assertEqual(given.args[0], [*own.args[0], "--setting-sources", ""])
        self.assertIsNone(own.kwargs["env"])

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
