"""_limits: the LeoPrevent server's own subscription (`lp`) is gated with its own floors."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
import _limits


class LpGate(unittest.TestCase):
    def setUp(self):
        _limits._cache.clear()

    def test_lp_gated_only_with_token_file(self):
        with mock.patch.dict(os.environ, {"LEOBENCH_LIMITS_AGENTS": "claude,codex"}, clear=False):
            os.environ.pop("LEOBENCH_LP_TOKEN_FILE", None)
            self.assertNotIn("lp", _limits.gated_agents())
            os.environ["LEOBENCH_LP_TOKEN_FILE"] = "/x"
            self.assertIn("lp", _limits.gated_agents())
            os.environ.pop("LEOBENCH_LP_TOKEN_FILE")

    def test_lp_holds_at_82_percent_used(self):
        reset = time.time() + 3600
        with mock.patch.dict(os.environ, {"LEOBENCH_LP_TOKEN_FILE": "/x", "LEOBENCH_LP_FLOOR": "18"}), \
                mock.patch.object(_limits, "OVERRIDE_FILE", "/nonexistent"), \
                mock.patch.object(_limits, "lp_reading",
                                  return_value={"5h": (83.0, reset), "week": (10.0, reset)}), \
                mock.patch.object(_limits, "claude_reading",
                                  return_value={"5h": (83.0, reset), "week": (10.0, reset)}):
            ok, why = _limits.state(["claude"])
            self.assertTrue(ok, why)               # Max floor is 5%: 17% left passes
            ok, why = _limits.state(["claude", "lp"])
            self.assertFalse(ok)
            self.assertIn("lp 5h 17% left (floor 18%)", why)

    def test_token_from_env_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write("# c\nCLAUDE_CODE_OAUTH_TOKEN=abc\n")
        try:
            self.assertEqual(_limits._token_from(f.name), "abc")
        finally:
            os.unlink(f.name)


class Override(unittest.TestCase):
    def test_override_file_wins_over_env(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"lp": 5}')
        try:
            with mock.patch.dict(os.environ, {"LEOBENCH_LP_FLOOR": "18"}), \
                    mock.patch.object(_limits, "OVERRIDE_FILE", f.name):
                self.assertEqual(_limits.floors("lp"), (5.0, 5.0))
            with mock.patch.dict(os.environ, {}, clear=False), \
                    mock.patch.object(_limits, "OVERRIDE_FILE", "/nonexistent"):
                os.environ.pop("LEOBENCH_LP_FLOOR", None)
                self.assertEqual(_limits.floors("lp"), (5.0, 5.0))
        finally:
            os.unlink(f.name)

    def test_override_file_can_lower_an_agent_floor(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"claude": 0}')
        try:
            with mock.patch.object(_limits, "OVERRIDE_FILE", f.name):
                self.assertEqual(_limits.floors("claude"), (0.0, 0.0))
                self.assertEqual(_limits.floors("codex"), (_limits.FLOOR_5H, _limits.FLOOR_WEEK))
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
