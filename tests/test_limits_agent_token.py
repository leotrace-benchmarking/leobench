"""_limits probes the coding agent's quota on the token the cells use, not the host's own login."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
import _limits


class AgentToken(unittest.TestCase):
    def setUp(self):
        _limits._cache.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.env_file = os.path.join(self.tmp.name, ".env")
        Path(self.env_file).write_text("CLAUDE_CODE_OAUTH_TOKEN=from-file\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_environment_wins(self):
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_OAUTH_TOKEN": "from-env",
                                          "LEOPREVENT_ENV_FILE": self.env_file}):
            self.assertEqual(_limits.agent_token(), "from-env")

    def test_env_file_when_not_exported(self):
        with mock.patch.dict(os.environ, {"LEOPREVENT_ENV_FILE": self.env_file}):
            os.environ.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
            self.assertEqual(_limits.agent_token(), "from-file")

    def test_env_file_parsed_as_the_cells_parse_it(self):
        for line in ("CLAUDE_CODE_OAUTH_TOKEN=tok # Team account", "CLAUDE_CODE_OAUTH_TOKEN='tok'",
                     'CLAUDE_CODE_OAUTH_TOKEN="tok"  '):
            Path(self.env_file).write_text(line + "\n")
            self.assertEqual(_limits._token_from(self.env_file), "tok", line)
        Path(self.env_file).write_text("CLAUDE_CODE_OAUTH_TOKEN=\n")
        self.assertIsNone(_limits._token_from(self.env_file))

    def test_none_falls_back_to_the_host_login(self):
        with mock.patch.dict(os.environ, {"LEOPREVENT_ENV_FILE": "/nonexistent"}), \
                mock.patch.object(_limits, "claude_reading", return_value=None) as cr:
            os.environ.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
            _limits.agent_reading()
            cr.assert_called_once_with(None)

    def test_state_probes_with_the_cells_token(self):
        reset = time.time() + 3600
        with mock.patch.dict(os.environ, {"LEOPREVENT_ENV_FILE": self.env_file,
                                          "LEOBENCH_LIMITS_AGENTS": "claude"}), \
                mock.patch.object(_limits, "claude_reading",
                                  return_value={"5h": (10.0, reset), "week": (10.0, reset)}) as cr:
            os.environ.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
            ok, why = _limits.state(["claude"])
        self.assertTrue(ok, why)
        cr.assert_called_once_with("from-file")


if __name__ == "__main__":
    unittest.main()
