"""_agents: a run is pinned to the Codex login it started with, not the operator's live ~/.codex."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
import _agents


def write_auth(path, account, refreshed, token="t"):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps({"auth_mode": "chatgpt", "last_refresh": refreshed,
                                      "tokens": {"account_id": account, "refresh_token": token}}))


class CodexAuthPin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.home_auth = t / "home" / ".codex" / "auth.json"
        self.runs = t / "benchmark-runs"
        self.patches = [
            mock.patch.object(_agents, "CODEX_AUTH_DIR", str(t / "pins")),
            mock.patch.object(_agents, "_RUNS_DIR", str(self.runs)),
            mock.patch.dict(os.environ, {"HOME": str(t / "home")}),
        ]
        for p in self.patches:
            p.start()
        os.environ.pop(_agents.CODEX_AUTH_ENV, None)

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        os.environ.pop(_agents.CODEX_AUTH_ENV, None)
        self.tmp.cleanup()

    def test_pin_copies_once_and_survives_a_new_login(self):
        write_auth(self.home_auth, "pro500", "2026-10-16T21:00:00Z")
        pinned = _agents.pin_codex_auth("run")
        self.assertEqual(json.loads(Path(pinned).read_text())["tokens"]["account_id"], "pro500")
        self.assertEqual(oct(os.stat(pinned).st_mode & 0o777), "0o600")
        # The operator signs the Codex app in to another account; a restarted run keeps its pin.
        write_auth(self.home_auth, "business", "2026-10-19T09:00:00Z")
        os.environ.pop(_agents.CODEX_AUTH_ENV)
        self.assertEqual(json.loads(Path(_agents.pin_codex_auth("run")).read_text())
                         ["tokens"]["account_id"], "pro500")

    def test_cell_resolves_its_runs_pin_without_the_env(self):
        write_auth(self.home_auth, "pro500", "2026-10-16T21:00:00Z")
        pinned = _agents.pin_codex_auth("run")
        os.environ.pop(_agents.CODEX_AUTH_ENV)
        cell = self.runs / "run" / "inst" / "iteration-1" / "gpt" / "raw"
        self.assertEqual(_agents.codex_auth_path(str(cell)), pinned)
        self.assertEqual(_agents.codex_auth_path(str(self.runs / "other" / "x")),
                         str(self.home_auth))

    def test_refresh_returns_only_newer_same_account(self):
        write_auth(self.home_auth, "pro500", "2026-10-16T21:00:00Z", token="old")
        pinned = _agents.pin_codex_auth("run")
        cell = self.runs / "run" / "c"
        write_auth(cell / "_codex" / "auth.json", "business", "2026-10-20T00:00:00Z", token="biz")
        self.assertFalse(_agents.return_codex_refresh(str(cell / "_codex"), str(cell)))
        write_auth(cell / "_codex" / "auth.json", "pro500", "2026-10-15T00:00:00Z", token="older")
        self.assertFalse(_agents.return_codex_refresh(str(cell / "_codex"), str(cell)))
        write_auth(cell / "_codex" / "auth.json", "pro500", "2026-10-20T00:00:00Z", token="new")
        self.assertTrue(_agents.return_codex_refresh(str(cell / "_codex"), str(cell)))
        self.assertEqual(json.loads(Path(pinned).read_text())["tokens"]["refresh_token"], "new")


    def test_default_login_wins_over_the_app_and_is_never_written_back(self):
        write_auth(self.home_auth, "business", "2026-10-19T00:00:00Z")
        bench = Path(self.tmp.name) / "home" / ".codex-pro500" / "auth.json"
        write_auth(bench, "pro500", "2026-10-19T00:00:00Z", token="bench")
        Path(_agents.default_codex_auth()).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(bench, _agents.default_codex_auth())
        self.assertEqual(_agents.codex_auth_path(), _agents.default_codex_auth())
        pinned = _agents.pin_codex_auth("run2")
        self.assertEqual(json.loads(Path(pinned).read_text())["tokens"]["account_id"], "pro500")
        # a cell outside any pinned run never replaces the symlink with its refreshed copy
        os.environ.pop(_agents.CODEX_AUTH_ENV)
        cell = Path(self.tmp.name) / "elsewhere" / "c"
        write_auth(cell / "_codex" / "auth.json", "pro500", "2026-10-25T00:00:00Z")
        self.assertFalse(_agents.return_codex_refresh(str(cell / "_codex"), str(cell)))
        self.assertTrue(os.path.islink(_agents.default_codex_auth()))


class ProbePrompt(unittest.TestCase):
    def test_names_the_runs_issue_else_the_run(self):
        import _limits
        with mock.patch.dict(os.environ, {"LEOBENCH_ISSUE": "ISSUE-1: SusVibes run"}):
            self.assertEqual(_limits.probe_prompt("quota_watch"),
                             "ISSUE-1: SusVibes run quota check from quota_watch, reply ok")
        with mock.patch.dict(os.environ, {"LEOBENCH_RUN": "ase-run-x"}, clear=False):
            os.environ.pop("LEOBENCH_ISSUE", None)
            self.assertIn("LeoBench ase-run-x quota check", _limits.probe_prompt("quota_gate"))


if __name__ == "__main__":
    unittest.main()
