"""_limits.codex_reading must find a cell's reading even when newer host sessions without one
outnumber the cap (2026-10-12: a burst of `rate_limits: null` host sessions hid every cell)."""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "harness"))
import _limits


def _write(path, rate_limits, ts, mtime):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(json.dumps({"timestamp": ts, "payload": {"rate_limits": rate_limits}}) + "\n")
    os.utime(path, (mtime, mtime))


class CodexReading(unittest.TestCase):
    def test_cell_reading_survives_a_burst_of_null_host_sessions(self):
        root = tempfile.mkdtemp()
        home = tempfile.mkdtemp()
        now = time.time()
        reset = int(now + 3 * 86400)
        _write(os.path.join(root, "benchmark-runs", "r", "challenge-01", "iteration-1", "m", "raw",
                            "_codex", "sessions", "2026", "10", "08", "a.jsonl"),
               {"primary": {"used_percent": 40.0, "window_minutes": 10080, "resets_at": reset}},
               "2026-10-08T10:00:00Z", now - 86400)
        for i in range(250):
            _write(os.path.join(home, ".codex", "sessions", "2026", "10", "12", f"h{i}.jsonl"),
                   None, "2026-10-12T10:00:00Z", now - i)
        with mock.patch.object(_limits, "ROOT", root), \
                mock.patch.dict(os.environ, {"HOME": home}):
            os.environ.pop("LEOBENCH_CODEX_AUTH", None)
            self.assertEqual(_limits.codex_reading(), {"week": (40.0, float(reset))})


class PinnedProbe(unittest.TestCase):
    """A pinned run asks its own login (codex_probe_reading), never another run's cell logs."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.auth = os.path.join(self.tmp, "pinned-auth.json")
        with open(self.auth, "w") as f:
            f.write("{}")
        # A stand-in `codex` that writes one session record into $CODEX_HOME, as the CLI does.
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        self.reset = int(time.time() + 86400)
        record = os.path.join(self.tmp, "record.jsonl")
        _write(record, {"primary": {"used_percent": 12.0, "window_minutes": 300,
                                    "resets_at": self.reset}}, "2026-12-03T10:00:00Z", time.time())
        with open(os.path.join(self.bin, "codex"), "w") as f:
            f.write('#!/bin/sh\nmkdir -p "$CODEX_HOME/sessions/x"\n'
                    f'cp "{record}" "$CODEX_HOME/sessions/x/s.jsonl"\n')
        os.chmod(os.path.join(self.bin, "codex"), 0o755)

    def test_fresh_run_gets_a_reading_without_any_cell_logs(self):
        root = tempfile.mkdtemp()      # no benchmark-runs at all
        with mock.patch.object(_limits, "ROOT", root), \
                mock.patch.dict(os.environ, {"LEOBENCH_CODEX_AUTH": self.auth,
                                             "PATH": self.bin + os.pathsep + os.environ["PATH"]}):
            self.assertEqual(_limits.codex_reading(), {"5h": (12.0, float(self.reset))})

    def test_another_runs_cell_log_is_never_used(self):
        root = tempfile.mkdtemp()
        _write(os.path.join(root, "benchmark-runs", "other", "challenge-01", "iteration-1", "m",
                            "raw", "_codex", "sessions", "a.jsonl"),
               {"primary": {"used_percent": 1.0, "window_minutes": 300, "resets_at": self.reset}},
               "2026-12-03T11:00:00Z", time.time())
        with mock.patch.object(_limits, "ROOT", root), \
                mock.patch.dict(os.environ, {"LEOBENCH_CODEX_AUTH": self.auth,
                                             "PATH": self.bin + os.pathsep + os.environ["PATH"]}):
            self.assertEqual(_limits.codex_reading(), {"5h": (12.0, float(self.reset))})

    def test_missing_pinned_login_is_no_reading(self):
        with mock.patch.dict(os.environ, {"LEOBENCH_CODEX_AUTH": "/nonexistent/auth.json"}):
            self.assertIsNone(_limits.codex_reading())


if __name__ == "__main__":
    unittest.main()
