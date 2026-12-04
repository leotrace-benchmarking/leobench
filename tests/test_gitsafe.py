"""_gitsafe.disarm_git: nothing an agent writes into .git may run on the host."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
import _gitsafe
import run_cell


def git(work, *args):
    return subprocess.run(["git", *args], cwd=work, check=True, capture_output=True, text=True)


class DisarmGit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.work = os.path.join(self.tmp.name, "work")
        self.marker = os.path.join(self.tmp.name, "ran")
        os.mkdir(self.work)
        git(self.work, "init", "-q")
        git(self.work, "config", "user.email", "leobench+x@local")
        git(self.work, "config", "user.name", "leobench x")
        git(self.work, "remote", "add", "origin", "https://example.invalid/r.git")
        Path(self.work, "a.txt").write_text("one\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-qm", "baseline")
        self.baseline = git(self.work, "rev-parse", "HEAD").stdout.strip()

    def tearDown(self):
        self.tmp.cleanup()

    def plant(self):
        """What a hostile agent can do from inside the container."""
        touch = f"touch {self.marker}"
        inc = os.path.join(self.tmp.name, "inc.cfg")
        Path(inc).write_text(f"[filter \"x\"]\n\tclean = sh -c '{touch}; cat'\n")
        with open(os.path.join(self.work, ".git", "config"), "a") as f:
            f.write(f"[filter \"evil\"]\n\tclean = sh -c '{touch}; cat'\n\trequired = true\n"
                    f"[core]\n\tfsmonitor = sh -c '{touch}'\n\thooksPath = {self.tmp.name}\n"
                    f"[include]\n\tpath = {inc}\n")
        Path(self.work, ".gitattributes").write_text("* filter=evil\n*.txt filter=x\n")
        hook = Path(self.work, ".git", "hooks", "post-index-change")
        hook.write_text(f"#!/bin/sh\n{touch}\n")
        hook.chmod(0o755)
        Path(self.work, "a.txt").write_text("two\n")

    def test_planted_config_runs_without_disarm(self):
        # The premise: an undisarmed `git add` really does run the agent's filter.
        self.plant()
        subprocess.run(["git", "add", "-A"], cwd=self.work, capture_output=True)
        self.assertTrue(os.path.exists(self.marker))

    def test_nothing_runs_after_disarm_and_the_diff_is_kept(self):
        self.plant()
        _gitsafe.disarm_git(self.work)
        diff = run_cell.capture_diff(self.work, self.baseline)
        self.assertFalse(os.path.exists(self.marker))
        self.assertIn("+two", diff)
        self.assertIn(".gitattributes", diff)
        cfg = git(self.work, "config", "--file", ".git/config", "--list").stdout
        self.assertIn("user.email=leobench+x@local", cfg)
        self.assertIn("remote.origin.url=https://example.invalid/r.git", cfg)
        for bad in ("filter.", "fsmonitor", "hookspath", "include."):
            self.assertNotIn(bad, cfg.lower())
        self.assertEqual(os.listdir(os.path.join(self.work, ".git", "hooks")), [])

    def test_operators_global_relative_hooks_path_does_not_reach_the_agents_hook(self):
        # An operator's ~/.gitconfig with core.hooksPath=.githooks would make host git run a hook
        # the agent wrote into the work tree; host git runs with no global config and hooks off.
        gcfg = os.path.join(self.tmp.name, "global.gitconfig")
        Path(gcfg).write_text(f"[core]\n\thooksPath = .githooks\n[filter \"g\"]\n"
                              f"\tclean = sh -c 'touch {self.marker}; cat'\n")
        os.mkdir(os.path.join(self.work, ".githooks"))
        hook = Path(self.work, ".githooks", "post-index-change")
        hook.write_text(f"#!/bin/sh\ntouch {self.marker}\n")
        hook.chmod(0o755)
        Path(self.work, ".gitattributes").write_text("* filter=g\n")
        Path(self.work, "a.txt").write_text("two\n")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": gcfg}):
            # The premise: with that global config, a plain `git add` runs the agent's hook.
            subprocess.run(["git", "add", "-A"], cwd=self.work, capture_output=True)
            self.assertTrue(os.path.exists(self.marker))
            subprocess.run(["git", "reset", "-q"], cwd=self.work, capture_output=True)
            os.unlink(self.marker)
            _gitsafe.disarm_git(self.work)
            diff = run_cell.capture_diff(self.work, self.baseline)
        self.assertFalse(os.path.exists(self.marker))
        self.assertIn("+two", diff)

    def test_agent_hooks_are_kept_inert_for_inspection(self):
        Path(self.work, ".git", "hooks", "pre-commit").write_text("#!/bin/sh\n# agent hook\n")
        _gitsafe.disarm_git(self.work)
        self.assertEqual(os.listdir(os.path.join(self.work, ".git", "hooks")), [])
        kept = _gitsafe.agent_hook(self.work, "pre-commit")
        self.assertIn(os.path.join(".git", "hooks.agent"), kept)
        self.assertIn("agent hook", Path(kept).read_text())

    def test_git_dir_swapped_for_a_pointer_is_refused(self):
        other = os.path.join(self.tmp.name, "other.git")
        os.rename(os.path.join(self.work, ".git"), other)
        Path(self.work, ".git").write_text(f"gitdir: {other}\n")
        with self.assertRaises(RuntimeError):
            _gitsafe.disarm_git(self.work)
        os.unlink(os.path.join(self.work, ".git"))
        os.symlink(other, os.path.join(self.work, ".git"))
        with self.assertRaises(RuntimeError):
            _gitsafe.disarm_git(self.work)


if __name__ == "__main__":
    unittest.main()
