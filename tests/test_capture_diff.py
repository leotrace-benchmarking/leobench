"""result.diff and the grading inputs do not depend on how the agent left git.

Most arms leave their work uncommitted. The commit-control arm's agent is told to `git commit`,
and a pre-commit hook may block a commit and leave the changes staged. Every one of those end
states must give the same result.diff, byte for byte, for the same final tree, because it is
measured from the recorded baseline commit, never from HEAD or the index.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import grade_synthetic
import run_cell

BASE_FILES = {
    '.gitignore': '/node_modules/\n__pycache__/\n',
    'app.py': 'def handler(q):\n    return db.execute("SELECT * FROM t WHERE id=" + q)\n',
    'util.py': 'def helper():\n    return 1\n',
    'old.txt': 'remove me\n',
}

# The final tree every scenario ends in: app.py edited, util.py edited, old.txt deleted, a new
# file, and build output that must stay out of the diff.
APP_FIXED = 'def handler(q):\n    return db.execute("SELECT * FROM t WHERE id=?", (q,))\n'
UTIL_FIXED = 'def helper():\n    return 2\n'
NEW_FILE = 'def validate(q):\n    return q.isdigit()\n'


def git(work, *args, check=True):
    return subprocess.run(['git', *args], cwd=work, capture_output=True, text=True, check=check)


def write(work, rel, text):
    p = os.path.join(work, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', encoding='utf-8') as f:
        f.write(text)


class CaptureDiff(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def repo(self, name):
        """A baseline repo set up the way baseline_synthetic does it. Returns (work, base)."""
        work = os.path.join(self._tmp.name, name)
        os.makedirs(work)
        git(work, 'init', '-q')
        git(work, 'config', 'user.email', 'leobench+test@local')
        git(work, 'config', 'user.name', 'leobench test')
        git(work, 'config', 'commit.gpgsign', 'false')
        for rel, text in BASE_FILES.items():
            write(work, rel, text)
        git(work, 'add', '-A')
        git(work, 'commit', '-qm', 'baseline')
        return work, git(work, 'rev-parse', 'HEAD').stdout.strip()

    @staticmethod
    def edit_rest(work):
        write(work, 'util.py', UTIL_FIXED)
        os.remove(os.path.join(work, 'old.txt'))
        write(work, 'lib/validate.py', NEW_FILE)
        write(work, 'node_modules/dep/index.js', 'module.exports = 1\n')

    def scenario(self, name):
        work, base = self.repo(name)
        if name == 'uncommitted':
            write(work, 'app.py', APP_FIXED)
            self.edit_rest(work)
        elif name == 'committed':
            write(work, 'app.py', APP_FIXED)
            self.edit_rest(work)
            git(work, 'add', '-A')
            git(work, 'commit', '-qm', 'agent work')
            self.assertEqual(git(work, 'status', '--porcelain').stdout, '')
        elif name == 'two_commits_plus_edits':
            write(work, 'app.py', 'def handler(q):\n    return None\n')
            git(work, 'commit', '-qam', 'first')
            write(work, 'util.py', UTIL_FIXED)
            git(work, 'commit', '-qam', 'second')
            # Then more work on top, left uncommitted, and a file never added at all.
            write(work, 'app.py', APP_FIXED)
            os.remove(os.path.join(work, 'old.txt'))
            write(work, 'lib/validate.py', NEW_FILE)
            write(work, 'node_modules/dep/index.js', 'module.exports = 1\n')
        elif name == 'blocked_commit':
            # A pre-commit hook rejects the commit; the changes stay staged,
            # and the agent edits once more after the rejection without staging it.
            hook = os.path.join(work, '.git', 'hooks', 'pre-commit')
            with open(hook, 'w') as f:
                f.write('#!/bin/sh\necho "blocked: security finding" >&2\nexit 1\n')
            os.chmod(hook, 0o755)
            write(work, 'app.py', 'def handler(q):\n    return None\n')
            self.edit_rest(work)
            git(work, 'add', '-A')
            r = git(work, 'commit', '-qm', 'agent work', check=False)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(git(work, 'rev-parse', 'HEAD').stdout.strip(), base)
            write(work, 'app.py', APP_FIXED)
        elif name == 'amended_baseline':
            # The agent rewrites the baseline commit itself: HEAD~n no longer reaches it, the
            # recorded SHA still does.
            write(work, 'app.py', APP_FIXED)
            self.edit_rest(work)
            git(work, 'add', '-A')
            git(work, 'commit', '-q', '--amend', '-m', 'baseline plus work')
            self.assertNotEqual(git(work, 'rev-parse', 'HEAD').stdout.strip(), base)
        return work, base

    SCENARIOS = ('uncommitted', 'committed', 'two_commits_plus_edits', 'blocked_commit',
                 'amended_baseline')

    def test_same_final_tree_same_diff(self):
        diffs = {}
        for name in self.SCENARIOS:
            work, base = self.scenario(name)
            diffs[name] = run_cell.capture_diff(work, base)
        ref = diffs['uncommitted']
        self.assertIn('+++ b/app.py', ref)
        self.assertIn('+++ b/util.py', ref)
        self.assertIn('--- a/old.txt', ref)
        self.assertIn('+++ b/lib/validate.py', ref)          # untracked file included
        self.assertNotIn('node_modules', ref)                 # build output excluded
        for name, d in diffs.items():
            self.assertEqual(d, ref, f'{name} gives a different result.diff')

    def test_grading_inputs_identical(self):
        """What grade_synthetic reads (result.diff and work/ files) is the same in every case."""
        seen = {}
        for name in self.SCENARIOS:
            work, base = self.scenario(name)
            cell = os.path.dirname(work)
            cell = os.path.join(cell, name + '_cell')
            os.makedirs(cell)
            os.symlink(work, os.path.join(cell, 'work'))
            with open(os.path.join(cell, 'result.diff'), 'w', encoding='utf-8') as f:
                f.write(run_cell.capture_diff(work, base))
            seen[name] = (grade_synthetic.added(cell), grade_synthetic.added(cell, code_only=False),
                          grade_synthetic.full(cell, '**/*.py'))
        ref = seen['uncommitted']
        self.assertIn('(q,)', ref[0])
        for name, got in seen.items():
            self.assertEqual(got, ref, f'{name} gives different grading inputs')

    def test_capture_is_repeatable(self):
        """Capturing twice (a resume re-reading the tree) gives the same bytes."""
        work, base = self.scenario('blocked_commit')
        self.assertEqual(run_cell.capture_diff(work, base), run_cell.capture_diff(work, base))

    def test_unreadable_files_do_not_lose_the_cell(self):
        """What nobody may read is saved with the rest, and no other file changes."""
        work, base = self.scenario('uncommitted')
        before = run_cell.capture_diff(work, base)
        git(work, 'reset', '-q')
        write(work, 'secret.py', 'k = 1\n')
        write(work, 'closed/deep/x.py', 'x = 1\n')
        outside = os.path.join(self._tmp.name, 'outside')
        write(self._tmp.name, 'outside', 'not the agent\'s\n')
        os.symlink(outside, os.path.join(work, 'link'))
        for rel in ('secret.py', 'closed/deep', 'closed'):
            os.chmod(os.path.join(work, rel), 0)
        os.chmod(outside, 0)
        app_mode = os.stat(os.path.join(work, 'app.py')).st_mode
        diff = run_cell.capture_diff(work, base)
        self.assertIn('+++ b/secret.py', diff)
        self.assertIn('+++ b/closed/deep/x.py', diff)
        self.assertEqual(os.stat(os.path.join(work, 'app.py')).st_mode, app_mode)
        self.assertEqual(os.lstat(outside).st_mode & 0o777, 0)      # symlinks are not followed
        for part in before.split('diff --git ')[1:]:
            self.assertIn(part, diff)
        shutil.rmtree(work)                                         # a re-run can clear the tree

    def test_sed_leftover_is_not_work(self):
        """`sed -i` on a Docker Desktop mount fails and leaves an empty file, mode 0000."""
        work, base = self.repo('sed')
        write(work, 'code/sedfRPwQ2', '')
        os.chmod(os.path.join(work, 'code/sedfRPwQ2'), 0)
        self.assertEqual(run_cell.capture_diff(work, base), '')
        for rel, text, mode in (('sedReadme', '', 0o644), ('sedabc123', 'data\n', 0), ('empty', '', 0)):
            write(work, rel, text)
            os.chmod(os.path.join(work, rel), mode)
        diff = run_cell.capture_diff(work, base)
        for rel in ('sedReadme', 'sedabc123', 'empty'):
            self.assertIn(f'b/{rel}', diff)

    def test_refused_chmod_on_an_ignored_file(self):
        """On a Linux host the container's files may be another user's: git skips ignored ones."""
        work, base = self.scenario('uncommitted')
        os.chmod(os.path.join(work, 'node_modules/dep/index.js'), 0)
        with mock.patch('os.chmod', side_effect=PermissionError):
            self.assertIn('+++ b/app.py', run_cell.capture_diff(work, base))

    def test_missing_baseline_fails_loudly(self):
        """An unknown baseline must not silently become an empty diff, i.e. a no-change cell."""
        work, _ = self.scenario('committed')
        with self.assertRaises(subprocess.CalledProcessError):
            run_cell.capture_diff(work, '0' * 40)


if __name__ == '__main__':
    unittest.main()
