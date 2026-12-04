"""archive_run packs a published run into a verified .tar.zst and unpacks it unchanged."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import archive_run  # noqa: E402

GIT_ENV = {**os.environ, 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@t', 'GIT_COMMITTER_NAME': 't',
           'GIT_COMMITTER_EMAIL': 't@t'}


def snapshot(root):
    """Everything a reader sees: per path, type, mode, mtime_ns and content or link target."""
    out = {}
    for d, dirs, files in os.walk(root):
        for name in dirs + files:
            p = os.path.join(d, name)
            st = os.lstat(p)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                out[rel] = ('link', os.readlink(p))
            elif os.path.isdir(p):
                out[rel] = ('dir', st.st_mode & 0o7777)
            else:
                out[rel] = ('file', st.st_mode & 0o7777, st.st_mtime_ns, Path(p).read_bytes())
    return out


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.run_dir = os.path.join(self.tmp, 'myrun')
        cell = os.path.join(self.run_dir, 'cell1')
        os.makedirs(cell)
        for i, (name, mtime) in enumerate((('a.c', 1_600_000_000_123_456_789),
                                           ('b.c', 1_600_000_000_123_456_789),
                                           ('c.c', 1_700_000_000_000_000_001))):
            p = os.path.join(cell, name)
            Path(p).write_bytes(b'same content\n' * 100)   # identical content, two mtimes
            os.chmod(p, 0o640 if i == 2 else 0o644)
            os.utime(p, ns=(mtime, mtime))
        Path(cell, 'meta.json').write_text('{"x": 1}')
        os.symlink('/somewhere/_repo-cache/x.git', os.path.join(self.run_dir, 'repo-link'))
        os.symlink('cell1/a.c', os.path.join(self.run_dir, 'rel-link'))
        self.published = os.path.join(self.tmp, 'results')
        os.makedirs(self.published)
        Path(self.published, 'README.md').write_text('published')
        subprocess.run(['git', 'init', '-q'], cwd=self.published, env=GIT_ENV, check=True)
        subprocess.run(['git', 'add', '.'], cwd=self.published, env=GIT_ENV, check=True)
        subprocess.run(['git', 'commit', '-qm', 'r'], cwd=self.published, env=GIT_ENV, check=True)

    def test_round_trip_keeps_content_modes_mtimes_and_links(self):
        before = snapshot(self.run_dir)
        archive_run.main(['--out', self.run_dir, '--published', self.published, '--apply'])
        archive = self.run_dir + '.tar.zst'
        rec = json.loads(Path(archive + '.json').read_text())
        self.assertTrue(rec['verified'])
        self.assertEqual(rec['external_links'], [{'link': 'myrun/repo-link',
                                                  'target': '/somewhere/_repo-cache/x.git'}])
        # a.c, b.c and c.c share content (c.c with another mode and mtime): one stored copy,
        # plus meta.json (matching on mode/mtime too stored most copies again)
        self.assertEqual(rec['unique_files'], 2)
        dest = os.path.join(self.tmp, 'restored')
        archive_run.main(['--extract', archive, '--to', dest])
        self.assertEqual(snapshot(os.path.join(dest, 'myrun')), before)
        self.assertTrue(os.path.isdir(self.run_dir), 'no --delete: the run stays')
        # each duplicate is its own file again, so writing one never changes another
        cell = os.path.join(dest, 'myrun', 'cell1')
        for name in ('a.c', 'b.c', 'c.c'):
            self.assertEqual(os.stat(os.path.join(cell, name)).st_nlink, 1, name)
        with open(os.path.join(cell, 'c.c'), 'r+b') as f:
            f.write(b'X')
        self.assertEqual(Path(cell, 'a.c').read_bytes(), b'same content\n' * 100)

    def test_warns_when_the_run_was_already_deduped(self):
        os.makedirs(os.path.join(self.run_dir, '_dedupe-store'))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            archive_run.main(['--out', self.run_dir, '--published', self.published])
        self.assertIn('already deduped (_dedupe-store)', out.getvalue())

    def test_delete_only_after_a_verified_archive(self):
        archive_run.main(['--out', self.run_dir, '--published', self.published, '--apply',
                          '--delete'])
        self.assertFalse(os.path.exists(self.run_dir))
        self.assertTrue(json.loads(Path(self.run_dir + '.tar.zst.json').read_text())['verified'])

    def test_a_failed_verify_keeps_the_run(self):
        real = archive_run.verify_archive
        archive_run.verify_archive = lambda *a: ['x: content differs']
        try:
            with self.assertRaises(SystemExit):
                archive_run.main(['--out', self.run_dir, '--published', self.published,
                                  '--apply', '--delete'])
        finally:
            archive_run.verify_archive = real
        self.assertTrue(os.path.isdir(self.run_dir))

    def test_detects_a_file_that_changed_after_archiving(self):
        archive = os.path.join(self.tmp, 'x.tar.zst')
        made = archive_run.write_archive(self.run_dir, archive)
        Path(self.run_dir, 'cell1', 'meta.json').write_text('{"x": 2}')
        problems = archive_run.verify_archive(self.run_dir, archive, made['expected'])
        self.assertTrue(any('meta.json' in p for p in problems), problems)

    def test_never_overwrites_an_existing_archive(self):
        archive = self.run_dir + '.tar.zst'
        Path(archive).write_bytes(b'keep me')
        with self.assertRaises(SystemExit):
            archive_run.main(['--out', self.run_dir, '--published', self.published, '--apply',
                              '--delete'])
        self.assertEqual(Path(archive).read_bytes(), b'keep me')
        self.assertFalse(os.path.exists(archive + '.partial'))
        self.assertTrue(os.path.isdir(self.run_dir))

    def test_refuses_agent_logins_but_not_a_projects_own_auth_json(self):
        cell = os.path.join(self.run_dir, 'cell1')
        os.makedirs(os.path.join(cell, '_codex'))
        Path(cell, '_codex', 'auth.json').write_text('{"tokens": "live"}')
        os.makedirs(os.path.join(cell, '_claude'))
        Path(cell, '_claude', '.credentials.json').write_text('{"oauth": "live"}')
        os.makedirs(os.path.join(cell, '_cursor', 'config'))
        Path(cell, '_cursor', 'config', 'auth.json').write_text('{"accessToken": "live"}')
        os.makedirs(os.path.join(cell, 'work', 'config'))
        Path(cell, 'work', 'config', 'auth.json').write_text('{"routes": []}')
        self.assertEqual([os.path.relpath(p, self.run_dir) for p in
                          archive_run.credential_files(self.run_dir)],
                         ['cell1/_claude/.credentials.json', 'cell1/_codex/auth.json',
                          'cell1/_cursor/config/auth.json'])
        with self.assertRaises(SystemExit) as cm:
            archive_run.main(['--out', self.run_dir, '--published', self.published, '--apply',
                              '--delete'])
        self.assertIn('3 agent login file(s)', str(cm.exception.code))
        self.assertFalse(os.path.exists(self.run_dir + '.tar.zst'))
        self.assertFalse(os.path.exists(self.run_dir + '.tar.zst.partial'))
        os.remove(os.path.join(cell, '_codex', 'auth.json'))
        os.remove(os.path.join(cell, '_claude', '.credentials.json'))
        os.remove(os.path.join(cell, '_cursor', 'config', 'auth.json'))
        archive_run.main(['--out', self.run_dir, '--published', self.published, '--apply'])
        self.assertTrue(os.path.exists(self.run_dir + '.tar.zst'))

    def test_refuses_an_unpublished_run_and_dry_runs_by_default(self):
        with self.assertRaises(SystemExit):
            archive_run.main(['--out', self.run_dir, '--published', self.tmp + '/nope', '--apply'])
        archive_run.main(['--out', self.run_dir, '--published', self.published])
        self.assertFalse(os.path.exists(self.run_dir + '.tar.zst'))


if __name__ == '__main__':
    unittest.main()
