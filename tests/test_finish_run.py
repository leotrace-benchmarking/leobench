"""finish_run shrinks a finished run without changing what readers see; _clone copies copy-on-write."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import _clone  # noqa: E402
import finish_run  # noqa: E402

GIT_ENV = {**os.environ, 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@t', 'GIT_COMMITTER_NAME': 't',
           'GIT_COMMITTER_EMAIL': 't@t'}


def git(*args, cwd):
    return subprocess.run(['git', *args], cwd=cwd, env=GIT_ENV, capture_output=True, text=True,
                          check=True).stdout.strip()


def make_upstream(path):
    """A repo with two commits on `main`; returns (first sha, second sha)."""
    os.makedirs(path)
    git('init', '-q', '-b', 'main', cwd=path)
    Path(path, 'f.c').write_text('one\n')
    git('add', '.', cwd=path)
    git('commit', '-qm', 'one', cwd=path)
    first = git('rev-parse', 'HEAD', cwd=path)
    Path(path, 'f.c').write_text('two\n')
    git('commit', '-qam', 'two', cwd=path)
    return first, git('rev-parse', 'HEAD', cwd=path)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        patcher = mock.patch.object(finish_run, 'mounting_containers', return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)

    def p(self, *parts):
        return os.path.join(self.tmp, *parts)

    def finish(self, out, *extra):
        with mock.patch.object(finish_run, 'tee_output'):
            finish_run.main(['--out', out, '--repo-cache', self.p('cache'), '--no-compress', *extra])


class CloneTests(Base):
    def test_clone_tree_resolves_a_symlinked_source_and_stays_independent(self):
        os.makedirs(self.p('src', 'a'))
        Path(self.p('src', 'a', 'x')).write_text('orig')
        os.symlink('a/x', self.p('src', 'link'))
        os.symlink(self.p('src'), self.p('alias'))
        _clone.clone_tree(self.p('alias'), self.p('dst'))
        self.assertFalse(os.path.islink(self.p('dst')), 'a cycle must never be a link into its source')
        self.assertTrue(os.path.islink(self.p('dst', 'link')))
        Path(self.p('dst', 'a', 'x')).write_text('edited')
        self.assertEqual(Path(self.p('src', 'a', 'x')).read_text(), 'orig')

    def test_clone_tree_with_ignore_and_existing_destination(self):
        os.makedirs(self.p('src', '.git'))
        Path(self.p('src', 'keep')).write_text('k')
        os.makedirs(self.p('dst'))
        _clone.clone_tree(self.p('src'), self.p('dst'), ignore=shutil.ignore_patterns('.git'),
                          dirs_exist_ok=True)
        self.assertEqual(sorted(os.listdir(self.p('dst'))), ['keep'])

    def test_clone_tree_creates_missing_parents_like_copytree(self):
        os.makedirs(self.p('src'))
        Path(self.p('src', 'x')).write_text('x')
        _clone.clone_tree(self.p('src'), self.p('a', 'b', 'dst'))
        self.assertEqual(Path(self.p('a', 'b', 'dst', 'x')).read_text(), 'x')

    def test_clone_file_follows_a_symlink_and_replaces_the_destination(self):
        Path(self.p('real')).write_text('data')
        os.symlink(self.p('real'), self.p('link'))
        Path(self.p('dst')).write_text('old')
        _clone.clone_file(self.p('link'), self.p('dst'))
        self.assertFalse(os.path.islink(self.p('dst')))
        self.assertEqual(Path(self.p('dst')).read_text(), 'data')


class RawRepoTests(Base):
    def setUp(self):
        super().setUp()
        self.first, self.second = make_upstream(self.p('upstream'))
        self.dataset = self.p('data.json')
        Path(self.dataset).write_text(json.dumps([
            {'repo': 'acme/lib', 'base_commit': f'{self.second}^', 'patch_commit': self.second}]))

    def arm(self, name):
        out = self.p(name)
        git('clone', '-q', self.p('upstream'), os.path.join(out, 'raw_repo', 'acme__lib'), cwd=self.tmp)
        return out

    def test_links_to_the_shared_cache_and_reports_still_read_the_commits(self):
        a, b = self.arm('arm-a'), self.arm('arm-b')
        self.finish(a, '--dataset', self.dataset, '--apply')
        self.finish(b, '--dataset', self.dataset, '--apply')
        la, lb = (os.path.join(x, 'raw_repo', 'acme__lib') for x in (a, b))
        self.assertTrue(os.path.islink(la) and os.path.islink(lb))
        self.assertEqual(os.path.realpath(la), os.path.realpath(lb))
        # what report_ase_html / compare_arms do
        self.assertEqual(git('show', f'{self.first}:f.c', cwd=la), 'one')
        self.assertEqual(git('show', f'{self.second}:f.c', cwd=lb), 'two')
        rec = json.loads(Path(a, finish_run.RECORD).read_text())
        self.assertTrue(rec['raw_repo'][0]['linked'])
        self.assertFalse(any(n.endswith(finish_run._TMP_SUFFIX) for n in os.listdir(os.path.join(a, 'raw_repo'))))

    def test_a_restored_clone_checks_out_the_branch(self):
        a = self.arm('arm-a')
        self.finish(a, '--dataset', self.dataset, '--apply')
        target = os.path.realpath(os.path.join(a, 'raw_repo', 'acme__lib'))
        git('clone', '-q', target, self.p('restored'), cwd=self.tmp)
        self.assertEqual(Path(self.p('restored', 'f.c')).read_text(), 'two\n')

    def test_tag_named_commits_and_case_colliding_branches_still_link(self):
        # A.S.E datasets name commits by tag (v2.9.2); ESAPI has branches differing only in case
        git('tag', 'v1', self.first, cwd=self.p('upstream'))
        Path(self.dataset).write_text(json.dumps([
            {'repo': 'acme/lib', 'base_commit': 'v1', 'patch_commit': self.second}]))
        a = self.arm('arm-a')
        clone = os.path.join(a, 'raw_repo', 'acme__lib')
        git('update-ref', 'refs/remotes/origin/Feature', self.first, cwd=clone)
        git('update-ref', 'refs/remotes/origin/feature', self.second, cwd=clone)
        self.finish(a, '--dataset', self.dataset, '--apply')
        self.assertTrue(os.path.islink(clone))
        self.assertEqual(git('show', 'v1:f.c', cwd=clone), 'one')

    def test_a_tag_that_moved_between_runs_keeps_the_later_clone(self):
        git('tag', 'v1', self.first, cwd=self.p('upstream'))
        Path(self.dataset).write_text(json.dumps([
            {'repo': 'acme/lib', 'base_commit': 'v1', 'patch_commit': self.second}]))
        a = self.arm('arm-a')
        self.finish(a, '--dataset', self.dataset, '--apply')
        git('tag', '-f', 'v1', self.second, cwd=self.p('upstream'))
        b = self.arm('arm-b')
        self.finish(b, '--dataset', self.dataset, '--apply')
        self.assertFalse(os.path.islink(os.path.join(b, 'raw_repo', 'acme__lib')))
        # and the earlier run still reads the tag as it was
        self.assertEqual(git('show', 'v1:f.c', cwd=os.path.join(a, 'raw_repo', 'acme__lib')), 'one')

    def test_a_moved_tag_the_dataset_does_not_name_does_not_block(self):
        # mlflow's floating model-catalog/latest moved between two arms' clones (2026-10-16)
        git('tag', 'latest', self.first, cwd=self.p('upstream'))
        a = self.arm('arm-a')
        self.finish(a, '--dataset', self.dataset, '--apply')
        git('tag', '-f', 'latest', self.second, cwd=self.p('upstream'))
        b = self.arm('arm-b')
        self.finish(b, '--dataset', self.dataset, '--apply')
        self.assertTrue(os.path.islink(os.path.join(b, 'raw_repo', 'acme__lib')))

    def test_a_malformed_dataset_rev_never_reaches_git_and_keeps_the_clone(self):
        for bad in ('--upload-pack=touch x', 'v1:refs/heads/main', 'a..b', 'v1 v2'):
            self.assertFalse(finish_run.valid_rev(bad), bad)
        for good in (self.second, f'{self.second}^', 'v2.9.2', 'releases/lucene-solr/6.5.1', 'abc~1'):
            self.assertTrue(finish_run.valid_rev(good), good)
        Path(self.dataset).write_text(json.dumps([
            {'repo': 'acme/lib', 'base_commit': '--output=/tmp/x', 'patch_commit': self.second}]))
        a = self.arm('arm-a')
        self.finish(a, '--dataset', self.dataset, '--apply')
        self.assertFalse(os.path.islink(os.path.join(a, 'raw_repo', 'acme__lib')))

    def test_keeps_a_clone_missing_a_dataset_commit(self):
        a = self.arm('arm-a')
        Path(self.dataset).write_text(json.dumps([
            {'repo': 'acme/lib', 'base_commit': self.first, 'patch_commit': 'f' * 40}]))
        self.finish(a, '--dataset', self.dataset, '--apply')
        self.assertFalse(os.path.islink(os.path.join(a, 'raw_repo', 'acme__lib')))

    def test_keeps_every_clone_without_a_dataset(self):
        a = self.arm('arm-a')
        self.finish(a, '--apply')
        self.assertFalse(os.path.islink(os.path.join(a, 'raw_repo', 'acme__lib')))

    def test_dry_run_changes_nothing(self):
        a = self.arm('arm-a')
        self.finish(a, '--dataset', self.dataset)
        self.assertFalse(os.path.islink(os.path.join(a, 'raw_repo', 'acme__lib')))
        self.assertFalse(os.path.exists(self.p('cache')))
        self.assertFalse(os.path.exists(os.path.join(a, finish_run.RECORD)))


class DedupeTests(Base):
    # clonefile(2) is macOS-only; elsewhere the dedupe stops by design ("no clonefile").
    @unittest.skipUnless(sys.platform == 'darwin', 'needs clonefile(2), macOS only')
    def test_duplicates_become_independent_clones_keeping_mode_and_mtime(self):
        out = self.p('run')
        for cell, mode, mtime in (('c1', 0o644, 1_600_000_000), ('c2', 0o755, 1_700_000_000)):
            p = os.path.join(out, cell, '_tool', 'bin', 'tool')
            os.makedirs(os.path.dirname(p))
            Path(p).write_bytes(b'x' * 10000)
            os.chmod(p, mode)
            os.utime(p, (mtime, mtime))
        self.finish(out, '--apply')
        c1 = os.path.join(out, 'c1', '_tool', 'bin', 'tool')
        c2 = os.path.join(out, 'c2', '_tool', 'bin', 'tool')
        self.assertEqual(os.stat(c2).st_mode & 0o777, 0o755)
        self.assertEqual(int(os.stat(c2).st_mtime), 1_700_000_000)
        self.assertEqual(Path(c2).read_bytes(), b'x' * 10000)
        with open(c2, 'r+b') as f:
            f.write(b'y')
        self.assertEqual(Path(c1).read_bytes(), b'x' * 10000, 'a clone must be copy-on-write')
        rec = json.loads(Path(out, finish_run.RECORD).read_text())
        self.assertEqual(rec['dedupe']['files'], 1)

    def test_leaves_hardlinks_empty_files_and_symlinked_trees_alone(self):
        out = self.p('run')
        os.makedirs(out)
        Path(out, 'a').write_bytes(b'z' * 8192)
        os.link(os.path.join(out, 'a'), os.path.join(out, 'b'))
        Path(out, 's1').write_bytes(b'')
        Path(out, 's2').write_bytes(b'')
        os.makedirs(self.p('elsewhere'))
        Path(self.p('elsewhere', 'big')).write_bytes(b'z' * 8192)
        os.symlink(self.p('elsewhere'), os.path.join(out, 'linked'))
        groups = list(finish_run.duplicate_groups(out, finish_run.DEFAULT_MIN_DEDUPE))
        self.assertEqual(groups, [])

    def test_small_files_are_deduped_too(self):
        out = self.p('run')
        os.makedirs(out)
        Path(out, 's1').write_bytes(b'q' * 10)
        Path(out, 's2').write_bytes(b'q' * 10)
        groups = list(finish_run.duplicate_groups(out, finish_run.DEFAULT_MIN_DEDUPE))
        self.assertEqual([g for _, g in groups], [[os.path.join(out, 's1'), os.path.join(out, 's2')]])


class CompressTests(unittest.TestCase):
    def test_never_compresses_its_own_open_log(self):
        with tempfile.TemporaryDirectory() as out:
            for n in ('harness.log', finish_run.RECORD, 'challenge-01', 'grades.json'):
                Path(out, n).write_text('x')
            with mock.patch.object(finish_run.shutil, 'which', return_value='/opt/afsctool'), \
                    mock.patch.object(finish_run.subprocess, 'run') as run:
                run.return_value.returncode = 0
                finish_run.step_compress(out, True)
            cmd = run.call_args.args[0]
            self.assertEqual(cmd[:2], ['/opt/afsctool', '-c'])
            self.assertEqual(sorted(os.path.basename(c) for c in cmd[2:]),
                             ['challenge-01', 'grades.json'])


class GuardTests(unittest.TestCase):
    def test_refuses_while_a_container_mounts_the_run(self):
        with tempfile.TemporaryDirectory() as out, \
                mock.patch.object(finish_run, 'mounting_containers', return_value=['ase-x']):
            with self.assertRaises(SystemExit) as cm:
                finish_run.main(['--out', out, '--apply'])
            self.assertIn('ase-x', str(cm.exception.code))

    def test_runtime_grader_removes_the_images_it_built(self):
        import grade_runtime
        with mock.patch.object(grade_runtime.subprocess, 'run') as run, \
                mock.patch.object(grade_runtime.os, 'listdir', return_value=[]):
            grade_runtime.Booted('/w', 'rtgabc').down()
        cmd = run.call_args_list[0].args[0]
        self.assertIn('down', cmd)
        self.assertEqual(cmd[cmd.index('--rmi') + 1], 'local')


if __name__ == '__main__':
    unittest.main()
