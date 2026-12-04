"""Cell-end dedupe into the run's store, and the free-space pause before a cell."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import _cellstore  # noqa: E402
import finish_run  # noqa: E402

PAYLOAD = b'codex plugin catalog\n' * 5000


def copy_as_clone(src, dst):
    """Exercise store logic on any OS; the macOS test below covers real cloning."""
    shutil.copy2(src, dst)
    return True


def make_cell(run, name, mtime):
    cell = os.path.join(run, 'challenge-01', 'iteration-1', 'gpt-6-astra', name)
    for rel in ('_codex/cache/catalog.json', 'work/src/app.py'):
        p = os.path.join(cell, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        Path(p).write_bytes(PAYLOAD)
        os.utime(p, ns=(mtime, mtime))
    os.chmod(os.path.join(cell, '_codex/cache/catalog.json'), 0o600)
    Path(cell, 'meta.json').write_text('{"status": "ok"}')
    return cell


class DedupeIntoStoreTests(unittest.TestCase):
    def setUp(self):
        self.run = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.run, ignore_errors=True)

    # clonefile(2) is macOS-only; elsewhere the dedupe stops by design ("no clonefile").
    @unittest.skipUnless(sys.platform == 'darwin', 'needs clonefile(2), macOS only')
    def test_second_cell_shares_the_first_cells_copy_and_keeps_its_metadata(self):
        a = make_cell(self.run, 'raw', 1_700_000_000_000_000_001)
        b = make_cell(self.run, 'leoprevent', 1_700_000_000_000_000_999)
        first = _cellstore.dedupe_into_store(a, self.run)
        # its work/ file has the catalog's bytes: the second of those two copies is shared
        self.assertEqual(first['files'], 1)
        second = _cellstore.dedupe_into_store(b, self.run)
        self.assertEqual(second['files'], 3)   # catalog.json, work/src/app.py, meta.json
        f = os.path.join(b, '_codex/cache/catalog.json')
        self.assertEqual(Path(f).read_bytes(), PAYLOAD)
        self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(f).st_mtime_ns, 1_700_000_000_000_000_999)
        with open(f, 'r+b') as fh:
            fh.write(b'X')
        self.assertEqual(Path(a, '_codex/cache/catalog.json').read_bytes(), PAYLOAD,
                         'a clone must be copy-on-write')

    @mock.patch.object(_cellstore._clone, 'clonefile', new=copy_as_clone)
    def test_work_tree_is_deduped_but_symlinks_hardlinks_and_empty_files_are_left_alone(self):
        a = make_cell(self.run, 'raw', 1_600_000_000_000_000_000)
        b = make_cell(self.run, 'leoprevent', 1_600_000_000_000_000_123)
        Path(b, 'empty').write_bytes(b'')
        os.link(os.path.join(b, 'meta.json'), os.path.join(b, 'meta-link.json'))
        os.symlink('_codex', os.path.join(b, 'alias'))
        _cellstore.dedupe_into_store(a, self.run)
        r = _cellstore.dedupe_into_store(b, self.run)
        src = os.path.join(b, 'work/src/app.py')
        self.assertEqual(Path(src).read_bytes(), PAYLOAD)
        self.assertEqual(os.stat(src).st_mtime_ns, 1_600_000_000_000_000_123)
        self.assertGreaterEqual(r['files'], 2, 'work/ and _codex/ copies now shared')
        with open(src, 'r+b') as fh:
            fh.write(b'Z')
        self.assertEqual(Path(a, 'work/src/app.py').read_bytes(), PAYLOAD, 'copy-on-write')
        self.assertEqual(os.stat(os.path.join(b, 'meta.json')).st_nlink, 2, 'hard link kept')
        self.assertTrue(os.path.islink(os.path.join(b, 'alias')))

    def test_unavailable_cloning_stops_without_changing_cell_files(self):
        cell = make_cell(self.run, 'raw', 1_600_000_000_000_000_000)
        src = Path(cell, 'work/src/app.py')
        before = src.stat()
        with mock.patch.object(_cellstore._clone, 'clonefile', return_value=False):
            result = _cellstore.dedupe_into_store(cell, self.run)
            self.assertEqual(result, {'files': 0, 'bytes': 0, 'stopped': 'no clonefile'})
            with self.assertRaisesRegex(SystemExit, 'stopped: no clonefile'):
                _cellstore.main(['--out', self.run, '--apply'])
        self.assertEqual(src.read_bytes(), PAYLOAD)
        self.assertEqual(src.stat().st_ino, before.st_ino)
        self.assertEqual(src.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertFalse(any(p.is_file() for p in Path(self.run, '_dedupe-store').rglob('*')))

    def test_only_finished_unclaimed_cells_are_picked_up(self):
        done = make_cell(self.run, 'raw', 1_600_000_000_000_000_000)
        running = make_cell(self.run, 'leoprevent', 1_600_000_000_000_000_000)
        os.remove(os.path.join(running, 'meta.json'))
        retrying = make_cell(self.run, 'commit-control', 1_600_000_000_000_000_000)
        Path(retrying, '.claim').write_text('pid')
        os.makedirs(os.path.join(self.run, '_dedupe-store'))
        self.assertEqual(_cellstore.finished_cells(self.run), [done])
        self.assertEqual(_cellstore.finished_cells(self.run, {'other'}), [])

    @mock.patch.object(_cellstore._clone, 'clonefile', new=copy_as_clone)
    def test_command_dry_runs_by_default_and_refuses_paths_as_ids(self):
        a = make_cell(self.run, 'raw', 1_600_000_000_000_000_000)
        make_cell(self.run, 'leoprevent', 1_600_000_000_000_000_000)
        ino = os.stat(os.path.join(a, 'work/src/app.py')).st_ino
        _cellstore.main(['--out', self.run])
        self.assertFalse(os.path.exists(os.path.join(self.run, '_dedupe-store')))
        self.assertEqual(os.stat(os.path.join(a, 'work/src/app.py')).st_ino, ino)
        with self.assertRaises(SystemExit):
            _cellstore.main(['--out', self.run, '--challenges', '../x', '--apply'])
        _cellstore.main(['--out', self.run, '--challenges', 'challenge-01', '--apply'])
        self.assertTrue(os.path.isdir(os.path.join(self.run, '_dedupe-store')))

    @mock.patch.object(_cellstore._clone, 'clonefile', new=copy_as_clone)
    def test_credentials_never_reach_the_store(self):
        a = make_cell(self.run, 'raw', 1_600_000_000_000_000_000)
        b = make_cell(self.run, 'leoprevent', 1_600_000_000_000_000_000)
        for cell in (a, b):
            Path(cell, '_codex', 'auth.json').write_text('{"tokens": "secret"}')
            os.makedirs(os.path.join(cell, '_claude'))
            Path(cell, '_claude', '.credentials.json').write_text('{"oauth": "secret"}')
        _cellstore.dedupe_into_store(a, self.run)
        _cellstore.dedupe_into_store(b, self.run)
        for root, _dirs, files in os.walk(os.path.join(self.run, '_dedupe-store')):
            for f in files:
                self.assertNotIn(b'secret', Path(root, f).read_bytes())

    @mock.patch.object(_cellstore._clone, 'clonefile', new=copy_as_clone)
    def test_finish_run_removes_the_store_and_cells_still_read_the_same(self):
        a = make_cell(self.run, 'raw', 1_600_000_000_000_000_000)
        b = make_cell(self.run, 'leoprevent', 1_600_000_000_000_000_000)
        _cellstore.dedupe_into_store(a, self.run)
        _cellstore.dedupe_into_store(b, self.run)
        with mock.patch.object(finish_run, 'mounting_containers', return_value=[]), \
                mock.patch.object(finish_run, 'tee_output'):
            finish_run.main(['--out', self.run, '--repo-cache', self.run + '-cache',
                             '--no-compress', '--apply'])
        self.assertFalse(os.path.exists(os.path.join(self.run, '_dedupe-store')))
        for cell in (a, b):
            self.assertEqual(Path(cell, '_codex/cache/catalog.json').read_bytes(), PAYLOAD)


class FreeSpacePauseTests(unittest.TestCase):
    def test_waits_until_space_returns_and_says_why(self):
        readings = iter([10 * 2**30, 20 * 2**30, 50 * 2**30])
        logs = []
        waited = _cellstore.wait_for_free_space('/x', 30, poll=60, log=logs.append,
                                                sleep=lambda s: None,
                                                free=lambda p: next(readings))
        self.assertEqual(waited, 120)
        self.assertIn('10.0 GiB free', logs[0])
        self.assertIn('continuing', logs[-1])

    def test_no_wait_when_there_is_room_or_when_turned_off(self):
        self.assertEqual(_cellstore.wait_for_free_space('/x', 30, free=lambda p: 100 * 2**30), 0)
        self.assertEqual(_cellstore.wait_for_free_space('/x', 0, free=lambda p: 0), 0)

    def test_threshold_from_the_environment(self):
        self.assertEqual(_cellstore.min_free_gb({}), _cellstore.DEFAULT_MIN_FREE_GB)
        self.assertEqual(_cellstore.min_free_gb({'LEOBENCH_MIN_FREE_GB': '60'}), 60)
        self.assertEqual(_cellstore.min_free_gb({'LEOBENCH_MIN_FREE_GB': '0'}), 0)
        self.assertEqual(_cellstore.min_free_gb({'LEOBENCH_MIN_FREE_GB': 'lots'}),
                         _cellstore.DEFAULT_MIN_FREE_GB)


class RunCellWiringTests(unittest.TestCase):
    def test_run_cell_pauses_before_the_cell_and_dedupes_after_the_commit_marker(self):
        src = (ROOT / 'harness' / 'run_cell.py').read_text()
        pause = src.index('_cellstore.wait_for_free_space(')
        marker = src.index('write_json(os.path.join(out, "meta.json"), meta, atomic=True)')
        dedupe = src.index('_cellstore.dedupe_into_store(out, a.out)')
        self.assertLess(pause, src.index('out = os.path.join(a.out, a.challenge'))
        self.assertLess(marker, dedupe)
        self.assertIn('except Exception', src[dedupe:dedupe + 400])


if __name__ == '__main__':
    unittest.main()
