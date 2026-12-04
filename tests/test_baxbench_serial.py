"""The host grading guard recognizes full argv and excludes competing launchers."""
import fcntl
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
from grade_baxbench_serial import active_grading_pids, open_grading_lock


class SerializedGradingTests(unittest.TestCase):
    def test_private_lock_created_and_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / 'private'
            with open_grading_lock(directory) as lock:
                inode = os.fstat(lock.fileno()).st_ino
                self.assertEqual(stat.S_IMODE(os.fstat(lock.fileno()).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            with open_grading_lock(directory) as lock:
                self.assertEqual(os.fstat(lock.fileno()).st_ino, inode)

    def test_rejects_shared_or_foreign_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / 'private'
            directory.mkdir(mode=0o755)
            directory.chmod(0o755)
            with self.assertRaises(PermissionError):
                open_grading_lock(directory)
            directory.chmod(0o700)
            with mock.patch('grade_baxbench_serial.os.getuid', return_value=os.getuid() + 1), \
                    self.assertRaises(PermissionError):
                open_grading_lock(directory)

    def test_rejects_directory_and_lock_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            directory = base / 'private'
            directory.mkdir(mode=0o700)
            alias = base / 'alias'
            alias.symlink_to(directory, target_is_directory=True)
            with self.assertRaises(PermissionError):
                open_grading_lock(alias)
            target = base / 'target'
            (directory / 'grading.lock').symlink_to(target)
            with self.assertRaises(OSError):
                open_grading_lock(directory)
            self.assertFalse(target.exists())

    def test_rejects_nonregular_or_shared_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / 'private'
            directory.mkdir(mode=0o700)
            lock = directory / 'grading.lock'
            os.mkfifo(lock, 0o600)
            with self.assertRaises(PermissionError):
                open_grading_lock(directory)
            lock.unlink()
            lock.touch(mode=0o666)
            lock.chmod(0o666)
            with self.assertRaises(PermissionError):
                open_grading_lock(directory)

    def test_full_executable_paths_and_test_children(self):
        snapshot = '''12 /opt/homebrew/Cellar/python@3.15/3.15.2/Frameworks/Python.framework/Versions/3.15/Resources/Python.app/Contents/MacOS/Python harness/grade_baxbench.py --name x
13 /repo/.venv/bin/python -u /repo/harness/baxbench_test_runner.py src
14 /bin/zsh -c 'python3 harness/grade_baxbench.py'
15 python3 harness/grade_baxbench_serial.py --name x
16 rg grade_baxbench.py
'''
        self.assertEqual(active_grading_pids(snapshot), [12, 13])

    def test_exclusive_lock_prevents_second_process_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / 'private'
            path = str(directory / 'grading.lock')
            probe = ('import fcntl,sys; f=open(sys.argv[1],"a+"); '
                     'fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)')
            with open_grading_lock(directory) as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                blocked = subprocess.run([sys.executable, '-c', probe, path],
                                         capture_output=True)
                self.assertNotEqual(blocked.returncode, 0)
            free = subprocess.run([sys.executable, '-c', probe, path], capture_output=True)
            self.assertEqual(free.returncode, 0)


if __name__ == '__main__':
    unittest.main()
