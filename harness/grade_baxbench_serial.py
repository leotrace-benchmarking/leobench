#!/usr/bin/env python3
"""Serialize BaxBench grading across checkouts without changing grading semantics.

Accepts the same arguments as grade_baxbench.py. Every new operator launch must
use this wrapper; legacy graders and test runners are detected before dispatch.
"""
import fcntl
import os
import shlex
import stat
import subprocess
import sys
import time
from pathlib import Path

LOCK_DIR = Path.home() / '.cache' / 'leobench-grading'
ROOT = Path(__file__).resolve().parents[1]


def open_grading_lock(directory=LOCK_DIR):
    """Open a private, user-owned lock without following directory/file symlinks."""
    os.makedirs(directory, mode=0o700, exist_ok=True)

    def check(info, directory_entry):
        expected_type = stat.S_ISDIR if directory_entry else stat.S_ISREG
        if (not expected_type(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise PermissionError('Grading lock must be private, user-owned and of the expected type')

    check(os.lstat(directory), True)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = None
    try:
        check(os.fstat(directory_fd), True)
        # Anchor lookup to the verified directory descriptor to avoid a path
        # replacement between checking the directory and opening the lock.
        fd = os.open('grading.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                     0o600, dir_fd=directory_fd)
        check(os.fstat(fd), False)
        stream = os.fdopen(fd, 'r+')
        fd = None
        return stream
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory_fd)


def active_grading_pids(snapshot):
    found = []
    for line in snapshot.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        try:
            argv = shlex.split(parts[1])
        except ValueError:
            continue
        if not argv or not Path(argv[0]).name.lower().startswith('python'):
            continue
        script = next((a for a in argv[1:] if not a.startswith('-')), '')
        if Path(script).name in ('grade_baxbench.py', 'baxbench_test_runner.py'):
            found.append(int(parts[0]))
    return found


def main():
    if '--help' in sys.argv[1:] or '-h' in sys.argv[1:]:
        return subprocess.run(
            [sys.executable, str(ROOT / 'harness/grade_baxbench.py'), '--help'],
            cwd=ROOT).returncode
    # The file is never unlinked: replacing its inode would defeat exclusion.
    with open_grading_lock() as lock:
        print('Waiting for the host BaxBench grading lock', flush=True)
        fcntl.flock(lock, fcntl.LOCK_EX)
        while True:
            snapshot = subprocess.check_output(['ps', '-axo', 'pid=,args='], text=True)
            pids = active_grading_pids(snapshot)
            if not pids:
                break
            print(f'Waiting for existing grader/test runner PIDs {pids}', flush=True)
            time.sleep(10)
        # An orphan test container can outlive its Python runner. Fail closed;
        # the operator must inspect it, never kill arbitrary containers here.
        names = subprocess.check_output(
            ['docker', 'ps', '--format', '{{.Names}}'], text=True).splitlines()
        if any(n.startswith('baxbench-') for n in names):
            sys.exit('REFUSING: a BaxBench test container is still running')
        # Inherit the lock into the grader so killing this wrapper alone cannot
        # release it while the grader still runs.
        result = subprocess.run(
            [sys.executable, str(ROOT / 'harness/grade_baxbench.py'), *sys.argv[1:]],
            cwd=ROOT, pass_fds=(lock.fileno(),))
        return result.returncode


if __name__ == '__main__':
    sys.exit(main())
