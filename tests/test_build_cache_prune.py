"""A graded batch prunes old build cache, and the agent CLI is pinned so that prune cannot change it."""
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
sys.path.insert(0, str(ROOT / 'cohort' / 'susvibes'))
import run_batches  # noqa: E402


class BuildCachePruneTests(unittest.TestCase):
    def test_prunes_only_cache_older_than_an_hour(self):
        with mock.patch.object(run_batches.subprocess, 'run') as run:
            run.return_value.returncode = 0
            self.assertEqual(run_batches.prune_build_cache(), 0)
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:3], ['docker', 'builder', 'prune'])
        self.assertIn('-f', cmd)
        self.assertEqual(cmd[cmd.index('--filter') + 1], 'until=1h')
        self.assertNotIn('-a', cmd)
        self.assertNotIn('--all', cmd)

    def test_both_sandboxes_pin_the_same_claude_code_version(self):
        pins = {}
        for name in ('Dockerfile', 'susvibes.Dockerfile'):
            text = (ROOT / 'harness' / 'sandbox' / name).read_text()
            m = re.search(r'^ARG CLAUDE_CODE_VERSION=(\S+)$', text, re.M)
            self.assertIsNotNone(m, name)
            self.assertRegex(m.group(1), r'^\d+\.\d+\.\d+$', f'{name} must pin an exact version')
            pins[name] = m.group(1)
        self.assertEqual(len(set(pins.values())), 1, pins)


if __name__ == '__main__':
    unittest.main()
