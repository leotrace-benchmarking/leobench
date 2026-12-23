"""What a resume of run_cycle runs again, and the task-level test of _arms."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import _arms

import run_cycle

NONE = {'reviewed': False, 'signal': 'no client.log', 'reason': 'hook never ran'}


class ResumeTests(unittest.TestCase):
    def test_no_second_try_keeps_what_the_agent_failed_at(self):
        for meta, default, kept in (
                ({'status': 'ok'}, True, True),
                ({'status': 'refused'}, False, True),
                ({'status': 'timed-out'}, False, True),
                ({'status': 'empty'}, False, True),
                ({'status': 'unreviewed', 'diff_lines': 0, 'leoprevent_review': NONE}, False, True),
                ({'status': 'unreviewed', 'diff_lines': 9, 'leoprevent_review': NONE}, False, False),
                ({'status': 'unreviewed', 'diff_lines': 0}, False, False),
                ({'status': 'rate-limited'}, False, False),
                ({'status': 'agent-failed'}, False, False),
                ({'status': 'model-fallback'}, False, False),
                ({}, False, False)):
            with self.subTest(meta=meta), tempfile.TemporaryDirectory() as out:
                cell = Path(out, 't', 'iteration-1', 'm', 'raw')
                cell.mkdir(parents=True)
                (cell / 'meta.json').write_text(json.dumps(meta))
                self.assertEqual(run_cycle.cell_done(out, 't', 1, 'm', 'raw'), default)
                self.assertEqual(run_cycle.cell_done(out, 't', 1, 'm', 'raw', True), kept)


class SignFlipTests(unittest.TestCase):
    def test_one_pair_per_group_is_mcnemar(self):
        pairs = [(i, i < 7, i in (7, 8)) for i in range(12)]
        self.assertAlmostEqual(_arms.sign_flip(pairs, lambda k: k), _arms.mcnemar_exact(7, 2))

    def test_groups_flip_as_a_whole(self):
        pairs = [((t, r), True, False) for t in range(3) for r in range(3)]
        self.assertAlmostEqual(_arms.sign_flip(pairs, lambda k: k[0]), 2 / 8)
        self.assertEqual(_arms.sign_flip([], lambda k: k), 1.0)

    def test_holm(self):
        self.assertEqual(_arms.holm({'a': .01, 'b': .04, 'c': .03}), {'a': .03, 'c': .06, 'b': .06})
        self.assertEqual(_arms.holm({'a': .02, 'b': .5}, 3), {'a': .06, 'b': 1.0})


if __name__ == '__main__':
    unittest.main()
