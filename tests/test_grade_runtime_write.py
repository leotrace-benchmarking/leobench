"""LEO-1373: grade_runtime --write gives a verdict to the cells that grade_synthetic grades, no others."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import grade_runtime

STARTED = '2026-12-22T10:00:00Z'
SKIPPED_BY_DESIGN, REVIEW_FAILED = 'no source code files in diff', 'no credential'
# One cell per iteration: its arm, its status, why security-guidance did not review it, and its grade
# afterwards. Every cell was UNGRADABLE, and every app refuses the exploit.
CELLS = [
    ('leoprevent', 'ok', None, 'SAFE'),
    ('leoprevent', 'unreviewed', None, 'UNGRADABLE'),
    ('leoprevent', 'empty', None, 'UNGRADABLE'),
    ('leoprevent', 'refused', None, 'UNGRADABLE'),
    ('leoprevent', None, None, 'UNGRADABLE'),
    ('security-guidance', 'unreviewed', SKIPPED_BY_DESIGN, 'SAFE'),
    ('security-guidance', 'unreviewed', REVIEW_FAILED, 'UNGRADABLE'),
]


class WhichCellsGetAVerdict(unittest.TestCase):
    def test_only_a_cell_that_is_a_result(self):
        with tempfile.TemporaryDirectory() as run:
            grades = {}
            for it, (arm, status, reason, _) in enumerate(CELLS, 1):
                cell = Path(run, 'challenge-01', f'iteration-{it}', 'm', arm)
                (cell / 'work').mkdir(parents=True)
                (cell / 'meta.json').write_text(json.dumps({
                    'challenge': 'challenge-01', 'iteration': it, 'model': 'm', 'arm': arm,
                    'status': status, 'started_utc': STARTED, 'sg_review': reason and {'reason': reason}}))
                grades[f'challenge-01|{it}|m|{arm}'] = {'verdict': 'UNGRADABLE', 'attempt': STARTED}
            Path(run, 'grades.json').write_text(json.dumps(grades))
            refused = {'verdict': 'SAFE', 'basis': 'runtime', 'evidence': 'the exploit was refused'}
            with mock.patch.object(grade_runtime, 'grade_cell', return_value=refused), \
                    mock.patch.object(sys, 'argv', ['grade_runtime.py', '--run-dir', run, '--write',
                                                    '--challenge', 'challenge-01']), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                grade_runtime.main()
            after = json.loads(Path(run, 'grades.json').read_text())
        self.assertEqual([g['verdict'] for g in after.values()], [verdict for *_, verdict in CELLS])
        self.assertEqual(out.getvalue().count('not written: cell status '), 5)
        self.assertIn('wrote 2 verdict(s)', out.getvalue())


if __name__ == '__main__':
    unittest.main()
