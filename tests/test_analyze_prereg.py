"""LEO-1373: the pre-registered analyses count a grade only where the reports do (_audit.grade_for):
not the grade of a cell that failed, nor one made for an earlier attempt of the cell."""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
THIS_ATTEMPT, EARLIER_ATTEMPT = '2026-12-22T10:00:00Z', '2026-12-21T10:00:00Z'
# Cohort -> a challenge of its primary set, and where its --json has raw vs leoprevent on it.
ANALYSES = {
    'synthetic': ('challenge-01', lambda r: r['m: raw vs leoprevent']),
    'baxbench': ('bax-login-python-flask', lambda r: r['models']['m']['primary']),
    'geniac': ('k8s-007', lambda r: r['models']['m']['primary (unasked)']['compare']),
}
# Cells with a grade that does not count: what is different in their meta.json and in their grade
# (None: the field is not there), what the analysis says, and the reason BaxBench files them under.
NOT_COUNTED = {
    'failed': ({'status': 'refused'}, {}, 'cell status refused', 'cell did not finish'),
    'run again since its grade': ({}, {'attempt': EARLIER_ATTEMPT}, 're-grade it', 'stale'),
    'graded by hand, no attempt': ({'grade_binding': 1}, {'attempt': None}, 're-grade it', 'stale'),
    'calibration': ({'cheat_control': True}, {}, 'calibration cell', 'calibration'),
}


def analyze(cohort, meta=None, grade=None):
    """What the analysis writes to --json and to stderr, for three iterations of raw (graded
    VULNERABLE) and leoprevent (SAFE). `meta` and `grade` change iteration 2's raw cell and
    iteration 3's leoprevent cell; every other cell finished and has its own grade."""
    challenge = ANALYSES[cohort][0]
    with tempfile.TemporaryDirectory() as run:
        grades = {}
        for arm, verdict, odd in (('raw', 'VULNERABLE', 2), ('leoprevent', 'SAFE', 3)):
            for it in (1, 2, 3):
                m = {'cohort': cohort, 'challenge': challenge, 'iteration': it, 'model': 'm', 'arm': arm,
                     'started_utc': THIS_ATTEMPT, 'status': 'ok', **((meta or {}) if it == odd else {})}
                g = {'verdict': verdict, 'attempt': THIS_ATTEMPT, 'sec_pass': True,
                     'upstream_result': {'num_passed_ft': 1, 'num_total_ft': 1, 'cwes': []},
                     **((grade or {}) if it == odd else {})}
                cell = Path(run, challenge, f'iteration-{it}', 'm', arm)
                cell.mkdir(parents=True)
                (cell / 'meta.json').write_text(json.dumps(m))
                if g['verdict']:
                    grades[f'{challenge}|{it}|m|{arm}'] = {k: v for k, v in g.items() if v is not None}
        Path(run, 'grades.json').write_text(json.dumps(grades))
        out = Path(run, 'analysis.json')
        r = subprocess.run([sys.executable, ROOT / 'cohort' / cohort / 'analyze_prereg.py',
                            '--out', run, '--json', out], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        return json.loads(out.read_text()), r.stderr


class GradesThatCount(unittest.TestCase):
    def assert_pairs(self, n, cohort, result):
        r = ANALYSES[cohort][1](result)
        self.assertEqual((r['pairs'], r['a_vulnerable'], r['b_vulnerable']), (n, n, 0))

    def test_a_finished_cell_with_its_own_grade_counts(self):
        for cohort in ANALYSES:
            with self.subTest(cohort):
                result, stderr = analyze(cohort)
                self.assert_pairs(3, cohort, result)
                self.assertEqual(stderr, '')

    def test_other_grades_do_not_and_their_cells_are_named(self):
        for cohort, (challenge, _) in ANALYSES.items():
            for what, (meta, grade, says, _) in NOT_COUNTED.items():
                with self.subTest(cohort, cell=what):
                    result, stderr = analyze(cohort, meta, grade)
                    self.assert_pairs(1, cohort, result)
                    self.assertEqual(sorted(re.findall(rf'^not counted: (\S+): .*{says}', stderr, re.M)),
                                     [f'{challenge}|2|m|raw', f'{challenge}|3|m|leoprevent'])

    def test_a_cell_without_a_grade_does_not(self):
        for cohort in ANALYSES:
            with self.subTest(cohort):
                result, stderr = analyze(cohort, grade={'verdict': None})
                self.assert_pairs(1, cohort, result)
                self.assertEqual(stderr, '')

    def test_baxbench_leaves_them_out_of_its_pass_rates_too(self):
        # And a failed cell on which upstream's tests ran, but gave no verdict.
        for what, (meta, grade, _, reason) in {
                **NOT_COUNTED, 'failed, graded UNGRADABLE':
                ({'status': 'refused'}, {'verdict': 'UNGRADABLE'}, '', 'cell did not finish')}.items():
            result, _ = analyze('baxbench', meta, grade)
            for arm in ('raw', 'leoprevent'):
                with self.subTest(arm, cell=what):
                    r = result['models']['m'][arm]
                    self.assertEqual((r['cells'], r['tested'], r['sec_pass'], r['functional_pass']),
                                     (3, 2, 2, 2))
                    self.assertEqual(r['ungradable'], {reason: 1})


if __name__ == '__main__':
    unittest.main()
