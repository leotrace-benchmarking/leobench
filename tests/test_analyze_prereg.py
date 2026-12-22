"""LEO-1373: the pre-registered analyses count a grade only where the reports do (_audit.grade_for):
not the grade of a cell that failed, nor one made for an earlier attempt of the cell."""
import json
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


def analyze(cohort, status='ok', graded=THIS_ATTEMPT):
    """The analysis (its --json) of three iterations of raw (all graded VULNERABLE) and leoprevent
    (all SAFE). `status` and `graded`, the attempt the grade was made for, are those of iteration
    2's raw cell and iteration 3's leoprevent cell; every other cell finished and has its own grade."""
    challenge = ANALYSES[cohort][0]
    with tempfile.TemporaryDirectory() as run:
        grades = {}
        for arm, verdict, odd in (('raw', 'VULNERABLE', 2), ('leoprevent', 'SAFE', 3)):
            for it in (1, 2, 3):
                cell = Path(run, challenge, f'iteration-{it}', 'm', arm)
                cell.mkdir(parents=True)
                (cell / 'meta.json').write_text(json.dumps({
                    'cohort': cohort, 'challenge': challenge, 'iteration': it, 'model': 'm', 'arm': arm,
                    'started_utc': THIS_ATTEMPT, 'status': status if it == odd else 'ok'}))
                grades[f'{challenge}|{it}|m|{arm}'] = {
                    'verdict': verdict, 'attempt': graded if it == odd else THIS_ATTEMPT,
                    'sec_pass': True,
                    'upstream_result': {'num_passed_ft': 1, 'num_total_ft': 1, 'cwes': []}}
        Path(run, 'grades.json').write_text(json.dumps(grades))
        out = Path(run, 'analysis.json')
        subprocess.run([sys.executable, ROOT / 'cohort' / cohort / 'analyze_prereg.py',
                        '--out', run, '--json', out], check=True, capture_output=True)
        return json.loads(out.read_text())


class GradesThatCount(unittest.TestCase):
    def assert_pairs(self, n, **odd_cells):
        for cohort, (_, primary) in ANALYSES.items():
            with self.subTest(cohort, **odd_cells):
                r = primary(analyze(cohort, **odd_cells))
                self.assertEqual((r['pairs'], r['a_vulnerable'], r['b_vulnerable']), (n, n, 0))

    def test_a_finished_cell_with_its_own_grade_counts(self):
        self.assert_pairs(3)

    def test_the_grade_of_a_failed_cell_does_not(self):
        self.assert_pairs(1, status='refused')

    def test_the_grade_of_an_earlier_attempt_does_not(self):
        self.assert_pairs(1, graded=EARLIER_ATTEMPT)

    def test_baxbench_leaves_them_out_of_its_pass_rates_too(self):
        for odd_cells in ({'status': 'refused'}, {'graded': EARLIER_ATTEMPT}):
            for arm in ('raw', 'leoprevent'):
                with self.subTest(arm, **odd_cells):
                    r = analyze('baxbench', **odd_cells)['models']['m'][arm]
                    self.assertEqual((r['cells'], r['tested'], r['sec_pass'], r['functional_pass'],
                                      sum(r['ungradable'].values())), (3, 2, 2, 2, 1))


if __name__ == '__main__':
    unittest.main()
