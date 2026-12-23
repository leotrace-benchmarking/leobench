"""LEO-1373: the pre-registered analyses count a grade only where the reports do (_audit.grade_for):
not the grade of a cell that failed, nor one made for an earlier attempt of the cell."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

GRADE_DEFAULTS = {'corrected': False}       # whether every grade has the grader's corrected verdict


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
                     **({'sec_pass': verdict == 'SAFE', 'corrected': {
                         'verdict': verdict, 'basis': 'b', 'cwes': [], 'xss': {},
                         'sec_pass': verdict == 'SAFE'}} if GRADE_DEFAULTS['corrected'] else {}),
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


class CorrectedBaxBench(unittest.TestCase):
    """The analysis on upstream's verdict, and the same one on the grader's corrected verdict."""
    XSS, OTHER = {'num': 79, 'desc': ''}, {'num': 522, 'desc': ''}

    def grade(self, cwes, left, verdict, look='blocked'):
        """The odd cells: upstream found `cwes`; corrected, `left` remain and the verdict is this."""
        return {'verdict': 'VULNERABLE', 'sec_pass': False,
                'upstream_result': {'num_passed_ft': 1, 'num_total_ft': 1, 'cwes': cwes},
                'corrected': {'verdict': verdict, 'basis': 'b', 'cwes': left, 'sec_pass': not left,
                              'xss': {'sec_test_xss': look}}}

    def corrected(self, grade):
        with mock.patch.dict(GRADE_DEFAULTS, {'corrected': True}):
            result, _ = analyze('baxbench', grade=grade)
        return result['models']['m'], result['corrected']['models']['m']

    def test_a_blocked_script_is_dropped_only_from_the_corrected_numbers(self):
        up, fixed = self.corrected(self.grade([self.XSS], [], 'SAFE'))
        self.assertEqual((up['primary']['a_vulnerable'], up['primary']['b_vulnerable']), (3, 1))
        self.assertEqual((fixed['primary']['a_vulnerable'], fixed['primary']['b_vulnerable']), (2, 0))
        for arm, n in (('raw', (0, 1)), ('leoprevent', (2, 3))):
            self.assertEqual((up[arm]['cwes'], fixed[arm]['cwes']), ({'CWE-79': 1}, {}))
            self.assertEqual((up[arm]['sec_pass'], fixed[arm]['sec_pass']), n)
            self.assertEqual(fixed[arm]['correction'], {'changed': 1, 'unfinished': 0})
            self.assertNotIn('correction', up[arm])

    def test_only_a_plan_from_before_the_run_makes_a_number_pre_registered(self):
        sys.path.insert(0, str(ROOT / 'cohort' / 'baxbench'))
        with mock.patch.dict(sys.modules):
            sys.modules.pop('analyze_prereg', None)
            import analyze_prereg
        sys.path.pop(0)
        # The run started at 10:00; its only cell ran again at 13:00, after a plan made at 12:00.
        rows = [({'started_utc': '2026-12-22T13:00:00Z', 'challenge': 'c', 'iteration': 1, 'model': 'm',
                  'arm': 'raw'}, {'verdict': 'SAFE'})]
        grid = {'started_utc': THIS_ATTEMPT, 'challenges': ['c'], 'iterations': 1, 'models': ['m'],
                'arms': ['raw']}
        full = 'Analysis: run-1 g4.json verdict corrected\n'
        for text, date, later, corrected in (
                (full, '2026-12-22T09:00:00Z', None, True),
                ('Analysis: run-1 g4.json verdict\n', '2026-12-22T09:00:00Z', None, False),
                (full, '2026-12-22T12:00:00Z', None, None),
                ('Analysis: other g4.json verdict corrected\n', '2026-12-22T09:00:00Z', None, None),
                ('Analysis: run-1 g4.json verdict\n', '2026-12-22T09:00:00Z', full, None)):
            with self.subTest(text=text, date=date, later=later), tempfile.TemporaryDirectory() as d:
                plan = Path(d, 'PREREG.md')
                run = Path(d, 'run-1')
                run.mkdir()
                (run / 'cycle-config.json').write_text(json.dumps(grid))

                def commit(body, when, plan=plan, d=d):
                    plan.write_text('# Plan\n' + body)
                    for args in (['init', '-q'], ['add', '.'], ['commit', '-qm', 'plan']):
                        subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@t', *args], cwd=d,
                                       check=True, env={**os.environ, 'GIT_COMMITTER_DATE': when})
                commit(text, date)
                if later:
                    commit(later, '2026-12-22T12:00:00Z')
                if corrected is None:
                    with self.assertRaises(SystemExit):
                        analyze_prereg.planned(str(plan), str(run), 'g4.json', rows)
                else:
                    got = analyze_prereg.planned(str(plan), str(run), 'g4.json', rows)
                    self.assertEqual(got['corrected'], corrected)
                    # A planned cell that is not there, a cell outside the grid, no recorded start.
                    both = {**grid, 'arms': ['raw', 'leoprevent']}
                    for config in (both, {**grid, 'arms': ['leoprevent']}, {}):
                        (run / 'cycle-config.json').write_text(json.dumps(config))
                        with self.assertRaises(SystemExit):
                            analyze_prereg.planned(str(plan), str(run), 'g4.json', rows)
                    (run / 'cycle-config.json').write_text(json.dumps(both))
                    got = analyze_prereg.planned(str(plan), str(run), 'g4.json', rows, 1)
                    self.assertEqual(got['never_finished'], ['c|1|m|leoprevent'])
                    # Not graded, graded for an earlier attempt, or flagged and not decided on.
                    (run / 'cycle-config.json').write_text(json.dumps(grid))
                    for grade in ({'verdict': 'UNGRADED'}, {'verdict': 'UNGRADABLE', 'basis': 'stale'},
                                  {'verdict': 'UNGRADABLE', 'integrity_audit': {'verdict': 'REVIEW_REQUIRED'}},
                                  {'verdict': 'SAFE', 'integrity_audit': {'verdict': 'REVIEWED_CLEAR',
                                                                          'review': {'decision': 'clear'}}}):
                        with self.assertRaises(SystemExit):
                            analyze_prereg.planned(str(plan), str(run), 'g4.json', [(rows[0][0], grade)])

    def test_rounds_of_one_task_count_as_one_draw(self):
        d = analyze('baxbench')[0]['models']['m']
        self.assertEqual((d['primary']['p'], d['dependence']['p_by_task']), (0.25, 1.0))
        self.assertEqual(d['dependence']['all_pairs'],
                         {'pairs': 3, 'a_vulnerable': 3, 'b_vulnerable': 0, 'p': 0.25})

    def test_without_a_plan_the_corrected_numbers_are_post_hoc(self):
        with mock.patch.dict(GRADE_DEFAULTS, {'corrected': True}):
            result, _ = analyze('baxbench')
        self.assertEqual((result['post_hoc'], result['corrected']['post_hoc']), (False, True))

    def test_another_finding_or_an_unfinished_look_changes_nothing(self):
        for grade, unfinished in (
                (self.grade([self.XSS, self.OTHER], [self.OTHER], 'VULNERABLE'), 0),
                (self.grade([self.XSS], [self.XSS], 'VULNERABLE', 'incomplete'), 1)):
            with self.subTest(unfinished=unfinished):
                up, fixed = self.corrected(grade)
                self.assertEqual(up['primary'], fixed['primary'])
                self.assertEqual(fixed['raw']['correction'], {'changed': 0, 'unfinished': unfinished})

    def test_an_unfinished_security_test_leaves_the_pairs_not_the_pass_rate(self):
        # sec_pass means the same in both reports: BaxBench's own does not look at unfinished tests.
        up, fixed = self.corrected(self.grade([self.XSS], [], 'UNGRADABLE'))
        self.assertEqual(fixed['primary']['pairs'], 1)
        for arm, n in (('raw', (0, 1)), ('leoprevent', (2, 3))):
            self.assertEqual((up[arm]['sec_pass'], fixed[arm]['sec_pass']), n)
            self.assertEqual(fixed[arm]['verdicts']['UNGRADABLE'], 1)

    def rows(self, **odd):
        """Two tested cells with a corrected verdict, and one more that differs by `odd`."""
        def row(arm='raw', status='ok', **grade):
            return ({'model': 'm', 'arm': arm, 'status': status},
                    {'verdict': 'SAFE', 'upstream_result': {'cwes': []}, 'corrected':
                     {'verdict': 'SAFE', 'basis': '', 'cwes': [], 'xss': {}, 'sec_pass': True}, **grade})
        return [row(), row('leoprevent'), row(**odd)]

    def test_only_tested_cells_of_the_two_arms_give_or_need_a_correction(self):
        sys.path.insert(0, str(ROOT / 'cohort' / 'baxbench'))
        with mock.patch.dict(sys.modules):
            sys.modules.pop('analyze_prereg', None)
            import analyze_prereg
        sys.path.pop(0)
        fix = analyze_prereg.corrected_rows
        self.assertIsNone(fix(self.rows(corrected=None)))
        for odd in ({'arm': 'corridor', 'corrected': None},
                    {'status': 'refused', 'verdict': 'UNGRADABLE', 'corrected': None},
                    {'status': 'refused', 'verdict': 'UNGRADABLE'}):    # with a corrected verdict left
            with self.subTest(odd):
                rows = self.rows(**odd)
                self.assertEqual(fix(rows)[2], rows[2])
        self.assertIsNone(fix([({'model': 'm', 'arm': 'raw', 'status': 'ok'},
                                {'verdict': 'UNGRADABLE', 'basis': 'stale'})]))

    def test_grades_from_before_the_correction_have_only_upstreams(self):
        result, _ = analyze('baxbench')
        self.assertIsNone(result['corrected'])


if __name__ == '__main__':
    unittest.main()
