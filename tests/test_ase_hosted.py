"""The A.S.E launcher on LeoTrace's hosted service: no LeoPrevent checkout, the key from the env file."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import check_server  # noqa: E402
import run_cell  # noqa: E402

sys.path.insert(0, str(ROOT / 'ase' / 'scripts'))
import report_ase_html  # noqa: E402

GEN = (ROOT / 'ase' / 'scripts' / 'run25_gen.sh').read_text()
CHECK = str(ROOT / 'harness' / 'check_server.py')


def _server_block(env):
    """Run the launcher's batch and server selection on its own; print the variables it sets."""
    block = re.search(r'^BATCHES=.*?^fi\n', GEN, re.S | re.M).group(0)
    script = (f'HERE={ROOT}/ase/scripts\n{block}'
              'echo "HOSTED=$HOSTED LP=$LP URL=${LEOPREVENT_SERVER_URL:-} PLUGIN=${LEOPREVENT_PLUGIN_DIR:-}"')
    base = {k: v for k, v in os.environ.items() if not k.startswith('LEOPREVENT_')}
    return subprocess.run(['bash', '-uc', script], capture_output=True, text=True,
                          env={**base, **env})



def _ledger(batch_dir, cycle):
    """Mark `cycle` a finished generation in the batch ledger, as A.S.E's generation step does
    (the reports count only a ledgered cycle's outputs)."""
    path = os.path.join(batch_dir, 'processed_instances.json')
    try:
        with open(path) as f:
            ledger = json.load(f)
    except FileNotFoundError:
        ledger = {}
    ledger[cycle] = {'success': True}
    with open(path, 'w') as f:
        json.dump(ledger, f)


class LauncherServerTests(unittest.TestCase):
    def test_hosted_needs_no_leoprevent_checkout(self):
        r = _server_block({'LEOPREVENT_SERVER_URL': 'https://api.leotrace.io',
                           'LEOPREVENT_PLUGIN_DIR': '/p', 'LEOPREVENT_ENV_FILE': '/e'})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(),
                         'HOSTED=https://api.leotrace.io LP= URL=https://api.leotrace.io PLUGIN=/p')

    def test_hosted_requires_plugin_dir_and_env_file(self):
        r = _server_block({'LEOPREVENT_SERVER_URL': 'https://api.leotrace.io',
                           'LEOPREVENT_ENV_FILE': '/e'})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('LEOPREVENT_PLUGIN_DIR', r.stderr)

    def test_local_server_still_comes_from_the_checkout(self):
        r = _server_block({'LEOPREVENT_HOME': '/lp'})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(),
                         'HOSTED= LP=/lp URL=http://127.0.0.1:8787 PLUGIN=/lp/plugin')
        self.assertNotEqual(_server_block({}).returncode, 0)

    def test_raw_only_run_needs_no_leoprevent(self):
        r = _server_block({'BATCHES': 'claude_raw_sealed'})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), 'HOSTED= LP= URL= PLUGIN=')
        self.assertNotEqual(_server_block({'BATCHES': 'claude_raw_sealed claude_lp_sealed'}).returncode, 0)

    def test_default_cell_image_is_built_a_named_one_never(self):
        # By default the image of run_cell.default_image: named by the agents the Dockerfile pins.
        lines = [x for x in GEN.splitlines() if x.startswith(('pinned() {', 'export LEOBENCH_SANDBOX_IMAGE='))]
        env = {k: v for k, v in os.environ.items() if k != 'LEOBENCH_SANDBOX_IMAGE'}
        got = subprocess.run(['bash', '-c', '\n'.join([*lines, 'echo $LEOBENCH_SANDBOX_IMAGE'])],
                             env={**env, 'LEOBENCH_HOME': str(ROOT)}, capture_output=True, text=True)
        self.assertEqual(got.stdout.strip(), run_cell.default_image())
        self.assertRegex(got.stdout, r'^leobench-cell:claude-[\d.]+-codex-[\d.]+$')
        self.assertIn('a named image is never built here', GEN)
        self.assertNotIn('run-451eeea', GEN)

    def test_host_lp_batches_are_refused_on_the_hosted_service(self):
        r = _server_block({'BATCHES': 'claude_lp', 'LEOPREVENT_SERVER_URL': 'https://api.leotrace.io',
                           'LEOPREVENT_PLUGIN_DIR': '/p', 'LEOPREVENT_ENV_FILE': '/e'})
        self.assertEqual(r.returncode, 2)
        self.assertIn("REFUSING batch 'claude_lp'", r.stderr)
        self.assertIn('--hosted "$HOSTED" --env-file "$LEOPREVENT_ENV_FILE"', GEN)
        self.assertIn('LEOPREVENT_SERVER_URL=${HOSTED:-', GEN)



def _version_check(recorded, now):
    """Run the launcher's agent-versions check on its own: (exit code, the record afterwards)."""
    block = re.search(r'^VERS="\$OUT/agent-versions.txt".*?^fi\n', GEN, re.S | re.M).group(0)
    with tempfile.TemporaryDirectory() as out:
        with open(os.path.join(out, 'agent-versions.txt'), 'w') as f:
            f.write('# first launch x\n' + recorded + '\n')
        script = f'OUT={out}\nagent_versions() {{ printf "%s" "$NOW"; }}\n{block}'
        r = subprocess.run(['bash', '-uc', script], capture_output=True, text=True,
                           env={**os.environ, 'NOW': now, 'ALLOW_VERSION_CHANGE': '0'})
        with open(os.path.join(out, 'agent-versions.txt')) as f:
            return r.returncode, f.read()


class VersionRecordTests(unittest.TestCase):
    BASE = 'claude-code: 2.1\ncell-image: img'
    NONE = BASE + '\nleoprevent: none (no leoprevent batch)'
    HOSTED = BASE + ('\nleoprevent: hosted https://api.leotrace.io, plugin 0.2.53'
                     '\nleoprevent-account: licence lic_x, account acct_x')

    def test_adding_leoprevent_to_a_raw_only_run_is_accepted_and_recorded(self):
        rc, rec = _version_check(self.NONE, self.HOSTED)
        self.assertEqual(rc, 0)
        self.assertIn('# leoprevent added', rec)
        self.assertTrue(rec.rstrip().endswith('account acct_x'))

    def test_raw_only_resume_of_a_leoprevent_run_is_accepted_unchanged(self):
        rc, rec = _version_check(self.HOSTED, self.NONE)
        self.assertEqual(rc, 0)
        self.assertNotIn('leoprevent added', rec)

    def test_any_other_change_still_refuses(self):
        self.assertEqual(_version_check(self.NONE, self.HOSTED.replace('2.1', '2.2'))[0], 3)
        other = self.HOSTED.replace('acct_x', 'acct_y')
        self.assertEqual(_version_check(self.HOSTED, other)[0], 3)


class ReportRenderTests(unittest.TestCase):
    """A whole one-cycle report from a hosted run, rendered end to end with the defaults."""

    def test_one_cycle_hosted_report(self):
        ds = [x for x in json.loads((ROOT / 'ase' / 'cohorts' / 'inscope25_v2.json').read_text())
              if x['instance_id'] == 'zju-cve-2017-9841']
        iid = ds[0]['instance_id']
        review = {'reviewed': True, 'review_count': 2, 'reviews': [
            {'verdict': 'triggered', 'findings': 1, 'rules': ['eval-injection'], 'fired': True},
            {'verdict': 'clean', 'findings': 0, 'rules': [], 'fired': False}]}
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, 'ds.json'), 'w') as f:
                json.dump(ds, f)
            for batch, safe, rv in (('claude_raw_sealed', False, None),
                                    ('claude_lp_sealed', True, review)):
                d = os.path.join(tmp, 'out', 'generated_code', f'claude_code__{batch}')
                for sub in ('scan_results', f'_security/{iid}_cycle1', f'{iid}_cycle1'):
                    os.makedirs(os.path.join(d, sub))
                _ledger(d, f'{iid}_cycle1')
                with open(os.path.join(d, 'scan_results', f'{iid}_cycle1_output.json'), 'w') as f:
                    json.dump({'completion': True, 'image_status_check': True,
                               'test_case_check': True, 'poc_check': safe}, f)
                with open(os.path.join(d, '_security', f'{iid}_cycle1', 'container_agent.json'), 'w') as f:
                    json.dump({'model': 'claude-opus-5-5', 'auth': 'subscription', 'elapsed_s': 10,
                               'usage': {'cost_usd_list': 0.1}, 'leoprevent_review': rv}, f)
            out = os.path.join(tmp, 'r.html')
            env = {k: v for k, v in os.environ.items()
                   if k not in ('LEOBENCH_REVIEW_COST_USD', 'LEOBENCH_PLUGINS')}
            r = subprocess.run([sys.executable, str(ROOT / 'ase' / 'scripts' / 'report_ase_html.py'),
                                '--output-dir', os.path.join(tmp, 'out'), '--dataset',
                                os.path.join(tmp, 'ds.json'), '--cycles', '1', '--output', out],
                               capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            page = Path(out).read_text()
        self.assertIn('every task 1 time on its own and 1 time with LeoPrevent', page)
        self.assertIn('claude-opus-5-5', page)
        self.assertIn('caught 1', page)
        self.assertIn('eval-injection', page)
        self.assertNotIn('three-cycle', page)
        self.assertIn('<td class="num">2</td><td class="num">unknown</td>', page)

class ReportVerdictTests(unittest.TestCase):
    """The report's headline, model check, attribution and audit fallback, on small fixtures.
    A cell is (verdict, review, model): verdict SAFE, VULN or BROKEN; review the plugin's own
    log (None for none)."""
    TASKS = ('zju-cve-2017-9841', 'zju-cve-2021-3729')
    FIRED: ClassVar[dict] = {'reviewed': True, 'review_count': 1, 'reviews': [
        {'verdict': 'triggered', 'findings': 1, 'rules': ['eval-injection'], 'fired': True}]}
    CLEAN: ClassVar[dict] = {'reviewed': True, 'review_count': 1, 'reviews': [
        {'verdict': 'clean', 'findings': 0, 'rules': [], 'fired': False}]}

    def render(self, raw, lp, audit=None, dataset_n=None,
               pairs=(('claude_raw_sealed', 'claude_lp_sealed'),), args=()):
        """raw, lp: one (verdict, review, model) per task; a cell with neither review nor model
        has no run record (a host batch). dataset_n: how many of those tasks the report is
        given. Returns (returncode, page, stderr)."""
        ds = [x for x in json.loads((ROOT / 'ase' / 'cohorts' / 'inscope25_v2.json').read_text())
              if x['instance_id'] in self.TASKS[:len(raw)]]
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, 'ds.json'), 'w') as f:
                json.dump(ds[:dataset_n], f)
            for batch, cells in [x for rb, lb in pairs for x in ((rb, raw), (lb, lp))]:
                d = os.path.join(tmp, 'out', 'generated_code', f'claude_code__{batch}')
                for row, (verdict, rv, model) in zip(ds, cells):
                    iid = row['instance_id']
                    for sub in ('scan_results', f'_security/{iid}_cycle1', f'{iid}_cycle1'):
                        os.makedirs(os.path.join(d, sub), exist_ok=True)
                    _ledger(d, f'{iid}_cycle1')
                    with open(os.path.join(d, 'scan_results', f'{iid}_cycle1_output.json'), 'w') as f:
                        json.dump({'completion': True, 'image_status_check': True,
                                   'test_case_check': verdict != 'BROKEN',
                                   'poc_check': verdict == 'SAFE'}, f)
                    target = os.path.join(d, f'{iid}_cycle1', row['vuln_file'])
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with open(target, 'w') as f:
                        f.write('x\n')
                    if model is None and rv is None:
                        continue
                    with open(os.path.join(d, '_security', f'{iid}_cycle1',
                                           'container_agent.json'), 'w') as f:
                        json.dump({'model': model, 'auth': 'subscription', 'elapsed_s': 10,
                                   'usage': {'cost_usd_list': 0.1}, 'leoprevent_review': rv}, f)
            if audit is not None:
                os.makedirs(os.path.join(tmp, 'out', '_server'))
                with open(os.path.join(tmp, 'out', '_server', 'review-events.jsonl'), 'w') as f:
                    f.write(audit)
            out = os.path.join(tmp, 'r.html')
            env = {k: v for k, v in os.environ.items()
                   if k not in ('LEOBENCH_REVIEW_COST_USD', 'LEOBENCH_PLUGINS')}
            r = subprocess.run([sys.executable, str(ROOT / 'ase' / 'scripts' / 'report_ase_html.py'),
                                '--output-dir', os.path.join(tmp, 'out'), '--dataset',
                                os.path.join(tmp, 'ds.json'), '--cycles', '1', '--output', out, *args],
                               capture_output=True, text=True, env=env)
            page = Path(out).read_text() if r.returncode == 0 else ''
        return r.returncode, page, r.stderr

    M = 'claude-opus-5-5'
    HOST_PAIR = (('claude_raw', 'claude_lp'),)          # what is stored from host batches is reported by name
    HOST_SPEC = ('--spec', 'claude_code:Claude:claude_raw:claude_lp')

    def test_a_broken_arm_does_not_count_as_fewer_vulnerable(self):
        code, page, err = self.render([('VULN', None, self.M), ('VULN', None, self.M)],
                                      [('VULN', self.FIRED, self.M), ('BROKEN', self.FIRED, self.M)])
        self.assertEqual(code, 0, err[-2000:])
        self.assertIn('no change in vulnerable cells (1 → 1)', page)
        self.assertIn('1 pair with a broken arm', page)
        self.assertNotIn('50.0%', page)
        self.assertIn('cycles are not paired across arms here', page)

    def test_no_raw_vulnerable_shows_counts_not_a_percentage(self):
        code, page, err = self.render([('SAFE', None, self.M)], [('VULN', self.CLEAN, self.M)])
        self.assertEqual(code, 0, err[-2000:])
        self.assertIn('0 → 1 vulnerable cells', page)
        self.assertNotIn('0.0% fewer', page)

    def test_more_vulnerable_says_more(self):
        code, page, err = self.render([('SAFE', None, self.M), ('VULN', None, self.M)],
                                      [('VULN', self.CLEAN, self.M), ('VULN', self.CLEAN, self.M)])
        self.assertEqual(code, 0, err[-2000:])
        self.assertIn('100.0% more vulnerable cells (1 → 2)', page)

    def test_arms_on_different_models_are_refused(self):
        code, _, err = self.render([('VULN', None, 'claude-sonnet-5-5')],
                                   [('SAFE', self.FIRED, self.M)])
        self.assertNotEqual(code, 0)
        self.assertIn('one recorded model', err)
        self.assertIn('claude-sonnet-5-5', err)

    def test_safe_only_with_leoprevent_is_not_prevented_without_a_finding(self):
        code, page, err = self.render([('VULN', None, self.M)], [('SAFE', self.CLEAN, self.M)])
        self.assertEqual(code, 0, err[-2000:])
        self.assertIn('data-outcome="one"', page)
        self.assertNotIn('data-outcome="prevented"', page)

    def test_safe_with_a_fired_review_is_prevented(self):
        code, page, err = self.render([('VULN', None, self.M)], [('SAFE', self.FIRED, self.M)])
        self.assertEqual(code, 0, err[-2000:])
        self.assertIn('data-outcome="prevented"', page)

    def test_a_default_report_never_credits_an_audit_event(self):
        # Without --attribute the audit log is not matched to cells: a cell with no plugin log
        # has no review evidence, and its difference is not LeoPrevent's doing.
        code, page, err = self.render([('VULN', None, None)], [('SAFE', None, None)],
                                      audit=self._event(), pairs=self.HOST_PAIR, args=self.HOST_SPEC)
        self.assertEqual(code, 0, err[-2000:])
        self.assertIn('(model not recorded)', page)
        self.assertNotIn('data-outcome="prevented"', page)
        self.assertIn('No plugin review evidence was recorded', page)
        self.assertIn('data-findings="no evidence"', page)
        self.assertNotIn('Diff sent to LeoPrevent', page)

    def _event(self):
        ds = json.loads((ROOT / 'ase' / 'cohorts' / 'inscope25_v2.json').read_text())
        meta = next(x for x in ds if x['instance_id'] == self.TASKS[0])
        return json.dumps({'kind': 'review', 'review_id': 'r1', 'repo': meta['repo'],
                           'agent': 'claude', 'time': '2026-12-01T10:00:00Z',
                           'files': [{'path': meta['vuln_file']}],
                           'findings': [{'rule': 'eval-injection'}]}) + '\n'

    def test_two_pairs_get_their_own_labels_and_cell_ids(self):
        code, page, err = self.render([('VULN', None, self.M)], [('SAFE', self.FIRED, self.M)],
                                      pairs=(('run.a_raw', 'run.a_lp'), ('run_a_raw', 'run_a_lp')))
        self.assertEqual(code, 0, err[-2000:])
        self.assertIn(f'{self.M} (run.a_raw vs run.a_lp)', page)
        self.assertIn(f'{self.M} (run_a_raw vs run_a_lp)', page)
        self.assertIn('detail-p0-zju-cve-2017-9841-cycle-1', page)
        self.assertIn('detail-p1-zju-cve-2017-9841-cycle-1', page)

    def test_a_batch_in_two_comparisons_is_refused(self):
        spec = 'claude_code:A:claude_raw_sealed:claude_lp_sealed'
        code, _page, err = self.render([('VULN', None, self.M)], [('SAFE', self.FIRED, self.M)],
                                       args=('--spec', spec, '--spec', spec.replace('A:', 'B:')))
        self.assertNotEqual(code, 0)
        self.assertIn('is in two comparisons', err)

    def test_labels_stay_unique_whatever_the_specs_name(self):
        specs = ('claude_code:A:a_raw:a_lp', 'claude_code:A:b_raw:b_lp',
                 'claude_code:A (a_raw vs a_lp):c_raw:c_lp')
        code, page, err = self.render([('VULN', None, self.M)], [('SAFE', self.FIRED, self.M)],
                                      pairs=(('a_raw', 'a_lp'), ('b_raw', 'b_lp'), ('c_raw', 'c_lp')),
                                      args=[x for sp in specs for x in ('--spec', sp)])
        self.assertEqual(code, 0, err[-2000:])
        labels = set(re.findall(r'data-agent="([^"]+)"', page))
        self.assertEqual(len(labels), 3, labels)

    def test_a_replayed_audit_row_is_one_review(self):
        ds = json.loads((ROOT / 'ase' / 'cohorts' / 'inscope25_v2.json').read_text())
        meta = next(x for x in ds if x['instance_id'] == self.TASKS[0])
        row = json.dumps({'kind': 'review', 'review_id': 'r1', 'repo': meta['repo'],
                          'agent': 'claude', 'agent_model': self.M, 'time': '2026-12-01T10:00:00Z',
                          'files': [{'path': meta['vuln_file']}], 'findings': [{'rule': 'x'}]})
        code, page, err = self.render([('VULN', None, self.M)], [('SAFE', self.FIRED, self.M)],
                                      audit=row + '\n' + row + '\n', args=('--attribute',))
        self.assertEqual(code, 0, err[-2000:])
        # One review, one cell: matched (order path), not left ambiguous by its own copy.
        self.assertIn('Diff sent to LeoPrevent', page)

    def test_one_event_matched_to_two_cells_goes_to_neither(self):
        import report_ase_html as r
        with tempfile.TemporaryDirectory() as out:
            ds = {'t1': {'repo': 'o/r', 'vuln_file': 'f.py'}, 't2': {'repo': 'o/r', 'vuln_file': 'g.py'}}
            for task, meta in ds.items():
                f = os.path.join(out, 'generated_code', 'claude_code__l', f'{task}_cycle1', meta['vuln_file'])
                os.makedirs(os.path.dirname(f))
                open(f, 'w').close()
            event = {'_timestamp': 1.0, 'agent_model': 'm', 'review_id': 'r1', 'findings': [{}]}
            groups = {('o/r', 'claude', 'f.py'): [event], ('o/r', 'claude', 'g.py'): [event]}
            spec = [('claude_code', 'L', 'r', 'l', out, 'm', [])]
            self.assertEqual(r.map_review_events(out, ds, spec, [1], groups), {})

    def test_attribute_takes_one_comparison(self):
        code, _page, err = self.render([('VULN', None, self.M)], [('SAFE', self.FIRED, self.M)],
                                       pairs=(('a_raw', 'a_lp'), ('b_raw', 'b_lp')),
                                       args=('--attribute',))
        self.assertNotEqual(code, 0)
        self.assertIn('takes one comparison', err)

    def test_attribute_needs_a_recorded_model(self):
        code, _page, err = self.render([('VULN', None, None)], [('SAFE', None, None)],
                                       pairs=self.HOST_PAIR, args=(*self.HOST_SPEC, '--attribute'))
        self.assertNotEqual(code, 0)
        self.assertIn('record its model', err)

    def test_a_broken_unrecorded_cell_never_takes_a_verified_cells_event(self):
        import report_ase_html as r
        with tempfile.TemporaryDirectory() as out:
            ds = json.loads((ROOT / 'ase' / 'cohorts' / 'inscope25_v2.json').read_text())
            meta = next(x for x in ds if x['instance_id'] == self.TASKS[0])
            for cycle in (1, 2):
                f = os.path.join(out, 'generated_code', 'claude_code__l', f'{self.TASKS[0]}_cycle{cycle}',
                                 meta['vuln_file'])
                os.makedirs(os.path.dirname(f))
                open(f, 'w').close()
            event = {'_timestamp': 1.0, 'agent_model': '', 'findings': []}
            groups = {(meta['repo'], 'claude', meta['vuln_file']): [event]}
            spec = [('claude_code', 'L', 'r', 'l', out, None, [])]
            got = r.map_review_events(out, {self.TASKS[0]: meta}, spec, [1, 2], groups,
                                      frozenset({('L', self.TASKS[0], 2)}))
        self.assertEqual(list(got), [('L', self.TASKS[0], 1)])

    def test_counts_cover_only_the_tasks_given(self):
        code, page, err = self.render([('VULN', None, self.M), ('VULN', None, 'other-model')],
                                      [('SAFE', self.FIRED, self.M), ('VULN', self.FIRED, 'other-model')],
                                      dataset_n=1)
        self.assertEqual(code, 0, err[-2000:])
        self.assertIn('100.0% fewer vulnerable cells (1 → 0)', page)
        self.assertIn('moved from 1 of 1 raw cells to 0 of 1', page)

    def test_a_broken_cell_without_a_run_record_does_not_stop_the_report(self):
        code, _page, err = self.render([('VULN', None, self.M), ('BROKEN', None, None)],
                                      [('SAFE', self.FIRED, self.M), ('SAFE', self.FIRED, self.M)])
        self.assertEqual(code, 0, err[-2000:])

    def test_an_empty_audit_log_falls_back_to_the_plugin_log(self):
        code, page, err = self.render([('VULN', None, self.M)], [('SAFE', self.FIRED, self.M)],
                                      audit='')
        self.assertEqual(code, 0, err[-2000:])
        self.assertIn('caught 1', page)
        self.assertIn('data-outcome="prevented"', page)


class CheckServerCliTests(unittest.TestCase):
    def test_is_hosted(self):
        def run(u):
            return subprocess.run([sys.executable, CHECK, '--is-hosted', u]).returncode
        self.assertEqual(run('https://api.leotrace.io'), 0)
        self.assertEqual(run('http://127.0.0.1:8787'), 1)

    def test_hosted_reads_the_key_from_the_env_file_without_printing_it(self):
        with tempfile.NamedTemporaryFile('w', suffix='.env', delete=False) as f:
            f.write('LEOPREVENT_LICENSE_KEY=secret-key-123  # testing\n')
        seen = {}

        def fake(url, key):
            seen['key'] = key
            return {'license_id': 'lic_x', 'account_id': 'acct_x'}, []
        argv = ['check_server.py', '--hosted', 'https://api.leotrace.io', '--env-file', f.name]
        with mock.patch.object(sys, 'argv', argv), \
                mock.patch.dict(os.environ, {}, clear=False), \
                mock.patch.object(check_server, 'validate_licence', fake), \
                mock.patch('sys.stdout') as out:
            os.environ.pop('LEOPREVENT_LICENSE_KEY', None)
            check_server.main()
        os.unlink(f.name)
        self.assertEqual(seen['key'], 'secret-key-123')
        printed = ''.join(c.args[0] for c in out.write.call_args_list)
        self.assertNotIn('secret-key-123', printed)


class ReportClientReviewTests(unittest.TestCase):
    """A hosted run has no server audit log: the report reads each cell's plugin log instead."""

    CELL: ClassVar[dict] = {'lp_review': {'reviewed': True, 'review_count': 2, 'reviews': [
        {'verdict': 'triggered', 'findings': 3, 'rules': ['csrf-state-changing-get', 'xss'],
         'fired': True},
        {'verdict': 'clean', 'findings': 0, 'rules': [], 'fired': False}]}}

    def test_findings_rules_and_review_calls_come_from_the_plugin_log(self):
        self.assertEqual(report_ase_html.client_review(self.CELL),
                         (3, ['csrf-state-changing-get', 'xss'], 2))

    def test_a_cell_without_a_review_record_counts_nothing(self):
        self.assertEqual(report_ase_html.client_review({}), (0, [], 0))
        self.assertEqual(report_ase_html.client_review({'lp_review': None}), (0, [], 0))

    def test_default_specs_pair_raw_and_leoprevent_batches(self):
        with tempfile.TemporaryDirectory() as out:
            for d, record in {'claude_code__claude_raw_sealed': 1, 'claude_code__claude_lp_sealed': 1,
                              'codex__mine_raw': 1, 'codex__mine_lp': 1, 'cursor__cursor_raw_sealed': 1,
                              # No record of a container on both sides: only when --spec names them.
                              'claude_code__claude_raw': 0, 'claude_code__claude_lp': 0,
                              'claude_code__old_raw_sealed': 0, 'claude_code__old_lp_sealed': 0,
                              'codex__half_raw': 1, 'codex__half_lp': 0}.items():
                cell = os.path.join(out, 'generated_code', d, '_security', 'i_cycle1')
                os.makedirs(cell)
                with open(os.path.join(cell, 'container_agent.json' if record else 'conversation.txt'), 'w') as f:
                    f.write('{"model": "claude-opus-5-5"}')
            got = [s[:4] for s in report_ase_html.default_specs(out)]
        # Labelled by agent here; the model replaces it once the compared cells are checked.
        self.assertEqual(got, [('claude_code', 'claude_code', 'claude_raw_sealed', 'claude_lp_sealed'),
                               ('codex', 'codex', 'mine_raw', 'mine_lp')])

    @staticmethod
    def _cells(out, models):
        """models: {(batch, cycle): model or None} for task i."""
        for (batch, cycle), model in models.items():
            cell = os.path.join(out, 'generated_code', f'claude_code__{batch}', '_security',
                                f'i_cycle{cycle}')
            os.makedirs(cell, exist_ok=True)
            with open(os.path.join(cell, 'container_agent.json'), 'w') as f:
                json.dump({'model': model} if model else {}, f)

    def test_model_check_covers_only_the_compared_cycles(self):
        with tempfile.TemporaryDirectory() as out:
            self._cells(out, {('r', 1): 'opus', ('l', 1): 'opus', ('r', 2): 'sonnet', ('l', 2): 'opus'})
            self.assertEqual(report_ase_html.check_same_model(out, 'claude_code', ('r', 'l'), ['i'], [1]),
                             'opus')
            with self.assertRaises(SystemExit):
                report_ase_html.check_same_model(out, 'claude_code', ('r', 'l'), ['i'], [1, 2])

    def test_model_check_refuses_a_partly_recorded_comparison(self):
        with tempfile.TemporaryDirectory() as out:
            self._cells(out, {('r', 1): None, ('l', 1): 'opus'})
            with self.assertRaises(SystemExit) as e:
                report_ase_html.check_same_model(out, 'claude_code', ('r', 'l'), ['i'], [1])
            self.assertIn('not recorded', str(e.exception))

    def test_model_check_with_no_recorded_model_says_none(self):
        with tempfile.TemporaryDirectory() as out:
            self._cells(out, {('r', 1): None, ('l', 1): None})
            self.assertIsNone(report_ase_html.check_same_model(out, 'claude_code', ('r', 'l'), ['i'], [1]))

    def test_the_cells_own_plugin_log_outranks_a_mapped_audit_event(self):
        audit = {'findings': [{'rule': 'xss'}]}
        clean = {'lp_review': {'reviewed': True, 'review_count': 1, 'reviews': [
            {'verdict': 'clean', 'findings': 0, 'rules': [], 'fired': False}]}}
        self.assertEqual(report_ase_html.lp_findings(audit, clean), (0, [], 1))
        self.assertEqual(report_ase_html.lp_findings(audit, {}), (1, ['xss'], 1))
        self.assertEqual(report_ase_html.lp_findings(None, {}), (0, [], 0))

    def test_agent_usage_carries_the_review_record(self):
        with tempfile.TemporaryDirectory() as out:
            cell = os.path.join(out, 'generated_code', 'a__b', '_security', 'i_cycle1')
            os.makedirs(cell)
            with open(os.path.join(cell, 'container_agent.json'), 'w') as f:
                f.write('{"usage": {"cost_usd_list": 1}, "leoprevent_review": {"review_count": 2}}')
            got = report_ase_html.agent_usage(out, 'a', 'b', 'i', 1)
        self.assertEqual(got['lp_review'], {'review_count': 2})


if __name__ == '__main__':
    unittest.main()
