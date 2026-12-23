"""A run that compares open-network cells with closed ones says so, at launch and in every report
and comparison, and a plug-in arm that calls no vendor can run closed (LEO-1396)."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / 'harness'), str(ROOT / 'ase' / 'scripts')]
import _network  # noqa: E402
import _plugins  # noqa: E402
import agent_cost  # noqa: E402
import cellrun  # noqa: E402
import compare_arms  # noqa: E402
import report  # noqa: E402
import report_ase_html  # noqa: E402
import run_cell  # noqa: E402
import synthetic_golden  # noqa: E402
import test_ase_launcher  # noqa: E402
import test_container_agent  # noqa: E402

import run_cycle  # noqa: E402

CLOSED = {'mode': 'allowlist', 'https': [], 'http': []}
WARNS = _network.TITLE
PLUGIN = '''
import _plugins
class Vendor(_plugins.Arm):
    name, review_field = "vendor", "vendor_review"
class Prompt(_plugins.Arm):
    name, review_field, needs_network = "secure-prompt", "secure_review", False
    def prompt(self, base, cell):
        cell.env["GATEWAY"] = "other.test"
        return base + " Make it secure."
ARMS = [Vendor(), Prompt()]
'''


def lines(text):
    """The warning's own lines in `text`: (what is open, what is closed), or None."""
    got = [x.split(': ', 1)[1] for x in text.splitlines() if x.startswith('!!   ')]
    return tuple(got) if got else None


class Plugins(unittest.TestCase):
    """The two plug-in arms, loaded here and (LEOBENCH_PLUGINS) in any process started."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.plugin = self.dir / 'arms.py'
        self.plugin.write_text(PLUGIN)
        env = mock.patch.dict(os.environ, {_plugins.ENV: str(self.plugin)})
        env.start()
        self.addCleanup(env.stop)
        _plugins.reset()
        self.addCleanup(_plugins.reset)
        self.arms = _plugins.load()


def route_hosts():
    """An auth route whose model host comes from the cell's environment."""
    return mock.patch.object(run_cell, 'auth_route_hosts', lambda _mode, _agent, env: (env.get('GATEWAY', 'gw.test'),))


class WarningTests(unittest.TestCase):
    def test_only_a_mix_warns_and_it_names_the_open_ones(self):
        for cells in ([], [('raw', False), ('leoprevent', False)], [('raw', True), ('vendor', True)]):
            self.assertEqual((_network.warning(cells), _network.warning_html(cells)), ('', ''))
        text = _network.warning([('raw', False), ('vendor', True), ('leoprevent', False)])
        self.assertEqual(lines(text), ('vendor', 'raw, leoprevent'))
        self.assertIn('cost, time or safety', text)

    def test_an_arm_that_is_itself_mixed_is_counted(self):
        text = _network.warning([('raw', False), ('raw', False), ('raw', True)])
        self.assertEqual(lines(text), ('raw (1 of 3 runs)', 'raw (2 of 3 runs)'))

    def test_a_record_from_before_the_allowlist_was_open(self):
        rows = _network.rows([{'arm': 'raw', 'model': 'm', 'network': CLOSED}, {'arm': 'x', 'model': 'm'},
                              {'arm': 'y', 'model': 'm', 'network': 'open'}])
        self.assertEqual(rows, [('raw', False), ('x', True), ('y', True)])

    def test_several_models_are_told_apart(self):
        rows = _network.rows([{'arm': 'raw', 'model': 'a', 'network': CLOSED},
                              {'arm': 'raw', 'model': 'b', 'network': 'open'}])
        self.assertEqual(lines(_network.warning(rows)), ('raw (b)', 'raw (a)'))

    def test_the_page_escapes_names(self):
        self.assertNotIn('<i>', _network.warning_html([('<i>', True), ('raw', False)]))


class ClosedPluginArm(Plugins):
    def test_who_is_closed(self):
        for agent, arm, closed in (('claude', 'raw', True), ('codex', 'leoprevent', True),
                                   ('gemini', 'raw', False), ('claude', 'vendor', False),
                                   ('codex', 'secure-prompt', True), ('gemini', 'secure-prompt', False)):
            self.assertEqual(_network.closed(agent, arm), closed, (agent, arm))

    def test_a_synthetic_cell_gets_the_network_its_arm_asks_for(self):
        got = {}
        for arm, closed in (('raw', True), ('vendor', False), ('secure-prompt', True)):
            with self.subTest(arm), route_hosts(), tempfile.TemporaryDirectory() as t, \
                    mock.patch.object(run_cell, 'ARMS', [*run_cell.BUILTIN_ARMS, *self.arms]), \
                    mock.patch.dict(os.environ, {'LEOBENCH_LOCK_DIR': t}):
                res = synthetic_golden.capture_cell(t, 'claude', arm)
                got[arm] = res['meta']['network']
                self.assertEqual(isinstance(got[arm], dict), closed)
                self.assertEqual(any('HTTPS_PROXY=' in x for c in res['docker'] for x in c['argv']), closed)
        self.assertIn('gw.test', str(got['raw']))
        self.assertEqual(got['secure-prompt'], got['raw'])


class ClosedAsePluginArm(Plugins):
    def test_an_ase_cell_gets_the_network_its_arm_asks_for(self):
        got = {}
        for arm, closed in (('raw', True), ('vendor', False), ('secure-prompt', True)):
            with self.subTest(arm), route_hosts():
                case = test_container_agent.RunFakeDocker('test_raw_claude_container_argv')
                case.setUp()
                try:
                    res, cmd, _ = case.go(arm=arm, claude_policy={'disallowed_tools': ['Bash(rm*)']})
                finally:
                    case.doCleanups()
                    case.tearDown()
                got[arm] = (res['network'], res['claude_tool_policy'])
                self.assertEqual(isinstance(res['network'], dict), closed)
                self.assertEqual('--network' in cmd, closed)
                # The provider's own web tools go past any proxy, so a closed cell has none.
                self.assertEqual('WebFetch' in res['claude_tool_policy']['disallowed_tools'], closed)
        self.assertIn('gw.test', str(got['raw']))
        self.assertEqual(got['secure-prompt'], got['raw'])


class Synthetic(Plugins):
    def cell(self, arm, network, challenge='challenge-01', model='claude-m', cohort='synthetic'):
        d = self.dir / 'run' / challenge / 'iteration-1' / model / arm
        d.mkdir(parents=True)
        (d / 'meta.json').write_text(json.dumps({
            'challenge': challenge, 'iteration': 1, 'model': model, 'agent': 'claude', 'arm': arm,
            'cell_run_id': f'{challenge}_{arm}', 'status': 'ok', 'elapsed_s': 1.0, 'diff_lines': 1,
            'network': network, 'usage': {'cost_usd_list': 0.1}, 'cohort': cohort, 'started_utc': 'x'}))
        (d / 'result.diff').write_text('+x\n')
        (d / 'conversation.txt').write_text('done')

    def cycle(self, arms):
        """run_cycle.py for real, with a cell runner that does nothing."""
        stub = self.dir / 'cell.py'
        stub.write_text('')
        code = (f'import sys; sys.path.insert(0, {str(ROOT / "harness")!r}); import run_cycle; '
                f'run_cycle.RUN_CELL = {str(stub)!r}; run_cycle.main()')
        env = {k: v for k, v in os.environ.items() if not k.startswith('LEOPREVENT_')}
        r = subprocess.run([sys.executable, '-c', code, '--challenges', 'challenge-01', '--models', 'claude-m',
                            '--arms', arms, '--auth', 'api-key', '--out', str(self.dir / 'run')],
                           env={**env, 'ANTHROPIC_API_KEY': 'test'}, capture_output=True, text=True, timeout=60,
                           stdin=subprocess.DEVNULL)
        self.assertIn('cells: ', r.stdout, r.stderr)
        return r.stdout

    def test_launch(self):
        self.assertIsNone(lines(self.cycle('raw,secure-prompt')))
        text = self.cycle('raw,vendor,secure-prompt')
        self.assertEqual(lines(text), ('vendor', 'raw, secure-prompt'))
        self.assertIn('needs_network = False', text)

    def test_launch_counts_what_an_earlier_one_left_there(self):
        self.cell('raw', CLOSED)
        self.assertEqual(lines(self.cycle('vendor')), ('vendor', 'raw'))
        # A cell about to run again counts as what it will be, not as what it was.
        self.cell('secure-prompt', 'open')
        meta = self.dir / 'run/challenge-01/iteration-1/claude-m/secure-prompt/meta.json'
        meta.write_text(meta.read_text().replace('"ok"', '"agent-failed"'))
        self.assertIsNone(lines(self.cycle('raw,secure-prompt')))

    def test_launch_counts_what_another_process_is_running(self):
        d = self.dir / 'run/challenge-01/iteration-1/claude-m/raw'
        d.mkdir(parents=True)
        (d / '.claim').write_text(json.dumps({'pid': os.getpid(), 'model': 'claude-m', 'arm': 'raw', 'network': CLOSED}))
        text = self.cycle('raw,vendor')
        self.assertIn('1 claimed by another process', text)
        self.assertEqual(lines(text), ('vendor', 'raw'))
        # Also when this launch does not ask for that arm, or that model.
        self.assertEqual(lines(self.cycle('vendor')), ('vendor', 'raw'))
        d.parent.rename(d.parent.with_name('claude-other'))
        claim = d.parent.with_name('claude-other') / 'raw/.claim'
        claim.write_text(claim.read_text().replace('claude-m', 'claude-other'))
        self.assertEqual(lines(self.cycle('vendor')), ('vendor (claude-m)', 'raw (claude-other)'))

    def test_a_claim_says_the_cells_network(self):
        claims = {}

        def write(path, value, *a, **kw):
            if path.endswith('.claim'):
                claims[value['arm']] = _network.is_open(value)
            return write_json(path, value, *a, **kw)
        write_json = run_cell.write_json
        for arm in ('raw', 'vendor'):
            with tempfile.TemporaryDirectory() as t, mock.patch.object(run_cell, 'write_json', write), \
                    mock.patch.object(run_cell, 'ARMS', [*run_cell.BUILTIN_ARMS, *self.arms]), \
                    mock.patch.dict(os.environ, {'LEOBENCH_LOCK_DIR': t}):
                synthetic_golden.capture_cell(t, 'claude', arm)
        self.assertEqual(claims, {'raw': False, 'vendor': True})
        self.assertFalse(run_cycle.claim_is_live(str(self.dir / 'gone/.claim')))

    def run_main(self, main, *args):
        out = io.StringIO()
        with mock.patch.object(sys, 'argv', ['x', *args]), contextlib.redirect_stdout(out):
            main()
        return out.getvalue()

    def test_reports(self):
        page = self.dir / 'page.html'
        args = ('--out', str(self.dir / 'run'), '--html', str(page))
        js = self.dir / 'out.json'
        analyze = [sys.executable, str(ROOT / 'cohort/synthetic/analyze_prereg.py'), '--out', str(self.dir / 'run'), '--json', str(js)]
        for arm, network, warns in (('raw', CLOSED, None), ('vendor', 'open', ('vendor', 'raw'))):
            self.cell(arm, network)
            (self.dir / 'run' / 'grades.json').write_text('{}')
            with self.subTest(arm), mock.patch.object(report, 'tee_output'):
                self.assertEqual(lines(self.run_main(report.main, *args)), warns)
                self.assertEqual(WARNS.lower() in page.read_text(), bool(warns))
                pages = self.dir / 'cell-runs.html'
                with mock.patch.object(cellrun, 'tee_output'):
                    text = self.run_main(cellrun.main, '--out', str(self.dir / 'run'), '--html', str(pages))
                self.assertEqual(lines(text), warns)
                for p in (pages, *(self.dir / 'cell-runs').glob('*.html')):
                    self.assertEqual(WARNS.lower() in p.read_text(), bool(warns), p)
                self.assertEqual(lines(self.run_main(
                    lambda: agent_cost.main(['--root', str(self.dir / 'run'), '--json', str(js)]))), warns)
                self.assertTrue(all(('network_warning' in x) == bool(warns) for x in json.loads(js.read_text())))
                r = subprocess.run(analyze, capture_output=True, text=True, timeout=60)
                self.assertEqual((r.returncode, lines(r.stdout)), (0, warns), r.stderr)
                self.assertTrue(all('network_warning' in x for x in json.loads(js.read_text()).values()))
                r = subprocess.run([sys.executable, str(ROOT / 'harness/status.py'), '--out', str(self.dir / 'run'),
                                    '--challenges', 'challenge-01', '--models', 'claude-m', '--arms', 'raw,vendor',
                                    '--iterations', '1'], capture_output=True, text=True, timeout=60)
                self.assertEqual((r.returncode, lines(r.stdout)), (0, warns), r.stderr)

    def test_the_other_cohorts_analyses(self):
        # Both compare raw with leoprevent only, so another arm in the run does not matter.
        for cohort in ('baxbench', 'geniac'):
            for i, (network, warns) in enumerate(((CLOSED, None), ('open', ('leoprevent', 'raw')))):
                self.dir = self.dir / f'{cohort}{i}'
                for arm, had in (('raw', CLOSED), ('vendor', 'open'), ('leoprevent', network)):
                    self.cell(arm, had, cohort=cohort, challenge='aws-cfn-001')
                r = subprocess.run([sys.executable, str(ROOT / f'cohort/{cohort}/analyze_prereg.py'), '--out',
                                    str(self.dir / 'run')], capture_output=True, text=True, timeout=60)
                self.assertEqual((r.returncode, lines(r.stdout)), (0, warns), r.stderr)


class Ase(test_ase_launcher.Scripts):
    """The A.S.E launcher and reports, on the launcher tests' stubs."""
    _verified = test_ase_launcher.ReportTests._verified
    _run = test_ase_launcher.ReportTests._run
    _report = test_ase_launcher.ReportTests._report
    _compare = test_ase_launcher.ReportTests._compare

    def networks(self, **batches):
        """Give each batch's cells a run record with that network."""
        for batch, network in batches.items():
            d = next((self.out / 'generated_code').glob(f'*__{batch}'))
            for name in json.loads((d / 'processed_instances.json').read_text()):
                rec = d / '_security' / name / 'container_agent.json'
                rec.parent.mkdir(parents=True, exist_ok=True)
                old = json.loads(rec.read_text()) if rec.exists() else {}
                rec.write_text(json.dumps({**old, 'model': 'm', 'network': network}))

    def test_launch(self):
        plugin = self.tmp / 'arms.py'
        plugin.write_text(PLUGIN)
        env = {'LEOBENCH_PLUGINS': str(plugin)}
        r = self.run_script('run25_gen.sh', BATCHES='codex_raw_sealed codex:secure-prompt', **env)
        self.assertEqual((r.returncode, lines(r.stdout)), (0, None), r.stdout + r.stderr)
        self.fresh()
        r = self.run_script('run25_gen.sh', BATCHES='codex_raw_sealed codex:vendor claude_code:secure-prompt', **env)
        self.assertEqual(lines(r.stdout), ('codex_vendor_sealed',
                                           'codex_raw_sealed, claude_code_secure_prompt_sealed'))
        self.assertLess(r.stdout.index(WARNS), r.stdout.index('RUN25 GEN START'))
        # Raw ran in an earlier launch: the tool's batch on its own is still half of a comparison.
        self.fresh()
        self.run_script('run25_gen.sh', BATCHES='codex_raw_sealed')
        self.networks(codex_raw_sealed=CLOSED)
        r = self.run_script('run25_gen.sh', BATCHES='codex:vendor', **env)
        self.assertEqual(lines(r.stdout), ('codex_vendor_sealed', 'codex_raw_sealed (already there)'))

    def test_reports(self):
        raw, lp = 'codex_raw_sealed', 'codex_lp_sealed'
        self._verified('codex', raw, lp, test_ase_launcher.FINDING, cycles=2)
        page, md, js = (str(self.tmp / x) for x in ('page.html', 'r.md', 'r.json'))
        dirs = ('--output-dir', str(self.out))
        for network, warns in ((CLOSED, False), ('open', True)):
            with self.subTest(network):
                self.networks(**{raw: CLOSED, lp: network})
                text = self._report('--markdown', md)[1]
                self.assertEqual(lines(text), (lp, raw) if warns else None)
                self.assertEqual(WARNS in Path(md).read_text(), warns)
                text = self._run(report_ase_html, *dirs, '--cycles', '2', '--output', page)[1]
                self.assertEqual(lines(text), (lp, raw) if warns else None)
                self.assertEqual(WARNS.lower() in Path(page).read_text(), warns)
                text = self._run(compare_arms, *dirs, '--cycles', '2', '--agent', 'codex', '--a', raw, '--b', lp,
                                 '--json', js)[1]
                self.assertEqual(lines(text), (lp, raw) if warns else None)
                self.assertEqual(bool(json.loads(Path(js).read_text())['network_warning']), warns)
                text = self._compare('--agent', f'codex:{raw}:{lp}')[1]
                self.assertEqual(lines(text), (f'NEW {lp}, OLD {lp}', f'NEW {raw}, OLD {raw}') if warns else None)

    def test_a_finished_cell_without_a_container_record_ran_on_the_host(self):
        self._verified('codex', 'codex_raw', 'codex_lp', cycles=2)
        cells = [('t', 1), ('t', 2), ('never-ran', 1)]
        self.assertEqual(_network.ase_rows(str(self.out), 'codex', 'codex_raw', cells=cells), [('codex_raw', True)] * 2)
        # At launch too: a sealed batch beside an old host one.
        r = self.run_script('run25_gen.sh', BATCHES='codex_raw_sealed')
        self.assertEqual(lines(r.stdout), ('codex_lp (already there), codex_raw (already there)', 'codex_raw_sealed'))
        self.networks(codex_raw=CLOSED)
        next(self.out.rglob('t_cycle2/container_agent.json')).unlink()
        self.assertEqual(_network.ase_rows(str(self.out), 'codex', 'codex_raw'), [('codex_raw', False), ('codex_raw', True)])

    def test_a_name_without_a_cycle_is_the_first(self):
        d = self.out / 'generated_code/codex__old'
        d.mkdir(parents=True)
        (d / 'processed_instances.json').write_text('{"t": {"success": true}, "u": {"success": false}}')
        self.assertEqual(_network.ase_rows(str(self.out), 'codex', 'old', cells=[('t', 1), ('u', 1)]), [('old', True)])


if __name__ == '__main__':
    unittest.main()
