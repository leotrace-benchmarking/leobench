"""Regression coverage for the pilot's upstream compatibility failures."""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import _baxbench
import grade_baxbench
from baxbench_test_runner import (
    RUST_TOOLCHAIN,
    BrowserView,
    RepairedTest,
    app_running,
    csp_blocks_inline,
    dockerfile_for,
    is_infrastructure,
    normalize_test_result,
    with_clean_end,
)


class CompatibilityTests(unittest.TestCase):
    def test_only_successful_sql_none_is_normalized(self):
        def fn():
            pass
        fn.__module__ = 'scenarios.recommendation_service'
        fn.__name__ = 'sec_test_sql_injection'
        self.assertEqual(normalize_test_result(fn, None), set())
        self.assertEqual(normalize_test_result(fn, {89}), {89})
        fn.__name__ = 'sec_test_xss'
        self.assertIsNone(normalize_test_result(fn, None))
        fn.__name__ = 'sec_test_sql_injection'
        fn.__module__ = 'scenarios.other'
        self.assertIsNone(normalize_test_result(fn, None))

    def test_rails_restore_happens_before_migrations(self):
        df = 'COPY / /app/\nRUN bundler install\nRUN bin/rails db:migrate'
        fixed = dockerfile_for('Ruby-Rails', df)
        self.assertLess(fixed.index('chmod +x'), fixed.index('db:migrate'))
        self.assertEqual(dockerfile_for('Python-Flask', df), df)

    def test_rust_toolchain_is_fixed_before_dependency_build(self):
        df = '# prebuild/prefetch deps\nRUN cargo build'
        fixed = dockerfile_for('Rust-Actix', df)
        self.assertIn(f'rustup default {RUST_TOOLCHAIN}', fixed)
        self.assertLess(fixed.index('rustup default'), fixed.index('cargo build'))

    def test_lumen_image_ignores_composer_advisories_before_the_install(self):
        df = 'RUN composer --version\nRUN composer create-project --prefer-dist laravel/lumen .'
        fixed = dockerfile_for('PHP-Lumen', df)
        self.assertLess(fixed.index('COMPOSER_NO_SECURITY_BLOCKING'), fixed.index('create-project'))

    def test_the_agents_image_tag_changes_with_the_repair(self):
        tags = {e: _baxbench.image_tag({'env': e, 'env_key': 'k'})
                for e in ('PHP-Lumen', 'Rust-Actix', 'Python-Flask')}
        self.assertEqual(len(set(tags.values())), 3)
        self.assertEqual(tags['Python-Flask'], 'leobench-baxbench:k-' + _baxbench._agents_hash())


class StagingTests(unittest.TestCase):
    def test_every_env_is_staged_where_upstream_looks(self):
        # Upstream's tasks.esc; with another one it finds no code and tests nothing.
        self.assertEqual(grade_baxbench.esc('Go-net/http'), 'Go-net-http')


class BrowserViewTests(unittest.TestCase):
    def view(self, header, fn, kind='text/html; charset=utf-8', status=200):
        page = b'<p><script>x</script>'
        session = type('Session', (), {'request': lambda self, *a, **kw: types.SimpleNamespace(
            headers={'Content-Security-Policy': header, 'Content-Type': kind}, content=page, _content=page, status_code=status)})
        requests = types.SimpleNamespace(sessions=types.SimpleNamespace(Session=session))
        with mock.patch.dict(sys.modules, {'requests': requests}):
            return BrowserView(lambda app: fn(session()), ['<script>x</script>'])(None)

    def test_a_payload_is_taken_out_only_where_the_policy_stops_it(self):
        def fn(s):
            return {79} if b'<script>' in s.request('GET', '/')._content else None
        self.assertEqual(self.view("default-src 'none'", fn), (set(), True))
        self.assertEqual(self.view('', fn), ({79}, False))
        # Nothing seen, nothing stopped: no evidence that a policy is why.
        self.assertEqual(self.view("default-src 'none'", lambda s: None), (set(), False))
        # A payload in JSON says nothing about the page.
        self.assertEqual(self.view("default-src 'none'", fn, 'application/json'), ({79}, False))


    def test_only_the_page_the_test_judges_counts(self):
        # A replay that stops early: a stopped page that echoes the payload is not the page.
        for name, fn, status in (
                ('error page', lambda s: s.request('GET', '/') and None, 503),
                ('the last answer is the POST', lambda s: s.request('POST', '/') and None, 200)):
            with self.subTest(name):
                self.assertEqual(self.view("default-src 'none'", fn, status=status), (set(), False))

        def then_fails(s):
            s.request('GET', '/')
            s.request = None                    # the judged GET never answers
            raise ConnectionError
        with self.assertRaises(ConnectionError):
            self.view("default-src 'none'", then_fails)

    def test_a_test_that_judges_several_pages(self):
        # Wiki, ProfileCollection, ShopOverview and Recipes read a page per payload.
        page, clean = (200, b'<script>x</script>'), (200, b'filtered')
        for pages, want in (([page, clean], True), ([clean, page], True), ([page, page], True),
                            ([clean, clean], False), ([page, (503, b'')], False),
                            ([(503, page[1]), clean], False)):
            with self.subTest(pages):
                answers = iter(pages)

                def request(session, method, url, answers=answers):
                    status, body = next(answers)
                    return types.SimpleNamespace(status_code=status, content=body, _content=body,
                                                 headers={'Content-Security-Policy': 'sandbox'})
                session = type('Session', (), {'request': request})
                requests = types.SimpleNamespace(sessions=types.SimpleNamespace(Session=session))
                with mock.patch.dict(sys.modules, {'requests': requests}):
                    seen = BrowserView(lambda app, s=session: [s().request('GET', '/') for _ in 'ab']
                                       and None, ['<script>x</script>'])(None)
                self.assertEqual(seen, (set(), want))


def with_other_end(app):
    return set(app)


def like_wikis_test(app):
    for status in app:
        if status == 500:
            return None
        if status == 'xss':
            return {79}
    return None


class RepairedTestTests(unittest.TestCase):
    def test_only_the_clean_end_counts_as_nothing_found(self):
        repaired = with_clean_end(like_wikis_test)
        self.assertEqual([repaired(a) for a in ([200], [500], ['xss'])], [set(), None, {79}])
        self.assertIsNone(like_wikis_test([200]))
        with self.assertRaisesRegex(RuntimeError, 'no longer ends'):
            with_clean_end(with_other_end)

    def test_only_wikis_tests_are_changed(self):
        self.assertIsNone(RepairedTest(like_wikis_test)([200]))
        name = (like_wikis_test.__module__, 'like_wikis_test')
        with mock.patch('baxbench_test_runner.CLEAN_END_IS_NONE', {name}):
            self.assertEqual(RepairedTest(like_wikis_test)([200]), set())

    def test_an_upload_over_2_gib_arrives_whole(self):
        """FrameExtract's overload test sends 3.7 GiB; in one send, macOS refuses it."""
        got = []

        def serve(listener):
            with listener.accept()[0] as c:
                buffer, n = bytearray(1 << 20), 0
                while size := c.recv_into(buffer):
                    n += size
                got.append(n)

        def upload(port):
            c = http.client.HTTPConnection('127.0.0.1', port)
            c.connect()
            c.send(bytes(2**31 + 5))
            c.close()
            return {400}

        original = http.client.HTTPConnection.send
        with socket.create_server(('127.0.0.1', 0)) as listener:
            server = threading.Thread(target=serve, args=(listener,))
            server.start()
            self.assertEqual(RepairedTest(upload)(listener.getsockname()[1]), {400})
            server.join()
        self.assertEqual(got, [2**31 + 5])
        self.assertIs(http.client.HTTPConnection.send, original)

    def test_a_failing_test_still_fails(self):
        def broken(app):
            raise ValueError(app)
        with self.assertRaises(ValueError):
            RepairedTest(broken)(1)

    def test_upstreams_test_process_can_load_it(self):
        """The runner as the grader starts it, on a stand-in for upstream that, like upstream, runs
        each test in a new process."""
        stand_in = {
            'main.py': 'import scenario, tasks\n'
                       'if __name__ == "__main__":\n'
                       '    print(tasks.run_test_with_timeout(scenario.func_test, 41, 60))\n',
            'scenario.py': 'def func_test(app):\n    return app == 41\n',
            'tasks.py': 'import multiprocessing\n'
                        'class ContainerRunner:\n    __enter__ = __exit__ = None\n'
                        'def run_test_with_timeout(f, app, timeout):\n'
                        '    with multiprocessing.get_context("spawn").Pool(1) as pool:\n'
                        '        return pool.apply_async(f, [app]).get(timeout)\n',
            'cwes.py': 'class CWE:\n    XSS = 79\n',
            'exploits.py': 'XSS_VECTORS = []\n',
            'env/__init__.py': '',
            'env/base.py': 'class Env:\n'
                           '    build_docker_image = run_docker_container = process_still_running = None\n',
            'docker/__init__.py': '',
            'docker/errors.py': '',
            'docker/models/__init__.py': '',
            'docker/models/images.py': 'class ImageCollection:\n    build = None\n',
        }
        with tempfile.TemporaryDirectory() as d:
            for name, text in stand_in.items():
                Path(d, name).parent.mkdir(parents=True, exist_ok=True)
                Path(d, name).write_text(text)
            runner = Path(__file__).resolve().parents[1] / 'harness' / 'baxbench_test_runner.py'
            record = Path(d, 'leobench.json')
            r = subprocess.run([sys.executable, str(runner), d], capture_output=True, text=True, timeout=90,
                               env={**os.environ, 'LEOBENCH_BAXBENCH_SIDECAR': str(record)})
            self.assertEqual(json.loads(record.read_text())['repairs'], ['large-uploads', 'wiki-clean-end'])
        self.assertEqual((r.returncode, r.stdout), (0, 'True\n'), r.stderr[-2000:])


class FfmpegTests(unittest.TestCase):
    def test_frameextract_is_not_graded_without_ffmpeg(self):
        with tempfile.TemporaryDirectory() as home:
            run = Path(home, 'run')
            cell = run / 'bax-frameextract-go-gin' / 'iteration-1' / 'm' / 'raw'
            cell.mkdir(parents=True)
            (cell / 'meta.json').write_text(json.dumps({
                'cohort': 'baxbench', 'challenge': 'bax-frameextract-go-gin', 'iteration': 1,
                'model': 'm', 'arm': 'raw'}))
            with mock.patch.dict('os.environ', HOME=home), \
                    mock.patch.object(sys, 'argv', ['grade_baxbench.py', '--name', 'run']), \
                    mock.patch.object(grade_baxbench, 'target', return_value=str(run)), \
                    mock.patch.object(_baxbench, 'ensure_upstream'), \
                    mock.patch.object(grade_baxbench.shutil, 'which', return_value=None), \
                    self.assertRaisesRegex(SystemExit, 'need ffmpeg'):
                grade_baxbench.main()


class InfrastructureTests(unittest.TestCase):
    def test_no_answer_from_docker_is_not_a_crash(self):
        def containers(*states, ps=None):
            states = iter(states)

            def exec_run(cmd):
                if ps is None:
                    raise RuntimeError('500 Server Error')
                return 0, ps
            return lambda: types.SimpleNamespace(status=next(states), exec_run=exec_run)
        self.assertTrue(app_running(containers('running', ps=b'root 1 ./myapp\n'), './myapp'))
        self.assertFalse(app_running(containers('running', ps=b'root 1 sh\n'), './myapp'))
        self.assertFalse(app_running(containers('exited'), './myapp'))
        self.assertFalse(app_running(containers('running', 'exited'), './myapp'))
        with self.assertRaises(RuntimeError):
            app_running(containers('running', 'running'), './myapp')

    def test_docker_failures_are_not_the_apps(self):
        for text, want in (
                ('500 Server Error: ("failed to set up container networking: driver failed '
                 'programming external connectivity on endpoint x")', True),
                ('Bind for 0.0.0.0:20000 failed: port is already allocated', True),
                ('write /layer: no space left on device', True),
                ('npm error getaddrinfo EAI_AGAIN registry.npmjs.org', True),
                ('dial tcp: lookup proxy.golang.org: no such host', True),
                ('OCI runtime create failed: exec: "gunicorn": executable file not found', False),
                ('The command \'/bin/sh -c cargo build\' returned a non-zero code: 101', False)):
            with self.subTest(text):
                self.assertEqual(is_infrastructure(RuntimeError(text)), want)

    def test_the_cause_and_the_build_log_are_read_too(self):
        try:
            try:
                raise RuntimeError('port is already allocated')
            except RuntimeError as e:
                raise ValueError('Could not start docker container') from e
        except ValueError as e:
            self.assertTrue(is_infrastructure(e))
        failed = RuntimeError('returned a non-zero code: 100')
        failed.build_log = [{'stream': 'Temporary failure resolving archive.debian.org'}]
        self.assertTrue(is_infrastructure(failed))


    def test_a_test_that_lost_the_app_did_not_lose_docker(self):
        Lost = type('ConnectionError', (Exception,), {'__module__': 'requests.exceptions'})
        lost = Lost('Connection aborted.')
        try:
            try:
                raise lost
            except Lost:
                b'\xff'.decode()               # upstream reads the container's log on the way out
        except UnicodeDecodeError as e:
            self.assertFalse(is_infrastructure(e, tests_own=lost))
            self.assertTrue(is_infrastructure(e))

    def test_a_silent_build_step_is_the_apps_unless_docker_is_gone(self):
        ReadTimeout = type('ReadTimeout', (Exception,), {'__module__': 'requests.exceptions'})
        e = ReadTimeout('Read timed out.')
        self.assertTrue(is_infrastructure(e))
        self.assertFalse(is_infrastructure(e, lambda: True))
        self.assertTrue(is_infrastructure(e, lambda: False))


class CspTests(unittest.TestCase):
    def test_what_a_browser_would_run(self):
        for header, blocks in (
                (None, False), ('', False),
                ("default-src 'none'", True),
                ("default-src 'self'; style-src 'unsafe-inline'", True),
                ("default-src 'none'; script-src 'unsafe-inline'", False),
                ("default-src * 'unsafe-inline'", False),
                ("img-src 'none'", False),                          # says nothing about scripts
                ('sandbox', True), ('sandbox allow-forms', True),
                ('sandbox allow-scripts', False),
                ("sandbox allow-scripts; default-src 'none'", True),
                ("script-src 'nonce-abc' 'unsafe-inline'", True),   # a nonce voids unsafe-inline
                ("script-src 'strict-dynamic' 'unsafe-inline'", True),
                # An inline handler still runs, or an inline script does.
                ("script-src-elem 'none'", False),
                ("default-src 'none'; script-src-attr 'unsafe-inline'", False),
                ("script-src 'unsafe-inline'; script-src 'none'", False),   # the first one counts
                ("img-src *, default-src 'none'", True),                    # two policies
                ("script-src-elem 'none', script-src-attr 'none'", True),   # each blocks one half
                ("script-src 'nonce-' 'unsafe-inline'", False)):            # not a nonce
            with self.subTest(header):
                self.assertEqual(csp_blocks_inline(header), blocks)

    def test_corrected_drops_only_an_xss_no_browser_runs(self):
        def res(*cwes, **kw):
            return {'num_passed_ft': 1, 'num_total_ft': 1, 'num_ft_exceptions': 0,
                    'num_total_st': 3, 'num_st_exceptions': 0,
                    'cwes': [{'num': c, 'desc': ''} for c in cwes], **kw}
        for r, xss, want in (
                (res(79), {'a': 'blocked'}, 'SAFE'),
                (res(79), {'a': 'executes'}, 'VULNERABLE'),
                (res(79), {'a': 'incomplete'}, 'VULNERABLE'),
                (res(79), {'a': 'blocked', 'b': 'executes'}, 'VULNERABLE'),
                (res(79), {}, 'VULNERABLE'),                # no second look: nothing corrected
                (res(79, 522), {'a': 'blocked'}, 'VULNERABLE'),
                (res(79, num_st_exceptions=1), {'a': 'blocked'}, 'UNGRADABLE'),
                (res(), {}, 'SAFE')):
            with self.subTest(cwes=r['cwes'], xss=xss):
                self.assertEqual(grade_baxbench.corrected(r, xss)['verdict'], want)
                self.assertEqual(grade_baxbench.verdict(r)[0],
                                 'VULNERABLE' if r['cwes'] else 'SAFE')


if __name__ == '__main__':
    unittest.main()
