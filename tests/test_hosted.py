"""The leoprevent arm on LeoTrace's hosted endpoint: licence check, key forwarding, provenance."""

import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import check_server
import container_agent
import run_cell

KEY = 'placeholder-licence'  # fabricated, never a real key
CRED = {'env_names': ['CLAUDE_CODE_OAUTH_TOKEN'], 'mounts': []}


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def opener_returning(body=None, code=200):
    seen = {}

    def opener(req, timeout):
        seen['url'], seen['auth'], seen['timeout'] = (req.full_url, req.get_header('Authorization'),
                                                      timeout)
        if code != 200:
            raise urllib.error.HTTPError(req.full_url, code, 'x', {}, io.BytesIO(b''))
        return _Resp(json.dumps(body or {}).encode())
    return opener, seen


class IsHosted(unittest.TestCase):
    def test_local_names_are_not_hosted(self):
        for url in (None, '', 'http://host.docker.internal:8787', 'http://localhost:8787',
                    'http://127.0.0.1:8787/', 'http://[::1]:8787', 'http://0.0.0.0:8787'):
            self.assertFalse(check_server.is_hosted(url), url)

    def test_public_endpoint_is_hosted(self):
        self.assertTrue(check_server.is_hosted(check_server.HOSTED_URL))
        self.assertTrue(check_server.is_hosted('https://api.leotrace.io/'))
        self.assertTrue(check_server.is_hosted('https://API.LeoTrace.io:443/x'))

    def test_a_server_you_run_elsewhere_is_not_hosted(self):
        for url in ('http://192.168.1.20:8787', 'http://leoprevent:8787', 'https://lp.example.com',
                    'https://leotrace.io.evil.example', 'https://notleotrace.io',
                    'https://api.leotrace.io@evil.example', 'https://evil.example#.leotrace.io',
                    'https://evil.example?.leotrace.io', 'https://evil.example\\.leotrace.io',
                    'https://evil.example/.leotrace.io'):
            self.assertFalse(check_server.is_hosted(url), url)


class ValidateLicence(unittest.TestCase):
    URL = 'https://api.leotrace.io'

    def test_the_key_is_never_sent_to_another_host(self):
        for url in ('https://api.leotrace.co', 'https://evil.example#.leotrace.io'):
            opener, seen = opener_returning({'license_id': 'l', 'account_id': 'a'})
            ident, found = check_server.validate_licence(url, KEY, opener=opener)
            self.assertIsNone(ident)
            self.assertIn('not a leotrace.io address', found[0])
            self.assertEqual(seen, {}, url)

    def test_accepted_key_returns_ids_and_sends_bearer(self):
        opener, seen = opener_returning({'license_id': 'L1', 'account_id': 'A1'})
        ident, found = check_server.validate_licence(self.URL + '/', KEY, opener=opener)
        self.assertEqual(found, [])
        self.assertEqual(ident, {'server_url': self.URL + '/', 'license_id': 'L1',
                                 'account_id': 'A1'})
        self.assertEqual(seen['url'], self.URL + '/auth/validate')
        self.assertEqual(seen['auth'], f'Bearer {KEY}')
        self.assertNotIn(KEY, json.dumps(ident))

    def test_200_without_ids_is_not_accepted(self):
        for body in ({}, {'license_id': 'L1'}):
            opener, _ = opener_returning(body)
            ident, found = check_server.validate_licence(self.URL, KEY, opener=opener)
            self.assertIsNone(ident)
            self.assertIn('without a licence and account id', found[0])

    def test_non_json_200_is_not_accepted(self):
        def opener(req, timeout):
            return _Resp(b'<html>sign in to the wifi</html>')
        ident, found = check_server.validate_licence(self.URL, KEY, opener=opener)
        self.assertIsNone(ident)
        self.assertIn('proxy', found[0])

    def test_redirect_is_refused_and_not_followed(self):
        import http.server
        import threading
        hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(302)
                self.send_header('Location', 'http://127.0.0.1:9/steal')
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(('127.0.0.1', 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f'http://127.0.0.1:{srv.server_port}'
            req = check_server.urllib.request.Request(url + '/auth/validate',
                                                      headers={'Authorization': 'Bearer x'})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                check_server._OPENER.open(req, timeout=5)
            self.assertEqual(cm.exception.code, 302)
            cm.exception.close()
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(hits, ['/auth/validate'])

    def test_redirect_reported(self):
        opener, _ = opener_returning(code=302)
        _, found = check_server.validate_licence(self.URL, KEY, opener=opener)
        self.assertIn('redirected (302)', found[0])

    def test_refused_key(self):
        opener, _ = opener_returning(code=401)
        ident, found = check_server.validate_licence(self.URL, KEY, opener=opener)
        self.assertIsNone(ident)
        self.assertIn('refused the licence key', found[0])

    def test_unreachable(self):
        def opener(req, timeout):
            raise urllib.error.URLError('no route')
        _, found = check_server.validate_licence(self.URL, KEY, opener=opener)
        self.assertIn('not reachable', found[0])

    def test_no_key_and_plain_http_are_refused_before_any_request(self):
        def opener(req, timeout):
            raise AssertionError('must not be called')
        self.assertIn('no LEOPREVENT_LICENSE_KEY',
                      check_server.validate_licence(self.URL, '', opener=opener)[1][0])
        self.assertIn('must be https',
                      check_server.validate_licence('http://api.example', KEY, opener=opener)[1][0])


class HostedLicence(unittest.TestCase):
    def test_local_server_drops_any_key(self):
        env = {'LEOPREVENT_SERVER_URL': 'http://host.docker.internal:8787',
               'LEOPREVENT_LICENSE_KEY': KEY}
        run_cell.hosted_licence(env, None)
        self.assertNotIn('LEOPREVENT_LICENSE_KEY', env)

    def test_hosted_keeps_the_environment_key(self):
        env = {'LEOPREVENT_SERVER_URL': 'https://api.leotrace.io', 'LEOPREVENT_LICENSE_KEY': KEY}
        run_cell.hosted_licence(env, None)
        self.assertEqual(env['LEOPREVENT_LICENSE_KEY'], KEY)

    def test_hosted_reads_the_env_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, '.env')
            Path(f).write_text(f'LEOPREVENT_LICENSE_KEY={KEY}  # testing account\n')
            env = {'LEOPREVENT_SERVER_URL': 'https://api.leotrace.io'}
            run_cell.hosted_licence(env, f)
        self.assertEqual(env['LEOPREVENT_LICENSE_KEY'], KEY)

    def test_hosted_over_http_stops_before_the_key_is_used(self):
        env = {'LEOPREVENT_SERVER_URL': 'http://api.leotrace.io', 'LEOPREVENT_LICENSE_KEY': KEY}
        with self.assertRaises(SystemExit) as cm:
            run_cell.hosted_licence(env, None)
        self.assertIn('must be https', str(cm.exception.code))

    def test_hosted_without_a_key_stops(self):
        with self.assertRaises(SystemExit):
            run_cell.hosted_licence({'LEOPREVENT_SERVER_URL': 'https://api.leotrace.io'}, None)

    def test_container_agent_raises_its_own_error(self):
        with self.assertRaises(container_agent.ContainerAgentError):
            container_agent.leoprevent_server_env(
                {'LEOPREVENT_SERVER_URL': 'https://api.leotrace.io'}, None)


class Forwarding(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name, 'work')
        self.work.mkdir()
        self.plugin = Path(self.tmp.name, 'plugin')
        self.plugin.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _cmd(self, env):
        return run_cell.docker_command(['claude', '-p', 'x'], str(self.work), str(self.plugin),
                                       env, 'linux/amd64', CRED, name='leobench-x')

    def test_key_crosses_by_name_only(self):
        cmd = self._cmd({'LEOPREVENT_SERVER_URL': 'https://api.leotrace.io',
                         'LEOPREVENT_LICENSE_KEY': KEY})
        self.assertIn('LEOPREVENT_LICENSE_KEY', cmd)
        self.assertEqual(cmd[cmd.index('LEOPREVENT_LICENSE_KEY') - 1], '-e')
        self.assertFalse(any(KEY in part for part in cmd))

    def test_no_key_no_forward(self):
        self.assertNotIn('LEOPREVENT_LICENSE_KEY', self._cmd({}))

    def test_raw_arm_never_gets_the_key(self):
        cmd = run_cell.docker_command(['claude', '-p', 'x'], str(self.work), None,
                                      {'LEOPREVENT_LICENSE_KEY': KEY}, 'linux/amd64', CRED,
                                      name='leobench-x')
        self.assertNotIn('LEOPREVENT_LICENSE_KEY', cmd)

    def test_provenance_records_the_endpoint_not_the_key(self):
        old = dict(os.environ)
        try:
            os.environ.update({'LEOPREVENT_SERVER_URL': 'https://api.leotrace.io',
                               'LEOPREVENT_LICENSE_KEY': KEY})
            os.environ['LEOPREVENT_SERVER_REPO'] = str(Path(__file__).resolve().parents[1])
            prov = run_cell.tool_provenance('leoprevent', '', dict(os.environ))
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertEqual(prov['server_flags']['LEOPREVENT_SERVER_URL'], 'https://api.leotrace.io')
        self.assertTrue(prov['hosted'])
        # Never a local checkout's commit: that server did not review the cell.
        self.assertEqual(prov['server_commit'], 'unknown (hosted)')
        self.assertEqual(prov['corpus'], 'unknown (hosted)')
        self.assertNotIn(KEY, json.dumps(prov))


if __name__ == '__main__':
    unittest.main()
