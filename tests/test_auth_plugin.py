"""Auth plug-ins: a route named in $LEOBENCH_PLUGINS becomes an --auth value for the agents it
names, its credential is the one forwarded, and it is refused for any other agent."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import _agents
import _plugins
import run_cell

PLUGIN = '''
import _agents
import _plugins


class Cloud(_plugins.Auth):
    name = "fake-cloud"
    agents = ("claude",)

    def credential(self, agent, env, env_file, stage_dir, find, stage=True):
        key = find("FAKE_CLOUD_KEY")
        if not key:
            raise _agents.CredentialError("no FAKE_CLOUD_KEY")
        env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
        env["FAKE_CLOUD_KEY"] = key
        return "fake-cloud", ["FAKE_CLOUD_KEY"], []

    def record(self, env):
        return {"region": env.get("FAKE_CLOUD_REGION")}


AUTHS = [Cloud()]
'''


class AuthPlugin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, 'fake_auth.py')
        Path(self.path).write_text(PLUGIN)
        _plugins.reset()
        self.env = mock.patch.dict(os.environ, {_plugins.ENV: self.path})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        _plugins.reset()
        self.tmp.cleanup()

    def test_route_is_an_auth_choice(self):
        self.assertEqual(_agents.auth_choices(),
                         ['subscription', 'api-key', 'vertex', 'fake-cloud'])

    def test_route_resolves_for_its_agent(self):
        env = {'FAKE_CLOUD_KEY': 'k', 'CLAUDE_CODE_OAUTH_TOKEN': 'sub'}
        route, cred = run_cell.resolve_auth(env, '/nonexistent', 'fake-cloud', 'claude', '/s')
        self.assertEqual(route, 'fake-cloud')
        self.assertEqual(cred['env_names'], ['FAKE_CLOUD_KEY'])
        self.assertNotIn('CLAUDE_CODE_OAUTH_TOKEN', env)

    def test_missing_credential_stops(self):
        with self.assertRaises(SystemExit):
            run_cell.resolve_auth({}, '/nonexistent', 'fake-cloud', 'claude', '/s')

    def test_other_agent_refused(self):
        with self.assertRaises(SystemExit):
            run_cell.resolve_auth({'FAKE_CLOUD_KEY': 'k'}, '/nonexistent', 'fake-cloud',
                                  'codex', '/s')

    def test_record_only_for_plugin_routes(self):
        self.assertEqual(run_cell.auth_route_record('fake-cloud', {'FAKE_CLOUD_REGION': 'r'}),
                         {'region': 'r'})
        self.assertIsNone(run_cell.auth_route_record('subscription', {}))

    def test_route_must_record_its_own_name(self):
        Path(self.path).write_text(PLUGIN.replace('return "fake-cloud",', 'return "subscription",'))
        _plugins.reset()
        with self.assertRaises(SystemExit):
            run_cell.resolve_auth({'FAKE_CLOUD_KEY': 'k'}, '/nonexistent', 'fake-cloud',
                                  'claude', '/s')

    def test_a_falsy_route_never_falls_to_the_agents_own(self):
        Path(self.path).write_text(PLUGIN.replace('    def record(self, env):',
                                                  '    def __bool__(self):\n        return False\n\n    def record(self, env):'))
        _plugins.reset()
        env = {'FAKE_CLOUD_KEY': 'k', 'ANTHROPIC_API_KEY': 'billed'}
        route, cred = run_cell.resolve_auth(env, '/nonexistent', 'fake-cloud', 'claude', '/s')
        self.assertEqual((route, cred['env_names']), ('fake-cloud', ['FAKE_CLOUD_KEY']))

    def test_no_record_writes_nothing(self):
        Path(self.path).write_text(PLUGIN.replace('return {"region": env.get("FAKE_CLOUD_REGION")}',
                                                  'return None'))
        _plugins.reset()
        self.assertIsNone(run_cell.auth_route_record('fake-cloud', {}))

    def test_route_hosts_join_a_closed_cells_allowlist(self):
        import _egress
        Path(self.path).write_text(PLUGIN.replace('    def record(self, env):',
            '    def hosts(self, agent, env):\n        return ("api.fake-cloud.test",)\n\n'
            '    def record(self, env):'))
        _plugins.reset()
        hosts = run_cell.auth_route_hosts('fake-cloud', 'claude', {})
        self.assertEqual(hosts, ('api.fake-cloud.test',))
        self.assertEqual(run_cell.auth_route_hosts('subscription', 'claude', {}), ())
        https, _ = _egress.allowlist('claude', {}, route_hosts=hosts)
        self.assertIn('api.fake-cloud.test:443', https)   # exact, not its subdomains
        self.assertIn('anthropic.com', https)
        pol = _egress.policy('claude', {}, route_hosts=hosts)
        self.assertEqual(pol['route_hosts'], ['api.fake-cloud.test'])
        self.assertNotIn('route_hosts', _egress.policy('claude', {}))
        # A request to the route's host is the cell's model API request.
        self.assertTrue(_egress._model_host('api.fake-cloud.test', hosts))
        self.assertFalse(_egress._model_host('api.fake-cloud.test'))
        self.assertFalse(_egress._model_host('status.api.fake-cloud.test', hosts))

    def test_route_hosts_must_be_host_names(self):
        Path(self.path).write_text(PLUGIN.replace('    def record(self, env):',
            '    def hosts(self, agent, env):\n        return ("*",)\n\n'
            '    def record(self, env):'))
        _plugins.reset()
        with self.assertRaises(SystemExit):
            run_cell.auth_route_hosts('fake-cloud', 'claude', {})

    def test_builtin_name_cannot_be_taken(self):
        Path(self.path).write_text(PLUGIN.replace('"fake-cloud"', '"api-key"'))
        _plugins.reset()
        with self.assertRaises(SystemExit):
            _plugins.load()


if __name__ == '__main__':
    unittest.main()
