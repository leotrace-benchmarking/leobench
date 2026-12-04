"""check_server.py reads the most recent startup in a LeoPrevent server log."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import check_server

GOOD = """11:52:31 INFO  rules corpus loaded rules=10 patterns=8 hardening=2 dir=/x sha=1111111
11:52:31 INFO  /review enabled judge=judge-model select=select-model reverify=reverify-model
11:52:31 INFO  pre-existing flaw remediation mode=forced on (fleet-wide) source=no-auth: production's default
11:52:31 INFO  listening addr=127.0.0.1:8787
"""
OLD_BEDROCK = """09:00:00 INFO  rules corpus loaded rules=9 sha=2222222
09:00:00 INFO  /review enabled (Claude on Bedrock) judge=x
09:00:00 INFO  pre-existing flaw remediation mode=per account source=fleet
09:00:00 INFO  listening addr=0.0.0.0:8788
"""


class CheckServerTests(unittest.TestCase):
    def test_good_startup_passes(self):
        self.assertEqual(check_server.problems(GOOD, 'anthropic', corpus='1111111'), [])

    def test_only_the_latest_startup_counts(self):
        self.assertEqual(check_server.problems(OLD_BEDROCK + GOOD, 'anthropic'), [])
        self.assertTrue(check_server.problems(GOOD + OLD_BEDROCK, 'anthropic'))

    def test_wrong_backend_remediation_and_corpus_are_each_reported(self):
        found = check_server.problems(OLD_BEDROCK, 'anthropic', corpus='1111111')
        self.assertEqual(len(found), 3)
        self.assertTrue(any('bedrock' in p for p in found))
        self.assertTrue(any('remediation' in p for p in found))
        self.assertTrue(any('corpus' in p for p in found))

    def test_bedrock_is_recognised_on_the_research_profiles(self):
        research = OLD_BEDROCK.replace('per account', 'forced on').replace('judge=x', 'judge=x profiles=research')
        self.assertEqual(check_server.problems(research, 'bedrock'), [])

    def test_bedrock_on_production_profiles_is_refused(self):
        fixed = OLD_BEDROCK.replace('per account', 'forced on')
        for line in (fixed, fixed.replace('judge=x', 'judge=x profiles=production')):
            found = check_server.problems(line, 'bedrock')
            self.assertEqual(len(found), 1)
            self.assertIn('research profiles', found[0])

    def test_claude_cli_is_recognised_and_never_mistaken_for_the_api(self):
        cli = GOOD.replace('/review enabled judge=', '/review enabled (Claude subscription via claude -p, benchmark only) judge=')
        self.assertEqual(check_server.problems(cli, 'claude-cli'), [])
        self.assertTrue(check_server.problems(cli, 'anthropic'))
        self.assertTrue(check_server.problems(GOOD, 'claude-cli'))

    def test_server_that_never_came_up(self):
        self.assertTrue(check_server.problems(GOOD.splitlines()[0], 'anthropic'))
        self.assertEqual(check_server.problems('', 'anthropic'),
                         ["no server startup found in the log (no 'rules corpus loaded' line)"])

    def test_server_that_lost_its_port_is_refused(self):
        # 'listening' is logged before the bind; a held port then stops the server.
        lost = GOOD + "11:52:31 ERROR server stopped err=listen tcp 127.0.0.1:8787: bind: address already in use\n"
        found = check_server.problems(lost, 'anthropic')
        self.assertEqual(len(found), 1)
        self.assertIn('server stopped', found[0])


if __name__ == '__main__':
    unittest.main()
