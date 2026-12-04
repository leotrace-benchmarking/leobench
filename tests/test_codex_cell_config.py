"""A Codex cell gets LeoBench's own config.toml, never the operator's."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'harness'))
import _agents

OPERATOR = '''model = "gpt-6.1-sol"
model_reasoning_effort = "low"
notify = ["say", "done"]
[plugins."code-review@openai-bundled"]
enabled = true
[mcp_servers.Scanner]
command = "scanner"
[plugins."leoprevent@leotrace"]
enabled = true
[features]
hooks = true
something_else = true
'''


class CodexCellConfigTests(unittest.TestCase):
    def test_operator_config_never_reaches_the_cell(self):
        with tempfile.TemporaryDirectory() as host, tempfile.TemporaryDirectory() as stage:
            Path(host, 'auth.json').write_text('{"auth_mode": "chatgpt"}')
            Path(host, 'config.toml').write_text(OPERATOR)
            dest = _agents._stage_codex_home(os.path.join(host, "auth.json"), stage)
            staged = Path(dest, 'config.toml').read_text()
            self.assertEqual(staged, _agents.CODEX_CELL_CONFIG)
            for leak in ('gpt-6.1-sol', 'model_reasoning_effort', 'notify', 'code-review',
                         'Scanner', 'leoprevent', 'something_else'):
                self.assertNotIn(leak, staged)
            self.assertIn('hooks = true', staged)
            self.assertEqual(sorted(os.listdir(dest)), ['auth.json', 'config.toml'])
            self.assertEqual(os.stat(Path(dest, 'auth.json')).st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
