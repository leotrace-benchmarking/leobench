"""The synthetic harness is unchanged by the A.S.E container runtime (harness/container_agent.py).

tests/fixtures/synthetic_arms_golden.json holds, for every synthetic arm and agent, every
docker argv run_cell.main() issued, the env values those argvs forward
by name, the prompt (inside the argv and as meta.prompt_sha256), meta.json and the cell's file
list, captured from the code BEFORE run_cell.py was refactored for the A.S.E runtime (leobench
f52c689). Today's capture must equal it exactly. See tests/synthetic_golden.py.

Re-recorded once since, on purpose (2026-11-12, agent cost per cell): every cell's meta.json
gained a `usage` block, and Claude's raw, leoprevent and security-hint cells now mount the
per-cell _claude home so the session log the cost is read from survives. Nothing else moved.

Re-recorded again (2026-12-03) when two tool arms were removed: their cells left the fixture,
every remaining cell's meta.json lost one always-null tool-verify field, and the baseline
.gitignore lost the one entry only those arms' setup wrote, which moves every `base_commit`.
Every docker argv, forwarded env value, prompt and other meta field is byte-identical.

Re-recorded again (2026-12-07, LEO-1231 round 6): meta.json's audit_join_key and base_commit are
keyed by the attempt's start, so the fixture holds a placeholder for each.
Re-recorded again (2026-12-07, LEO-1231): every Claude cell's argv gained the two `-e` switches
that turn Claude Code's model fallbacks off, and every meta.json gained `network` ("open" for a
synthetic cell), `substitute_models` ([]) and `egress` (null). The container name became an
opaque hash of the cell path (it used to spell the cell coordinate). Claude cells now run
model "claude-m" (an alias is refused) and their fake agent leaves a session log, so their
cell ids, git identity (and so base_commit) and usage block changed. And every built-in
synthetic arm is now closed: its agent container joins the egress network through the proxy
(model API plus public package registries), its folders sit at a neutral path while it runs,
its web tools are off, and meta.json records the allowlist and the cell's egress summary.
Nothing else moved.

Re-recorded again (2026-12-22, LEO-1231): a Claude cell's `usage` block gained `safety_stops`, the
replies a safety classifier stopped (0 here), and `ended_on_safety_stop`. Nothing else moved.
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import synthetic_golden  # noqa: E402

GOLDEN = os.path.join(HERE, "fixtures", "synthetic_arms_golden.json")
# The capture holds absolute paths of the checkout it ran in (e.g. meta.tool.dist_source). The
# golden file was recorded in another worktree, so both sides compare with the checkout root
# replaced by a placeholder: a different checkout is not a behaviour change.
_ROOT_RE = __import__("re").compile(r"/[^\s\"']*?/leobench(?:/\.claude/worktrees/[^/\"']+)?(?=/)")


# This checkout is replaced by its exact path first: the pattern alone stops at the first
# `/leobench`, so CI's /home/runner/work/leobench/leobench would keep a stray `/leobench`.
_THIS_ROOT = os.path.dirname(HERE)


def _norm(obj):
    return json.loads(_ROOT_RE.sub("<REPO>", json.dumps(obj).replace(_THIS_ROOT + "/", "<REPO>/")))


class SyntheticArmsByteIdentical(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        with open(GOLDEN, encoding="utf-8") as f:
            cls.golden = _norm(json.load(f))
        # Round-trip through JSON so tuples and lists compare as the fixture does.
        cls.now = _norm(json.loads(json.dumps(synthetic_golden.capture_all())))

    def test_every_arm_is_covered(self):
        self.assertEqual(sorted(self.now), sorted(self.golden))
        self.assertEqual(len(self.golden), 9)

    def test_each_arm_is_identical(self):
        for key in sorted(self.golden):
            with self.subTest(cell=key):
                self.assertEqual(self.now[key], self.golden[key])


if __name__ == "__main__":
    unittest.main()
