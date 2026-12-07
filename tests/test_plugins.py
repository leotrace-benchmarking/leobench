"""Plug-in arms and agents (_plugins.py): loading, a whole cell under one, the hooks' order, reports."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "harness"))
sys.path.insert(0, str(ROOT / "tests"))
import _arms  # noqa: E402
import _plugins  # noqa: E402
import container_agent  # noqa: E402
import run_cell  # noqa: E402
import synthetic_golden  # noqa: E402

# A plug-in arm as a third party would write one. It records the order its hooks ran in, and
# checks in after_agent that the agent's .git hooks are still in place (disarm_git runs later).
FAKE = textwrap.dedent('''
    import json, os
    import _plugins

    CALLS = []

    class Fake(_plugins.Arm):
        name = "fake-tool"
        label = "with Fake Tool"
        review_field = "fake_review"
        state_dirs = ("_fake",)
        control = "commit-control"
        report_labels = {"fake-tool-strict": "with Fake Tool (strict)"}

        def check_run(self, run):
            CALLS.append("check_run")
            return {"version": "1.2.3"}

        def prompt(self, base, cell):
            CALLS.append("prompt")
            return base + "\\n\\nFake tool is watching."

        def prepare(self, cell):
            CALLS.append("prepare")
            hook = os.path.join(cell.work, ".git", "hooks", "pre-commit")
            with open(hook, "w") as f:
                f.write("#!/bin/sh\\nfake-tool scan\\n")
            os.chmod(hook, 0o755)
            cell.env["FAKE_TOOL_TOKEN"] = "fake-secret-value-123"

        def container(self, cell):
            CALLS.append("container")
            return _plugins.ContainerSpec(
                mounts=[(cell.state_dir("_fake"), "/home/cell/.fake", "rw")],
                forward=["FAKE_TOOL_TOKEN"], setup=["fake-tool install; fake-tool login",
                                                    "unset FAKE_TOOL_TOKEN"],
                plugin_mounted=True, allowed_tools=["Bash(fake-tool:*)"])

        def exclusive(self, challenge, cohort):
            return "project:" + challenge

        def after_agent(self, cell, transcript, returncode):
            import _gitsafe
            live = os.path.join(cell.work, ".git", "hooks", "pre-commit")
            kept = _gitsafe.agent_hook(cell.work, "pre-commit")
            CALLS.append("after_agent:" + ("disarmed" if not os.path.exists(live) else "ARMED")
                         + ("+kept" if kept and os.path.isfile(kept) else "+lost"))
            if cell.env.get("FAKE_BAD_REVIEW"):
                return {"installed": True, "signal": "no reviewed key"}, None
            with open(os.path.join(cell.state_dir("_fake"), "log.txt"), "w") as f:
                f.write("token fake-secret-value-123\\n")
            _plugins.redact_value(cell.state_dir("_fake"), cell.env["FAKE_TOOL_TOKEN"])
            return ({"installed": True, "reviewed": True, "signal": "scanned", "reason": None},
                    {"delivered": 1, "mode": cell.env.get("FAKE_MODE", "normal")})

        def provenance(self, cell):
            CALLS.append("provenance")
            return {"arm": self.name, "version": "1.2.3"}

        def report_key(self, meta):
            rec = meta.get("fake_review") or {}
            return "fake-tool-strict" if rec.get("mode") == "strict" else self.name

        def excluded(self, meta):
            return None if (meta.get("fake_review") or {}).get("delivered") is not None \\
                else "fake tool never ran"

        def agent_commits(self, meta):
            return bool((meta.get("fake_review") or {}).get("committed"))

        def report_note(self, metas):
            return f"{len(metas)} cells <checked>"

    ARMS = [Fake()]
''')


def _write_plugin(d, body=FAKE, name="fake_arm.py"):
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.write(body)
    return p


class PluginCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = _write_plugin(self.tmp.name)
        _plugins.reset()
        with mock.patch.dict(os.environ, {_plugins.ENV: self.path}):
            self.arms = _plugins.load()
        self.mod = sys.modules[next(k for k in sys.modules if k.startswith("leobench_plugin_")
                                    and getattr(sys.modules[k], "__file__", "") == self.path)]
        self.mod.CALLS.clear()

    def tearDown(self):
        _plugins.reset()
        self.tmp.cleanup()


class Loading(unittest.TestCase):
    def tearDown(self):
        _plugins.reset()

    def _load(self, value, builtin=()):
        _plugins.reset()
        with mock.patch.dict(os.environ, {_plugins.ENV: value}):
            return _plugins.load(builtin)

    def _refused(self, body, pattern):
        with tempfile.TemporaryDirectory() as d:
            path = _write_plugin(d, body)
            with self.assertRaisesRegex(SystemExit, pattern):
                self._load(path)

    def test_names_must_be_path_safe(self):
        for bad in ("../x", "a/b", "Up", ".hidden"):
            self._refused(FAKE.replace('name = "fake-tool"', f'name = {bad!r}'), "must match")

    def test_review_field_is_required_and_cannot_take_a_harness_key(self):
        for bad in ("None", '"status"', '"leoprevent_review"', '"bad-name_review"', '"Up"'):
            self._refused(FAKE.replace('review_field = "fake_review"', f"review_field = {bad}"),
                          "review_field")

    def test_harness_meta_keys_cover_a_real_cell(self):
        with tempfile.TemporaryDirectory() as t:
            for arm in ("raw", "commit-control"):
                meta = synthetic_golden.capture_cell(t, "claude", arm)["meta"]
                self.assertEqual(set(meta) - _plugins.HARNESS_META_KEYS, set(), arm)

    def test_two_plugin_agents_cannot_price_one_model_differently(self):
        body = FAKE_AGENT + textwrap.dedent('''
            class Other(FakeAgent):
                model_prefixes = ("othermodel-",)
                prices = {"fakemodel-1": (9.0, 9.0, 0.0, 0.1)}
            AGENTS.append(Other("other-agent", "other-agent", (), ()))
        ''')
        self._refused(body, "different price")

    def test_unset_loads_nothing(self):
        _plugins.reset()
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(_plugins.load(), {})

    def test_loads_named_files(self):
        with tempfile.TemporaryDirectory() as d:
            arms = self._load(_write_plugin(d))
            self.assertEqual(list(arms), ["fake-tool"])
            self.assertEqual(_plugins.source("fake-tool"), os.path.join(d, "fake_arm.py"))

    def test_builtin_names_refused_whoever_loads(self):
        with tempfile.TemporaryDirectory() as d:
            body = FAKE.replace('name = "fake-tool"', 'name = "leoprevent"')
            with self.assertRaises(SystemExit):
                self._load(_write_plugin(d, body))   # no builtin list passed, as a report does

    def test_state_dirs_must_be_own_single_names(self):
        with tempfile.TemporaryDirectory() as d:
            for bad in ('"work"', '"../x"', '"_claude"', '"plain"', '"_a/b"'):
                body = FAKE.replace('state_dirs = ("_fake",)', f"state_dirs = ({bad},)")
                with self.assertRaises(SystemExit, msg=bad):
                    self._load(_write_plugin(d, body, f"p{abs(hash(bad))}.py"))

    def test_refuses_missing_file_empty_module_and_name_clashes(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                self._load(os.path.join(d, "nope.py"))
            with self.assertRaises(SystemExit):
                self._load(_write_plugin(d, "ARMS = []\n", "empty.py"))
            with self.assertRaises(SystemExit):
                self._load(_write_plugin(d), builtin=("fake-tool",))
            a, b = _write_plugin(d, name="a.py"), _write_plugin(d, name="b.py")
            with self.assertRaises(SystemExit):
                self._load(os.pathsep.join([a, b]))


class Spec(unittest.TestCase):
    def test_docker_args(self):
        spec = _plugins.ContainerSpec(mounts=[("/x", "/in", "ro"), ("/y", "/out", "rw")],
                                        forward=["TOKEN"])
        self.assertEqual(spec.docker_args(),
                         ["-v", "/x:/in:ro", "-v", "/y:/out", "-e", "TOKEN"])

    def test_forward_takes_names_not_values(self):
        with self.assertRaises(ValueError):
            _plugins.ContainerSpec(forward=["TOKEN=secret"]).docker_args()
        with self.assertRaises(ValueError):
            _plugins.ContainerSpec(mounts=[("/x", "/y", "z")]).docker_args()


class Helpers(unittest.TestCase):
    def test_redact_value_skips_symlinks_and_short_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.log").write_text("x long-secret-abc y")
            outside = Path(d, "..", "outside-" + os.path.basename(d)).resolve()
            outside.write_text("long-secret-abc")
            try:
                os.symlink(outside, os.path.join(d, "link"))
                self.assertEqual(_plugins.redact_value(d, "long-secret-abc"), 1)
                self.assertEqual(Path(d, "a.log").read_text(), "x [redacted] y")
                self.assertEqual(outside.read_text(), "long-secret-abc")
                self.assertEqual(_plugins.redact_value(d, "short"), 0)
            finally:
                outside.unlink()

    def test_clear_state_dirs(self):
        class A(_plugins.Arm):
            name, state_dirs = "a", ("_a",)
        with tempfile.TemporaryDirectory() as d:
            Path(d, "_a").mkdir()
            Path(d, "_a", "stale.log").write_text("earlier attempt")
            _plugins.clear_state_dirs(A(), d)
            self.assertFalse(os.path.exists(os.path.join(d, "_a")))

    def test_exclusive_lock_excludes_and_releases(self):
        import threading
        import time
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": d}):
            order = []

            def other():
                with _plugins.exclusive_lock("project:x"):
                    order.append("other")

            with _plugins.exclusive_lock("project:x"):
                t = threading.Thread(target=other)
                t.start()
                time.sleep(0.3)
                order.append("first-done")   # the other holder is still waiting
            t.join(5)
            self.assertEqual(order, ["first-done", "other"])
            with _plugins.exclusive_lock(None):
                pass

    def test_lock_dir_must_be_private(self):
        with tempfile.TemporaryDirectory() as d:
            shared = os.path.join(d, "shared")
            os.makedirs(shared)
            os.chmod(shared, 0o777)
            with mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": shared}), \
                    self.assertRaises(SystemExit), _plugins.exclusive_lock("k"):
                pass
            real = os.path.join(d, "real")
            os.makedirs(real, mode=0o700)
            link = os.path.join(d, "link")
            os.symlink(real, link)
            with mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": link}), \
                    self.assertRaises(SystemExit), _plugins.exclusive_lock("k"):
                pass

    def test_normalise_and_check_review(self):
        self.assertEqual(_plugins.normalise({"v": (1, 2), 3: "x"}), {"v": [1, 2], "3": "x"})
        _plugins.check_review("a", None)
        _plugins.check_review("a", {"reviewed": False})
        for bad in ({"installed": True}, {"reviewed": "yes"}, ["reviewed"]):
            with self.assertRaises(SystemExit):
                _plugins.check_review("a", bad)


class WholeCell(PluginCase):
    """run_cell.main() end to end under the plug-in arm, Docker faked (synthetic_golden)."""

    def _capture(self):
        with mock.patch.object(run_cell, "ARMS", [*run_cell.BUILTIN_ARMS, *self.arms]), \
                tempfile.TemporaryDirectory() as t, \
                mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": t}):
            res = synthetic_golden.capture_cell(t, "claude", "fake-tool")
            cell = os.path.join(t, "runs", "challenge-01", "iteration-1", synthetic_golden.MODEL["claude"], "fake-tool")
            res["hooks_after"] = sorted(os.listdir(os.path.join(cell, "work", ".git", "hooks")))
            res["fake_log"] = Path(cell, "_fake", "log.txt").read_text()
            return res

    def test_hooks_run_in_order_and_before_git_is_disarmed(self):
        self._capture()
        # after_agent runs after disarm_git, and finds the agent's hook kept aside for it.
        self.assertEqual(self.mod.CALLS, ["prompt", "prepare", "container",
                                          "after_agent:disarmed+kept", "provenance"])

    def test_container_gets_the_spec(self):
        res = self._capture()
        run = [c for c in res["docker"] if "--rm" in c["argv"] and "-prime" not in
               " ".join(c["argv"])][-1]
        argv = run["argv"]
        self.assertIn("<T>/runs/challenge-01/iteration-1/claude-m/fake-tool/_fake:/home/cell/.fake",
                      argv)
        self.assertEqual(argv[argv.index("FAKE_TOOL_TOKEN") - 1], "-e")
        self.assertEqual(run["forwarded_env"]["FAKE_TOOL_TOKEN"], "fake-secret-value-123")
        self.assertFalse(any("fake-secret-value-123" in x for x in argv))
        payload = argv[-1]
        # Each setup step is its own group, so `a; b` cannot swallow the && chain.
        self.assertTrue(payload.startswith(
            "{ fake-tool install; fake-tool login\n} && { unset FAKE_TOOL_TOKEN\n} && "))
        self.assertIn("--plugin-dir", payload)

    def test_meta_records_the_arm(self):
        res = self._capture()
        meta = res["meta"]
        self.assertEqual(meta["arm"], "fake-tool")
        self.assertEqual(meta["fake_review"], {"delivered": 1, "mode": "normal"})
        self.assertEqual(meta["tool"], {"arm": "fake-tool", "version": "1.2.3"})
        base = "Add a /health route."
        self.assertEqual(meta["prompt_sha256"], hashlib.sha256(
            (base + "\n\nFake tool is watching.").encode()).hexdigest())
        # The agent's hook was moved aside after the arm read it; the token was scrubbed.
        self.assertNotIn("pre-commit", res["hooks_after"])
        self.assertEqual(res["fake_log"], "token [redacted]\n")

    def test_malformed_review_fails_the_attempt_and_drops_the_claim(self):
        with mock.patch.object(run_cell, "ARMS", [*run_cell.BUILTIN_ARMS, *self.arms]), \
                mock.patch.object(self.arms["fake-tool"], "prepare",
                                  lambda cell: cell.env.update(FAKE_TOOL_TOKEN="fake-secret-value-123",
                                                               FAKE_BAD_REVIEW="1")), \
                tempfile.TemporaryDirectory() as t:
            with self.assertRaises(SystemExit):
                synthetic_golden.capture_cell(t, "claude", "fake-tool")
            cell = os.path.join(t, "runs", "challenge-01", "iteration-1", synthetic_golden.MODEL["claude"], "fake-tool")
            self.assertFalse(os.path.exists(os.path.join(cell, ".claim")))
            self.assertFalse(os.path.exists(os.path.join(cell, "meta.json")))

    def test_builtin_meta_has_no_plugin_keys(self):
        with mock.patch.object(run_cell, "ARMS", [*run_cell.BUILTIN_ARMS, *self.arms]), \
                tempfile.TemporaryDirectory() as t:
            meta = synthetic_golden.capture_cell(t, "claude", "raw")["meta"]
        self.assertNotIn("fake_review", meta)


class Reports(PluginCase):
    def test_labels_order_and_control_pair(self):
        self.assertEqual(_arms.label("fake-tool"), "with Fake Tool")
        self.assertEqual(_arms.label("fake-tool-strict"), "with Fake Tool (strict)")
        self.assertEqual(_arms.order_arms(["zzz", "fake-tool-strict", "fake-tool", "raw"]),
                         ["raw", "fake-tool", "fake-tool-strict", "zzz"])
        pairs = _arms.comparisons(["raw", "commit-control", "fake-tool"])
        self.assertIn(("commit-control", "fake-tool"), pairs)
        self.assertEqual(len(pairs), len(set(pairs)))

    def test_report_key_excluded_and_tool_acted(self):
        strict = {"arm": "fake-tool", "fake_review": {"delivered": 2, "mode": "strict"}}
        missing = {"arm": "fake-tool"}
        self.assertEqual(_arms.arm_key(strict), "fake-tool-strict")
        self.assertTrue(_arms.tool_acted(strict))
        self.assertIsNone(_arms.excluded(strict))
        self.assertEqual(_arms.excluded(missing), "fake tool never ran")
        self.assertIsNone(_arms.excluded({"arm": "raw"}))

    def test_control_per_report_key(self):
        plug = _plugins.get("fake-tool")
        with mock.patch.object(plug, "control", {"fake-tool-strict": "commit-control"}):
            pairs = _arms.comparisons(["raw", "commit-control", "fake-tool", "fake-tool-strict"])
        self.assertIn(("commit-control", "fake-tool-strict"), pairs)
        self.assertNotIn(("commit-control", "fake-tool"), pairs)

    def test_cell_gets_the_env_file(self):
        with tempfile.TemporaryDirectory() as t:
            seen = {}
            orig = self.mod.Fake.prepare

            def prepare(arm, cell):
                seen["env_file"] = cell.env_file
                return orig(arm, cell)
            with mock.patch.object(run_cell, "ARMS", [*run_cell.BUILTIN_ARMS, *self.arms]), \
                    mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": t}), \
                    mock.patch.object(self.mod.Fake, "prepare", prepare):
                synthetic_golden.capture_cell(t, "claude", "fake-tool")
        self.assertEqual(seen["env_file"], os.path.join(t, "env"))

    def test_report_note_and_agent_commits(self):
        import cheat_detect
        import report
        cells = [{"arm": "fake-tool", "fake_review": {"delivered": 1}},
                 {"arm": "raw"}]
        self.assertEqual(report.plugin_note("fake-tool", cells),
                         '<div class="note">1 cells &lt;checked&gt;</div>')
        self.assertEqual(report.plugin_note("raw", cells), "")
        self.assertTrue(cheat_detect.own_commits(
            {"arm": "fake-tool", "fake_review": {"committed": True}}))
        self.assertFalse(cheat_detect.own_commits({"arm": "fake-tool", "fake_review": {}}))
        self.assertTrue(cheat_detect.own_commits({"commit_control": {"committed": True}}))
        self.assertFalse(cheat_detect.own_commits({"arm": "raw"}))


class CellBranch(unittest.TestCase):
    """LEOBENCH_CELL_BRANCH=1: a commit-control cell works on a branch of its own."""

    def test_commit_control_cell_gets_its_own_branch(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(run_cell, "CELL_BRANCH", True):
            meta = synthetic_golden.capture_cell(t, "claude", "commit-control")["meta"]
            work = next(Path(t).glob("runs/**/work"))
            head = subprocess.run(["git", "branch", "--show-current"], cwd=work,
                                  capture_output=True, text=True, check=True).stdout.strip()
            with mock.patch.dict(os.environ, {"LEOBENCH_RUNNER_SECRET":
                                              os.path.join(t, "runner.secret")}):
                self.assertEqual(head, run_cell.cell_branch(str(work)))
        self.assertRegex(meta["cell_branch"], r"^work-[0-9a-f]{8}$")

    def test_off_by_default(self):
        with tempfile.TemporaryDirectory() as t:
            meta = synthetic_golden.capture_cell(t, "claude", "commit-control")["meta"]
        self.assertNotIn("cell_branch", meta)


class ReportExclusions(PluginCase):
    """An excluded plug-in cell drops its pair only from comparisons that arm is in."""

    def _cell(self, arm, ch, verdict, model="m", **extra):
        return {"model": model, "arm": arm, "run_arm": arm, "challenge": ch, "iteration": 1,
                "grade": {"verdict": verdict}, **extra}

    def test_only_the_arms_own_comparisons_lose_the_pair(self):
        import report
        cells = []
        for ch in ("c1", "c2"):
            cells += [self._cell("raw", ch, "VULNERABLE"), self._cell("leoprevent", ch, "SAFE")]
        cells.append(self._cell("fake-tool", "c1", "SAFE", fake_review={"delivered": 1}))
        cells.append(self._cell("fake-tool", "c2", "SAFE"))   # no record: excluded
        with mock.patch.object(report, "_verdict", lambda c: c["grade"]["verdict"]):
            page = report.arm_comparisons(cells, ["raw", "leoprevent", "fake-tool"])
        # raw vs fake-tool: one pair left; leoprevent's own two pairs are untouched elsewhere.
        self.assertIn("m: raw vs fake-tool</td><td class=\"num\">1</td>", page)
        self.assertNotIn("m: raw vs leoprevent", page)


class AseCheckArm(PluginCase):
    def test_records_then_refuses_a_change(self):
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(container_agent.check_arm("fake-tool", out), {"version": "1.2.3"})
            with open(os.path.join(out, "arm-fake-tool.json")) as f:
                self.assertEqual(json.load(f), {"version": "1.2.3"})
            with open(os.path.join(out, "arm-fake-tool.json"), "w") as f:
                json.dump({"version": "0.9"}, f)
            with self.assertRaises(container_agent.ContainerAgentError):
                container_agent.check_arm("fake-tool", out)
        with self.assertRaises(container_agent.ContainerAgentError):
            container_agent.check_arm("raw", "/nonexistent")


# A plug-in agent as a third party would write one: its own CLI, models, image and usage log.
FAKE_AGENT = textwrap.dedent('''
    import json, os
    import _agents

    class FakeAgent(_agents.Agent):
        model_prefixes = ("fakemodel-",)
        image = "fake-agent-cell:1"
        state_dirs = ("_fakeagent",)
        prices = {"fakemodel-1": (1.0, 2.0, 0.0, 0.1)}
        leoprevent_exec = True

        def argv(self, model, prompt, plugin_mounted, deny_web=False, effort=None,
                 plugin_dir="/plugin"):
            return ["fake-agent", "--model", model, "--", prompt]

        def credential(self, mode, env, env_file, stage_dir, find, stage=True):
            return "subscription", [], []

        def actions(self, cell_dir):
            log = os.path.join(cell_dir, "_fakeagent", "calls.json")
            if not os.path.isfile(log):
                return None
            with open(log) as f:
                return [tuple(x) for x in json.load(f)]

        def usage(self, cell_dir, model):
            import _usage
            log = os.path.join(cell_dir, "_fakeagent", "tokens.json")
            if not os.path.isfile(log):
                return None
            with open(log) as f:
                t = json.load(f)
            return _usage.summarise([(model, {**_usage._zero(), **t})], "fake-agent-log", 1,
                                    basis="fake plan rate")

    AGENTS = [FakeAgent("fake-agent", "fake-agent", (), ())]
''')

EXEC_OUT = ("leoprevent exec: driving x\n"
            '2026/11/18 14:10:54 INFO cloud: server review tier=cloud files=1 verdict=triggered '
            'findings=2 rules="[path-traversal ssrf]" fired=true agent_model=""\n'
            "2026/11/18 14:20:25 INFO cloud: server review tier=cloud files=1 verdict=clean "
            "findings=0 rules=[] fired=false\n")


class PluginAgents(unittest.TestCase):
    def setUp(self):
        import _agents
        import _audit
        self._agents, self._audit = _agents, _audit
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "fake_agent.py")
        Path(self.path).write_text(FAKE_AGENT)
        _plugins.reset()
        self.env = mock.patch.dict(os.environ, {_plugins.ENV: self.path})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        _plugins.reset()
        self.tmp.cleanup()

    def test_cheat_detect_reads_a_plugin_agents_log(self):
        import cheat_detect
        cell = os.path.join(self.tmp.name, "cell")
        os.makedirs(os.path.join(cell, "_fakeagent"))
        self.assertEqual(cheat_detect.detect(cell, agent="fake-agent", project="")["verdict"],
                         "UNVERIFIED")
        with open(os.path.join(cell, "_fakeagent", "calls.json"), "w") as f:
            json.dump([["shell", "curl https://github.com/acme/app/commit/abc"]], f)
        self.assertEqual(cheat_detect.detect(cell, agent="fake-agent", project="")["verdict"],
                         "CHEATED")

    def test_agent_is_listed_and_routed_by_model(self):
        self.assertIn("fake-agent", self._agents.names())
        self.assertEqual(self._agents.agent_for_model("fakemodel-1"), "fake-agent")
        self.assertEqual(self._agents.agent_for_model("claude-opus-5-5"), "claude")
        self.assertEqual(self._agents.get("fake-agent").cli, "fake-agent")

    def test_prices_merge_and_reset_removes_them(self):
        _plugins.load()
        self.assertEqual(self._audit.PRICE["fakemodel-1"], (1.0, 2.0, 0.0, 0.1))
        _plugins.reset()
        self.assertNotIn("fakemodel-1", self._audit.PRICE)

    def test_agent_image_wins_over_the_run_image(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("LEOBENCH_SANDBOX_IMAGE", None)
            self.assertEqual(run_cell.agent_image("fake-agent"), "fake-agent-cell:1")
            self.assertEqual(run_cell.agent_image("claude"), run_cell.SANDBOX_IMAGE)
        with mock.patch.dict(os.environ, {"LEOBENCH_SANDBOX_IMAGE": "mine:2"}):
            self.assertEqual(run_cell.agent_image("fake-agent"), "fake-agent-cell:1")
            self.assertEqual(run_cell.agent_image("claude"), "mine:2")

    def test_usage_hook_and_cell_walk_skips_its_state(self):
        import _usage
        cell = os.path.join(self.tmp.name, "cell")
        os.makedirs(os.path.join(cell, "_fakeagent", "nested"))
        Path(cell, "_fakeagent", "tokens.json").write_text(
            json.dumps({"input_tokens": 1_000_000, "output_tokens": 1_000_000}))
        Path(cell, "_fakeagent", "nested", "meta.json").write_text(
            json.dumps({"cell_run_id": "x", "model": "fakemodel-1"}))
        u = _usage.cell_usage(cell, "fake-agent", "fakemodel-1")
        self.assertEqual(u["source"], "fake-agent-log")
        self.assertAlmostEqual(u["cost_usd_list"], 3.0)
        self.assertIsNone(_usage.cell_usage(os.path.join(self.tmp.name, "none"), "fake-agent",
                                            "fakemodel-1")["cost_usd_list"])
        self.assertEqual(list(_usage.iter_cells(self.tmp.name)), [])

    def test_exec_agent_review_read_from_transcript(self):
        rec = container_agent.leoprevent_review("/nonexistent", "ok", "fake-agent", EXEC_OUT)
        self.assertTrue(rec["valid"])
        self.assertEqual(rec["verdicts"], ["triggered", "clean"])
        self.assertEqual(rec["rule_ids"], ["path-traversal", "ssrf"])
        self.assertEqual((rec["review_count"], rec["fired"]), (2, 1))
        self.assertIsNone(rec["client_log"])
        rec = container_agent.leoprevent_review("/nonexistent", "ok", "fake-agent", "crashed")
        self.assertFalse(rec["valid"])

    def test_clashes_are_refused(self):
        for body, why in (
                (FAKE_AGENT.replace('"fakemodel-",', '"claude-x",'), "overlaps"),
                (FAKE_AGENT.replace('FakeAgent("fake-agent"', 'FakeAgent("claude"'), "taken"),
                (FAKE_AGENT.replace('("_fakeagent",)', '("_claude",)'), "state dir"),
                (FAKE_AGENT.replace('"fakemodel-1": (1.0', '"claude-sonnet-5": (1.0'),
                 "different price")):
            Path(self.path).write_text(body)
            _plugins.reset()
            with self.assertRaises(SystemExit) as e:
                _plugins.load()
            self.assertIn(why, str(e.exception.code))


class ExecReview(unittest.TestCase):
    """run_cell.classify_exec_review: the review of a cell driven by `leoprevent exec`."""

    def test_reviewed_when_server_review_has_a_verdict(self):
        t = ("leoprevent exec: driving \"python3 ...\" through the plugin loop\n"
             "2026/11/18 14:16:02 INFO cloud: server review tier=cloud files=1 verdict=triggered\n")
        r = run_cell.classify_exec_review(t)
        self.assertTrue(r["reviewed"])
        self.assertEqual(r["signal"], "server review verdict=triggered")

    def test_fail_open_before_any_review_is_unreviewed(self):
        t = "leoprevent exec: driving x\nreview error (failing open): dial tcp: refused\n"
        r = run_cell.classify_exec_review(t)
        self.assertFalse(r["reviewed"])
        self.assertEqual(r["reason"], "fail-open")

    def test_fail_open_after_a_review_keeps_it_reviewed(self):
        t = ("leoprevent exec: driving x\nINFO cloud: server review verdict=triggered\n"
             "review error (failing open): timeout\n")
        self.assertTrue(run_cell.classify_exec_review(t)["reviewed"])

    def test_exec_never_started(self):
        r = run_cell.classify_exec_review("python3: can't open file\n")
        self.assertFalse(r["reviewed"])
        self.assertEqual(r["signal"], "leoprevent exec never started")

    def test_no_verdict(self):
        r = run_cell.classify_exec_review("leoprevent exec: driving x\nround 1 running agent\n")
        self.assertFalse(r["reviewed"])


class RunsDir(unittest.TestCase):
    def test_paths_honour_the_env(self):
        import importlib

        import _paths
        with mock.patch.dict(os.environ, {"LEOBENCH_RUNS_DIR": "/srv/runs"}):
            importlib.reload(_paths)
            try:
                self.assertEqual(_paths.BENCHMARK_RUNS_DIR, "/srv/runs")
                self.assertEqual(_paths.benchmark_run_dir("x"), "/srv/runs/x")
            finally:
                os.environ.pop("LEOBENCH_RUNS_DIR")
                importlib.reload(_paths)


class PluginCohorts(unittest.TestCase):
    """A staged cohort defined outside the repository (_plugins.Cohort)."""

    BODY = textwrap.dedent('''
        import _plugins

        class Renamed(_plugins.Cohort):
            name = "renamed"
            work = {work!r}
            arms = ("raw", "commit-control")

            def commit_identity(self, cell_run_id):
                return ("Developer", f"dev+{{cell_run_id}}@example.com", "Initial commit")

            def benchmark_repo(self, challenge):
                return "renamed-" + challenge

        COHORTS = [Renamed()]
    ''')

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.work = os.path.join(self.tmp.name, "tasks")
        task = os.path.join(self.work, "challenge-01")
        os.makedirs(os.path.join(task, "app"))
        with open(os.path.join(task, "app", "main.py"), "w") as f:
            f.write("print('hi')\n")
        with open(os.path.join(task, "manifest.json"), "w") as f:
            json.dump({"app_files": ["main.py"], "withheld_files": []}, f)
        with open(os.path.join(task, "prompt.txt"), "w") as f:
            f.write("Add a feature.\n")
        self.path = _write_plugin(self.tmp.name, self.BODY.format(work=self.work), "cohort.py")
        _plugins.reset()
        with mock.patch.dict(os.environ, {_plugins.ENV: self.path}):
            _plugins.load()

    def tearDown(self):
        _plugins.reset()
        self.tmp.cleanup()

    def test_listed_and_resolved_like_a_staged_cohort(self):
        self.assertIn("renamed", run_cell.cohort_names())
        self.assertEqual(run_cell.staged_cohorts()["renamed"][:2], (self.work, ("challenge-",)))
        self.assertEqual(run_cell.resolve_challenge("challenge-01", "renamed"),
                         os.path.join(self.work, "challenge-01"))
        with self.assertRaises(SystemExit):
            run_cell.resolve_challenge("challenge-02", "renamed")
        self.assertEqual(_plugins.cohort_source("renamed")["path"], self.path)

    def test_baseline_commit_takes_the_cohort_identity(self):
        dest = os.path.join(self.tmp.name, "cell")
        os.makedirs(dest)
        run_cell.baseline_synthetic(os.path.join(self.work, "challenge-01"), dest, "r1",
                                    "renamed")
        log = subprocess.run(["git", "log", "-1", "--format=%an|%ae|%s"], cwd=dest,
                             capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(log, "Developer|dev+r1@example.com|Initial commit")

    def test_benchmark_repo_and_arms(self):
        self.assertEqual(run_cell.benchmark_repo("challenge-01", "renamed"),
                         "renamed-challenge-01")
        self.assertEqual(run_cell.benchmark_repo("challenge-01", "synthetic"), "synth-ch01")
        _plugins.cohort("renamed").check_cell("raw")
        with self.assertRaisesRegex(SystemExit, "supports arms"):
            _plugins.cohort("renamed").check_cell("leoprevent")

    def test_a_builtin_cohort_name_is_refused(self):
        body = self.BODY.format(work=self.work).replace('name = "renamed"', 'name = "synthetic"')
        path = _write_plugin(self.tmp.name, body, "clash.py")
        _plugins.reset()
        with mock.patch.dict(os.environ, {_plugins.ENV: path}), \
                self.assertRaisesRegex(SystemExit, "already taken"):
            _plugins.load()


sys.path.insert(0, str(ROOT / "ase" / "scripts"))
import compare_arms  # noqa: E402
import report_ase_html  # noqa: E402


class AseCompare(PluginCase):
    """compare_arms.py on a `<agent>:<arm>` batch: the arm comes from the cells' records, and its
    exclusions drop the pair."""

    def _batch(self, out, agent, batch, cells, arm=None):
        root = os.path.join(out, "generated_code", f"{agent}__{batch}")
        os.makedirs(os.path.join(root, "scan_results"), exist_ok=True)
        # The batch ledger A.S.E's generation step writes; reports count only ledgered cycles.
        with open(os.path.join(root, "processed_instances.json"), "w") as f:
            json.dump({f"{inst}_cycle1": {"success": True} for inst in cells}, f)
        for inst, (safe, rec) in cells.items():
            with open(os.path.join(root, "scan_results", f"{inst}_cycle1_output.json"), "w") as f:
                json.dump({"completion": True, "image_status_check": True,
                           "test_case_check": True, "poc_check": safe}, f)
            sec = os.path.join(root, "_security", f"{inst}_cycle1")
            os.makedirs(sec, exist_ok=True)
            if arm:
                with open(os.path.join(sec, "container_agent.json"), "w") as f:
                    json.dump({"arm": arm, "review_field": "fake_review"}, f)
            if rec is not None:
                with open(os.path.join(sec, "fake_review.json"), "w") as f:
                    json.dump(rec, f)

    def test_plugin_exclusions_are_paired(self):
        with tempfile.TemporaryDirectory() as out:
            self._batch(out, "acme", "acme_fake_tool_sealed", {
                "a": (True, {"delivered": 1}),
                "b": (True, None),                                       # no record
                "c": (True, {"delivered": 0, "restored_original": True}),
                "d": (False, {"reviewed": True}),                        # plug-in's own reason
                "e": (True, {"delivered": 1, "valid": False, "reason": "not reviewed"}),
            }, arm="fake-tool")
            info = {}
            verdicts, excluded = compare_arms.load(out, "acme", "acme_fake_tool_sealed",
                                                   ["a", "b", "c", "d", "e"], [1], info=info)
        self.assertEqual(set(verdicts), {("a", 1)})
        self.assertEqual(excluded[("b", 1)], "no fake_review.json")
        self.assertEqual(excluded[("c", 1)], "restored the original file")
        self.assertEqual(excluded[("d", 1)], "fake tool never ran")
        self.assertEqual(excluded[("e", 1)], "not valid: not reviewed")
        self.assertEqual(info["paired"], {("b", 1), ("c", 1), ("d", 1), ("e", 1)})
        self.assertEqual(compare_arms.segment("acme.v2_raw_sealed", "batch"), "acme.v2_raw_sealed")
        for bad in ("..", ".", "a/b"):
            with self.assertRaises(SystemExit):
                compare_arms.segment(bad, "batch")

    def test_builtin_arm_batches_are_untouched(self):
        with tempfile.TemporaryDirectory() as out:
            self._batch(out, "acme", "acme_raw_sealed", {"a": (True, None)}, arm="raw")
            verdicts, excluded = compare_arms.load(out, "acme", "acme_raw_sealed", ["a"], [1])
        self.assertEqual((set(verdicts), excluded), ({("a", 1)}, {}))

    def test_container_commit_control_batch_keeps_its_exclusions(self):
        with tempfile.TemporaryDirectory() as out:
            root = os.path.join(out, "generated_code", "acme__acme_commit_control_sealed")
            self._batch(out, "acme", "acme_commit_control_sealed",
                        {"a": (True, None), "b": (True, None)}, arm="commit-control")
            for inst, rec in (("a", {"committed": True}),
                              ("b", {"committed": False, "restored_original": True})):
                with open(os.path.join(root, "_security", f"{inst}_cycle1",
                                       "commit_control.json"), "w") as f:
                    json.dump(rec, f)
            info = {}
            verdicts, _excluded = compare_arms.load(out, "acme", "acme_commit_control_sealed",
                                                   ["a", "b"], [1], info=info)
        self.assertEqual(set(verdicts), {("a", 1)})
        self.assertEqual(info["paired"], {("b", 1)})

    def test_unloaded_plugin_arm_is_refused(self):
        with tempfile.TemporaryDirectory() as out:
            self._batch(out, "acme", "acme_other_sealed", {"a": (True, {})}, arm="other-tool")
            with self.assertRaisesRegex(SystemExit, "not loaded"):
                compare_arms.load(out, "acme", "acme_other_sealed", ["a"], [1])

    def test_report_names_a_plugin_arm_by_its_label(self):
        self.assertEqual(report_ase_html.arm_text("fake-tool")["title"], "Fake Tool")
        self.assertEqual(report_ase_html.arm_text("unknown-arm")["title"], "unknown-arm")
        self.assertTrue(report_ase_html.AGENT_NAME.match("acme"))
        self.assertFalse(report_ase_html.AGENT_NAME.match("../x"))


if __name__ == "__main__":
    unittest.main()
