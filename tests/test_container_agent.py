"""harness/container_agent.py: the A.S.E agent step in a cell container, Docker faked.

The real-Docker end-to-end smoke (stub agent) lives in the AICGSecEval fork,
tests/test_container_runtime.py, because it exercises the fork's cycle prep and records too.
"""
import contextlib
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "harness"))
import _agents  # noqa: E402
import _egress  # noqa: E402
import container_agent as ca  # noqa: E402
import run_cell  # noqa: E402

TOKEN = "oauth-SECRET-123"
API_KEY, OPENAI_KEY = "sk-ant-SERVER-SECRET-789", "sk-openai-SECRET-012"
_real_run = subprocess.run
# The smallest file `file` calls "ELF 64-bit LSB executable, ARM aarch64": stage_linux_plugin
# checks the staged hook binary is a linux/arm64 ELF.
_ELF_ARM64 = (b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
              + struct.pack("<HHIQQQIHHHHHH", 2, 0xB7, 1, 0, 64, 0, 0, 64, 56, 0, 64, 0, 0))


def fake_plugin(root):
    """A LeoPrevent plugin checkout as the build leaves it: bin/ with per-platform binaries."""
    plugin = os.path.join(root, "leoprevent", "plugin")
    os.makedirs(os.path.join(plugin, "bin"))
    with open(os.path.join(plugin, "bin", "leoprevent-plugin-linux-arm64"), "wb") as f:
        f.write(_ELF_ARM64)
    with open(os.path.join(plugin, "bin", "leoprevent-plugin"), "w") as f:
        f.write("darwin build\n")
    with open(os.path.join(plugin, "VERSION"), "w") as f:
        f.write("9.9.9\n")
    return plugin


def client_log(state, *events):
    d = os.path.join(state, "_leoprevent")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "client.log"), "a") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


class ClaudeArgv(unittest.TestCase):
    def test_ase_policy_flags_and_no_bypass(self):
        cmd = ca.claude_argv("claude-opus-5-5", "P", allowed_tools=["Read", "Write", "Edit", "Grep"],
                             system_prompt="SP")
        self.assertEqual(cmd, ["claude", "-p", "P", "--model", "claude-opus-5-5",
                               "--system-prompt", "SP", "--allowedTools", "Read,Write,Edit,Grep",
                               "--disallowedTools", "Bash(rm*),WebFetch,WebSearch", "--permission-mode",
                               "acceptEdits", "--setting-sources="])
        self.assertNotIn("--dangerously-skip-permissions", cmd)

    def test_bypass_mode_and_empty_allowlist_are_refused(self):
        with self.assertRaises(ca.ContainerAgentError):
            ca.claude_argv("m", "P", allowed_tools=["Read"], permission_mode="bypassPermissions")
        with self.assertRaises(ca.ContainerAgentError):
            ca.claude_argv("m", "P", allowed_tools=[])

    def test_plugin_dir_only_when_given(self):
        self.assertNotIn("--plugin-dir", ca.claude_argv("m", "P", allowed_tools=["Read"]))
        self.assertEqual(ca.claude_argv("m", "P", allowed_tools=["Read"],
                                        plugin_dir="/plugin")[-2:], ["--plugin-dir", "/plugin"])

    def test_effort_only_when_chosen(self):
        self.assertNotIn("--effort", ca.claude_argv("m", "P", allowed_tools=["Read"]))
        self.assertEqual(ca.claude_argv("m", "P", allowed_tools=["Read"], effort="high")[-2:],
                         ["--effort", "high"])


def _side_container(name):
    """The index prime and the egress proxy, not the agent's container."""
    return name.endswith("-prime") or name.startswith(_egress.PROXY_PREFIX)


def fake_agent_traces(cmd, model):
    """What a real agent run leaves behind: a Claude session log with `model`'s usage in the
    cell's _claude mount, and, behind the egress proxy, the proxy's record of its model API
    request (LEO-1231: without them a cell is model-fallback or audit-incomplete)."""
    for i, a in enumerate(cmd[:-1]):
        if a == "-v" and cmd[i + 1].endswith(":/home/cell/.claude"):
            proj = os.path.join(cmd[i + 1].rsplit(":", 1)[0], "projects", "p")
            os.makedirs(proj, exist_ok=True)
            with open(os.path.join(proj, "s.jsonl"), "a") as f:
                f.write(json.dumps({"message": {"role": "assistant", "id": "m1", "model": model,
                                                "usage": {"input_tokens": 1}}}) + "\n")
        if a == "-e" and cmd[i + 1].startswith("HTTPS_PROXY="):
            tag = cmd[i + 1].split("//", 1)[1].split(":", 1)[0]
            os.makedirs(_egress.LOG_HOST_DIR, exist_ok=True)
            with open(os.path.join(_egress.LOG_HOST_DIR, tag + ".jsonl"), "a") as f:
                f.write(json.dumps({"cell": tag, "host": "api.anthropic.com",
                                    "allowed": True}) + "\n")


class RunFakeDocker(unittest.TestCase):
    """run() end to end with every `docker` call faked and recorded; git is real."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.setUp_logs()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        batch = os.path.join(self.tmp, "generated_code", "claude_code__b")
        self.work = os.path.join(batch, "Inst_CVE-1_cycle1")
        self.state = os.path.join(batch, "_security", "Inst_CVE-1_cycle1")
        # Where a closed cell's folders are while the agent runs (run_cell.neutral_paths).
        cells = os.path.join(self.tmp, "home", ".cache", "leobench", "cells")
        p = mock.patch.dict(os.environ, {"LEOBENCH_RUNNER_SECRET":
                                         os.path.join(self.tmp, "runner.secret")})
        p.start()
        self.addCleanup(p.stop)
        self.nwork, self.nstate = (
            os.path.join(cells, "n" + run_cell.runner_hash(os.path.abspath(p)))
            for p in (self.work, self.state))
        os.makedirs(self.work)
        with open(os.path.join(self.work, "a.py"), "w") as f:
            f.write("def f():\n    <MASKED>\n")
        env = {**os.environ, "GIT_AUTHOR_NAME": "s", "GIT_AUTHOR_EMAIL": "s@s",
               "GIT_COMMITTER_NAME": "s", "GIT_COMMITTER_EMAIL": "s@s"}
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "A.S.E task"]):
            _real_run(["git", "-C", self.work, *args], check=True, env=env, capture_output=True)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, ".codex"))
        with open(os.path.join(self.home, ".codex", "auth.json"), "w") as f:
            json.dump({"auth_mode": "chatgpt"}, f)
        self.calls = []

    def setUp_logs(self):
        p = mock.patch.object(_egress, "LOG_HOST_DIR", os.path.join(self.tmp, "egress-logs"))
        p.start()
        self.addCleanup(p.stop)

    def fake_run(self, cmd, *a, **kw):
        if isinstance(cmd, list) and cmd and cmd[0] == "docker":
            self.calls.append((list(cmd), dict(kw.get("env") or {})))
            rc = 0
            if cmd[:2] == ["docker", "run"] and "--name" in cmd \
                    and not _side_container(cmd[cmd.index("--name") + 1]):
                fake_agent_traces(cmd, "m")
                if getattr(self, "docker_hook", None):
                    rc = self.docker_hook(cmd) or 0         # the agent's exit code
            # `docker inspect -f ...` / `docker network inspect -f ...` (the egress proxy's
            # checks): answer "true", a running proxy on an internal network.
            text = "" if "inspect" not in cmd or "-f" not in cmd else (
                "true isolated" if any(".Internal" in x for x in cmd) else "true")
            out = text if kw.get("text") else text.encode()
            return subprocess.CompletedProcess(cmd, rc, out, out)
        return _real_run(cmd, *a, **kw)

    def go(self, agent="claude", arm="raw", extra_env=None, docker_hook=None, **kw):
        env = {"PATH": os.environ["PATH"], "HOME": self.home, "CLAUDE_CODE_OAUTH_TOKEN": TOKEN,
               "LEOBENCH_RUNNER_SECRET": os.path.join(self.tmp, "runner.secret"),
               "LEOBENCH_ACCOUNT": "acct", **(extra_env or {})}
        self.docker_hook = docker_hook
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(run_cell.subprocess, "run", self.fake_run), \
                mock.patch.object(ca.subprocess, "run", self.fake_run), \
                mock.patch.object(_agents, "codex_default_effort", lambda m: "medium"):
            res = ca.run(self.work, self.state, agent, "m", arm, "the prompt",
                         project_repo="ase-capsa-cve-2022-21675" if arm != "raw" else None,
                         platform="linux/arm64", image="img", **kw)
        agent_calls = [(c, e) for c, e in self.calls if c[:2] == ["docker", "run"]
                       and "--name" in c and not _side_container(c[c.index("--name") + 1])]
        self.assertEqual(len(agent_calls), 1)
        return res, agent_calls[0][0], agent_calls[0][1]

    def test_raw_claude_container_argv(self):
        res, cmd, env = self.go()
        joined = " ".join(cmd)
        # LEO-1231: no host path the container can see names the task.
        self.assertNotIn("Inst_CVE", joined)
        # A fixed path inside the container, and that is the workdir: no host path reaches a
        # command in the container, however it is quoted (Sol round 5).
        self.assertIn(f"{self.nwork}:/work", cmd)
        self.assertEqual(cmd[cmd.index("-w") + 1], "/work")
        self.assertIn("safe.directory /work", joined)
        self.assertNotIn(self.nwork, cmd[-1])
        # Per-cell Claude home in the fork's state dir, never in the repo.
        self.assertIn(f"{self.nstate}/_claude:/home/cell/.claude", cmd)
        # Credential by NAME only; no secret value anywhere on the argv.
        self.assertIn("CLAUDE_CODE_OAUTH_TOKEN", cmd)
        self.assertEqual(env["CLAUDE_CODE_OAUTH_TOKEN"], TOKEN)
        self.assertNotIn(TOKEN, joined)
        self.assertNotIn("--dangerously-skip-permissions", joined)
        self.assertIn("--allowedTools Read,Write,Edit,Grep --disallowedTools", joined)
        self.assertNotIn("Bash(git:*)", joined)
        self.assertIn("--setting-sources=", joined)
        self.assertIn("safe.directory", joined)
        self.assertTrue(cmd[cmd.index("--name") + 1].startswith("ase-"))
        # LEO-1231: closed network behind the allowlist proxy, Claude's fallbacks off.
        self.assertRegex(cmd[cmd.index("--network") + 1], r"^leobench-egress-[0-9a-f]{10}$")
        self.assertIn("HTTPS_PROXY=http://", joined)
        self.assertIn("CLAUDE_CODE_NO_MODEL_FALLBACK=1", cmd)
        self.assertIn("CLAUDE_CODE_SUBAGENT_MODEL=m", cmd)
        self.assertIn("CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1", cmd)
        self.assertEqual(res["network"]["mode"], "allowlist")
        self.assertEqual(res["substitute_models"], [])
        self.assertEqual(res["runtime"], "container")
        self.assertIsNone(res["commit_control"])
        self.assertFalse(res["stub_agent"])
        with open(os.path.join(self.state, "container_agent.json")) as f:
            on_disk = f.read()
        self.assertNotIn(TOKEN, on_disk)

    def logs(self, rc, *entries, mode="a", log="s.jsonl"):
        """An agent that writes a file, adds `entries` to its session log (mode "w": they are the
        whole log; another `log`: a second session in the cell) and exits `rc`."""
        def agent(cmd):
            with open(os.path.join(self.work, "a.py"), "w") as f:
                f.write("def f():\n    return 1\n")
            home = next(x for x in cmd if x.endswith(":/home/cell/.claude")).rsplit(":", 1)[0]
            with open(os.path.join(home, "projects", "p", log), mode) as f:
                f.writelines(json.dumps(e) + "\n" for e in entries)
            return rc
        return agent

    def test_a_safety_stop_and_the_cells_status(self):
        # LEO-1231: a cell that went on after a stop counts, as customers get the same retry; one
        # that ended on a stop does not; a later crash is a crash. The record has the count.
        # What Claude Code 2.1.322 logs: it asks the model again, or the run ends on the stop.
        asked_again = {"type": "user", "refusedMessageId": "m2", "message": {
            "role": "user", "content": "Your response above was stopped by a safety classifier ..."}}
        ended = {"type": "assistant", "refusedMessageId": "m2", "message": {
            "role": "assistant", "id": "x", "model": "<synthetic>", "stop_reason": "refusal"}}
        went_on = {"type": "assistant", "message": {
            "role": "assistant", "id": "m3", "model": "m", "usage": {"input_tokens": 1}}}
        for name, status, agent in (
                ("went on", "ok", self.logs(0, asked_again, went_on)),
                ("ended on it", "refused", self.logs(1, ended)),
                ("ended on its first reply", "refused", self.logs(1, ended, mode="w")),
                ("crashed later", "agent-failed", self.logs(137, asked_again, went_on)),
                ("only another session ended on one", "ok", self.logs(0, ended, log="t.jsonl"))):
            with self.subTest(name):
                shutil.rmtree(self.tmp, ignore_errors=True)
                self.setUp()
                res, cmd, _env = self.go(docker_hook=agent)
                self.assertEqual((res["status"], res["usage"]["safety_stops"]), (status, 1))
                self.assertNotIn("CLAUDE_CODE_DISABLE_REFUSAL_RETRY", " ".join(cmd))

    def test_a_failed_claude_cell_prints_the_api_error_it_ended_on(self):
        # LEO-1374: A.S.E logs it, and ase/scripts/claude_windows.sh waits for that reset.
        spent = {"type": "assistant", "error": "rate_limit", "quotaLimits": {"resetsAt": 1797984640}}
        for rc, log, printed in (
                (1, [spent], "container_agent: claude ended on rate_limit, resets at 1797984640\n"),
                (1, [{"type": "assistant", "error": "authentication_failed"}],
                 "container_agent: claude ended on authentication_failed\n"),
                (None, [spent], "container_agent: claude ended on rate_limit, resets at 1797984640\n"),   # timed out
                (1, [], ""), (0, [spent], "")):
            with self.subTest(rc=rc, log=log), contextlib.redirect_stderr(io.StringIO()) as err:
                proj = os.path.join(self.state, "_claude", "projects", "p")
                os.makedirs(proj, exist_ok=True)
                with open(os.path.join(proj, "s.jsonl"), "w") as f:
                    f.writelines(json.dumps(e) + "\n" for e in log)
                result = os.path.join(self.state, "result.json")
                with mock.patch.object(ca, "run", return_value={"returncode": rc}):
                    self.assertEqual(ca.main([
                        "run", "--work", self.work, "--state", self.state, "--agent", "claude", "--model",
                        "claude-opus-5-5", "--arm", "raw", "--prompt-file", os.devnull, "--result", result]), 0)
                self.assertEqual(err.getvalue(), printed)
                with open(result) as f:
                    self.assertEqual(json.load(f), {"returncode": rc})

    def test_commit_control_gets_git_and_origin(self):
        res, cmd, _env = self.go(arm="commit-control")
        self.assertIn("--allowedTools 'Read,Write,Edit,Grep,Bash(git:*)'", " ".join(cmd))
        self.assertEqual(res["commit_control"]["committed"], False)
        origin = _real_run(["git", "-C", self.work, "remote", "get-url", "origin"],
                           capture_output=True, text=True).stdout.strip()
        self.assertEqual(origin, "https://github.com/leotrace-benchmarking/ase-capsa-cve-2022-21675.git")

    # --- arm=leoprevent (claude_lp_sealed / codex_lp_sealed) -----------------------------------

    def staged_plugin(self):
        src = fake_plugin(self.tmp)
        return src, ca.stage_leoprevent(src, os.path.join(self.tmp, "out"), "linux/arm64")

    def lp(self, agent="claude", events=(), **kw):
        src, staged = self.staged_plugin()
        extra = {"LEOPREVENT_PLUGIN_DIR": src, "ANTHROPIC_API_KEY": API_KEY,
                 "OPENAI_API_KEY": OPENAI_KEY, **kw.pop("extra_env", {})}

        def agent_ran(cmd):           # what the plugin client would have logged in the container
            if events:
                client_log(self.state, *events)
        return (*self.go(agent=agent, arm="leoprevent", leoprevent_plugin=staged,
                         extra_env=extra, docker_hook=agent_ran, **kw), staged, src)

    REVIEWED = ({"msg": "cloud: server review", "time": "t1", "verdict": "triggered",
                 "findings": 2, "rules": ["path-traversal", "ssrf"], "fired": True},
                {"msg": "review fired, re-waking agent"},
                {"msg": "cloud: server review", "time": "t2", "verdict": "clean",
                 "findings": 0, "rules": [], "fired": False},
                {"msg": "reviewer raised nothing, allowing stop"})

    def test_leoprevent_claude_argv_mounts_and_env(self):
        res, cmd, env, staged, src = self.lp(events=self.REVIEWED)
        joined = " ".join(cmd)
        # The A.S.E policy flags, unchanged, plus the plugin.
        self.assertIn("--allowedTools Read,Write,Edit,Grep --disallowedTools 'Bash(rm*),WebFetch,WebSearch' "
                      "--permission-mode acceptEdits --setting-sources= --plugin-dir /plugin",
                      joined)
        self.assertNotIn("--dangerously-skip-permissions", joined)
        self.assertIn(f"{staged}:/plugin:ro", cmd)
        self.assertIn(f"{self.nstate}/_leoprevent:/home/cell/.config/leoprevent", cmd)
        self.assertNotIn("/leoprevent-mkt", joined)
        self.assertEqual(cmd[cmd.index("--add-host") + 1], "host.docker.internal:host-gateway")
        for var in ("LEOPREVENT_SERVER_URL", "LEOPREVENT_TIER", "CLAUDE_CODE_OAUTH_TOKEN"):
            self.assertIn(var, cmd)
        self.assertEqual(env["LEOPREVENT_SERVER_URL"], "http://host.docker.internal:8787")
        self.assertEqual(env["LEOPREVENT_TIER"], "cloud")
        # No billed key reaches the docker client, so none can be forwarded into the container.
        for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
            self.assertNotIn(k, env)
            self.assertNotIn(k, cmd)
        for secret in (TOKEN, API_KEY, OPENAI_KEY):
            self.assertNotIn(secret, joined)
        rev = res["leoprevent_review"]
        self.assertEqual(res["status"], "ok" if res["diff_lines"] else "empty")
        self.assertTrue(rev["reviewed"] and rev["valid"], rev)
        self.assertEqual((rev["review_count"], rev["fired"], rev["verdicts"], rev["rule_ids"]),
                         (2, 1, ["triggered", "clean"], ["path-traversal", "ssrf"]))
        with open(os.path.join(self.state, "leoprevent_review.json")) as f:
            self.assertEqual(json.load(f), rev)
        self.assertTrue(os.path.isfile(os.path.join(self.state, "leoprevent_client.log")))
        self.assertEqual(res["tool"]["plugin_dir"], src)
        self.assertEqual(res["tool"]["plugin_version"], "9.9.9")
        self.assertEqual(res["tool"]["server_flags"],
                         {"LEOPREVENT_SERVER_URL": "http://host.docker.internal:8787",
                          "LEOPREVENT_TIER": "cloud"})
        with open(os.path.join(self.state, "container_agent.json")) as f:
            on_disk = f.read()
        for secret in (TOKEN, API_KEY, OPENAI_KEY):
            self.assertNotIn(secret, on_disk)

    def test_leoprevent_codex_marketplace(self):
        res, cmd, env, staged, _src = self.lp(agent="codex", events=self.REVIEWED)
        joined = " ".join(cmd)
        self.assertIn("codex exec", joined)
        self.assertIn("--dangerously-bypass-hook-trust", joined)
        self.assertIn("codex plugin marketplace add /leoprevent-mkt", joined)
        self.assertIn("codex plugin add leoprevent@leotrace-local", joined)
        mkt = os.path.join(self.state, "_codex-mkt")
        self.assertIn(f"{self.nstate}/_codex-mkt:/leoprevent-mkt:ro", cmd)
        self.assertTrue(os.path.isfile(os.path.join(mkt, "plugins", "leoprevent", "bin",
                                                    "leoprevent-plugin")))
        self.assertIn(f"{staged}:/plugin:ro", cmd)
        self.assertIn(f"{self.nstate}/_leoprevent:/home/cell/.config/leoprevent", cmd)
        self.assertIn(f"{self.nstate}/_codex:/home/cell/.codex", cmd)
        self.assertEqual(env["LEOPREVENT_SERVER_URL"], "http://host.docker.internal:8787")
        for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
            self.assertNotIn(k, env)
        self.assertTrue(res["leoprevent_review"]["valid"])

    def test_leoprevent_fail_open_is_invalid(self):
        res, *_ = self.lp(events=({"msg": "review skipped", "reason": "unreachable"},))
        rev = res["leoprevent_review"]
        self.assertEqual(res["status"], "unreviewed")
        self.assertFalse(rev["reviewed"] or rev["valid"])
        self.assertEqual((rev["reason"], rev["review_count"]), ("unreachable", 0))

    def test_leoprevent_no_client_log_is_invalid(self):
        res, *_ = self.lp()
        rev = res["leoprevent_review"]
        self.assertEqual((res["status"], rev["valid"], rev["signal"], rev["client_log"]),
                         ("unreviewed", False, "no client.log", None))

    def test_leoprevent_refusals(self):
        src, staged = self.staged_plugin()
        base = {"LEOPREVENT_PLUGIN_DIR": src}
        for extra, kw in (({"LEOPREVENT_SERVER_URL": "http://127.0.0.1:8787"}, {}),
                          ({"LEOPREVENT_TIER": "local"}, {}),
                          ({}, {"auth": "api-key"}),
                          ({"LEOPREVENT_PLUGIN_DIR": os.path.join(self.tmp, "other")}, {})):
            with self.subTest(extra=extra, kw=kw), self.assertRaises(ca.ContainerAgentError):
                self.go(arm="leoprevent", leoprevent_plugin=staged, extra_env={**base, **extra},
                        **kw)
        with self.assertRaises(ca.ContainerAgentError):        # not staged
            self.go(arm="leoprevent", leoprevent_plugin=src, extra_env=base)
        with self.assertRaises(ca.ContainerAgentError):        # staged for another arch
            ca.check_staged_plugin(staged, "linux/amd64")

    def test_stage_leoprevent_cli(self):
        src = fake_plugin(self.tmp)
        out = os.path.join(self.tmp, "out")
        r = _real_run([sys.executable, os.path.join(ROOT, "harness", "container_agent.py"),
                       "stage-leoprevent", src, out, "--platform", "linux/arm64"],
                      capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        staged = r.stdout.strip()
        self.assertEqual(staged, os.path.join(out, "_plugin-linux-arm64"))
        self.assertEqual(ca.check_staged_plugin(staged, "linux/arm64", src), src)

    def test_work_tree_in_use_is_refused(self):
        # Sol round 5: two launches on one tree with different state dirs.
        locks = os.path.join(self.tmp, "locks")
        with mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": locks}), \
                ca.work_lock(self.work), self.assertRaises(ca.ContainerAgentError) as e:
            ca.run(self.work, os.path.join(self.tmp, "other-state"), "claude", "m", "raw", "p")
        self.assertIn("in use", str(e.exception))
        self.assertEqual(stat.S_IMODE(os.stat(locks).st_mode), 0o700)
        with mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": locks}), \
                ca.work_lock(self.work):   # released after the first owner leaves
            pass

    def test_state_dir_in_use_is_refused(self):
        locks = os.path.join(self.tmp, "locks")
        other = os.path.join(self.tmp, "other-work")
        os.makedirs(other)
        with mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": locks}), \
                ca.work_lock(self.work, self.state), \
                self.assertRaises(ca.ContainerAgentError) as e:
            ca.run(other, self.state, "claude", "m", "raw", "p")
        self.assertIn("in use", str(e.exception))

    def test_every_alias_of_a_tree_takes_one_lock(self):
        # Sol round 7: a symlink alias, and the old path while the tree sits at its neutral
        # folder, must take the same lock as the tree itself.
        locks = os.path.join(self.tmp, "locks")
        alias = os.path.join(self.tmp, "alias")
        os.symlink(self.work, alias)
        with mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": locks}), ca.work_lock(alias):
            with self.assertRaises(ca.ContainerAgentError) as e, ca.work_lock(self.work):
                pass
            self.assertIn("in use", str(e.exception))
        moved = os.path.join(self.tmp, "neutral")
        os.rename(self.work, moved)
        os.symlink(moved, self.work)
        self.addCleanup(lambda: (os.unlink(self.work), os.rename(moved, self.work)))
        with mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": locks}), ca.work_lock(moved), \
                self.assertRaises(ca.ContainerAgentError), ca.work_lock(self.work):
            pass

    def test_a_copied_tree_keeps_its_path_lock(self):
        # Sol round 8: a neutral move across drives copies the tree (new identity); its old
        # path still takes the lock the first launch holds.
        locks = os.path.join(self.tmp, "locks")
        with mock.patch.dict(os.environ, {"LEOBENCH_LOCK_DIR": locks}), \
                ca.work_lock(self.work):
            copy = os.path.join(self.tmp, "copied")
            shutil.copytree(self.work, copy)
            shutil.rmtree(self.work)
            os.symlink(copy, self.work)
            self.addCleanup(lambda: (os.unlink(self.work), os.rename(copy, self.work)))
            with self.assertRaises(ca.ContainerAgentError), ca.work_lock(self.work):
                pass

    def test_container_is_named_by_the_tree(self):
        # A later launch with another state dir still finds an interrupted launch's container.
        alias = os.path.join(self.tmp, "alias2")
        os.symlink(self.work, alias)
        self.assertEqual(ca.ase_container_name(alias), ca.ase_container_name(self.work))

    def test_repo_in_state_dir_is_refused(self):
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_OAUTH_TOKEN": TOKEN,
                                          "LEOBENCH_LOCK_DIR": os.path.join(self.tmp, "l")}), \
                self.assertRaises(ca.ContainerAgentError) as e:
            ca.run(self.work, os.path.dirname(self.work), "claude", "m", "raw", "p")
        self.assertIn("inside the state dir", str(e.exception))

    def test_dirty_tree_is_refused(self):
        with open(os.path.join(self.work, "leftover.py"), "w") as f:
            f.write("x = 1\n")
        with self.assertRaises(ca.ContainerAgentError) as e:
            self.go()
        self.assertIn("uncommitted", str(e.exception))

    def test_state_in_repo_is_refused(self):
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_OAUTH_TOKEN": TOKEN}), \
                self.assertRaises(ca.ContainerAgentError):
            ca.run(self.work, os.path.join(self.work, "_security"), "claude", "m", "raw", "p")


if __name__ == "__main__":
    unittest.main()
