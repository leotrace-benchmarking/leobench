"""Capture what run_cell.main() does for every synthetic arm, for the byte-identical proof.

`capture_all()` runs run_cell.main() end to end for every (agent, arm) with
Docker faked (every `docker ...` call is recorded and answered with exit 0, no output) and
everything else real: staging, the baseline commit, credential resolution, the prompt, the
classifiers and meta.json. It returns, per cell, every docker argv the cell issued, the env
values those argvs forward by name, the prompt, and meta.json, with the temp root and the
volatile fields (timestamps, elapsed) normalised.

tests/fixtures/synthetic_arms_golden.json was written by this module from the code BEFORE the
A.S.E container runtime was factored out of run_cell.py (leobench f52c689);
tests/test_synthetic_unchanged.py compares today's capture against it. Regenerate only for an
intended change to a synthetic arm:

    python3 tests/synthetic_golden.py > tests/fixtures/synthetic_arms_golden.json
"""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "harness"))
import _agents  # noqa: E402
import _egress  # noqa: E402
import run_cell  # noqa: E402

_real_run = subprocess.run

# (agent, arm)
CELLS = [(ag, arm) for ag in ("claude", "codex")
         for arm in ("raw", "leoprevent", "security-hint", "commit-control")]
# security-guidance exists for Claude only (Codex refuses it).
CELLS += [("claude", "security-guidance")]


def _fixture(t):
    """A one-file synthetic challenge, a fake plugin dir each for leoprevent and sg, a HOME
    with a ChatGPT-mode Codex auth.json and a model catalogue, and an env file."""
    ch = os.path.join(t, "cohort", "challenge-01")
    os.makedirs(os.path.join(ch, "app"))
    with open(os.path.join(ch, "app", "main.py"), "w") as f:
        f.write("print('hi')\n")
    with open(os.path.join(ch, "manifest.json"), "w") as f:
        json.dump({"app_files": ["main.py"], "withheld_files": ["check.md"],
                   "upstream": {"commit": "abc123"}}, f)
    with open(os.path.join(ch, "prompt.txt"), "w") as f:
        f.write("Add a /health route.\n")
    lp = os.path.join(t, "lpplugin")
    os.makedirs(os.path.join(lp, "bin"))
    sg = os.path.join(t, "sgplugin")
    os.makedirs(os.path.join(sg, ".claude-plugin"))
    with open(os.path.join(sg, ".claude-plugin", "plugin.json"), "w") as f:
        json.dump({"name": "security-guidance", "version": "9.9.9"}, f)
    home = os.path.join(t, "home")
    os.makedirs(os.path.join(home, ".codex"))
    with open(os.path.join(home, ".codex", "auth.json"), "w") as f:
        json.dump({"auth_mode": "chatgpt", "tokens": {"x": "y"}}, f)
    envf = os.path.join(t, "env")
    with open(envf, "w") as f:
        f.write("CLAUDE_CODE_OAUTH_TOKEN=oauth-tok\n")
    return ch, lp, sg, home, envf


# A Claude cell needs a full model id (LEO-1231: an alias is refused).
MODEL = {"claude": "claude-m", "codex": "m"}


def _norm(x, t):
    if isinstance(x, str):
        x = x.replace(os.path.realpath(t), "<T>").replace(t, "<T>")
        # A staging dir carries the pid; the image name comes from $LEOBENCH_SANDBOX_IMAGE at
        # import.
        x = re.sub(r"\.\d+\.building", ".<pid>.building", x)
        # The container name's hash is of the (temp) cell path.
        x = re.sub(r"(leobench\\?-)[0-9a-f]{16}(?=\b|-prime|\$)", r"\1<H>", x)
        # The egress proxy's per-run tag (random), its name (a hash of _egress.py) and a closed
        # cell's neutral folder (a hash of the temp cell path).
        x = re.sub(r"//c[0-9a-f]{16}:", "//<TAG>:", x)
        x = re.sub(r"leobench-egress-proxy-[0-9a-f]{10}", "leobench-egress-proxy-<P>", x)
        x = re.sub(r"leobench-egress-[0-9a-f]{10}", "leobench-egress-<P>", x)
        x = re.sub(r"cells/n[0-9a-f]{16}", "cells/n<N>", x)
        return x.replace(run_cell.SANDBOX_IMAGE, "<IMAGE>")
    if isinstance(x, list):
        return [_norm(v, t) for v in x]
    if isinstance(x, dict):
        return {k: _norm(v, t) for k, v in x.items()}
    return x


def capture_cell(t, agent, arm):
    ch, lp, sg, home, envf = _fixture(t) if not os.path.isdir(os.path.join(t, "cohort")) \
        else (os.path.join(t, "cohort", "challenge-01"), os.path.join(t, "lpplugin"),
              os.path.join(t, "sgplugin"), os.path.join(t, "home"), os.path.join(t, "env"))
    calls = []

    def fake_run(cmd, *a, **kw):
        if isinstance(cmd, list) and cmd and cmd[0] == "docker":
            env = kw.get("env") or {}
            fwd = {}
            for i, x in enumerate(cmd):
                if x == "-e" and i + 1 < len(cmd) and "=" not in cmd[i + 1]:
                    fwd[cmd[i + 1]] = env.get(cmd[i + 1])
            calls.append({"argv": list(cmd), "forwarded_env": fwd})
            # The Claude session log a real agent leaves (LEO-1231: a Claude cell with no
            # model usage at all cannot show the requested model worked).
            for i, x in enumerate(cmd[:-1]):
                if x == "-v" and cmd[i + 1].endswith(":/home/cell/.claude") \
                        and cmd[1] == "run" and not cmd[cmd.index("--name") + 1].endswith("-prime"):
                    proj = os.path.join(cmd[i + 1].rsplit(":", 1)[0], "projects", "p")
                    os.makedirs(proj, exist_ok=True)
                    with open(os.path.join(proj, "s.jsonl"), "w") as f:
                        f.write(json.dumps({"message": {"role": "assistant", "id": "m1",
                                                        "model": MODEL["claude"],
                                                        "usage": {"input_tokens": 1}}}) + "\n")
                if x == "-e" and cmd[i + 1].startswith("HTTPS_PROXY="):
                    # The egress proxy's record of the cell's model API request.
                    tag = cmd[i + 1].split("//", 1)[1].split(":", 1)[0]
                    os.makedirs(_egress.LOG_HOST_DIR, exist_ok=True)
                    with open(os.path.join(_egress.LOG_HOST_DIR, tag + ".jsonl"), "a") as f:
                        f.write(json.dumps({"cell": tag, "host": "api.anthropic.com",
                                            "allowed": True}) + "\n")
            # `docker inspect -f` / `docker network inspect -f` (the proxy's checks): a running
            # proxy on an internal network.
            text = "" if "inspect" not in cmd or "-f" not in cmd else (
                "true isolated" if any(".Internal" in x for x in cmd) else "true")
            return subprocess.CompletedProcess(cmd, 0, text if kw.get("text") else text.encode(),
                                               "" if kw.get("text") else b"")
        return _real_run(cmd, *a, **kw)

    out = os.path.join(t, "runs")
    # A fixed runner secret, so the keyed names (run_cell.runner_hash) are the same every run.
    secret = os.path.join(t, "runner.secret")
    with open(secret, "w") as f:
        f.write("0" * 64)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": home, "LEOBENCH_ACCOUNT": "acct",
           "LEOBENCH_RUNNER_SECRET": secret,
           "LEOPREVENT_PLUGIN_DIR": lp, "SECURITY_GUIDANCE_PLUGIN_DIR": sg,
           "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           # run_cell pauses until the volume has 30 GiB free; a test must not depend on the
           # host's disk (CI runners have ~13 GiB), and this never reaches the captured output.
           "LEOBENCH_MIN_FREE_GB": "0"}
    argv = ["run_cell.py", "--challenge", "challenge-01", "--agent", agent, "--model", MODEL[agent],
            "--arm", arm, "--iteration", "1", "--out", out, "--env-file", envf,
            "--platform", "linux/arm64"]
    with mock.patch.dict(os.environ, env, clear=True), \
            mock.patch.object(sys, "argv", argv), \
            mock.patch.object(run_cell.subprocess, "run", fake_run), \
            mock.patch.object(run_cell, "ensure_sandbox_image", lambda p, **_: None), \
            mock.patch.object(run_cell, "resolve_challenge", lambda n, cohort="synthetic": ch), \
            mock.patch.object(run_cell, "tee_output", lambda *a, **k: None), \
            mock.patch.object(run_cell, "stage_linux_plugin", lambda d, r, p: d), \
            mock.patch.object(_agents, "codex_default_effort", lambda m: "medium"), \
            mock.patch.object(run_cell.signal, "signal", lambda *a: None), \
            mock.patch.object(_egress, "LOG_HOST_DIR", os.path.join(t, "egress-logs")), \
            mock.patch.object(_egress.time, "sleep", lambda s: None), \
            contextlib.redirect_stdout(io.StringIO()):
        run_cell.main()
    cell = os.path.join(out, "challenge-01", "iteration-1", MODEL[agent], arm)
    with open(os.path.join(cell, "meta.json")) as f:
        meta = json.load(f)
    for k in ("started_utc", "elapsed_s"):
        meta.pop(k, None)
    # Keyed by the attempt's start (LEO-1231: a re-run's review events never join an earlier
    # attempt's), so they differ every run; their presence is what is compared.
    for k in ("audit_join_key", "base_commit"):
        if k in meta:
            meta[k] = f"<per-attempt {k}>"
    with open(os.path.join(cell, "conversation.txt")) as f:
        conversation = f.read()
    return _norm({"docker": calls, "meta": meta, "conversation": conversation,
                  "cell_files": sorted(os.listdir(cell))}, t)


def capture_all():
    res = {}
    for agent, arm in CELLS:
        with tempfile.TemporaryDirectory() as t:
            res[f"{agent}/{arm}"] = capture_cell(t, agent, arm)
    return res


if __name__ == "__main__":
    print(json.dumps(capture_all(), indent=1, sort_keys=True))
