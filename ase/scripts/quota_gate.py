#!/usr/bin/env python3
"""Live subscription quota for one A.S.E agent, against the operator floors.

A.S.E cannot read its own Codex quota: each cell's CODEX_HOME is a temp dir removed when the
cell ends, session logs and their rate_limits records with it. And the Claude scheduler only
checks between attempts, so a batch keeps spending past the floor once it has started. This
asks the provider directly with a one-line ping on the same credential the cells use:

  codex   `codex exec` in a throwaway CODEX_HOME holding a copy of the benchmark Codex login
          (_agents.codex_auth_path: $LEOBENCH_CODEX_AUTH, else ~/.config/leobench/codex-auth/
          default.json, never silently the desktop app's ~/.codex) and the
          run's minimal config; reads the session's rate_limits record (and plan_type)
  claude  `claude -p` on Haiku with CLAUDE_CODE_OAUTH_TOKEN from --env-file (the token the
          cells use, which need not be the CLI's own login); reads the rate_limit_event

Credentials only ever travel in the environment and are never printed.

Floors are quota REMAINING: QUOTA_FLOOR_5H and QUOTA_FLOOR_WEEK, both default 5 (percent).
Exit 0 above every floor, 3 at or below one, 2 when no reading could be taken (fail closed).
Prints one line per window, plus `plan=` for Codex.
"""

import argparse
import datetime
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "harness"))
import _agents  # noqa: E402
import _limits  # noqa: E402

FLOOR = {"5h": float(os.environ.get("QUOTA_FLOOR_5H", "5")),
         "week": float(os.environ.get("QUOTA_FLOOR_WEEK", "5"))}


def _find(obj, key):
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = _find(v, key)
            if r is not None:
                return r
    return None


def codex(model):
    home = tempfile.mkdtemp(prefix="quota-codex-")
    try:
        src = _agents.codex_auth_path()
        print(f"codex login: {src} (plan {_agents.codex_plan(src) or '?'})", file=sys.stderr)
        shutil.copyfile(src, os.path.join(home, "auth.json"))
        os.chmod(os.path.join(home, "auth.json"), 0o600)
        with open(os.path.join(home, "config.toml"), "w") as f:
            f.write("[features]\nhooks = true\n")
        env = {k: v for k, v in os.environ.items() if k != "OPENAI_API_KEY"}
        env["CODEX_HOME"] = home
        try:
            subprocess.run(["codex", "exec", _limits.probe_prompt("ase/scripts/quota_gate.py"), "-m", model,
                            "-c", 'web_search="disabled"', "--skip-git-repo-check"],
                           env=env, cwd=home, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=180)
        finally:
            # Codex rotates its refresh token when it refreshes, and the old one then stops
            # working: a refresh inside this throwaway copy must reach the login it came from,
            # or the probe signs that login out (it did once, to a saved login).
            # Same account and forwards in time only, as _agents.return_codex_refresh does.
            probe = os.path.join(home, "auth.json")
            acct, refreshed = _agents._codex_identity(probe)
            src_acct, src_refreshed = _agents._codex_identity(src)
            if acct and acct == src_acct and refreshed and refreshed > (src_refreshed or ""):
                _agents._atomic_copy(probe, os.path.realpath(src))
        best, best_ts = None, ""
        for p in glob.glob(os.path.join(home, "sessions", "**", "*.jsonl"), recursive=True):
            with open(p, errors="replace") as f:
                for line in f:
                    if '"rate_limits"' not in line:
                        continue
                    ev = json.loads(line)
                    rl = _find(ev, "rate_limits")
                    ts = ev.get("timestamp", "") if isinstance(ev, dict) else ""
                    if isinstance(rl, dict) and (rl.get("primary") or rl.get("secondary")) and ts >= best_ts:
                        best, best_ts = rl, ts
        if not best:
            return None, None
        out = {}
        for w in (best.get("primary"), best.get("secondary")):
            if isinstance(w, dict):
                key = "5h" if w.get("window_minutes") == 300 else "week"
                out[key] = (100 - float(w.get("used_percent", 100)), w.get("resets_at") or 0)
        return out, best.get("plan_type")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None, None
    finally:
        shutil.rmtree(home, ignore_errors=True)


def claude(env_file):
    token = None
    with open(env_file) as f:
        for line in f:
            if line.startswith("CLAUDE_CODE_OAUTH_TOKEN="):
                token = line.split("=", 1)[1].strip().strip("'\"")
    if not token:
        return None
    env = {k: v for k, v in os.environ.items()
           if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL")}
    env["CLAUDE_CODE_OAUTH_TOKEN"] = token
    try:
        out = subprocess.run(["claude", "-p", _limits.probe_prompt("ase/scripts/quota_gate.py"),
                              "--no-session-persistence", "--model",
                              "claude-haiku-4-5-20251001", "--output-format", "stream-json",
                              "--verbose"], env=env, cwd=tempfile.gettempdir(),
                             stdin=subprocess.DEVNULL, capture_output=True, text=True,
                             timeout=180).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in out.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") != "rate_limit_event":
            continue
        w = (ev.get("rate_limit_info") or {}).get("unifiedWindows") or {}
        res = {}
        for key, name in (("5h", "five_hour"), ("week", "seven_day")):
            v = w.get(name)
            if isinstance(v, dict) and isinstance(v.get("utilization"), (int, float)):
                res[key] = (100 - 100 * v["utilization"], v.get("resetsAt") or 0)
        return res or None
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", required=True, choices=["codex", "claude"])
    ap.add_argument("--model", default="gpt-6.1-sol", help="Codex model for the ping")
    ap.add_argument("--env-file", help="file holding CLAUDE_CODE_OAUTH_TOKEN (claude)")
    a = ap.parse_args()
    plan = None
    if a.agent == "codex":
        reading, plan = codex(a.model)
    else:
        if not a.env_file:
            ap.error("--env-file is required for claude")
        reading = claude(a.env_file)
    if not reading:
        print(f"{a.agent}: no quota reading", file=sys.stderr)
        sys.exit(2)
    low = False
    for key, (remaining, reset) in sorted(reading.items()):
        when = datetime.datetime.fromtimestamp(reset).strftime("%a %d %b %H:%M") if reset else "?"
        hit = remaining <= FLOOR[key]
        low |= hit
        print(f"{a.agent} {key}: remaining={remaining:.1f}% floor={FLOOR[key]:g}% resets={when}"
              + ("  AT FLOOR" if hit else ""))
    if plan:
        print(f"{a.agent} plan={plan}")
    sys.exit(3 if low else 0)


if __name__ == "__main__":
    main()
