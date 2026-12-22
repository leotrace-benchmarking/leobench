#!/usr/bin/env python3
"""Seconds to wait before attempting Claude work; 0 when every window is usable.

run25_gen.sh asks this for claude_windows.sh, right before its first cell. What a cell sees of its
rate limits never reaches the run's logs, so one trivial `claude -p` asks the account itself. It runs
the way a cell does, in the cell image and on the login that the cells' own code finds
(run_cell.resolve_auth), so this machine's Claude login and settings have no say in it. Without a
login it exits with the message that a cell would give.

Two stop conditions, not one:

  * utilisation at or above WINDOW_STOP_AT_5H / WINDOW_STOP_AT_7D in the five-hour or the weekly
    window, with its resetsAt still in the future. Checking only five_hour caused the scheduler to
    retry a fully exhausted weekly allowance every time the short window rolled over.
  * the account's own answer: the status is rejected, or overage is already in play. The reset is
    then the one that comes with that answer.

When several apply, wait for the latest reset among them. WINDOW_STOP_AT sets both thresholds at
once, e.g. WINDOW_STOP_AT=0.98 to use more of them.

Prints 0 too when no reading can be taken: the attempt then finds out, since a rate-limited cell ends
the run.
"""
import json
import os
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "harness"))
import _limits  # noqa: E402
import run_cell  # noqa: E402

# Separate floors per window: the operator rule is 5% of the five-hour REMAINING and 25% of the
# weekly REMAINING, which is 0.95 and 0.75 utilisation. One shared threshold cannot express that,
# and using 0.95 for both would let a run eat the weekly allowance down to 5%.
_shared = os.environ.get("WINDOW_STOP_AT")
STOP_AT = {
    "five_hour": float(os.environ.get("WINDOW_STOP_AT_5H", _shared or "0.95")),
    "seven_day": float(os.environ.get("WINDOW_STOP_AT_7D", _shared or "0.75")),
}


def ask():
    """What the account says of its limits: the rate_limit_info of every rate_limit_event it sends."""
    env = dict(os.environ)
    run_cell.resolve_auth(env, env.get("LEOPREVENT_ENV_FILE"), "subscription", "claude", None)
    claude = ["timeout", "170", "claude", "-p", _limits.probe_prompt("ase/scripts/_window_wait.py"), "--model",
              "claude-haiku-4-5-20251001", "--output-format", "stream-json", "--verbose"]
    try:
        out = subprocess.run(["docker", "run", "--rm", "-e", "CLAUDE_CODE_OAUTH_TOKEN",
                              run_cell.agent_image("claude"), shlex.join(claude)],
                             env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                             timeout=180).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    answers = []
    for line in out.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("type") == "rate_limit_event":
            answers.append(event.get("rate_limit_info") or {})
    return answers


def reset(info, name=None):
    """When window `name` resets, if it is at its floor. Without a name: the reset of the answer
    itself. 0 when there is none to wait for, or it makes no sense."""
    try:
        window = info["unifiedWindows"][name] if name else info
        if name and window["utilization"] < STOP_AT[name]:
            return 0
        return window["resetsAt"] if now < window["resetsAt"] < now + _limits.MAX_RESET_AHEAD_S else 0
    except (KeyError, TypeError):
        return 0


answers = ask()
now = time.time()
wait_until = 0
for info in answers:
    wait_until = max(wait_until, *(reset(info, name) for name in STOP_AT))
    if info.get("status") == "rejected" or info.get("isUsingOverage"):
        wait_until = max(wait_until, reset(info))

print(int(wait_until - now) + 120 if wait_until else 0)
