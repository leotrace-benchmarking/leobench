#!/usr/bin/env python3
"""Seconds to wait before attempting Claude work; 0 when every window is usable.

Asks the account the cells run on for its live usage (harness/_limits.py claude_limit_events, one
trivial `claude -p`): the cells run in containers, so what they see of their rate limits never
reaches the run's logs.

Two stop conditions, not one:

  * utilisation at or above WINDOW_STOP_AT_5H / WINDOW_STOP_AT_7D in the five-hour or the weekly
    window, with its resetsAt still in the future. Checking only five_hour caused the scheduler to
    retry a fully exhausted weekly allowance every time the short window rolled over.
  * the account's own answer: the status is rejected, or overage is already in play. The reset is
    then the one that comes with that answer.

When several apply, wait for the latest reset among them. WINDOW_STOP_AT sets both thresholds at
once, e.g. WINDOW_STOP_AT=0.98 to use more of them.

Prints 0 too when there is nothing to read (the cells have no token) or no reading can be taken (no
`claude` on this machine, say): the attempt then finds out, since a rate-limited cell ends the run.
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "harness"))
import _limits  # noqa: E402

# Separate floors per window: the operator rule is 5% of the five-hour REMAINING and 25% of the
# weekly REMAINING, which is 0.95 and 0.75 utilisation. One shared threshold cannot express that,
# and using 0.95 for both would let a run eat the weekly allowance down to 5%.
_shared = os.environ.get("WINDOW_STOP_AT")
STOP_AT = {
    "five_hour": float(os.environ.get("WINDOW_STOP_AT_5H", _shared or "0.95")),
    "seven_day": float(os.environ.get("WINDOW_STOP_AT_7D", _shared or "0.75")),
}

token = _limits.agent_token()      # the cells' token, or None: this machine's own login says nothing here
now = time.time()
wait_until = []
for info in _limits.claude_limit_events(token) if token else []:
    windows = info.get("unifiedWindows") or {}
    spent = [windows[name] for name in STOP_AT
             if windows.get(name) and (windows[name].get("utilization") or 0) >= STOP_AT[name]]
    if info.get("status") == "rejected" or info.get("isUsingOverage"):
        spent.append(info)
    resets = [s.get("resetsAt") or 0 for s in spent]
    wait_until += [reset for reset in resets if now < reset < now + _limits.MAX_RESET_AHEAD_S]

print(int(max(wait_until) - now) + 120 if wait_until else 0)
