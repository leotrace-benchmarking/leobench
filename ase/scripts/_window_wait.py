#!/usr/bin/env python3
"""Seconds to wait before attempting Claude work; 0 when every window is usable.

Asks the account the cells run on for its live usage (harness/_limits.py claude_reading, one trivial
`claude -p`): the cells run in containers, so what they see of their rate limits never reaches the
run's logs.

A window is spent at or above its threshold, or once it refuses requests or serves them as paid
overage, until its reset. Claude exposes both a five-hour and a weekly window; checking only five_hour
caused the scheduler to retry a fully exhausted weekly allowance every time the short window rolled
over. When both are spent, wait for the later reset. Override the thresholds with WINDOW_STOP_AT_5H
and WINDOW_STOP_AT_7D, or both at once with WINDOW_STOP_AT, e.g. WINDOW_STOP_AT=0.98 to use more of
them.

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
    "5h": float(os.environ.get("WINDOW_STOP_AT_5H", _shared or "0.95")),
    "week": float(os.environ.get("WINDOW_STOP_AT_7D", _shared or "0.75")),
}

# Only the cells' own token. agent_reading() would fall back to whatever account this machine is on.
token = _limits.agent_token()
reading = _limits.claude_reading(token) if token else None
now = time.time()
waits = [reset - now for window, (used, reset) in (reading or {}).items()
         if reset > now and used >= 100 * STOP_AT[window]]
print(int(max(waits)) + 120 if waits else 0)
