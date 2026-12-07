"""Which generation attempt an A.S.E scan output is of (LEO-1231), as the fork's
bench/attempts.py records it.

The batch ledger (processed_instances.json) names each cycle's current successful attempt; each
scan output is stamped with the attempt it scanned. A report counts an output only when the two
match: an output of an earlier attempt, of a failed rerun, or of a cycle no longer in the ledger
is not this cycle's result. A ledger entry and an output from before attempts were recorded
both lack the stamp, and match, so older batches read as before.
"""

import json
import os

_NONE = object()


def current(batch_dir: str) -> dict:
    """{cycle dir name: attempt id or None} of the batch's successful cycles."""
    try:
        with open(os.path.join(batch_dir, "processed_instances.json"), encoding="utf-8") as fh:
            ledger = json.load(fh)
    except FileNotFoundError:
        return {}
    return {c: e.get("attempt") for c, e in ledger.items() if e.get("success")}


def is_current(output: dict, cycle: str, attempts: dict) -> bool:
    want = attempts.get(cycle, _NONE)
    return want is not _NONE and output.get("attempt") == want
