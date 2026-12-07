"""Which generation attempt an A.S.E scan output is of (LEO-1231), as the fork's
bench/attempts.py records it.

The batch ledger (processed_instances.json) names each cycle's current successful attempt; each
scan output is stamped with the attempt it scanned. A report counts an output only when the two
match: an output of an earlier attempt, of a failed rerun, or of a cycle no longer in the ledger
is not this cycle's result. In a batch with a batch.json, an entry whose run requested another
model, arm or runtime does not count either. A ledger entry and an output from before attempts were recorded
both lack the stamp, and match, so older batches read as before.
"""

import json
import os

_NONE = object()


# A review event is logged during its attempt: after the attempt began (the ledger's `finished`
# minus `time`, both taken around the agent step) and before it finished. AFTER_S only absorbs
# the event's own rounding; there is no margin before the start, which would admit the review
# of the attempt just before it.
AFTER_S = 5


def ledger(batch_dir: str) -> dict:
    """The batch ledger, {} when there is none."""
    try:
        with open(os.path.join(batch_dir, "processed_instances.json"), encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}


def current(batch_dir: str) -> dict:
    """{cycle dir name: attempt id or None} of the batch's successful cycles. In a batch with a
    batch.json (the model, arm and runtime it was started with), only a cycle whose run
    requested exactly that counts."""
    try:
        with open(os.path.join(batch_dir, "batch.json"), encoding="utf-8") as fh:
            batch = json.load(fh)
    except FileNotFoundError:
        batch = None
    return {c: e.get("attempt") for c, e in ledger(batch_dir).items()
            if e.get("success") and (batch is None or e.get("requested") == batch)}


def window(entry: dict | None) -> tuple[float, float] | None:
    """(start, end) epoch seconds of the attempt a ledger entry records (end plus AFTER_S);
    None for an entry from before `finished` was recorded."""
    if not entry or not entry.get("finished"):
        return None
    end = float(entry["finished"])
    return end - float(entry.get("time") or 0), end + AFTER_S


def fingerprint(batch_dirs) -> tuple:
    """The batches' ledgers and batch records as they are now: a report compares this before and
    after reading, so it never shows a batch that was regenerated while it read."""
    out = []
    for d in sorted(set(batch_dirs)):
        for name in ("processed_instances.json", "batch.json"):
            try:
                with open(os.path.join(d, name), "rb") as fh:
                    out.append((d, name, fh.read()))
            except FileNotFoundError:
                out.append((d, name, None))
    return tuple(out)


def is_current(output: dict, cycle: str, attempts: dict) -> bool:
    want = attempts.get(cycle, _NONE)
    return want is not _NONE and output.get("attempt") == want
