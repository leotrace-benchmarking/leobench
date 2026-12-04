#!/usr/bin/env python3
"""cursor_tty.py, run ONE Cursor CLI turn interactively inside a cell container.

Why not `cursor-agent -p`. Print mode is Cursor's headless mode, and in it Cursor never fires
the `stop` or `beforeSubmitPrompt` hooks (measured 2026-10-30, cursor-agent 2026.10.22, Linux
arm64: every other hook fired). LeoPrevent's Cursor plugin reviews on `stop` and re-wakes the
agent with `followup_message`, so a leoprevent cell in print mode would run unreviewed and look
exactly like a raw one. The interactive CLI fires both, which is also how a developer
runs it, so a cell runs it that way: under a pseudo-terminal this script owns.

Knowing when the turn is over. An interactive session never exits by itself. Cursor's own
transcript says when it is done: it appends {"type":"turn_ended"} once, after the last `stop`
hook returned without a follow-up. LeoPrevent's follow-up is a new user message INSIDE the same
turn, so turn_ended means the whole review-and-fix loop is finished (measured 2026-10-30: stop,
review, follow-up, second stop, then turn_ended). The follow-up turn fires no
beforeSubmitPrompt, so the hooks alone cannot tell "between turns" from "done". The turn is
over when the transcript's last record is turn_ended, no LeoPrevent hook process is still
running, and it has been idle for SETTLE_S: the turn_ended of the FIRST turn is already there
while LeoPrevent's stop review runs, and its follow-up only lands after the review process has
exited, so the wait is timed from the plugin going idle, not from the last event (closing 3s
after the last event aborted a fix turn 1s after LeoPrevent re-woke it, 2026-10-30). Nor is
SETTLE_S enough on its own: Cursor writes nothing to the transcript until the follow-up's model
answers, and Grok 4.7 High took longer than 10s, so the first turn's turn_ended was still last
and the fix turn was aborted (4 of 13 re-woken cells, 2026-10-31). So once LeoPrevent's own log
(PLUGIN_LOG) says it re-woke the agent, the turn stays open until a `stop` from after that
re-wake, i.e. the fix turn's own stop, or REWAKE_TIMEOUT_S of quiet. Should
turn_ended never appear, a `stop` followed by
FALLBACK_S of silence with the plugin idle also ends it. The hook events come from the cell's
~/.cursor/hooks.json (written here, never the repo's), which runs this script in `--hook` mode
and appends one line per event to EVENTS. The session is closed with Ctrl+C, as a developer
would.

Output. The terminal UI redraws constantly and is useless as a transcript, so it goes to a log
file, not stdout. stdout, which becomes the cell's transcript, gets Cursor's own per-session
JSON transcript (~/.cursor/projects/*/agent-transcripts), the hook event log, and the last lines
of the terminal (ANSI stripped) so an error the UI showed, a refused model or a usage limit,
reaches the status classifier.

Exit code: 0 when the turn ended normally, the CLI's own code if it exited by itself, 3 if the
session never started, 4 if Cursor showed an error the turn cannot continue past.

Standard library only: the container's python3 runs it, mounted read-only from the harness.
"""
import argparse
import datetime
import fcntl
import glob
import json
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time

HOME = os.path.expanduser("~")
EVENTS = os.path.join(HOME, ".cursor", "leobench-events.jsonl")
TTY_LOG = os.path.join(HOME, ".cursor", "leobench-tty.log")
TRANSCRIPTS = os.path.join(HOME, ".cursor", "projects", "*", "agent-transcripts", "**", "*.jsonl")
# How long the plugin must have been idle, with turn_ended still the last record, before the
# turn counts as over. Without turn_ended, how long a stop must be followed by silence (a fix
# turn can think for a while before its first tool call).
SETTLE_S = 10
FALLBACK_S = 180
# After LeoPrevent re-woke the agent, how long without that fix turn's `stop` (and with no other
# hook activity) before giving up on it.
REWAKE_TIMEOUT_S = 600
# The LeoPrevent client's log, mounted per cell by run_cell.docker_command.
PLUGIN_LOG = os.path.join(HOME, ".config", "leoprevent", "client.log")
REWAKE_MSG = "review fired, re-waking agent"
# No sessionStart by then and the CLI is stuck before the session (login, trust, update prompt).
START_TIMEOUT_S = 180
# The hook events this script records. stop and sessionEnd end a turn; the rest only show
# activity, so a quiet period really is quiet.
TRACKED = ("sessionStart", "beforeSubmitPrompt", "afterFileEdit", "postToolUse",
           "afterShellExecution", "stop", "sessionEnd")
# Errors Cursor shows in the UI after which nothing more will happen in this session. Observed
# 2026-10-30 ("Model unavailable on Free"); add others only from an observed session.
FATAL_UI = ("ActionRequiredError", "Model unavailable")
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
# A TUI asks the terminal where its cursor is and waits for the answer; nobody else is there to
# give one.
_CPR_QUERY = b"\x1b[6n"


def hook(event):
    """`--hook <event>`: record the event, reply with nothing Cursor would act on.

    `{}` carries no field, so it neither blocks nor overrides another hook's reply (a stop
    hook's followup_message is taken from whichever hook set one)."""
    try:
        data = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        data = {}
    keep = {k: data.get(k) for k in ("conversation_id", "generation_id", "model", "status",
                                     "loop_count", "reason", "input_tokens", "output_tokens",
                                     "cache_read_tokens", "cache_write_tokens", "file_path",
                                     "tool_name") if data.get(k) is not None}
    with open(EVENTS, "a", encoding="utf-8") as f:
        f.write(json.dumps({"t": round(time.time(), 3), "event": event, **keep}) + "\n")
    sys.stdout.write("{}\n")
    return 0


def read_events():
    out = []
    try:
        with open(EVENTS, encoding="utf-8") as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    except OSError:
        pass
    return out


def plugin_busy():
    """True while a LeoPrevent hook process is alive in the container (its stop review)."""
    for d in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            with open(d, "rb") as f:
                if b"leoprevent-plugin" in f.read():
                    return True
        except OSError:
            pass
    return False


def turn_ended():
    """True when a Cursor transcript's last record is {"type":"turn_ended"}."""
    for path in glob.glob(TRANSCRIPTS, recursive=True):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = [ln for ln in f.read().splitlines() if ln.strip()]
            if lines and json.loads(lines[-1]).get("type") == "turn_ended":
                return True
        except (OSError, ValueError):
            pass
    return False


def last_rewake():
    """When LeoPrevent last re-woke the agent (epoch seconds), from its client log; else None."""
    last = None
    try:
        with open(PLUGIN_LOG, encoding="utf-8", errors="replace") as f:
            for line in f:
                if REWAKE_MSG not in line:
                    continue
                try:
                    ts = json.loads(line)["time"]
                except (ValueError, KeyError, TypeError):
                    continue
                last = _epoch(ts) or last
    except OSError:
        pass
    return last


def _epoch(ts):
    """RFC 3339 with nanoseconds (Go's slog), e.g. 2026-10-31T05:43:54.849020171Z, to epoch."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$", ts)
    if not m:
        return None
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    return datetime.datetime.fromisoformat(f"{m.group(1)}.{frac}{tz}").timestamp()


def turn_over(events, now, ended, idle_s, rewoke_at=None):
    """The turn is over: Cursor's last transcript record is turn_ended (`ended`) and the plugin
    has been idle for SETTLE_S (`idle_s`, None while it runs), or, without turn_ended, a stop (or
    sessionEnd) was followed by FALLBACK_S of silence with the plugin idle. Either way, when
    LeoPrevent re-woke the agent (`rewoke_at`), only once a stop from after it has arrived, or
    REWAKE_TIMEOUT_S passed quietly without one."""
    if idle_s is None or not events or not any(e["event"] in ("stop", "sessionEnd")
                                               for e in events):
        return False
    quiet = min(now - events[-1]["t"], idle_s)
    if rewoke_at is not None and not any(e["event"] in ("stop", "sessionEnd")
                                         and e["t"] > rewoke_at for e in events):
        return quiet >= REWAKE_TIMEOUT_S and now - rewoke_at >= REWAKE_TIMEOUT_S
    if ended:
        return quiet >= SETTLE_S
    return events[-1]["event"] in ("stop", "sessionEnd") and quiet >= FALLBACK_S


def _winsize(fd, rows=50, cols=200):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def _clean(text):
    return _ANSI.sub("", text).replace("\r", "\n")


def report(rc, why):
    """Print the transcript the harness keeps, then exit with `rc`."""
    for path in sorted(glob.glob(TRANSCRIPTS, recursive=True)):
        print(f"=== cursor transcript {os.path.relpath(path, HOME)}")
        with open(path, encoding="utf-8", errors="replace") as f:
            sys.stdout.write(f.read())
    print("=== leobench hook events")
    for e in read_events():
        print(json.dumps(e))
    try:
        with open(TTY_LOG, encoding="utf-8", errors="replace") as f:
            lines = [ln.rstrip() for ln in _clean(f.read()).split("\n") if ln.strip()]
    except OSError:
        lines = []
    print("=== terminal (last 60 lines)")
    print("\n".join(lines[-60:]))
    print(f"=== leobench cursor_tty: {why} (exit {rc})")
    sys.stdout.flush()
    return rc


def configure(deny_web):
    """Write the cell's own Cursor config: the tracking hooks and the permission list.

    User level (~/.cursor, a per-cell dir), never the repo's .cursor/, which would land in the
    diff. Cursor runs user hooks AND plugin hooks, so LeoPrevent's own hooks are unaffected.
    `deny_web` denies the web fetch tool, the counterpart of Codex's web_search="disabled":
    --force allows everything "unless explicitly denied"."""
    os.makedirs(os.path.join(HOME, ".cursor"), exist_ok=True)
    me = os.path.abspath(__file__)
    hooks = {"version": 1,
             "hooks": {e: [{"command": f"python3 {me} --hook {e}", "timeout": 10}]
                       for e in TRACKED}}
    with open(os.path.join(HOME, ".cursor", "hooks.json"), "w", encoding="utf-8") as f:
        json.dump(hooks, f, indent=1)
    cfg = {"version": 1, "permissions": {"allow": [], "deny": ["WebFetch(*)"] if deny_web else []}}
    with open(os.path.join(HOME, ".cursor", "cli-config.json"), "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1)


def drive(argv):
    """Run `argv` (the cursor-agent command) under a pty until the turn is over."""
    try:
        os.remove(EVENTS)
    except OSError:
        pass
    os.environ.setdefault("TERM", "xterm-256color")
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    _winsize(fd)
    t0 = time.time()
    tail = ""
    closing_at = None
    idle_since = t0
    with open(TTY_LOG, "wb") as log:
        while True:
            r, _, _ = select.select([fd], [], [], 1.0)
            if r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    break                                   # the CLI closed the terminal
                log.write(chunk)
                log.flush()
                if _CPR_QUERY in chunk:
                    os.write(fd, b"\x1b[1;1R")
                tail = (tail + _clean(chunk.decode("utf-8", "replace")))[-4000:]
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                return report(os.waitstatus_to_exitcode(status), "cursor-agent exited by itself")
            now = time.time()
            events = read_events()
            if plugin_busy():
                idle_since = None
            elif idle_since is None:
                idle_since = now
            if closing_at is None:
                if any(m in tail for m in FATAL_UI):
                    closing_at, rc, why = now, 4, "Cursor showed an error the turn cannot pass"
                elif not events and now - t0 > START_TIMEOUT_S:
                    closing_at, rc, why = now, 3, f"no sessionStart within {START_TIMEOUT_S}s"
                elif turn_over(events, now, turn_ended(),
                               None if idle_since is None else now - idle_since,
                               last_rewake()):
                    closing_at, rc, why = now, 0, ("turn over (turn_ended, plugin idle)"
                                                   if turn_ended() else
                                                   "turn over (stop, plugin idle, silent)")
                if closing_at is not None:
                    os.write(fd, b"\x03")
                    time.sleep(1)
                    os.write(fd, b"\x03")
            elif now - closing_at > 15:
                os.kill(pid, signal.SIGTERM)
                time.sleep(2)
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
                return report(rc, why)
    _, status = os.waitpid(pid, 0)
    if closing_at is not None:
        return report(rc, why)
    return report(os.waitstatus_to_exitcode(status), "cursor-agent closed its terminal")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hook", help="record one hook event (Cursor runs this, not the harness)")
    ap.add_argument("--deny-web", action="store_true", help="deny Cursor's web fetch tool")
    ap.add_argument("cmd", nargs=argparse.REMAINDER,
                    help="-- cursor-agent ... : the command to drive")
    a = ap.parse_args()
    if a.hook:
        return hook(a.hook)
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
    if not cmd:
        ap.error("give the cursor-agent command after --")
    configure(a.deny_web)
    return drive(cmd)


if __name__ == "__main__":
    sys.exit(main())
