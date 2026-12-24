#!/usr/bin/env python3
"""_paths.py, where a benchmark-run writes, and the small file helpers every tool shares.

A benchmark-run directory holds agent transcripts, full produced working trees, server logs and raw
audit output containing code bodies. None of that belongs in version control by default, so
benchmark-runs land under `benchmark-runs/`, which is gitignored; nothing a run writes is
committed.

Every harness tool resolves its output and reads its JSON through here, so neither
convention can drift between them.

The leading underscore marks this as internal: every other file in harness/ is a runnable
tool with its own `main()`, and this one is the shared module they import. A reader
scanning the directory can tell the two apart without opening anything.

It has no entry point of its own; the two groups below read top-down within themselves,
most-used first.
"""
import datetime
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# Where benchmark-runs live: benchmark-runs/ beside harness/, or $LEOBENCH_RUNS_DIR (for a checkout
# used as a submodule, whose runs live in the repository around it).
BENCHMARK_RUNS_DIR = os.path.abspath(os.environ.get("LEOBENCH_RUNS_DIR")
                                     or os.path.join(HERE, "..", "benchmark-runs"))
TEMPLATES_DIR = os.path.join(HERE, "templates")

# One log per benchmark-run, appended to by every tool that touches it. Terminal scrollback is not a
# record: a cycle runs for hours across several processes, and the question "what did the
# harness actually say while this ran" has to be answerable afterwards from the run itself.
RUN_LOG = "harness.log"

# Sentinel distinguishing "no default given, so raise" from "default is None". Without it
# read_json(p) and read_json(p, None) would be indistinguishable, and a caller that wants a
# hard failure on a missing file would silently get None instead.
#
# Defined here rather than beside read_json() because a default argument is evaluated when
# the function is defined, so it must exist before that point regardless of ordering.
_RAISE = object()


# --- Benchmark-run locations ------------------------------------------------------
# Every tool takes --name (a benchmark-run under benchmark-runs/) or --out (an explicit dir).

def resolve_out(a, verb="writes to"):
    """Resolve --name / --out from parsed args into a single output directory.

    --out wins when both are given, so an explicit path can always override the naming
    convention, useful for inspecting a directory that lives outside benchmark-runs/.
    """
    if getattr(a, "out", None):
        return a.out
    if not getattr(a, "name", None):
        sys.exit(f"pass --name <name> ({verb} benchmark-runs/<name>) or an explicit --out")
    return benchmark_run_dir(a.name)


def resolve_many(a):
    """Resolve repeatable --name/--out into a list of directories.

    Used by report.py, which can render several benchmark-runs onto one page, comparing one
    from before and after a tool change, for instance.
    """
    dirs = list(getattr(a, "out", None) or [])
    dirs += [benchmark_run_dir(n) for n in (getattr(a, "name", None) or [])]
    if not dirs:
        sys.exit("pass --name <name> (reads benchmark-runs/<name>) or an explicit --out")
    return dirs


def benchmark_run_dir(name):
    """Absolute path of the directory for a named benchmark-run."""
    return os.path.join(BENCHMARK_RUNS_DIR, name)


# --- File helpers -----------------------------------------------------------------
# These exist so no tool holds an unclosed file handle. That is not a style point:
# dashboard.py re-reads every cell's meta.json on a timer for as long as a cycle runs, so a
# leaked descriptor per read would accumulate for hours and eventually exhaust the process
# limit mid-run. They also fix the read semantics in one place instead of five.

def read_json(path, default=_RAISE):
    """Read a JSON file. Returns `default` if it is missing or unparseable.

    A half-written file is treated as absent rather than fatal, because that is exactly
    what a cell killed mid-write leaves behind, and the caller's correct response is to
    redo the work rather than crash. Pass no default to make a bad file raise instead.
    """
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        if default is _RAISE:
            raise
        return default


def write_json(path, obj, atomic=False):
    """Write JSON. With atomic=True, write to a temp file and rename over the target.

    Atomic writes matter for any file whose presence means something to another process: a
    reader must never observe a half-written file it would take as complete.
    """
    if not atomic:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2)
        return
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
        f.flush()
        os.fsync(f.fileno())          # survive a crash between write and rename
    os.replace(tmp, path)             # atomic on POSIX


def read_jsonl(path):
    """Yield each parseable object from a JSON Lines file.

    Unparseable lines are skipped rather than fatal. The LeoPrevent audit log is written by
    a separate long-running process and may be read while it is mid-append, so a torn final
    line is normal and must not abort a report over hundreds of good records.

    Only a line feed ends a record: a lone carriage return is legal white space inside one.
    """
    if not os.path.isfile(path):
        return
    with open(path, errors="replace", encoding="utf-8", newline="\n") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except ValueError:
                continue


def read_text(path, default=""):
    """Read a text file, returning `default` when it is missing."""
    try:
        with open(path, errors="replace", encoding="utf-8") as f:
            return f.read()
    except OSError:
        return default


class _Tee:
    """File-like object writing to a terminal stream and a log at once.

    The terminal copy is unchanged, so interactive output stays readable. The log copy is
    line-prefixed with time, tool and pid, because a cycle runs several run_cell processes
    concurrently that all append to one file, without the prefix their lines interleave
    into something unreadable.
    """

    def __init__(self, stream, handle, tool):
        self._stream = stream
        self._handle = handle
        self._prefix = f"{tool}[{os.getpid()}]"
        self._partial = ""              # print() can emit text and newline separately

    def write(self, text):
        self._stream.write(text)
        self._partial += text
        while "\n" in self._partial:
            line, self._partial = self._partial.split("\n", 1)
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S")
            self._handle.write(f"{stamp} {self._prefix} {line}\n")
        self._handle.flush()            # a killed process must still have its log
        return len(text)

    def flush(self):
        self._stream.flush()
        self._handle.flush()

    def isatty(self):
        # Preserved so anything downstream that adapts to a terminal still sees the truth.
        return self._stream.isatty()


def tee_output(out_dir, tool):
    """Send everything printed from here on to <out_dir>/harness.log as well as the terminal.

    Applied to stdout AND stderr, so a traceback is captured too, the failures worth
    reading later are exactly the ones nobody was watching for.

    Returns silently if out_dir is falsy, so a tool that can run without a run directory
    still works. Never raises: losing the log must not take down the run it documents.
    """
    if not out_dir:
        return
    try:
        os.makedirs(out_dir, exist_ok=True)
        # The SIM115 suppression below is deliberate: this handle must outlive the
        # function. It is owned by the replaced sys.stdout/sys.stderr for the life of the
        # process, which is the one case a context manager cannot express.
        handle = open(os.path.join(out_dir, RUN_LOG), "a", encoding="utf-8")  # noqa: SIM115
    except OSError as e:
        print(f"warning: could not open run log in {out_dir}: {e}", file=sys.stderr)
        return
    started = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    handle.write(f"\n=== {started} {tool} {' '.join(sys.argv[1:])}\n")
    handle.flush()
    sys.stdout = _Tee(sys.stdout, handle, tool)
    sys.stderr = _Tee(sys.stderr, handle, tool)


def read_template(name):
    """Read a file from harness/templates/.

    The report stylesheet and the dashboard page live as real .css and .html files rather
    than as string constants: they are markup, and keeping them as markup means an editor
    highlights and checks them, and a diff to the page reads as a diff to a page.

    Missing template is fatal, not defaulted. A tool that rendered without its stylesheet
    would emit a silently broken artefact, which is worse than failing at startup.
    """
    path = os.path.join(TEMPLATES_DIR, name)
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        sys.exit(f"missing template {name}: {e}")
