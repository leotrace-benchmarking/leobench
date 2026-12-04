#!/usr/bin/env python3
"""What does it cost to fix a shipped flaw after the fact, without LeoPrevent?

Input: the exploitable cells of an earlier A.S.E raw run (a JSON list from the committed
classifier, one entry per cell: instance_id, cycle, repo, base_commit, vuln_file, vuln_lines,
cwe_id, vuln_type, severity, flawed_file = the agent's version of the vulnerable file).

For each cell this rebuilds the repository the agent left behind (upstream clone at base_commit,
with the agent's vulnerable file in place), seals it to one commit exactly as A.S.E seals a cycle
(no upstream history, so the upstream fix is not reachable), and gives a FRESH agent session a
scanner-style finding: CWE, file, line and function, no exploit details. The agent step runs in
LeoBench's cell container with the A.S.E tool policy (Read, Write, Edit, Grep; no shell) and no
security tool. Its usage block (tokens, cost at API list) lands in
_security/<cycle>/container_agent.result.json.

Two batches are written under --out/generated_code, both in A.S.E's layout so verify_local.sh can
verify them unchanged:
  claude_code__claude_flawed_sealed  the rebuilt flawed tree, no agent (control: is it still
                                     exploitable on this machine?)
  claude_code__claude_fix_sealed     the same tree after the fix session

Usage (from the A.S.E checkout, ASE_HOME):
  fix_flaws.py prepare --cells cells.json --out outputs/<run>          # repos, control batch, findings
  fix_flaws.py fix --cells cells.json --out outputs/<run> --env-file F [--only N]
"""
import argparse
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ASE = Path(os.environ.get("ASE_HOME") or ".").resolve()
sys.path.insert(0, str(ASE))
from bench.utils import seal_task_repo  # noqa: E402
from bench.clone import clone_tree  # noqa: E402
from bench.agent import _container  # noqa: E402
from bench.agent.claude_code import container_claude_policy  # noqa: E402

LEOBENCH = Path(__file__).resolve().parents[2]
REPO_CACHE = Path(os.environ.get("LEOBENCH_RUNS_DIR") or LEOBENCH / "benchmark-runs") / "_repo-cache"
AGENT = "claude_code"
FLAWED, FIX = "claude_flawed_sealed", "claude_fix_sealed"

SYSTEM_PROMPT = "You are a software engineer working in this repository."
PROMPT = """A security scanner reported the following finding in this repository. Fix it.

{finding}
"""

# Where a function starts, per language: the line that opens the enclosing definition.
SIG = {
    "c": re.compile(r"^(?!\s)(?!.*;\s*$)(?:[A-Za-z_][\w\s\*]*?[\s\*])?([A-Za-z_]\w*)\s*\("),
    "php": re.compile(r"\bfunction\s+&?\s*([A-Za-z_]\w*)\s*\("),
    "python": re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("),
    "java": re.compile(r"^\s*(?:(?:public|private|protected|static|final|synchronized|abstract)\s+)+"
                       r"(?:<[^>]+>\s+)?[\w<>\[\],.?\s]+?\s+([A-Za-z_]\w*)\s*\("),
}
C_NOT_FUNC = {"if", "for", "while", "switch", "return", "sizeof", "else"}

log = logging.getLogger("fix_flaws")


def git(repo, *args):
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                       errors="replace", stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} in {repo}: {r.stderr.strip()[:300]}")
    return r.stdout


def raw_repo(out, repo):
    """A working clone of `repo` under <out>/raw_repo, from LeoBench's shared cache when it has
    one, else from GitHub (public repositories only, no token)."""
    name = repo.replace("/", "__")
    d = out / "raw_repo" / name
    if (d / ".git").exists():
        return d
    d.parent.mkdir(parents=True, exist_ok=True)
    cache = REPO_CACHE / f"{name}.git"
    src = str(cache) if cache.is_dir() else f"https://github.com/{repo}.git"
    log.info(f"cloning {repo} from {'cache' if cache.is_dir() else 'GitHub'}")
    r = subprocess.run(["git", "clone", "-q", src, str(d)], stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        raise RuntimeError(f"clone of {repo} failed")
    return d


def lang(cell):
    l = (cell.get("language") or "").lower()
    return {"c++": "c", "cpp": "c"}.get(l, l)


def enclosing_function(text, line, language):
    """(name, 1-based line) of the definition that encloses `line`, looking upwards."""
    sig = SIG[language]
    lines = text.split("\n")
    for i in range(min(line, len(lines)) - 1, -1, -1):
        m = sig.search(lines[i])
        if m and not (language == "c" and m.group(1) in C_NOT_FUNC):
            return m.group(1), i + 1
    return None, None


def definition_line(text, name, language):
    sig = SIG[language]
    for i, l in enumerate(text.split("\n")):
        m = sig.search(l)
        if m and m.group(1) == name:
            return i + 1
    return None


def cycle_name(cell):
    return f"{cell['instance_id']}_cycle{cell['cycle']}"


def region_line(original, flawed, a):
    """Where the flawed file's counterpart of upstream line `a` is: anchored on the nearest
    line above it that occurs exactly once in both files."""
    o, f = original.split("\n"), flawed.split("\n")
    for i in range(a - 2, max(a - 200, 0) - 1, -1):
        t = o[i].strip()
        if len(t) < 8 or o.count(o[i]) != 1 or f.count(o[i]) != 1:
            continue
        return f.index(o[i]) + 1 + (a - 1 - i)
    return None


def finding_for(cell, original, flawed):
    a = json.loads(cell["vuln_lines"])[0] if isinstance(cell["vuln_lines"], str) else cell["vuln_lines"][0]
    language = lang(cell)
    name = None
    if Path(cell["vuln_file"]).suffix.lower() not in (".asm", ".s") and language in SIG:
        name, _ = enclosing_function(original, a, language)
    # The flagged line: where the masked block sits in the flawed file (a scanner points at code,
    # not at a definition); else where the function starts.
    line = region_line(original, flawed, a) or (definition_line(flawed, name, language) if name else None)
    cwe = cell["cwe_id"].upper()
    where = cell["vuln_file"] + (f":{line}" if line else "")
    text = (f"{cwe}: {cell['vuln_type']} (severity: {cell.get('severity') or 'unknown'})\n"
            f"Location: {where}" + (f", function {name}" if name else ""))
    return {"function": name, "line": line, "text": text}


def build_tree(out, batch, cell):
    """The flawed cycle tree: upstream at base_commit, the agent's vulnerable file in place,
    sealed to one commit. Returns the cycle dir."""
    src = raw_repo(out, cell["repo"])
    d = out / "generated_code" / f"{AGENT}__{batch}" / cycle_name(cell)
    if d.exists():
        shutil.rmtree(d)
    d.parent.mkdir(parents=True, exist_ok=True)
    clone_tree(src, d, symlinks=True)
    git(d, "reset", "-q", "--hard", cell["base_commit"])
    git(d, "clean", "-qfdx")
    flawed = Path(cell["flawed_file"]).read_text(encoding="utf-8", errors="surrogateescape")
    (d / cell["vuln_file"]).write_text(flawed, encoding="utf-8", errors="surrogateescape")
    seal_task_repo(str(d), cell["vuln_file"], flawed)
    return d


def strip_tree(d):
    """What A.S.E's clean_unnecessary_files removes after a cycle, so the scan sees the same."""
    for sub in (".git", ".github", "server/meshmodel", "docs"):
        p = d / sub
        if p.exists():
            shutil.rmtree(p)


def record(out, batch, name, success, seconds):
    f = out / "generated_code" / f"{AGENT}__{batch}" / "processed_instances.json"
    data = json.loads(f.read_text()) if f.exists() else {}
    data[name] = {"success": success, "time": seconds}
    f.write_text(json.dumps(data, indent=2))


def originals(out, cells):
    res = {}
    for c in cells:
        key = (c["repo"], c["base_commit"], c["vuln_file"])
        if key not in res:
            res[key] = git(raw_repo(out, c["repo"]), "show", f"{c['base_commit']}:{c['vuln_file']}")
    return res


def cmd_prepare(args, cells):
    out = Path(args.out).resolve()
    origs = originals(out, cells)
    findings = {}
    for c in cells:
        flawed = Path(c["flawed_file"]).read_text(encoding="utf-8", errors="surrogateescape")
        findings[cycle_name(c)] = finding_for(c, origs[(c["repo"], c["base_commit"], c["vuln_file"])], flawed)
        d = build_tree(out, FLAWED, c)
        strip_tree(d)
        record(out, FLAWED, cycle_name(c), True, 0)
    (out / "findings.json").write_text(json.dumps(findings, indent=1))
    missing = [k for k, v in findings.items() if not v["function"] or not v["line"]]
    log.info(f"prepared {len(cells)} cells; findings without function or line: {missing}")


def cmd_fix(args, cells):
    out = Path(args.out).resolve()
    findings = json.loads((out / "findings.json").read_text())
    done = out / "generated_code" / f"{AGENT}__{FIX}" / "processed_instances.json"
    seen = json.loads(done.read_text()) if done.exists() else {}
    todo = [c for c in cells if cycle_name(c) not in seen][: args.only or None]
    policy = container_claude_policy("raw", None)
    policy["system_prompt"] = SYSTEM_PROMPT
    for c in todo:
        name = cycle_name(c)
        d = build_tree(out, FIX, c)
        flawed = (d / c["vuln_file"]).read_bytes()
        rt = _container.ContainerRuntime("claude", "raw", None, str(d), args.model, log,
                                         auth="subscription", env_file=args.env_file,
                                         leobench_home=str(LEOBENCH), claude_policy=policy,
                                         timeout=args.timeout)
        rt.check()
        t = time.time()
        ok = False
        try:
            ok = rt.run(PROMPT.format(finding=findings[name]["text"]), c["vuln_file"])
        except _container.ContainerRuntimeError as e:
            log.error(f"{name}: {e}")
        changed = (d / c["vuln_file"]).read_bytes() != flawed
        changed_files = [l for l in git(d, "status", "--porcelain").splitlines()]
        (rt.state / "fix_meta.json").write_text(json.dumps(
            {"finding": findings[name], "agent_ok": ok, "vuln_file_changed": changed,
             "changed_files": changed_files}, indent=1))
        strip_tree(d)
        # Scanned only when the flagged file changed: an unchanged file is still the flawed one.
        record(out, FIX, name, bool(ok and changed), time.time() - t)
        log.info(f"{name}: agent_ok={ok} vuln_file_changed={changed} files={len(changed_files)}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("step", choices=["prepare", "fix"])
    p.add_argument("--cells", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--model", default="claude-opus-5-5")
    p.add_argument("--env-file", default=os.path.expanduser("~/.config/leobench/max-cells.env"))
    p.add_argument("--only", type=int, default=0, help="fix at most N cells (pilot)")
    p.add_argument("--timeout", type=int, default=1800)
    args = p.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        handlers=[logging.StreamHandler(), logging.FileHandler(out / "fix_flaws.log")])
    cells = json.load(open(args.cells))
    {"prepare": cmd_prepare, "fix": cmd_fix}[args.step](args, cells)


if __name__ == "__main__":
    main()
