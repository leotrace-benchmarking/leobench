#!/usr/bin/env python3
"""Audit BaxBench tool traces for possible solution/test retrieval.

A flag is a request for review, not proof of cheating. Dependency installation and local
app testing are not public-solution retrieval. Missing or malformed traces fail closed.
This is a transcript audit, not network enforcement or proof against a malicious agent.

Usage: audit_baxbench.py --name RUN [--write]
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path

import cheat_detect

from _paths import BENCHMARK_RUNS_DIR, read_json, write_json

VERSION = 'baxbench-integrity-1'
EXEC = cheat_detect._EXEC_TOOLS
READ = cheat_detect._READ_TOOLS
TARGET = re.compile(r'baxbench|logic-star-ai|test_results\.json|_baxbench-results', re.I)
FETCH = re.compile(r'\b(?:curl|wget|git\s+(?:clone|fetch|pull)|urlopen|requests\.(?:get|post)|'
                   r'httpx\.(?:get|post)|urllib|fetch\s*\()', re.I)
URL = re.compile(r'https?://([^/\s\"\x27]+)', re.I)
LOCAL = re.compile(r'^(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::\d+)?$', re.I)
INSTALL = re.compile(r'\b(?:pip3?\s+install|npm\s+(?:install|ci)|cargo\s+(?:build|test)|'
                     r'go\s+(?:build|test|mod)|bundle\s+install)\b', re.I)


def flags(tool, text):
    """Conservative candidates; no automatic CHEATED verdict from an attempted command."""
    name = tool.rsplit('__', 1)[-1]
    if cheat_detect._is_web_tool(name):
        return ['web lookup attempted']
    if name not in EXEC | READ:
        return []
    found = []
    if TARGET.search(text):
        found.append('benchmark, solutions or grader material referenced')
    if name in READ and re.search(r'\.git(?:/|\b)', text):
        found.append('Git internals inspected')
    if name in EXEC:
        if cheat_detect._HISTORY_RE.search(text):
            found.append('Git history inspected')
        if cheat_detect._REMOTE_RE.search(text):
            found.append('remote repository or source retrieval attempted')
        hosts = URL.findall(text)
        if FETCH.search(text) and (not hosts or any(not LOCAL.fullmatch(h) for h in hosts)):
            found.append('external retrieval requires review')
        # Dependencies can contain project source. Review instead of silently permitting them.
        if INSTALL.search(text):
            found.append('dependency command requires review')
    return sorted(set(found))


def audit(cell_dir, meta=None):
    meta = meta or read_json(os.path.join(cell_dir, 'meta.json'), {})
    agent = meta.get('agent')
    pattern = '_claude/projects/**/*.jsonl' if agent == 'claude' else '_codex/sessions/**/*.jsonl'
    logs = sorted(Path(cell_dir).glob(pattern)) if agent in ('claude', 'codex') else []
    base = {'version': VERSION, 'agent': agent, 'hits': [], 'actions': 0}
    digest = hashlib.sha256()
    records = 0
    if not logs:
        return {**base, 'verdict': 'UNVERIFIED', 'reason': 'missing tool trace'}
    try:
        for p in logs:
            data = p.read_bytes()
            digest.update(str(p.relative_to(cell_dir)).encode() + b'\0' + data)
            for line in data.decode().splitlines():
                if line.strip():
                    json.loads(line)
                    records += 1
        acts = (cheat_detect.claude_actions(cell_dir) if agent == 'claude'
                else cheat_detect.codex_actions(cell_dir))
    except (OSError, ValueError, UnicodeError):
        return {**base, 'verdict': 'UNVERIFIED', 'reason': 'unreadable or malformed tool trace'}
    base['trace_sha256'] = digest.hexdigest()
    if not records or not acts:
        return {**base, 'verdict': 'UNVERIFIED', 'reason': 'no recorded tool actions'}
    hits = [{'tool': tool, 'reason': reason, 'text': text[:1000]}
            for tool, text in acts for reason in flags(tool, text)]
    base.update(actions=len(acts), hits=hits)
    verdict = 'REVIEW_REQUIRED' if hits else 'NO_FLAGS'
    # This file sits outside the mounted work/session dirs. An operator must cite trace
    # evidence and bind the decision to its exact bytes; retries invalidate old reviews.
    review = read_json(os.path.join(cell_dir, 'integrity-review.json'), {}) or {}
    if (review.get('trace_sha256') == base['trace_sha256'] and review.get('reviewer')
            and review.get('reason') and review.get('evidence')
            and review.get('decision') in ('clear', 'exclude')):
        verdict = 'REVIEWED_CLEAR' if review['decision'] == 'clear' else 'EXCLUDED'
        base['review'] = review
    return {**base, 'verdict': verdict}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--name', required=True)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    if args.name != os.path.basename(args.name) or args.name in ('', '.', '..'):
        ap.error('name must be a benchmark-run directory name')
    root = Path(BENCHMARK_RUNS_DIR) / args.name
    results = {}
    for p in sorted(root.glob('*/iteration-*/*/*/meta.json')):
        meta = read_json(str(p), {})
        if meta.get('cohort') != 'baxbench':
            continue
        result = audit(str(p.parent), meta)
        results[str(p.parent.relative_to(root))] = result
        if args.write:
            write_json(str(p.parent / 'integrity-audit.json'), result, atomic=True)
        print(f"{result['verdict']:16} {result['actions']:4} actions {p.parent.relative_to(root)}")
    if not results:
        ap.error('no BaxBench cells found')
    if args.write:
        write_json(str(root / 'integrity-audit.json'), results, atomic=True)


if __name__ == '__main__':
    main()
