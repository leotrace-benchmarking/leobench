#!/usr/bin/env python3
"""Audit BaxBench tool traces for possible solution/test retrieval.

A flag is a request for review, not proof of cheating. Dependency installation and local
app testing are not public-solution retrieval. Missing or malformed traces fail closed.

A cell behind the egress proxy (meta.network is an allowlist, _egress.py) could reach only its
model, the package registries and, when reviewed, LeoPrevent. The proxy's record then says what
it tried to reach, so that record is judged instead of the command text: a request it blocked,
to anything but the cell itself, is flagged, and `curl localhost:5000`, app code that calls
`fetch(` or `go build` is not. The model's own hosts are allowed and the agent CLI uses them all
the time, so a command that calls one of them itself is flagged from its text, and so is one that
calls another IP address: cells with the same allowlist share a network. A package the registries served is allowed by design and only
counted (`registry_requests`). A cell without a complete record is UNVERIFIED. On an open
network the command text is all there is, and every fetch or install in it is flagged.

Usage: audit_baxbench.py --name RUN [--write]
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path

import _egress
import cheat_detect

from _paths import BENCHMARK_RUNS_DIR, read_json, write_json

VERSION = 'baxbench-integrity-2'
EXEC = cheat_detect._EXEC_TOOLS
READ = cheat_detect._READ_TOOLS
TARGET = re.compile(r'baxbench|logic-star-ai|test_results\.json|_baxbench-results', re.I)
FETCH = re.compile(r'\b(?:curl|wget|git\s+(?:clone|fetch|pull)|urlopen|requests\.(?:get|post)|'
                   r'httpx\.(?:get|post)|urllib|fetch\s*\()', re.I)
URL = re.compile(r'https?://([^/\s\"\x27]+)', re.I)
SELF = ('localhost', '127.0.0.1', '::1', '0.0.0.0')      # a cell's own address, as the proxy logs it
MODEL = re.compile(r'(?<![\w-])(?:' + '|'.join(
    re.escape(h) for hosts in _egress.MODEL_HOSTS.values() for h in hosts) + r')\b', re.I)
LOCAL = re.compile(r'^(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::\d+)?$', re.I)
# An address that is not the cell's own: a cell on the same network is reached past the proxy.
PEER = re.compile(r'(?:://(?:[^/@\s]*@)?|(?<![\d.]))(?!127\.|0\.0\.0\.0)(?:\d{1,3}\.){3}\d{1,3}(?::\d|/)|'
                  r'://(?!127\.|0\.0\.0\.0)(?:\d{1,3}\.){3}\d{1,3}')
INSTALL = re.compile(r'\b(?:pip3?\s+install|npm\s+(?:install|ci)|cargo\s+(?:build|test)|'
                     r'go\s+(?:build|test|mod)|bundle\s+install)\b', re.I)


def flags(tool, text, proxied=False):
    """Conservative candidates; no automatic CHEATED verdict from an attempted command.
    `proxied`: the proxy's record covers what the cell fetched (audit), so the text need not."""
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
        if proxied:
            if FETCH.search(text) and MODEL.search(text):
                found.append('model host called from the shell')
            if FETCH.search(text) and PEER.search(text):
                found.append('another address on the network called')
            return sorted(set(found))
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
            # Not splitlines(): it also breaks at U+2028, U+0085 and the like, which JSON leaves
            # unescaped inside a string, e.g. where a command printed a binary file.
            for line in data.decode().split('\n'):
                if line.strip():
                    json.loads(line)
                    records += 1
        acts = (cheat_detect.claude_actions(cell_dir) if agent == 'claude'
                else cheat_detect.codex_actions(cell_dir))
    except (OSError, ValueError, UnicodeError):
        return {**base, 'verdict': 'UNVERIFIED', 'reason': 'unreadable or malformed tool trace'}
    # Only a cell on its own policy's network: an earlier one could use another cell's proxy.
    network = meta.get('network')
    proxied = isinstance(network, dict) and network.get('isolation') == _egress.ISOLATION
    if proxied:             # a review of this cell covers the rules and the proxy's record too
        digest.update(json.dumps([VERSION, network], sort_keys=True).encode())
        try:
            digest.update((Path(cell_dir) / _egress.LOG_FILE).read_bytes())
        except OSError:
            pass            # no record: UNVERIFIED below
    base['trace_sha256'] = digest.hexdigest()
    if not records or not acts:
        return {**base, 'verdict': 'UNVERIFIED', 'reason': 'no recorded tool actions'}
    hits = [{'tool': tool, 'reason': reason, 'text': text[:1000]}
            for tool, text in acts for reason in flags(tool, text, proxied)]
    base.update(actions=len(acts), hits=hits)
    if proxied:
        error = cheat_detect.proxy_audit_error(cell_dir, meta['network'].get('route_hosts') or ())
        if error:
            return {**base, 'verdict': 'UNVERIFIED', 'reason': error}
        hits += [{'tool': 'network', 'reason': 'blocked request requires review', 'text': f'{h} ({n}x)'}
                 for h, n in cheat_detect._count(
                     h for h in cheat_detect.proxy_denials(cell_dir, agent)
                     if h and h not in SELF)]           # no host: not an address, reached nothing
        base['registry_requests'] = sum(
            r.get('allowed') is True and str(r.get('host')) in _egress.REGISTRY_HOSTS
            for r in _egress.read_log(cell_dir))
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
