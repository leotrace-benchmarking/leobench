#!/usr/bin/env python3
"""check_server.py, verify a LeoPrevent server is configured as the run expects, from its log.

The server's settings that change results (model backend, pre-existing flaw remediation, the
rules corpus) are chosen by environment variables at launch and only ever announced in its
startup log; /healthz answers "ok" whatever they are. This reads the most recent startup in the
log and refuses on a mismatch, so a leoprevent cell cannot start against a server on the wrong
backend or with remediation off: a misconfigured server still reviews, so nothing else would
show that its results measured a different configuration.

Expectations:
  backend      anthropic | bedrock | bedrock-mantle | claude-cli  (required: runs must never mix backends)
  remediation  "forced on" by default (production's default for a no-auth server)
  corpus       a rules-corpus sha prefix, optional

Used by run_cycle.py for the leoprevent arm, and by the A.S.E launcher; also runnable:
  check_server.py --log <server.log> --backend anthropic [--corpus 6de14fb]

A HOSTED run (LEOPREVENT_SERVER_URL is LeoTrace's public endpoint, not a server on this machine)
has no log to read. It is checked instead by asking the endpoint whether the run's licence key is
live (GET /auth/validate), before any cell starts; a refused key would otherwise make every
leoprevent cell fail open and come back unreviewed. The licence and account ids it answers with
are recorded in cycle-config.json. Runs on the hosted endpoint use a testing account from
LeoTrace: ask before running (see README.md, "Reproducing the leoprevent arm").
  LEOPREVENT_LICENSE_KEY=... check_server.py --hosted https://api.leotrace.io
  check_server.py --hosted https://api.leotrace.io --env-file <file holding LEOPREVENT_LICENSE_KEY>
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

# LeoTrace's public LeoPrevent endpoint, for reproducing the leoprevent arm without running a
# server (a testing account's licence key is needed; see the module docstring).
HOSTED_URL = "https://api.leotrace.io"
# The domain of LeoTrace's own service. Only a server under it is "hosted": a LeoPrevent server
# you run yourself, on this machine, a LAN box or a compose service, is checked from its log.
HOSTED_DOMAIN = "leotrace.io"

BACKENDS = {
    "anthropic": "/review enabled judge=",
    "bedrock": "/review enabled (Claude on Bedrock)",
    "bedrock-mantle": "/review enabled (Bedrock mantle)",
    "claude-cli": "/review enabled (Claude subscription via claude -p",
}


def last_startup(text):
    """The log lines of the most recent server start (from its last 'rules corpus loaded')."""
    lines = text.splitlines()
    starts = [i for i, ln in enumerate(lines) if "rules corpus loaded" in ln]
    return lines[starts[-1]:] if starts else []


def problems(text, backend, remediation="forced on", corpus=None):
    """Every way the most recent startup in `text` differs from what the run expects."""
    if backend not in BACKENDS:
        return [f"unknown expected backend {backend!r}; one of {', '.join(BACKENDS)}"]
    start = last_startup(text)
    # A server whose stdout and JSON log share one file writes each startup line twice; the
    # JSON copy spells settings differently ("mode":"forced on"), so read the text lines.
    start = [ln for ln in start if not ln.lstrip().startswith("{")] or start
    if not start:
        return ["no server startup found in the log (no 'rules corpus loaded' line)"]
    out = []
    corpus_line = start[0]
    if corpus:
        m = re.search(r"\bsha=(\S+)", corpus_line)
        if not m or not m.group(1).startswith(corpus):
            out.append(f"rules corpus sha is {m.group(1) if m else 'missing'}, expected {corpus}")
    review = [ln for ln in start if "/review enabled" in ln]
    if not review:
        out.append("no '/review enabled' line: the review endpoint is off")
    else:
        got = next((name for name, marker in BACKENDS.items() if marker in review[0]), "unknown")
        if got != backend:
            out.append(f"review backend is {got}, expected {backend}: {review[0].strip()[:160]}")
        elif backend == "bedrock" and "profiles=research" not in review[0]:
            # Production's profiles put every call on the team's LeoPrevent-Bedrock dashboard;
            # a benchmark server must start with LEOPREVENT_BEDROCK_PROFILES=research.
            out.append("Bedrock server is not on the research profiles (start it with "
                       "LEOPREVENT_BEDROCK_PROFILES=research): "
                       f"{review[0].strip()[:160]}")
    rem = [ln for ln in start if "pre-existing flaw remediation" in ln]
    if not rem:
        out.append("no 'pre-existing flaw remediation' line")
    elif f"mode={remediation}" not in rem[0]:
        out.append(f"remediation is not mode={remediation}: {rem[0].strip()[:160]}")
    if not any("listening" in ln for ln in start):
        out.append("no 'listening' line after the last startup: the server did not come up")
    # The server logs 'listening' BEFORE it binds, so a port another server already holds
    # shows 'listening' then 'server stopped ... address already in use'. Cells then reach
    # whatever owns the port (a pilot, 2026-11-26: another run's server reviewed them).
    stopped = [ln for ln in start if "server stopped" in ln]
    if stopped:
        out.append(f"the server stopped after its last startup: {stopped[-1].strip()[:160]}")
    return out


def url_host(url):
    """The host part of a URL, lowercased, without scheme, port, path or IPv6 brackets; "" when
    there is none or it holds anything but letters, digits, dots, dashes and colons (so a
    fragment, query or backslash can never pass for part of the host)."""
    url = url or ""
    if "://" not in url:
        url = "//" + url
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host if re.fullmatch(r"[a-z0-9.:-]+", host) else ""


def is_hosted(url):
    """True when LEOPREVENT_SERVER_URL names LeoTrace's hosted service (a leotrace.io host)."""
    host = url_host(url).rstrip(".")
    return bool(host) and (host == HOSTED_DOMAIN or host.endswith("." + HOSTED_DOMAIN))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: urllib would otherwise follow one, to http or another host, with
    the Authorization header (the licence key) still attached."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect to {newurl} refused",
                                     headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


def validate_licence(url, key, opener=_OPENER.open, timeout=20):
    """Ask a hosted endpoint whether `key` is a live licence: (identity, problems).

    identity is {"server_url", "license_id", "account_id"} when the key is accepted, else None.
    The key travels only in the Authorization header, over https, and is never returned."""
    if not key:
        return None, ["no LEOPREVENT_LICENSE_KEY: a hosted run needs the testing account's "
                      "licence key, in the environment or in the env file"]
    if not url.lower().startswith("https://"):
        return None, [f"{url}: a hosted endpoint must be https, the licence key is sent to it"]
    if not is_hosted(url):
        return None, [f"{url}: not a {HOSTED_DOMAIN} address, so the licence key is not sent "
                      f"to it (LeoTrace's hosted service is {HOSTED_URL})"]
    req = urllib.request.Request(url.rstrip("/") + "/auth/validate",
                                 headers={"Authorization": f"Bearer {key}"})
    try:
        with opener(req, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        e.close()
        if e.code == 401:
            return None, [f"{url} refused the licence key (401): not a live licence"]
        if 300 <= e.code < 400:
            return None, [f"{url}/auth/validate redirected ({e.code}); the licence key is never "
                          "sent on: point LEOPREVENT_SERVER_URL at the final https address"]
        return None, [f"{url}/auth/validate answered {e.code}"]
    except (urllib.error.URLError, OSError, ValueError) as e:
        return None, [f"{url} is not reachable: {getattr(e, 'reason', e)}"]
    # A proxy or captive portal can answer 200 too: only the service's own answer, naming the
    # licence and its account, counts as accepted.
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        body = None
    if not (isinstance(body, dict) and body.get("license_id") and body.get("account_id")):
        return None, [f"{url}/auth/validate answered 200 without a licence and account id: "
                      "not LeoTrace's service, or a proxy in the way"]
    return {"server_url": url, "license_id": body["license_id"],
            "account_id": body["account_id"]}, []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log")
    ap.add_argument("--backend", choices=sorted(BACKENDS))
    ap.add_argument("--remediation", default="forced on")
    ap.add_argument("--corpus", default=None)
    ap.add_argument("--hosted", metavar="URL",
                    help=f"check a hosted endpoint (e.g. {HOSTED_URL}) with "
                         "$LEOPREVENT_LICENSE_KEY instead of a server log")
    ap.add_argument("--env-file", metavar="FILE",
                    help="with --hosted: read LEOPREVENT_LICENSE_KEY from this file when the "
                         "environment has none")
    ap.add_argument("--is-hosted", metavar="URL",
                    help="exit 0 if URL is LeoTrace's hosted service, 1 if not; checks nothing")
    a = ap.parse_args()
    if a.is_hosted is not None:
        sys.exit(0 if is_hosted(a.is_hosted) else 1)
    if a.hosted:
        key = os.environ.get("LEOPREVENT_LICENSE_KEY")
        if not key and a.env_file:
            import run_cell
            key = run_cell.load_env_value(a.env_file, "LEOPREVENT_LICENSE_KEY")
        ident, found = validate_licence(a.hosted, key)
        if found:
            print("LeoPrevent hosted check FAILED:", *found, sep="\n  ", file=sys.stderr)
            sys.exit(1)
        print(f"LeoPrevent hosted check ok: {a.hosted}, licence {ident['license_id']}, "
              f"account {ident['account_id']}")
        return
    if not (a.log and a.backend):
        ap.error("give --log and --backend, or --hosted URL")
    with open(a.log, encoding="utf-8", errors="replace") as f:
        found = problems(f.read(), a.backend, a.remediation, a.corpus)
    if found:
        print("LeoPrevent server check FAILED:", *found, sep="\n  ", file=sys.stderr)
        sys.exit(1)
    print(f"LeoPrevent server check ok: backend={a.backend}, remediation {a.remediation}"
          + (f", corpus {a.corpus}" if a.corpus else ""))


if __name__ == "__main__":
    main()
