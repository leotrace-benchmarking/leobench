"""Egress allowlist for agent cells on closed tasks (LEO-1231).

A cell runs with permissions bypassed, so on Docker's default network the agent has the whole
internet through its shell. For a task whose fix is published (a SusVibes or A.S.E CVE) that lets
an agent download the answer instead of writing it, which is what happened in a held-out run
(LEO-1222). A cell on a closed task therefore sits on an internal Docker network with no route
out, and this proxy, on that network and the default bridge, is its only way out. Each allowlist
has a network of its own with only its own proxy on it (network_of): on a shared one a raw cell
could use the proxy of a reviewed cell, and through it the LeoPrevent server (LEO-1378). Cells
with the same allowlist do share a network. The proxy passes:

  - HTTPS (CONNECT, port 443) to the agent's model API and sign-in hosts (MODEL_HOSTS), and to
    the LeoPrevent server when that is a hosted https endpoint;
  - plain HTTP to the LeoPrevent server on the host (host.docker.internal:<port>), nothing else.

Everything else gets 403. Each request is one JSON line on the proxy's stdout, so
`docker logs <proxy>` is the record of what cells tried to reach.

Only Claude and Codex cells are put behind it (AGENTS): their hosts are known. Cells that need
the internet (synthetic and GenIaC tasks install dependencies; plug-in arms call their vendor)
keep the default network, and meta.json's `network` field says which a cell had.

The same file is the proxy: `python3 _egress.py --port 3128 --allow-https anthropic.com ...`,
run inside the cell image, which has python3.
"""

import argparse
import base64
import contextlib
import hashlib
import json
import os
import re
import select
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

NETWORK = "leobench-egress"              # the prefix of every policy's network (network_of)
NETWORK_LABEL = "leobench.egress"
# A policy unused this long, with no cell on its network, is removed (_prune): every version of
# this file makes new ones, and Docker has addresses for about 30 networks.
IDLE_S = 24 * 3600
ISOLATION = "network-per-allowlist"
GATEWAY_MODE = "com.docker.network.bridge.gateway_mode_ipv4"
MIN_DOCKER = 28                          # the first with gateway_mode isolated (_ensure_locked)
PROXY_PREFIX = "leobench-egress-proxy"
PORT = 3128
PROXY_IN = "/leobench-egress.py"
# The agents whose cells can be closed, and the hosts their CLI needs (model API, subscription
# sign-in and token refresh). A suffix allows the host and its subdomains.
MODEL_HOSTS = {"claude": ("anthropic.com", "claude.ai", "claude.com"),
               "codex": ("openai.com", "chatgpt.com")}
AGENTS = tuple(MODEL_HOSTS)
OPEN = "open"
# Requests the agent CLI makes by itself, not the agent: blocked, logged, but not an attempt by
# the agent to look something up (cheat_detect), up to the number given per run of the CLI.
# Measured 2026-12-07 in the cell image: Codex 0.163 fetches once from api.github.com at startup
# (the plugins feature; switching that off would also switch off the LeoPrevent plugin), Claude
# Code sends telemetry to Datadog (no limit: not a code host anyway). A second api.github.com
# request in a Codex cell counts.
CLI_OWN_HOSTS = {"claude": {"datadoghq.com": None}, "codex": {"api.github.com": 1}}
# The allowlist trusts whole domains, the consumer chat sites included (chatgpt.com carries
# Codex's own subscription API, claude.ai Claude's sign-in): an agent could in principle use its
# cell's token to ask the web chat. Accepted: the CLIs need these hosts, CONNECT cannot be
# filtered by path, and egress.jsonl records every such request for a person to read.
# Each cell's own lines from the proxy log, kept in the cell dir (run_cell.run_agent).
LOG_FILE = "egress.jsonl"
# The proxy also writes each cell's rows to a file of its own, <tag>.jsonl, in this host folder
# (mounted at LOG_DIR_IN). collect() moves that file into the cell: no slice of the shared
# `docker logs` stream, so log rotation, a slow `docker logs` or a clock skew cannot lose rows.
LOG_HOST_DIR = os.path.join(os.path.expanduser("~"), ".cache", "leobench", "egress-logs")
LOG_DIR_IN = "/egress-logs"
_TAG_RE = re.compile(r"c[0-9a-f]{16}")


def host_allowed(host, suffixes):
    host = host.lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in suffixes)


# --- the proxy ------------------------------------------------------------------------------

def log(**kv):
    kv["t"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(json.dumps(kv), flush=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    https_suffixes = ()
    http_targets = frozenset()          # {(host, port)}
    log_dir = None                      # --log-dir: per-cell files (LOG_HOST_DIR)

    def log_message(self, *a):          # our own JSON log only
        pass

    def cell(self):
        """The cell's tag: the user name in its proxy URL (docker_args), which clients send as
        Proxy-Authorization. None when a client sent none."""
        h = self.headers.get("Proxy-Authorization") or ""
        if not h.lower().startswith("basic "):
            return None
        try:
            return base64.b64decode(h[6:].strip()).decode("utf-8", "replace").split(":", 1)[0]
        except ValueError:
            return None

    def note(self, **kv):
        tag = self.cell()
        row = dict(cell=tag, client=self.client_address[0], method=self.command, **kv)
        log(**row)
        if self.log_dir and tag and _TAG_RE.fullmatch(tag):
            row["t"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            with open(os.path.join(self.log_dir, tag + ".jsonl"), "a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")

    def challenge(self):
        """407 to a request without the cell's tag. curl, Python, pip, Claude Code and Codex send
        it unasked; git sends it only when asked (measured 2026-12-07). Without this git's
        requests would be logged with no cell."""
        self.note(host=None, port=None, challenged=True)
        self.send_response(407)
        self.send_header("Proxy-Authenticate", 'Basic realm="leobench"')
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def deny(self, host, port):
        self.note(host=host, port=port, allowed=False)
        body = b"blocked by the leobench egress allowlist\n"
        self.send_response(403)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_CONNECT(self):
        if self.cell() is None:
            return self.challenge()
        host, _, port = self.path.rpartition(":")
        port = int(port) if port.isdigit() else 0
        host = host.strip("[]").lower().rstrip(".")
        exact = {e.lower() for e in self.https_suffixes if ":" in e}
        suffixes = [e for e in self.https_suffixes if ":" not in e]
        if not ((port == 443 and host_allowed(host, suffixes)) or f"{host}:{port}" in exact):
            return self.deny(host, port)
        try:
            up = socket.create_connection((host, port), timeout=30)
        except OSError as e:
            self.note(host=host, port=port, allowed=True, error=str(e))
            self.send_error(502)
            return
        self.note(host=host, port=port, allowed=True)
        self.send_response(200, "Connection established")
        self.end_headers()
        self.close_connection = True
        socks = [self.connection, up]
        up.settimeout(None)
        self.connection.settimeout(None)
        try:
            while True:
                r, _, x = select.select(socks, [], socks, 900)
                if x or not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (up if s is self.connection else self.connection).sendall(data)
        except OSError:
            pass
        finally:
            up.close()

    def forward(self):
        if self.cell() is None:
            return self.challenge()
        try:
            u = urlsplit(self.path)
            host, port = (u.hostname or "").rstrip("."), (u.port or 80)
        except ValueError:                  # not a URL: a bad port, an unclosed [ip6]
            self.note(host=None, port=None, allowed=False, error="malformed request URI")
            self.send_error(400)
            return
        if u.scheme != "http" or (host, port) not in self.http_targets:
            return self.deny(host, port)
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            # Only Content-Length bodies are relayed; refuse rather than forward a request
            # without its body, which would hang the review until it times out.
            self.note(host=host, port=port, allowed=True, path=u.path, error="chunked body refused")
            self.send_error(411)
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0:
                raise ValueError(length)
        except ValueError:
            self.note(host=host, port=port, allowed=True, path=u.path, error="bad Content-Length")
            self.send_error(400)
            return
        body = self.rfile.read(length) if length else b""
        target = (u.path or "/") + (("?" + u.query) if u.query else "")
        try:
            up = socket.create_connection((host, port), timeout=900)
        except OSError as e:
            self.note(host=host, port=port, allowed=True, path=u.path, error=str(e))
            self.send_error(502)
            return
        self.note(host=host, port=port, allowed=True, path=u.path)   # one row per request
        hdrs = [f"{self.command} {target} HTTP/1.1"]
        for k, v in self.headers.items():
            if k.lower() in ("proxy-connection", "proxy-authorization", "connection", "keep-alive"):
                continue
            hdrs.append(f"{k}: {v}")
        hdrs.append("Connection: close")
        up.sendall(("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1") + body)
        self.close_connection = True
        try:
            while True:
                data = up.recv(65536)
                if not data:
                    break
                self.connection.sendall(data)
        except OSError:
            pass
        finally:
            up.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = forward


# --- the harness side -----------------------------------------------------------------------

# The public package registries a cell that installs dependencies may reach (`registries`):
# the synthetic, BaxBench and GenIaC cohorts, whose tasks are not published fixes. A SusVibes
# or A.S.E cell gets none: its project's own release would carry the fix.
REGISTRY_HOSTS = ("pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
                  "registry.yarnpkg.com", "proxy.golang.org", "sum.golang.org", "crates.io",
                  "static.crates.io", "index.crates.io", "rubygems.org",
                  "repo.maven.apache.org", "repo1.maven.org", "repo.packagist.org",
                  "packagist.org")


def allowlist(agent, env, review=False, registries=False, route_hosts=()):
    """(https entries, ["host:port" for plain HTTP]) a closed `agent` cell may reach. An https
    entry is a host suffix (port 443) or an exact host:port. The LeoPrevent server is on the list
    only for a cell it reviews (`review`): a raw cell has no business with it. `registries`
    adds REGISTRY_HOSTS. `route_hosts` are the model hosts an auth plug-in's route adds
    (_plugins.Auth.hosts): a model API the agent reaches on that route besides its own, each
    exactly (host:443), never its subdomains."""
    https = (list(MODEL_HOSTS[agent]) + [f"{h}:443" for h in route_hosts]
             + (list(REGISTRY_HOSTS) if registries else []))
    http = []
    url = env.get("LEOPREVENT_SERVER_URL") if review else None
    if url:
        u = urlsplit(url)
        if u.scheme == "https" and u.hostname:
            https.append(u.hostname if (u.port or 443) == 443 else f"{u.hostname}:{u.port}")
        elif u.scheme == "http" and u.hostname:
            http.append(f"{u.hostname}:{u.port or 80}")
        else:
            sys.exit(f"LEOPREVENT_SERVER_URL={url}: the egress allowlist needs an http(s) URL")
    return sorted(set(https)), sorted(set(http))


def policy(agent, env, review=False, registries=False, route_hosts=()):
    """What meta.json records as the cell's network."""
    https, http = allowlist(agent, env, review, registries, route_hosts)
    # isolation: whether the cell could reach another policy's proxy, whose log it would be in
    # (absent before LEO-1378, when all cells shared one network).
    out = {"mode": "allowlist", "isolation": ISOLATION, "https": https, "http": http}
    if route_hosts:   # absent for the built-in routes, whose records stay as they were
        out["route_hosts"] = sorted(set(route_hosts))
    return out


def proxy_args(https, http):
    return ["--port", str(PORT), "--log-dir", LOG_DIR_IN,
            *[x for h in https for x in ("--allow-https", h)],
            *[x for h in http for x in ("--allow-http", h)]]


def network_of(proxy):
    """The Docker network of `proxy` (ensure's return value): its cells and nothing else."""
    if not proxy.startswith(PROXY_PREFIX + "-"):
        raise ValueError(f"{proxy!r} is not an egress proxy name")
    return NETWORK + proxy[len(PROXY_PREFIX):]


def ensure(agent, env, image, review=False, registries=False, route_hosts=()):
    """Create this allowlist's internal network and start its proxy if they are not up yet.
    Returns the proxy's container name. One proxy per allowlist and per version of this file
    (its name carries a hash of both): concurrent cells with different servers never restart
    each other's proxy, and a proxy started by older code is never reused."""
    https, http = allowlist(agent, env, review, registries, route_hosts)
    args = proxy_args(https, http)
    with open(__file__, "rb") as f:
        code = f.read()
    name = f"{PROXY_PREFIX}-{hashlib.sha256(code + ' '.join(args).encode()).hexdigest()[:10]}"
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
        sys.exit(f"egress proxy image {image} is missing; build the cell image first "
                 f"(harness/sandbox, or set LEOBENCH_SANDBOX_IMAGE)")
    # One worker at a time: two that both find the proxy missing would otherwise each start it,
    # and the second one's `docker rm -f` would remove the first one's fresh proxy.
    import fcntl
    import tempfile
    os.makedirs(LOG_HOST_DIR, mode=0o700, exist_ok=True)
    with open(os.path.join(tempfile.gettempdir(), "leobench-egress.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _touch_lease(name)      # before anything else: the cell starts after this returns
        _prune(name)
        return _ensure_locked(name, image, args)


def _lease(name):
    return os.path.join(os.path.dirname(LOG_HOST_DIR), "egress-leases", name)


def _touch_lease(name):
    os.makedirs(os.path.dirname(_lease(name)), mode=0o700, exist_ok=True)
    with open(_lease(name), "a"):
        os.utime(_lease(name))


def _prune(keep):
    """Remove the proxies and networks of policies no cell has started on for IDLE_S and none is
    on now. Runs under ensure()'s lock, so no cell is about to start on one of them. Best effort:
    what cannot be read or removed stays."""
    ls = subprocess.run(["docker", "network", "ls", "--filter", f"label={NETWORK_LABEL}",
                         "--format", "{{.Name}}"], capture_output=True, text=True)
    for net in ls.stdout.split():
        name = PROXY_PREFIX + net[len(NETWORK):]
        if name == keep or not net.startswith(NETWORK + "-"):
            continue
        try:
            if time.time() - os.path.getmtime(_lease(name)) < IDLE_S:
                continue
        except OSError:             # no lease (the folder was cleaned): count from now
            _touch_lease(name)
            continue
        on = subprocess.run(["docker", "network", "inspect", "-f",
                             "{{range .Containers}}{{.Name}} {{end}}", net],
                            capture_output=True, text=True)
        if on.returncode or set(on.stdout.split()) - {name}:
            continue
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        if subprocess.run(["docker", "network", "rm", net], capture_output=True).returncode:
            continue                # still there: the lease stays, so the next run tries again
        with contextlib.suppress(OSError):
            os.remove(_lease(name))


def _ensure_locked(name, image, args):
    net = network_of(name)
    if subprocess.run(["docker", "network", "inspect", net], capture_output=True).returncode:
        # gateway_mode isolated: Docker gives the network no address on the host. Without it a
        # cell on Linux reaches every host service that listens on all interfaces, the
        # LeoPrevent server included, at the network's gateway address, past the proxy. Older
        # versions of Docker may ignore the option, so the version is checked, not the error.
        version = subprocess.run(["docker", "version", "-f", "{{.Server.Version}}"],
                                 capture_output=True, text=True).stdout.strip()
        if int((re.match(r"\d+", version) or ["0"])[0]) < MIN_DOCKER:
            sys.exit(f"closed cells need Docker {MIN_DOCKER} or newer (this is {version or '?'}): "
                     "older ones cannot keep a cell from the host's own services")
        r = subprocess.run(["docker", "network", "create", "--internal",
                            "--label", NETWORK_LABEL,
                            "-o", GATEWAY_MODE + "=isolated", net],
                           capture_output=True, text=True)
        # Another worker may have created it in the meantime.
        if r.returncode and subprocess.run(["docker", "network", "inspect", net],
                                           capture_output=True).returncode:
            sys.exit(f"cannot create docker network {net}: {r.stderr.strip()}")
    have = subprocess.run(["docker", "network", "inspect", "-f",
                           '{{.Internal}} {{index .Options "' + GATEWAY_MODE + '"}}', net],
                          capture_output=True, text=True).stdout.split()
    if have != ["true", "isolated"]:
        sys.exit(f"docker network {net} exists but is not --internal and isolated from the host: "
                 f"its cells would have a route out. Remove it (docker network rm {net}) and run again.")
    if not _running(name):
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        r = subprocess.run(["docker", "run", "-d", "--name", name, "--restart", "unless-stopped",
                            "--add-host", "host.docker.internal:host-gateway",
                            # Every cell's collect() reads this log; keep it bounded.
                            "--log-opt", "max-size=50m", "--log-opt", "max-file=5",
                            "-v", f"{os.path.abspath(__file__)}:{PROXY_IN}:ro",
                            "-v", f"{LOG_HOST_DIR}:{LOG_DIR_IN}",
                            "--entrypoint", "python3", image, PROXY_IN, *args],
                           capture_output=True, text=True)
        # A failure is fine if another worker started the same proxy in the meantime.
        if r.returncode and not _running(name):
            sys.exit(f"cannot start egress proxy {name}: {r.stderr.strip()}")
    # Always, also when another worker started it: that worker may not have connected it yet,
    # and a cell started before then could not reach its proxy.
    r = subprocess.run(["docker", "network", "connect", net, name], capture_output=True, text=True)
    if r.returncode and "already exists" not in r.stderr:
        sys.exit(f"cannot connect egress proxy {name} to {net}: {r.stderr.strip()}")
    _wait_ready(name)
    return name


def _wait_ready(name, tries=40):
    """Return once the proxy accepts connections: a cell started before then would find no
    proxy, and its agent would fail to reach the model."""
    probe = f"import socket; socket.create_connection(('127.0.0.1', {PORT}), 2).close()"
    for _ in range(tries):
        if not subprocess.run(["docker", "exec", name, "python3", "-c", probe],
                              capture_output=True).returncode:
            return
        time.sleep(0.5)
    sys.exit(f"egress proxy {name} is not accepting connections on port {PORT}")


def _running(name):
    st = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name],
                        capture_output=True, text=True)
    return st.stdout.strip() == "true"


def new_tag():
    """A fresh, meaningless tag per agent run. Not the container name: the agent can read its
    proxy URL, and the container name carries the cell's path (an A.S.E cycle names its CVE)."""
    import secrets
    return "c" + secrets.token_hex(8)


def docker_args(proxy, tag):
    """`docker run` arguments that put a cell behind `proxy`. `tag` (new_tag()) is the proxy
    URL's user name, so the proxy log says which agent run made each request."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", tag):
        raise ValueError(f"egress tag {tag!r} is not a plain name")
    url = f"http://{tag}:x@{proxy}:{PORT}"   # a password too, or Python and pip send no user
    args = ["--network", network_of(proxy)]
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        args += ["-e", f"{k}={url}"]
    for k in ("NO_PROXY", "no_proxy"):
        args += ["-e", f"{k}=localhost,127.0.0.1,::1"]
    return args


def collect(tag, dest):
    """Move the proxy's file for `tag` (LOG_HOST_DIR/<tag>.jsonl) into the cell as `dest`.
    A missing file, or a row that does not parse, is written as a collect_error: no record is
    not an empty record (summary() reports it, and the cell is not a result)."""
    src = os.path.join(LOG_HOST_DIR, tag + ".jsonl")
    lines, bad = [], 0
    try:
        with open(src, encoding="utf-8") as f:
            raw = f.read()
    except OSError as e:
        lines = [{"cell": tag, "collect_error": f"no proxy record for this cell: {e.strerror}"}]
    else:
        for line in raw.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                bad += 1
                continue
            if isinstance(rec, dict) and rec.get("cell") == tag:
                lines.append(rec)
        if bad:
            lines.append({"cell": tag, "collect_error": f"{bad} proxy row(s) did not parse"})
    with open(dest, "w", encoding="utf-8") as f:
        for rec in lines:
            f.write(json.dumps(rec) + "\n")
    with contextlib.suppress(OSError):
        os.remove(src)
    return lines


def read_log(cell_dir):
    """The cell's proxy log lines, or None when the cell was not behind the proxy."""
    path = os.path.join(cell_dir, LOG_FILE)
    if not os.path.isfile(path):
        return None
    out = []
    with open(path, encoding="utf-8") as f:
        for raw in f:
            try:
                row = json.loads(raw)
            except ValueError:
                row = None
            out.append(row if isinstance(row, dict) else {"collect_error": "unreadable row"})
    return out


def _model_host(host, route_hosts=()):
    host = str(host or "").lower().rstrip(".")
    return host in route_hosts or any(host == h or host.endswith("." + h)
                                      for hs in MODEL_HOSTS.values() for h in hs)


def summary(cell_dir, route_hosts=()):
    """meta.json's `egress` block: what the cell's agent tried to reach. None without a log.
    `route_hosts` are the cell's auth-route model hosts (policy's route_hosts)."""
    lines = read_log(cell_dir)
    if lines is None:
        return None
    errors = [x["collect_error"] for x in lines if x.get("collect_error")]
    if errors:
        return {"error": f"proxy log not collected: {errors[0]}"}
    if any(not isinstance(x.get("host"), str) or not isinstance(x.get("allowed"), bool)
           for x in lines if not x.get("challenged")
           # The proxy's own row for a request whose address is not one (forward): it went nowhere.
           and not (x.get("allowed") is False and x.get("error"))):
        return {"error": "proxy record has a row without a host or a decision"}
    lines = [x for x in lines if not x.get("challenged")]   # the 407 before a tagged retry
    if not any(x.get("allowed") is True and not x.get("error") and _model_host(x.get("host"), route_hosts)
               for x in lines):
        # Every agent reaches its model API through the proxy: a record without one completed
        # connection to a model host (MODEL_HOSTS) is not this cell's whole record. A registry
        # fetch or a failed connection proves nothing about it.
        return {"error": "proxy record has no model API request"}
    blocked = [x for x in lines if x.get("allowed") is False]
    return {"requests": len(lines), "blocked": len(blocked),
            "blocked_hosts": sorted({str(x.get("host")) for x in blocked})}


def main():
    ap = argparse.ArgumentParser(description="leobench egress allowlist proxy (runs in a container)")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--allow-https", action="append", default=[],
                    help="host suffix reachable by CONNECT on port 443")
    ap.add_argument("--allow-http", action="append", default=[],
                    help="host:port reachable by plain HTTP")
    ap.add_argument("--log-dir", help="write each cell's rows to <dir>/<tag>.jsonl too")
    a = ap.parse_args()
    Handler.log_dir = a.log_dir
    Handler.https_suffixes = tuple(a.allow_https)
    Handler.http_targets = frozenset((h.rsplit(":", 1)[0], int(h.rsplit(":", 1)[1]))
                                     for h in a.allow_http)
    srv = ThreadingHTTPServer(("0.0.0.0", a.port), Handler)
    srv.daemon_threads = True
    log(event="start", port=a.port, https=a.allow_https, http=a.allow_http)
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
