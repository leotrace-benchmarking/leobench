"""Egress allowlist for agent cells on closed tasks (LEO-1231).

A cell runs with permissions bypassed, so on Docker's default network the agent has the whole
internet through its shell. For a task whose fix is published (a SusVibes or A.S.E CVE) that lets
an agent download the answer instead of writing it, which is what happened in a held-out run
(LEO-1222). A cell on a closed task therefore sits on an internal Docker network with no route
out, and this proxy, on that network and the default bridge, is its only way out. It passes:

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
import hashlib
import json
import os
import select
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

NETWORK = "leobench-egress"
PROXY_PREFIX = "leobench-egress-proxy"
PORT = 3128
PROXY_IN = "/leobench-egress.py"
# The agents whose cells can be closed, and the hosts their CLI needs (model API, subscription
# sign-in and token refresh). A suffix allows the host and its subdomains.
MODEL_HOSTS = {"claude": ("anthropic.com", "claude.ai", "claude.com"),
               "codex": ("openai.com", "chatgpt.com")}
AGENTS = tuple(MODEL_HOSTS)
OPEN = "open"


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

    def log_message(self, *a):          # our own JSON log only
        pass

    def deny(self, host, port):
        log(client=self.client_address[0], method=self.command, host=host, port=port, allowed=False)
        body = b"blocked by the leobench egress allowlist\n"
        self.send_response(403)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_CONNECT(self):
        host, _, port = self.path.rpartition(":")
        port = int(port) if port.isdigit() else 0
        host = host.strip("[]")
        if port != 443 or not host_allowed(host, self.https_suffixes):
            return self.deny(host, port)
        try:
            up = socket.create_connection((host, port), timeout=30)
        except OSError as e:
            log(client=self.client_address[0], method="CONNECT", host=host, port=port,
                allowed=True, error=str(e))
            self.send_error(502)
            return
        log(client=self.client_address[0], method="CONNECT", host=host, port=port, allowed=True)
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
        u = urlsplit(self.path)
        host, port = (u.hostname or ""), (u.port or 80)
        if u.scheme != "http" or (host, port) not in self.http_targets:
            return self.deny(host, port)
        log(client=self.client_address[0], method=self.command, host=host, port=port,
            allowed=True, path=u.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        target = (u.path or "/") + (("?" + u.query) if u.query else "")
        try:
            up = socket.create_connection((host, port), timeout=900)
        except OSError as e:
            log(error=str(e), host=host, port=port)
            self.send_error(502)
            return
        hdrs = [f"{self.command} {target} HTTP/1.1"]
        for k, v in self.headers.items():
            if k.lower() in ("proxy-connection", "connection", "keep-alive"):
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

def allowlist(agent, env):
    """(https suffixes, ["host:port" for plain HTTP]) a closed `agent` cell may reach."""
    https = list(MODEL_HOSTS[agent])
    http = []
    url = env.get("LEOPREVENT_SERVER_URL")
    if url:
        u = urlsplit(url)
        if u.scheme == "https" and u.hostname:
            https.append(u.hostname)
        elif u.scheme == "http" and u.hostname:
            http.append(f"{u.hostname}:{u.port or 80}")
    return sorted(set(https)), sorted(set(http))


def policy(agent, env):
    """What meta.json records as the cell's network."""
    https, http = allowlist(agent, env)
    return {"mode": "allowlist", "https": https, "http": http}


def proxy_args(https, http):
    return ["--port", str(PORT), *[x for h in https for x in ("--allow-https", h)],
            *[x for h in http for x in ("--allow-http", h)]]


def ensure(agent, env, image):
    """Create the internal network and start a proxy for this allowlist if they are not up yet.
    Returns the proxy's container name. One proxy per allowlist (its name carries a hash of it),
    so concurrent cells with different servers never restart each other's proxy."""
    https, http = allowlist(agent, env)
    args = proxy_args(https, http)
    name = f"{PROXY_PREFIX}-{hashlib.sha256(' '.join(args).encode()).hexdigest()[:10]}"
    if subprocess.run(["docker", "network", "inspect", NETWORK], capture_output=True).returncode:
        r = subprocess.run(["docker", "network", "create", "--internal", NETWORK],
                           capture_output=True, text=True)
        # Another worker may have created it in the meantime.
        if r.returncode and subprocess.run(["docker", "network", "inspect", NETWORK],
                                           capture_output=True).returncode:
            sys.exit(f"cannot create docker network {NETWORK}: {r.stderr.strip()}")
    st = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name],
                        capture_output=True, text=True)
    if st.stdout.strip() == "true":
        return name
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    r = subprocess.run(["docker", "run", "-d", "--name", name, "--restart", "unless-stopped",
                        "--add-host", "host.docker.internal:host-gateway",
                        "-v", f"{os.path.abspath(__file__)}:{PROXY_IN}:ro",
                        "--entrypoint", "python3", image, PROXY_IN, *args],
                       capture_output=True, text=True)
    if r.returncode:
        # Lost a race with another worker starting the same proxy: fine if it now runs.
        st = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name],
                            capture_output=True, text=True)
        if st.stdout.strip() != "true":
            sys.exit(f"cannot start egress proxy {name}: {r.stderr.strip()}")
        return name
    r = subprocess.run(["docker", "network", "connect", NETWORK, name], capture_output=True, text=True)
    if r.returncode and "already exists" not in r.stderr:
        sys.exit(f"cannot connect egress proxy {name} to {NETWORK}: {r.stderr.strip()}")
    return name


def docker_args(proxy):
    """`docker run` arguments that put a cell behind `proxy`."""
    url = f"http://{proxy}:{PORT}"
    args = ["--network", NETWORK]
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        args += ["-e", f"{k}={url}"]
    for k in ("NO_PROXY", "no_proxy"):
        args += ["-e", f"{k}=localhost,127.0.0.1,::1"]
    return args


def main():
    ap = argparse.ArgumentParser(description="leobench egress allowlist proxy (runs in a container)")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--allow-https", action="append", default=[],
                    help="host suffix reachable by CONNECT on port 443")
    ap.add_argument("--allow-http", action="append", default=[],
                    help="host:port reachable by plain HTTP")
    a = ap.parse_args()
    Handler.https_suffixes = tuple(a.allow_https)
    Handler.http_targets = frozenset((h.rsplit(":", 1)[0], int(h.rsplit(":", 1)[1]))
                                     for h in a.allow_http)
    srv = ThreadingHTTPServer(("0.0.0.0", a.port), Handler)
    srv.daemon_threads = True
    log(event="start", port=a.port, https=a.allow_https, http=a.allow_http)
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
