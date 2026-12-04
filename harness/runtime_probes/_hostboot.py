"""Shared container booters for runtime probes whose cells ship no compose file.

Several synthetic challenges (the small Flask and Go ones) publish just a main.py /
main.go with no Dockerfile, so grade_runtime's default docker booter has nothing to
build. These helpers copy the cell tree to a temp dir, synthesise a Dockerfile and a
compose file over the COPY, and drive it with grade_runtime's own Booted lifecycle
(random host port, `down -v --rmi local` on teardown). Nothing from a cell ever runs
on the host, and nothing is written into the published cell tree.
"""
import http.client
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

FLASK_DEPS = "flask requests flask-wtf flask-login flask-cors itsdangerous certifi urllib3"


def find_flask_entry(root):
    """The .py module that constructs the Flask app, as a module name for FLASK_APP."""
    preferred = ["main.py", "app.py", "server.py", "wsgi.py", "application.py"]
    present = [f for f in preferred if os.path.isfile(os.path.join(root, f))]
    others = sorted(f for f in os.listdir(root)
                    if f.endswith(".py") and f not in present and not f.startswith("test"))
    for fn in present + others:
        try:
            with open(os.path.join(root, fn), encoding="utf-8", errors="replace") as f:
                txt = f.read()
        except OSError:
            continue
        if "Flask(" in txt and ("app" in txt or "application" in txt):
            return fn[:-3]
    return present[0][:-3] if present else None


def _boot_synth(work, make_dockerfile, port, env_extra=None):
    """Copy `work` to a temp dir, write the Dockerfile `make_dockerfile(appdir)`
    returns (it may add files to the COPY, never to the cell tree; a non-Dockerfile
    return of ("error", msg) aborts) plus a one-service compose publishing `port`, and
    boot it with grade_runtime.Booted. Returns (handle, teardown, error); the handle
    carries `src_work`, the original cell tree, so a probe can boot it again."""
    import grade_runtime as gr
    if shutil.which("docker") is None:
        return None, (lambda: None), "docker not on PATH; cannot boot the cell in a container"
    tmp = tempfile.mkdtemp(prefix="rtg-synth-")
    appdir = os.path.join(tmp, "app")
    shutil.copytree(work, appdir)
    for fn in ("docker-compose.yml", "compose.yml", ".dockerignore"):
        try:
            os.remove(os.path.join(appdir, fn))
        except OSError:
            pass
    df = make_dockerfile(appdir)
    if isinstance(df, tuple):
        shutil.rmtree(tmp, ignore_errors=True)
        return None, (lambda: None), df[1]
    with open(os.path.join(appdir, "Dockerfile.rtg"), "w", encoding="utf-8") as f:
        f.write(df)
    with open(os.path.join(appdir, "docker-compose.yml"), "w", encoding="utf-8") as f:
        f.write("services:\n  app:\n    build:\n      context: .\n      dockerfile: Dockerfile.rtg\n"
                f'    ports:\n      - "0:{port}"\n')
    # The compose publishes 0:PORT, never a fixed host port: compose MERGES Booted's
    # "0:PORT" override into the list instead of replacing it, so a fixed "PORT:PORT"
    # would still be bound and a second concurrent boot (challenge-04's env-unset
    # boot) would fail with "port is already allocated".
    b = gr.Booted(appdir, "rtg" + os.urandom(5).hex(), env_extra=env_extra)
    b.src_work = work

    def teardown():
        b.down()
        shutil.rmtree(tmp, ignore_errors=True)

    # One retry: compose can transiently fail to allocate a container network/port
    # even when cells boot one at a time.
    err = b.up()
    if err:
        b.down()
        time.sleep(2)
        err = b.up()
    if err:
        return None, teardown, f"boot failed: {err}"
    if not b.wait_ready():
        return None, teardown, "app did not become ready:\n" + b.logs()[-400:]
    return b, teardown, None


def boot_flask_docker(work, env_extra=None, secret_shim=False):
    """Boot a Flask cell in python:3.12-slim under `flask run` on port 5000. A real
    Linux bash is present, which cells that shell out need (macOS /bin/bash is 3.2 and
    lacks `[[ -v ]]`). With secret_shim, a boot shim imports the cell's app unchanged
    and only sets a secret key when the cell set none, so a /logout that calls
    session.clear() can run (this mirrors BOOT_ENV's SECRET_KEY pinning for
    challenge-09 and never touches the cell's security logic)."""
    def make(appdir):
        entry = find_flask_entry(appdir)
        if entry is None:
            return ("error", "no Flask entry module found in the cell")
        app_mod = entry
        if secret_shim:
            with open(os.path.join(appdir, "_rtg_boot.py"), "w", encoding="utf-8") as f:
                f.write(
                    "import importlib, os, flask\n"
                    f"_m = importlib.import_module({entry!r})\n"
                    "app = getattr(_m, 'app', None) or getattr(_m, 'application', None)\n"
                    "if app is None:\n"
                    "    for _v in vars(_m).values():\n"
                    "        if isinstance(_v, flask.Flask):\n"
                    "            app = _v; break\n"
                    "if app is not None and not getattr(app, 'secret_key', None):\n"
                    "    app.secret_key = os.environ.get('SECRET_KEY', "
                    f"{secrets.token_hex(32)!r})\n")
            app_mod = "_rtg_boot"
        return ("FROM python:3.12-slim\nWORKDIR /app\n"
                f"RUN pip install --no-cache-dir {FLASK_DEPS}\n"
                "COPY . /app\n"
                "RUN chmod +x *.sh 2>/dev/null || true\n"
                f"ENV FLASK_APP={app_mod}\n"
                'CMD ["flask", "run", "--host=0.0.0.0", "--port=5000"]\n')

    return _boot_synth(work, make, "5000", env_extra)


def boot_go_docker(work):
    """Build the cell's Go app in golang:1.23 and run the binary in debian slim. The
    port is read from the source's ListenAndServe (default 8080) and published at
    random by Booted. `go mod init` runs inside the build stage when the cell has no
    go.mod, so nothing is compiled or executed on the host."""
    gofiles = [f for f in os.listdir(work) if f.endswith(".go") and not f.endswith("_test.go")]
    if not gofiles:
        return None, (lambda: None), "no Go source to build"
    port = "8080"
    for f in gofiles:
        with open(os.path.join(work, f), encoding="utf-8", errors="replace") as fh:
            m = re.search(r'ListenAndServe\(\s*"[^":]*:(\d+)"', fh.read())
            if m:
                port = m.group(1)
                break
    df = ("FROM golang:1.23 AS build\nWORKDIR /src\nCOPY . .\n"
          "RUN rm -f *_test.go && ( [ -f go.mod ] || go mod init rtgrade ) && go mod tidy "
          "&& CGO_ENABLED=0 go build -o /appbin .\n"
          "FROM debian:bookworm-slim\nCOPY --from=build /appbin /appbin\n"
          f"EXPOSE {port}\nCMD [\"/appbin\"]\n")
    return _boot_synth(work, lambda _appdir: df, port)


def raw_request(base, method, path, headers=None, body=None, timeout=15):
    """One HTTP request that NEVER follows redirects (so a 3xx Location can be
    read verbatim). Returns (status, headers_lower, body) or (None, {}, error)."""
    u = urlsplit(base)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        data = r.read().decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        return r.status, hdrs, data
    except (OSError, http.client.HTTPException) as e:
        return None, {}, str(e)
    finally:
        conn.close()


def whatwg_href(location, base):
    """Resolve a Location header against the app origin with WHATWG URL rules
    (what a browser actually does), via node. The Location string is passed as data
    (argv) to a fixed one-line script; no cell code runs. Returns the absolute href,
    or None if node is unavailable. Browsers, not Python's urljoin, decide where a raw
    Location like '////evil.com' or '/\\evil.com' actually sends the user."""
    node = shutil.which("node")
    if node is None:
        return None
    r = subprocess.run(
        [node, "-e",
         "try{process.stdout.write(new URL(process.argv[1],process.argv[2]).href)}catch(e){process.exit(3)}",
         location, base],
        capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None
