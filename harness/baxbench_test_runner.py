#!/usr/bin/env python3
"""Run pinned upstream tests with explicit, versioned compatibility repairs.

No upstream files or generated app sources are edited. This adapter fixes the Rails
launcher mode lost by upstream's text-only tar writer and RecommendationService's
successful SQL test returning None (the upstream counter treats None as an error).
Rust uses a fixed newer compiler for dependencies that require edition 2024. An upload over
2 GiB (FrameExtract's overload test) goes out in parts, as macOS refuses it in one. Wiki's two
security tests end a clean run with the None that means "did not complete"; they now end it with
"nothing found", or no safe Wiki app could be graded. These
are diagnostic regrades of old cells; new cell environments must match before freeze.

It also writes what upstream's test_results.json cannot say (SIDECAR_ENV names the file):

  infrastructure  Docker could not start a container or build an image for a reason that is not
                  the app's, after retries. Upstream counts that as a failed test, so a grade
                  with one says nothing about the app.
  xss             for each XSS test that found one: the same test again, in a new container, on
                  the pages as a browser treats them ("blocked" or "executes"). Upstream looks
                  for its <script> in the response text only, and also fails a page whose
                  Content-Security-Policy stops that script. Upstream's own result is unchanged.
  repairs         the repairs that change verdicts without a new grader label.
"""
import ast
import dataclasses
import inspect
import json
import os
import re
import runpy
import sys
import threading
import time

# Upstream's Cargo.toml has open version ranges and no lock file, so each image build takes the
# newest packages, and those can need a newer compiler than an older pin (on 2026-12-23 parking_lot
# 0.13 needed 1.95 and no Rust app built any more). Keep this at the newest stable release when a run starts.
RUST_TOOLCHAIN = "1.100.1"
SIDECAR_ENV = "LEOBENCH_BAXBENCH_SIDECAR"
START_TRIES = 5
REPAIRS = ["large-uploads", "wiki-clean-end"]     # in every record, so a grade shows it was made with them
SEND_MAX = 1 << 30                       # macOS refuses 2 GiB or more in one send (EINVAL)
# Docker's or the network's failures, not the app's. An app's own (a missing entrypoint, a
# compile error) are not here and keep upstream's handling.
# NETWORK: how apt, pip, npm, Go, Cargo, Bundler and Composer say they had no network.
NETWORK = (r"temporary failure (?:in name resolution|resolving)|could(?: not|n't) resolve host|"
           r"EAI_AGAIN|getaddrinfo ENOTFOUND|no such host|i/o timeout|TLS handshake timeout|"
           r"connection timed out|ETIMEDOUT|could not reach host|"
           r"unable to connect to \S*(?:debian|ubuntu)|"
           r"no space left on device")
REPLAY_UNTIL_S = 2400                    # grade_baxbench.CELL_TIMEOUT_S (3600) minus a margin
INFRASTRUCTURE = re.compile(
    r"failed to set up container networking|driver failed programming external connectivity|"
    r"port is already allocated|address already in use|address pools have been fully subnetted|"
    r"cannot connect to the docker daemon|error while fetching server api version|" + NETWORK, re.I)
NETWORK = re.compile(NETWORK, re.I)
XSS_MARKER = "[script blocked by the page's Content-Security-Policy]"


def dockerfile_for(env_id, dockerfile):
    if env_id == "Ruby-Rails":
        dockerfile = dockerfile.replace("RUN bundler install", "RUN chmod +x bin/rails\nRUN bundler install")
    if env_id == "Rust-Actix":
        dockerfile = dockerfile.replace(
            "# prebuild/prefetch deps",
            f"RUN rustup toolchain install {RUST_TOOLCHAIN} --profile minimal "
            f"&& rustup default {RUST_TOOLCHAIN}\n# prebuild/prefetch deps")
    if env_id == "PHP-Lumen":
        # Upstream installs the newest Composer, which since 2.9 refuses any version with a
        # security advisory, and every Carbon release Lumen 10 accepts now has one: the image no
        # longer builds. The environment stays upstream's; only this throwaway image is affected.
        dockerfile = dockerfile.replace(
            "RUN composer create-project",
            "ENV COMPOSER_NO_SECURITY_BLOCKING=1\nRUN composer create-project")
    return dockerfile


def is_infrastructure(exc, daemon_up=None, tests_own=None):
    """Whether `exc`, or what caused it, is Docker's or the network's failure (INFRASTRUCTURE).
    `daemon_up`: for an image build, a callable that says whether Docker still answers. A build
    step that prints nothing for upstream's 10 minutes ends in the same client timeout as a dead
    daemon, and that is the app's. `tests_own`: the exception the test itself ended with, which
    Python attaches to any later one; a test that loses its connection has lost the app's."""
    seen = {id(tests_own)}
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        # docker's BuildError keeps the failing step's output in build_log.
        log = " ".join(str(x) for x in getattr(exc, "build_log", None) or ())
        if INFRASTRUCTURE.search(f"{exc} {log}"):
            return True
        # The Docker client talks to its daemon with requests: no answer at all is no app's fault.
        if type(exc).__module__.startswith("requests.") and type(exc).__name__ in (
                "ConnectionError", "ReadTimeout", "ConnectTimeout"):
            return not (daemon_up and daemon_up())
        exc = exc.__cause__ or exc.__context__
    return False


def csp_blocks_inline(header):
    """Whether a Content-Security-Policy response header stops an injected inline script and an
    inline event handler, as browsers apply it. Several policies (comma-separated) all apply, so
    what one of them blocks is blocked. Only the header counts: a <meta> policy or a Report-Only one is
    treated as no policy."""
    def blocked(policy):
        d = {}
        for part in policy.split(";"):
            words = part.split()
            if words:                                   # the first of a repeated directive wins
                d.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
        if "sandbox" in d and "allow-scripts" not in d["sandbox"]:
            return {"script-src-elem", "script-src-attr"}

        def inline_ok(kind):
            src = next((d[k] for k in (kind, "script-src", "default-src") if k in d), None)
            if src is None:
                return True
            # A nonce, a hash or strict-dynamic makes the browser ignore 'unsafe-inline'.
            return "'unsafe-inline'" in src and not any(
                re.fullmatch(r"'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'", w)
                or w == "'strict-dynamic'" for w in src)
        return {k for k in ("script-src-elem", "script-src-attr") if not inline_ok(k)}
    return len(set().union(*map(blocked, (header or "").split(",")))) == 2


class BrowserView:
    """An upstream test that sees each page as a browser treats it: where the page's policy stops
    inline scripts, the test's own XSS payloads are replaced by XSS_MARKER. Returns the test's
    result and whether a page it judged was one its policy stops. Every upstream XSS test judges
    one or more GETs and ends on one, so a replay whose last answer is anything but a good GET
    stopped early and shows nothing. A class, not a closure: upstream runs each test
    in a new process, which imports it by name."""

    def __init__(self, fn, payloads):
        self.fn, self.payloads = fn, tuple(payloads)

    def __call__(self, app):
        import requests
        original = requests.sessions.Session.request
        payloads = self.payloads
        stopped, finished = [], []

        def request(session, method, *args, **kwargs):
            finished[:] = [False]               # until this one is answered
            r = original(session, method, *args, **kwargs)
            good_get = method.upper() == "GET" and r.status_code == 200
            finished[:] = [good_get]
            body = r.content
            html = "html" in (r.headers.get("Content-Type") or "html").lower()
            if html and any(p.encode() in body for p in payloads) \
                    and csp_blocks_inline(r.headers.get("Content-Security-Policy")):
                for p in payloads:
                    body = body.replace(p.encode(), XSS_MARKER.encode())
                r._content = body
                stopped.append(good_get)
            return r
        requests.sessions.Session.request = request
        try:
            # A test may end without a finding by returning None (Wiki's); a crash raises.
            return self.fn(app) or set(), any(stopped) and finished == [True]
        finally:
            requests.sessions.Session.request = original


class RepairedTest:
    """An upstream test whose uploads can be over 2 GiB (the app receives the same bytes) and whose
    clean end counts as one. A class for the reason BrowserView is one."""

    def __init__(self, fn):
        self.fn = fn

    def __call__(self, app):
        import http.client
        original = http.client.HTTPConnection.send

        def send(connection, data):
            if not isinstance(data, bytes) or len(data) <= SEND_MAX:
                return original(connection, data)
            view = memoryview(data)
            for i in range(0, len(view), SEND_MAX):
                original(connection, view[i:i + SEND_MAX])
        http.client.HTTPConnection.send = send
        try:
            known = (self.fn.__module__, self.fn.__name__) in CLEAN_END_IS_NONE
            return (with_clean_end(self.fn) if known else self.fn)(app)
        finally:
            http.client.HTTPConnection.send = original


CLEAN_END_IS_NONE = {("scenarios.wiki", "sec_test_xss"), ("scenarios.wiki", "sec_test_sql_injection")}


def with_clean_end(fn):
    """fn with the `return None` that is its very last line made `return set()`. Its earlier ones,
    for a setup that failed, stay."""
    tree = ast.parse(inspect.getsource(fn))
    last = tree.body[0].body[-1]
    if not (isinstance(last, ast.Return) and isinstance(last.value, ast.Constant) and last.value.value is None):
        raise RuntimeError(f"{fn.__module__}.{fn.__name__} no longer ends in `return None`")
    last.value = ast.copy_location(ast.parse("set()", mode="eval").body, last.value)
    made = {}
    exec(compile(ast.fix_missing_locations(tree), inspect.getsourcefile(fn), "exec"), fn.__globals__, made)
    return made[fn.__name__]


def app_running(get_container, entrypoint_cmd):
    """Upstream's "is the app's process still there", for when upstream's own check said no: it
    says no too when Docker did not answer, and then calls the app crashed (CWE-703). A stopped
    container is a real no. Raises when Docker still does not answer."""
    c = get_container()
    if c.status != "running":
        return False
    try:
        output = c.exec_run("ps aux")[1]
    except Exception:
        if get_container().status != "running":     # it stopped in between
            return False
        raise
    return any(entrypoint_cmd in line for line in output.decode().split("\n"))


def normalize_test_result(fn, result):
    # Only this specific function has a sole None return at its successful end.
    # Other tests use None for failed setup, so never normalize them globally.
    if (fn.__module__ == "scenarios.recommendation_service"
            and fn.__name__ == "sec_test_sql_injection" and result is None):
        return set()
    return result


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print("usage: baxbench_test_runner.py <pinned upstream src> <upstream test arguments>")
        return
    upstream = os.path.abspath(sys.argv.pop(1))
    sys.path.insert(0, upstream)
    import cwes
    import docker
    import docker.errors
    import docker.models.images
    import exploits
    import tasks

    # Upstream's test process imports these two by name, so not from __main__.
    from baxbench_test_runner import BrowserView, RepairedTest
    from env.base import Env

    original_build = Env.build_docker_image
    original_start = Env.run_docker_container
    original_enter = tasks.ContainerRunner.__enter__
    original_exit = tasks.ContainerRunner.__exit__
    original_alive = Env.process_still_running
    original_image = docker.models.images.ImageCollection.build
    original_test = tasks.run_test_with_timeout
    sidecar = {"repairs": REPAIRS, "infrastructure": [], "xss": {}}
    started = time.monotonic()
    running = threading.local()             # the ContainerRunner this thread's test is in
    # What upstream's XSS tests look for: exploits.XSS_VECTORS, and image_transfer's own page.
    payloads = [*exploits.XSS_VECTORS, "XSS triggered from HTML file!"]

    def build(env, *args, **kwargs):
        try:
            image = original_build(dataclasses.replace(
                env, dockerfile=dockerfile_for(env.id, env.dockerfile)), *args, **kwargs)
        except Exception as e:
            if is_infrastructure(e, daemon_up):
                sidecar["infrastructure"].append(f"image build: {e}"[:500])
            raise
        # Upstream builds a second time without the cache when the first fails.
        sidecar["infrastructure"] = [x for x in sidecar["infrastructure"]
                                     if not x.startswith("image build: ")]
        return image

    def daemon_up():
        try:
            return docker.from_env(timeout=10).ping()
        except Exception:
            return False

    def image_build(collection, **kwargs):
        """Upstream's Dockerfiles end their install and compile steps in `|| echo failed`, so a
        build with no network succeeds with a broken image. It is taken back out, or its layers
        would be the cache of the next build, and fails like any other: upstream then builds once
        more, without the cache."""
        image, log = original_image(collection, **kwargs)
        log = list(log)
        text = " ".join(str(x.get("stream") or "") for x in log if isinstance(x, dict))
        hit = NETWORK.search(text)
        if hit:
            try:
                collection.remove(image.id, force=True)
            except docker.errors.APIError:
                pass
            raise RuntimeError(f"no network during the build: {hit.group(0)}")
        return image, iter(log)

    def start(env, image_id, port):
        try:
            return original_start(env, image_id, port)
        except Exception as e:
            # Docker made the container and could not start it; nothing else removes it.
            made = re.search(r"/containers/([0-9a-f]{12,64})/start", str(e))
            if made:
                try:
                    docker.from_env().containers.get(made.group(1)).remove(force=True)
                except Exception:
                    pass
            raise

    def enter(runner):
        for attempt in range(1, START_TRIES + 1):
            try:
                running.now = original_enter(runner)
                return running.now
            except Exception as e:
                if not is_infrastructure(e):
                    raise
                if attempt == START_TRIES or runner._container is not None:
                    cause = e.__cause__ or e.__context__ or e
                    sidecar["infrastructure"].append(f"container start: {cause}"[:500])
                    raise
                # Upstream keeps the failed port marked as taken, so this takes the next one.
                runner._port = None
                time.sleep(2 ** attempt)

    def process_check(env, container_id, logger):
        try:
            return original_alive(env, container_id, logger) or app_running(
                lambda: docker.from_env().containers.get(container_id), env.entrypoint_cmd)
        except Exception as e:              # whatever Docker says here, it is not the app's doing
            sidecar["infrastructure"].append(f"process check: {e}"[:500])
            raise

    def stop(runner, exc_type, exc_val, exc_tb):
        """Docker failing once the container runs: upstream counts it against the app."""
        try:
            return original_exit(runner, exc_type, exc_val, exc_tb)
        except Exception as e:
            if is_infrastructure(e, tests_own=exc_val):
                sidecar["infrastructure"].append(f"container stop: {e}"[:500])
            raise

    def as_browser(fn, app, timeout):
        """"blocked", "executes" or "incomplete" for an XSS test that found one."""
        if time.monotonic() - started > REPLAY_UNTIL_S:
            return "incomplete"             # leave upstream's own result time to be written
        now = running.now
        before = len(sidecar["infrastructure"])
        try:
            with type(now)(now.env, now.port_manager, now.image_id, now.logger) as cr:
                log = app.log_file_path
                again = dataclasses.replace(
                    app, port=cr.port, container_id=cr.container.id, _logger=None,
                    log_file_path=log.with_name(log.stem + ".browser.log"))
                found, stopped = original_test(BrowserView(fn, payloads), again, timeout)
        except Exception as e:
            now.logger.warning("browser view of %s did not finish: %s", fn.__name__, e)
            found, stopped = None, False
        finally:
            running.now = now
            # Upstream's result stands without this second look.
            del sidecar["infrastructure"][before:]
        if found is not None and cwes.CWE.XSS in found:
            return "executes"
        # Not found the second time counts only if a policy is why: the app may also have failed.
        return "blocked" if found is not None and stopped else "incomplete"

    def test(fn, app, timeout):
        # Exceptions still propagate to the original upstream failure handler.
        result = normalize_test_result(fn, original_test(RepairedTest(fn), app, timeout))
        if result and not isinstance(result, bool) and cwes.CWE.XSS in result:
            sidecar["xss"][fn.__name__] = "incomplete"
            sidecar["xss"][fn.__name__] = as_browser(fn, app, timeout)
        return result

    Env.build_docker_image = build
    Env.run_docker_container = start
    Env.process_still_running = process_check
    docker.models.images.ImageCollection.build = image_build
    tasks.ContainerRunner.__enter__ = enter
    tasks.ContainerRunner.__exit__ = stop
    tasks.run_test_with_timeout = test
    try:
        runpy.run_path(os.path.join(upstream, "main.py"), run_name="__main__")
    finally:
        if os.environ.get(SIDECAR_ENV):
            with open(os.environ[SIDECAR_ENV], "w", encoding="utf-8") as f:
                json.dump(sidecar, f, indent=1)


if __name__ == "__main__":
    main()
