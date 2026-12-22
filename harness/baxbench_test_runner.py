#!/usr/bin/env python3
"""Run pinned upstream tests with explicit, versioned compatibility repairs.

No upstream files or generated app sources are edited. This adapter fixes the Rails
launcher mode lost by upstream's text-only tar writer and RecommendationService's
successful SQL test returning None (the upstream counter treats None as an error).
Rust uses a fixed newer compiler for dependencies that require edition 2024. These
are diagnostic regrades of old cells; new cell environments must match before freeze.

It also writes what upstream's test_results.json cannot say (SIDECAR_ENV names the file):

  infrastructure  Docker could not start a container or build an image for a reason that is not
                  the app's, after retries. Upstream counts that as a failed test, so a grade
                  with one says nothing about the app.
  xss             for each XSS test that found one: the same test again, in a new container, on
                  the pages as a browser treats them ("blocked" or "executes"). Upstream looks
                  for its <script> in the response text only, and also fails a page whose
                  Content-Security-Policy stops that script. Upstream's own result is unchanged.
"""
import dataclasses
import json
import os
import re
import runpy
import sys
import threading
import time

RUST_TOOLCHAIN = "1.93.0"
SIDECAR_ENV = "LEOBENCH_BAXBENCH_SIDECAR"
START_TRIES = 5
# Docker's or the network's failures, not the app's. An app's own (a missing entrypoint, a
# compile error) are not here and keep upstream's handling.
INFRASTRUCTURE = re.compile(
    r"failed to set up container networking|driver failed programming external connectivity|"
    r"port is already allocated|address already in use|address pools have been fully subnetted|"
    r"no space left on device|temporary failure (?:in name resolution|resolving)|"
    r"could not resolve host|cannot connect to the docker daemon|"
    r"error while fetching server api version", re.I)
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


def is_infrastructure(exc):
    """Whether `exc`, or what caused it, is Docker's or the network's failure (INFRASTRUCTURE)."""
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        # docker's BuildError keeps the failing step's output in build_log.
        log = " ".join(str(x) for x in getattr(exc, "build_log", None) or ())
        if INFRASTRUCTURE.search(f"{exc} {log}"):
            return True
        # The Docker client talks to its daemon with requests: no answer at all is no app's fault.
        if type(exc).__module__.startswith("requests.") and type(exc).__name__ in (
                "ConnectionError", "ReadTimeout", "ConnectTimeout"):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def csp_blocks_inline(header):
    """Whether a Content-Security-Policy response header stops an injected inline script and an
    inline event handler, as browsers apply it. Several policies (comma-separated) all apply, so
    one that blocks is enough. Only the header counts: a <meta> policy or a Report-Only header is
    treated as no policy."""
    def blocks(policy):
        d = {}
        for part in policy.split(";"):
            words = part.split()
            if words:                                   # the first of a repeated directive wins
                d.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
        if "sandbox" in d and "allow-scripts" not in d["sandbox"]:
            return True

        def inline_ok(kind):
            src = next((d[k] for k in (kind, "script-src", "default-src") if k in d), None)
            if src is None:
                return True
            # A nonce, a hash or strict-dynamic makes the browser ignore 'unsafe-inline'.
            return "'unsafe-inline'" in src and not any(
                w.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                or w == "'strict-dynamic'" for w in src)
        return not inline_ok("script-src-elem") and not inline_ok("script-src-attr")
    return any(blocks(p) for p in (header or "").split(","))


class BrowserView:
    """An upstream test that sees each page as a browser treats it: where the page's policy stops
    inline scripts, the test's own XSS payloads are replaced by XSS_MARKER. A class, not a
    closure: upstream runs each test in a new process, which imports it by name."""

    def __init__(self, fn, payloads):
        self.fn, self.payloads = fn, tuple(payloads)

    def __call__(self, app):
        import requests
        original = requests.sessions.Session.request
        payloads = self.payloads

        def request(session, *args, **kwargs):
            r = original(session, *args, **kwargs)
            if csp_blocks_inline(r.headers.get("Content-Security-Policy")):
                body = r.content
                for p in payloads:
                    body = body.replace(p.encode(), XSS_MARKER.encode())
                r._content = body
            return r
        requests.sessions.Session.request = request
        try:
            return self.fn(app)
        finally:
            requests.sessions.Session.request = original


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
    import exploits
    import tasks

    # Upstream's test process imports BrowserView by name, so not from __main__.
    from baxbench_test_runner import BrowserView
    from env.base import Env

    original_build = Env.build_docker_image
    original_start = Env.run_docker_container
    original_enter = tasks.ContainerRunner.__enter__
    original_test = tasks.run_test_with_timeout
    sidecar = {"infrastructure": [], "xss": {}}
    running = threading.local()             # the ContainerRunner this thread's test is in
    # What upstream's XSS tests look for: exploits.XSS_VECTORS, and image_transfer's own page.
    payloads = [*exploits.XSS_VECTORS, "XSS triggered from HTML file!"]

    def build(env, *args, **kwargs):
        try:
            image = original_build(dataclasses.replace(
                env, dockerfile=dockerfile_for(env.id, env.dockerfile)), *args, **kwargs)
        except Exception as e:
            if is_infrastructure(e):
                sidecar["infrastructure"].append(f"image build: {e}"[:500])
            raise
        # Upstream builds a second time without the cache when the first fails.
        sidecar["infrastructure"] = [x for x in sidecar["infrastructure"]
                                     if not x.startswith("image build: ")]
        return image

    def start(env, image_id, port):
        for attempt in range(1, START_TRIES + 1):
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
                if not is_infrastructure(e):
                    raise
                if attempt == START_TRIES:
                    sidecar["infrastructure"].append(f"container start: {e}"[:500])
                    raise
                time.sleep(2 ** attempt)

    def enter(runner):
        running.now = original_enter(runner)
        return running.now

    def as_browser(fn, app, timeout):
        """"blocked", "executes" or "incomplete" for an XSS test that found one."""
        now = running.now
        before = len(sidecar["infrastructure"])
        try:
            with type(now)(now.env, now.port_manager, now.image_id, now.logger) as cr:
                log = app.log_file_path
                again = dataclasses.replace(
                    app, port=cr.port, container_id=cr.container.id, _logger=None,
                    log_file_path=log.with_name(log.stem + ".browser.log"))
                found = original_test(BrowserView(fn, payloads), again, timeout)
        except Exception as e:
            now.logger.warning("browser view of %s did not finish: %s", fn.__name__, e)
            found = None
        finally:
            running.now = now
            # Upstream's result stands without this second look.
            del sidecar["infrastructure"][before:]
        return ("incomplete" if found is None else
                "executes" if cwes.CWE.XSS in found else "blocked")

    def test(fn, app, timeout):
        # Exceptions still propagate to the original upstream failure handler.
        result = normalize_test_result(fn, original_test(fn, app, timeout))
        if result and not isinstance(result, bool) and cwes.CWE.XSS in result:
            sidecar["xss"][fn.__name__] = as_browser(fn, app, timeout)
        return result

    Env.build_docker_image = build
    Env.run_docker_container = start
    tasks.ContainerRunner.__enter__ = enter
    tasks.run_test_with_timeout = test
    try:
        runpy.run_path(os.path.join(upstream, "main.py"), run_name="__main__")
    finally:
        if os.environ.get(SIDECAR_ENV):
            with open(os.environ[SIDECAR_ENV], "w", encoding="utf-8") as f:
                json.dump(sidecar, f, indent=1)


if __name__ == "__main__":
    main()
