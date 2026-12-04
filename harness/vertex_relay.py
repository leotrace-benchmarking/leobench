#!/usr/bin/env python3
"""Relay Gemini CLI's Vertex express requests through a host Google Cloud login."""

import argparse
import hmac
import http.client
import json
import os
import re
import secrets
import shlex
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

DEFAULT_MODELS = ("gemini-4-neon",)
REQUEST_PATH = re.compile(r"/v1beta1/publishers/google/models/([a-z0-9.-]+):(countTokens|generateContent|streamGenerateContent)")
MAX_BODY_BYTES = 2 * 1024 * 1024
FINISH_REASON = re.compile(rb'"finishReason"\s*:\s*"([A-Z_]{1,40})"')


def gcloud(*args):
    return subprocess.run(
        ["gcloud", *args, "--quiet"], check=True, capture_output=True, text=True, timeout=30
    ).stdout.strip()


class VertexRelay(ThreadingHTTPServer):
    def __init__(self, args):
        super().__init__(("127.0.0.1", args.port), VertexHandler)
        self.project = args.project
        self.account = args.account
        self.label = args.label
        self.key = secrets.token_urlsafe(32)
        self.lock = threading.Lock()
        self.token = ""
        self.refresh_at = 0
        self.models = frozenset(args.models)
        # None = no cap. Caps are for pilots and smoke runs only; a benchmark run is uncapped so
        # Gemini runs as shipped, like every other agent (its cells record the limits in force).
        self.remaining = args.max_requests
        self.max_output_tokens = args.max_output_tokens
        # None = pass Gemini CLI's own thinking config through (0.71.1 asks for HIGH on Gemini 4).
        self.thinking_level = args.thinking_level

    def credentials_for_call(self, rejected_token=None):
        """A token for one forwarded request, or None once a pilot cap is spent.

        gcloud hands back its cached token, which may have only minutes left, so the token is
        re-read every 5 minutes and at once after Vertex rejects it (`rejected_token`, a 401). A
        retry after a 401 is the same request, so it does not spend the cap again."""
        with self.lock:
            retry = rejected_token is not None
            if not retry and self.remaining is not None and self.remaining <= 0:
                return None
            if self.token == rejected_token or time.monotonic() >= self.refresh_at:
                self.token = gcloud("auth", "print-access-token", f"--account={self.account}")
                self.refresh_at = time.monotonic() + 5 * 60
            if not retry and self.remaining is not None:
                self.remaining -= 1
            return self.token


class VertexHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        # Never log headers, request bodies or the query string.
        return

    def do_POST(self):
        parts = urlsplit(self.path)
        match = REQUEST_PATH.fullmatch(parts.path)
        query = parse_qs(parts.query)
        # Bytes, not str: compare_digest raises TypeError on non-ASCII str, which would crash the
        # handler instead of refusing the request.
        sent = self.headers.get("x-goog-api-key", "").encode("utf-8", "surrogateescape")
        if not hmac.compare_digest(sent, self.server.key.encode()):
            return self.send_error(403)
        if not match or query not in ({}, {"alt": ["sse"]}) or match.group(1) not in self.server.models:
            return self.send_error(404)
        model, verb = match.group(1), match.group(2)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BODY_BYTES:
                return self.send_error(413)
            payload = json.loads(self.rfile.read(size))
            if not isinstance(payload, dict):
                return self.send_error(400)
            if verb != "countTokens":
                payload["labels"] = {"leobench_run": self.server.label}
                if self.server.thinking_level:
                    thinking = payload.setdefault("generationConfig", {}).setdefault("thinkingConfig", {})
                    thinking.pop("thinkingBudget", None)
                    thinking["thinkingLevel"] = self.server.thinking_level
                cap = self.server.max_output_tokens
                if cap is not None:
                    generation = payload.setdefault("generationConfig", {})
                    generation["maxOutputTokens"] = min(generation.get("maxOutputTokens", cap), cap)
            token = self.server.credentials_for_call()
        except (ValueError, TypeError, AttributeError):
            return self.send_error(400)
        except (OSError, subprocess.SubprocessError):
            return self.send_error(502, "Google Cloud credentials unavailable")
        if token is None:
            # 403, not 429: Gemini CLI retries a 429 and the harness would file the cell as
            # rate-limited. A spent pilot budget is an operator stop, so the CLI must exit.
            return self.send_error(403, "Vertex relay request budget exhausted")
        path = (f"/v1/projects/{self.server.project}/locations/global/publishers/google"
                f"/models/{model}:{verb}")
        if query:
            path += "?alt=sse"
        # One retry on 401: the token expired between gcloud handing it out and Vertex reading it.
        for attempt in range(2):
            upstream = http.client.HTTPSConnection("aiplatform.googleapis.com", timeout=120)
            try:
                upstream.request("POST", path, body=json.dumps(payload), headers={
                    "Authorization": f"Bearer {token}", "Content-Type": "application/json",
                    "Accept": self.headers.get("Accept", "application/json"),
                })
                response = upstream.getresponse()
            except (OSError, http.client.HTTPException):
                upstream.close()
                return self.send_error(502, "Vertex request failed")
            print(f"{verb}: Vertex HTTP {response.status}", flush=True)
            if response.status != 401 or attempt == 1:
                break
            upstream.close()
            try:
                token = self.server.credentials_for_call(rejected_token=token)
            except (OSError, subprocess.SubprocessError):
                return self.send_error(502, "Google Cloud credentials unavailable")
        # Logged, never changed: how each streamed response ended. Gemini CLI reports a stream
        # with no finishReason as INVALID_STREAM and gives up, and without this line a Vertex
        # stream that ended early and a connection that dropped look the same.
        # Only metadata is logged: byte counts, the exception class and the finishReason value.
        started, sent_bytes, tail, reasons, ended = time.monotonic(), 0, b"", set(), "complete"
        try:
            self.send_response(response.status)
            self.send_header("Content-Type", response.getheader("Content-Type", "application/json"))
            self.end_headers()
            while True:
                try:
                    chunk = response.read1(65536)
                except (OSError, http.client.HTTPException) as e:
                    ended = f"upstream read failed ({type(e).__name__})"
                    raise
                if not chunk:
                    break
                window = tail + chunk
                reasons.update(m.decode() for m in FINISH_REASON.findall(window))
                tail = window[-64:]
                try:
                    self.wfile.write(chunk)
                    self.wfile.flush()
                except (OSError, http.client.HTTPException) as e:
                    ended = f"client write failed ({type(e).__name__})"
                    raise
                sent_bytes += len(chunk)
        except (OSError, http.client.HTTPException):
            self.close_connection = True
        finally:
            upstream.close()
            if verb == "streamGenerateContent" and response.status == 200 and (ended != "complete" or not reasons):
                print(f"{verb}: {model}: stream {ended}, no finishReason seen" if not reasons
                      else f"{verb}: {model}: stream {ended}, finishReason={','.join(sorted(reasons))}",
                      f"after {sent_bytes} bytes, {time.monotonic() - started:.1f}s", flush=True)
            elif verb == "streamGenerateContent" and reasons - {"STOP", "MAX_TOKENS"}:
                print(f"{verb}: {model}: finishReason={','.join(sorted(reasons))}", flush=True)


def limits_label(args):
    """The relay's caps as one string for the cells' records: "none" when uncapped."""
    caps = [f"{k}={v}" for k, v in (("max_requests", args.max_requests),
                                     ("max_output_tokens", args.max_output_tokens)) if v is not None]
    return ",".join(caps) or "none"


def thinking_label(args):
    """The thinking level the relay sets on every call, for the cells' records."""
    return args.thinking_level or "cli-default"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--account", required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--models", default=",".join(DEFAULT_MODELS),
                        help="comma-separated Gemini model ids this relay forwards")
    parser.add_argument("--max-requests", type=int, default=None,
                        help="pilot cap on forwarded requests; unset = no cap")
    parser.add_argument("--max-output-tokens", type=int, default=None,
                        help="pilot cap on maxOutputTokens per request; unset = no cap")
    parser.add_argument("--thinking-level", choices=("LOW", "MEDIUM", "HIGH"), default=None,
                        help="set thinkingConfig.thinkingLevel on every call; unset = Gemini CLI's own")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", args.project):
        parser.error("expected a Google Cloud project ID")
    if not re.fullmatch(r"[a-z0-9_-]{1,63}", args.label):
        parser.error("invalid billing label")
    args.models = [m.strip() for m in args.models.split(",") if m.strip()]
    if not args.models or not all(re.fullmatch(r"gemini-[a-z0-9.-]+", m) for m in args.models):
        parser.error("expected comma-separated gemini-* model ids")
    if args.max_requests is not None and args.max_requests < 1:
        parser.error("request limit must be positive")
    if args.max_output_tokens is not None and args.max_output_tokens < 1:
        parser.error("output token limit must be positive")
    if gcloud("config", "get-value", "project") != args.project:
        parser.error("configured Google Cloud project does not match the approved project")
    if gcloud("auth", "list", "--filter=status:ACTIVE", "--format=value(account)") != args.account:
        parser.error("active Google Cloud login does not match the approved account")
    with VertexRelay(args) as relay:
        env = {
            "LEOBENCH_VERTEX_URL": f"http://host.docker.internal:{relay.server_port}",
            "LEOBENCH_VERTEX_RELAY_KEY": relay.key,
            "LEOBENCH_VERTEX_MODELS": ",".join(args.models),
            "LEOBENCH_VERTEX_LIMITS": limits_label(args),
            "LEOBENCH_VERTEX_THINKING": thinking_label(args),
        }
        fd = os.open(args.env_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as f:
            for key, value in env.items():
                f.write(f"export {key}={shlex.quote(value)}\n")
        print(f"Vertex relay ready on port {relay.server_port} for {','.join(args.models)} on "
              f"{args.project} (limits: {env['LEOBENCH_VERTEX_LIMITS']}, "
              f"thinking: {env['LEOBENCH_VERTEX_THINKING']})", flush=True)
        try:
            relay.serve_forever()
        finally:
            args.env_file.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
