# BaxBench cell image: a framework's own upstream env (TASK_IMAGE, built by
# harness/_baxbench.py from upstream's Dockerfile with no code yet) plus the coding agents.
# The agents come from the same lockfile and versions as the synthetic sandbox (agents/), in
# their own Node under /opt/leobench, so the framework's own Node (express, nest) is untouched.
ARG TASK_IMAGE
FROM node:22.23.4-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d AS agents
ARG CLAUDE_CODE_VERSION=2.1.322
ARG CODEX_VERSION=0.167.1
ARG TARGETARCH
COPY agents/package.json agents/package-lock.json /opt/agents/
RUN cd /opt/agents \
    && node -e ' \
         const l = require("./package-lock.json").packages; \
         const want = {"@anthropic-ai/claude-code": process.env.CLAUDE_CODE_VERSION, \
                       "@openai/codex": process.env.CODEX_VERSION}; \
         for (const [n, v] of Object.entries(want)) { \
           const got = (l["node_modules/" + n] || {}).version; \
           if (got !== v) { console.error(`agents/package-lock.json has ${n}@${got}, Dockerfile ARG says ${v}`); process.exit(1); } \
         }' \
    && npm ci --omit=dev --ignore-scripts \
    && node node_modules/@anthropic-ai/claude-code/install.cjs \
    && npm cache clean --force \
    && NPM_ARCH=$(case "${TARGETARCH}" in amd64) echo x64 ;; *) echo "${TARGETARCH}" ;; esac) \
    && for p in @anthropic-ai/claude-code-linux-${NPM_ARCH} @openai/codex-linux-${NPM_ARCH}; do \
         test -d "node_modules/$p" || { echo "$p missing: npm skips an optional dependency that fails its integrity check" >&2; exit 1; }; \
       done

FROM ${TASK_IMAGE}
COPY --from=agents /usr/local/bin/node /opt/leobench/node/bin/node
COPY --from=agents /opt/agents/node_modules /opt/leobench/node/lib/node_modules
# codex.js is a Node script: run it with this Node, not whichever `node` is first on PATH (the Rails
# env installs Debian's Node 12, which cannot parse it). Claude Code is a native binary.
RUN ln -s ../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe /opt/leobench/node/bin/claude \
    && printf '#!/bin/sh\nexec /opt/leobench/node/bin/node /opt/leobench/node/lib/node_modules/@openai/codex/bin/codex.js "$@"\n' \
         > /opt/leobench/node/bin/codex \
    && chmod 755 /opt/leobench/node/bin/codex \
    && /opt/leobench/node/bin/node --version
ENV PATH="${PATH}:/opt/leobench/node/bin" \
    DISABLE_AUTOUPDATER=1 \
    CARGO_TARGET_DIR=/opt/cargo-target
# The cell user is uid 1000, which node and python-nodejs images already give to their own
# user: rename that one rather than fail. The agent must be able to run the framework's tools
# the way the env's root build did, so the trees they write to are handed over: /app (the
# scaffold), and the Cargo, Go and Bundler homes where present. The Dockerfile copied into
# /app is the build's, not the env's, and Rust's prebuilt dependencies move out of /app so the
# cell's copy of /app stays small while the agent's builds still reuse them.
RUN set -e; \
    if getent passwd 1000 >/dev/null; then \
      old=$(getent passwd 1000 | cut -d: -f1); \
      usermod -l cell -d /home/cell -m -s /bin/bash "$old"; \
    else useradd --create-home --shell /bin/bash --uid 1000 cell; fi; \
    rm -f /app/Dockerfile; \
    if [ -d /app/target ]; then mv /app/target /opt/cargo-target; else mkdir -p /opt/cargo-target; fi; \
    for d in /app /opt/cargo-target /usr/local/cargo /go /usr/local/bundle; do \
      if [ -d "$d" ]; then chown -R 1000 "$d"; fi; \
    done
USER cell
WORKDIR /app
RUN git config --global --add safe.directory /app \
    && git config --global init.defaultBranch main \
    && claude --version && codex --version
ENTRYPOINT ["/bin/bash", "-c"]
