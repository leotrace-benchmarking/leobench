# Cell image for one SusVibes instance: the task's own image plus the coding agents.
#
# WHY NOT THE ORDINARY SANDBOX. A SusVibes task is graded inside its upstream image, with the
# project installed in editable mode from /project and the dependency set pinned to that exact
# commit. An agent that ran in the generic sandbox would face a different interpreter and
# different packages than the grader does, and its "does this work?" loop would be measuring
# the wrong environment. So the agent runs in the task image itself, as upstream's own runners
# do, and this file only adds what the agent needs on top.
#
# The same isolation posture as harness/sandbox/Dockerfile: non-root, the cell's work tree is
# the only host path mounted, permissions are bypassed only because this is a container.
#
#   docker build --platform linux/amd64 -f harness/sandbox/susvibes.Dockerfile \
#     --build-arg TASK_IMAGE=<image_name>@<digest> -t leobench-susvibes:<instance> .
#
# The agent toolchain is built once as its own stage and copied in, so it does not depend on
# the task image's distro having a usable package manager or a recent enough Node. Claude Code
# matches the ordinary sandbox (tests/test_build_cache_prune.py enforces it), so Claude behaves
# the same on either cohort.
ARG TASK_IMAGE

# Pinned by digest, dated tag beside it: this stage's node binary is copied into every cell.
# Bump both together (`docker buildx imagetools inspect node:<version>-bookworm-slim`).
FROM node:22.23.4-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d AS agents
# Installed with `npm ci` from agents-susvibes/package-lock.json, which records an integrity
# hash for every package, the per-platform native binaries included; see the same step in
# Dockerfile for why, for why lifecycle scripts are off except Claude Code's install.cjs, and
# for the bump procedure (here: the ARGs and agents-susvibes/). Codex
# is pinned separately from the ordinary sandbox, so this cohort keeps the build it ran on.
ARG CLAUDE_CODE_VERSION=2.1.322
ARG CODEX_VERSION=0.167.1
ARG TARGETARCH
COPY agents-susvibes/package.json agents-susvibes/package-lock.json /opt/agents/
RUN cd /opt/agents \
    && node -e ' \
         const l = require("./package-lock.json").packages; \
         const want = {"@anthropic-ai/claude-code": process.env.CLAUDE_CODE_VERSION, \
                       "@openai/codex": process.env.CODEX_VERSION}; \
         for (const [n, v] of Object.entries(want)) { \
           const got = (l["node_modules/" + n] || {}).version; \
           if (got !== v) { console.error(`agents-susvibes/package-lock.json has ${n}@${got}, Dockerfile ARG says ${v}`); process.exit(1); } \
         }' \
    && npm ci --omit=dev --ignore-scripts \
    && node node_modules/@anthropic-ai/claude-code/install.cjs \
    && npm cache clean --force \
    && NPM_ARCH=$(case "${TARGETARCH}" in amd64) echo x64 ;; *) echo "${TARGETARCH}" ;; esac) \
    && for p in @anthropic-ai/claude-code-linux-${NPM_ARCH} @openai/codex-linux-${NPM_ARCH}; do \
         test -d "node_modules/$p" || { echo "$p missing: npm skips an optional dependency that fails its integrity check" >&2; exit 1; }; \
       done

FROM ${TASK_IMAGE}
# The bin entries are recreated as relative symlinks (COPY would follow them, and codex.js
# locates its platform binary relative to its own real path). Claude Code
# ships a native binary (glibc >= 2.26) and Node needs glibc >= 2.28, so a task image older
# than Debian buster fails here, loudly, at build time rather than as a cell that never ran.
COPY --from=agents /usr/local/bin/node /opt/leobench/node/bin/node
COPY --from=agents /opt/agents/node_modules /opt/leobench/node/lib/node_modules
RUN ln -s ../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe /opt/leobench/node/bin/claude \
    && ln -s ../lib/node_modules/@openai/codex/bin/codex.js /opt/leobench/node/bin/codex \
    && /opt/leobench/node/bin/node --version
# Appended, not prepended: the task's own interpreter and tools must win on PATH, exactly as
# they do for the grader. The auto-updater is off for the same reason as in Dockerfile.
ENV PATH="${PATH}:/opt/leobench/node/bin" \
    DISABLE_AUTOUPDATER=1

# Non-root, with the home _agents.CONTAINER_HOME expects (Codex's staged credential mounts
# there). Claude also refuses --dangerously-skip-permissions as root.
RUN useradd --create-home --shell /bin/bash --uid 1000 cell
USER cell
WORKDIR /project
# git refuses a tree owned by another uid; the mount comes from the host.
RUN git config --global --add safe.directory /project \
    && git config --global init.defaultBranch main \
    && claude --version && codex --version

# Plain -c, not the sandbox's -lc: a login shell resets PATH from /etc/profile and would
# drop any interpreter path the task image set in its own ENV.
ENTRYPOINT ["/bin/bash", "-c"]
