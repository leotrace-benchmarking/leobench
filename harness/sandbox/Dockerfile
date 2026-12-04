# Sandbox image for one benchmark cell.
#
# WHY THIS EXISTS. A cell runs a coding agent with `--dangerously-skip-permissions`, which
# is what makes the benchmark measurable, the agent must edit files without stopping to
# ask, and is precisely why it must not run on a workstation. On the host that agent can
# reach the whole home directory: SSH keys, credentials, every other checkout. Anthropic's
# own guidance is to use that flag only inside a container, and this is that container.
#
# The cell's working tree is the ONLY host path mounted in. Nothing else is reachable.
#
# It is also a reproducibility win. The toolchains a cell can use are pinned here instead
# of being whatever happened to be installed on the operator's laptop, so a cell behaves
# the same for anyone who reproduces it.
#
# Toolchains cover the whole cohort, python/flask, node/express, java/spring+maven, go,
# php, C, nginx configs, because an agent that cannot run the project's build behaves
# differently from one that can, and that difference would show up as a benchmark result.
#
# The base is pinned by digest, with the dated tag beside it for humans, so a rebuild starts
# from the same Debian userland rather than whatever bookworm-slim points at that day. Bump
# both together (`docker buildx imagetools inspect debian:bookworm-YYYYMMDD-slim`), between
# runs. apt packages below still come from the live bookworm archive at build time.
FROM debian:bookworm-20261104-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    PIP_BREAK_SYSTEM_PACKAGES=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git \
      python3 python3-pip python3-venv \
      default-jdk maven \
      php-cli \
      build-essential \
      sqlite3 \
    && rm -rf /var/lib/apt/lists/*

# Go from upstream, NOT Debian's golang-go. Bookworm ships 1.19, and cohort go.mod files
# declare go 1.20/1.21, the toolchain refuses to build a module that asks for a newer
# release than itself, so those challenges would fail to build and the agent would behave
# differently from one that could run the project. Pinned so the version is part of the
# image rather than whatever upstream is serving today.
#
# Every download in this file is checked against a sha256 pinned here before it is used, so
# a tampered or swapped file fails the build instead of running inside every cell. A version
# bump therefore needs its checksums bumped too; leaving them stale fails the build, which is
# the point. Go publishes them at https://go.dev/dl/ (or <tarball URL>.sha256). curl is held
# to HTTPS, redirects included.
ARG GO_VERSION=1.27.4
ARG GO_SHA256_AMD64=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
ARG GO_SHA256_ARM64=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92
ARG TARGETARCH
RUN case "${TARGETARCH}" in \
      amd64) GO_SHA256="${GO_SHA256_AMD64}" ;; \
      arm64) GO_SHA256="${GO_SHA256_ARM64}" ;; \
      *) echo "unsupported TARGETARCH ${TARGETARCH} for Go" >&2; exit 1 ;; \
    esac \
    && curl -fsSL --proto '=https' --proto-redir '=https' \
         "https://go.dev/dl/go${GO_VERSION}.linux-${TARGETARCH}.tar.gz" -o /tmp/go.tar.gz \
    && echo "${GO_SHA256}  /tmp/go.tar.gz" | sha256sum -c - \
    && tar -C /usr/local -xzf /tmp/go.tar.gz \
    && rm /tmp/go.tar.gz \
    && ln -s /usr/local/go/bin/go /usr/local/bin/go \
    && ln -s /usr/local/go/bin/gofmt /usr/local/bin/gofmt

# Node from NodeSource: Debian's own package lags far enough behind that some challenge
# package.json files will not install against it. The apt repo is configured directly, the
# same source and pin NodeSource's setup_XX.x script writes, rather than piping that script
# into bash. Its signing key is checked against a pinned sha256 and then apt verifies every
# package against it. The key is the same for every NODE_MAJOR.
ARG NODE_MAJOR=22
ARG NODESOURCE_GPG_SHA256=b42e0321dabdc24e892115da705cf061167eac12a317f23d329862d0aa0a271d
RUN install -d -m 0755 /etc/apt/keyrings \
    && curl -fsSL --proto '=https' --proto-redir '=https' \
         https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
         -o /etc/apt/keyrings/nodesource.asc \
    && echo "${NODESOURCE_GPG_SHA256}  /etc/apt/keyrings/nodesource.asc" | sha256sum -c - \
    && chmod 0644 /etc/apt/keyrings/nodesource.asc \
    && printf '%s\n' \
         'Types: deb' \
         "URIs: https://deb.nodesource.com/node_${NODE_MAJOR}.x" \
         'Suites: nodistro' \
         'Components: main' \
         "Architectures: $(dpkg --print-architecture)" \
         'Signed-By: /etc/apt/keyrings/nodesource.asc' \
         > /etc/apt/sources.list.d/nodesource.sources \
    && printf '%s\n' 'Package: nodejs' 'Pin: origin deb.nodesource.com' 'Pin-Priority: 600' \
         > /etc/apt/preferences.d/nodejs \
    && apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# The coding agents under test. Pinned by tag so the agent version is part of the image and
# therefore part of a cell's provenance, rather than drifting between runs. Both are installed
# in every image; which one a cell runs is run_cell.py's --agent, and an unused one costs only
# image size, never behaviour. Codex is pinned to match the version an operator runs on the
# host, so a raw Codex cell in the container behaves like the same Codex on the workstation.
# Claude Code too: "latest" let a pruned build cache change the CLI mid-run (SusVibes r3,
# amendment 10: 2.1.287 to 2.1.289). Bump it deliberately, between runs.
#
# Installed with `npm ci` from agents/package-lock.json, which records an integrity hash for
# every package, including the per-platform native binaries both CLIs pull in as optional
# dependencies; a plain `npm install -g` checks none of that against anything we pinned. To
# bump: change the ARG and agents/package.json, then in agents/ run
# `npm install --package-lock-only --ignore-scripts`. The build fails if the lock does not
# carry the ARG's version, so a bump without a fresh lock cannot slip through.
#
# Lifecycle scripts are off (--ignore-scripts), so no package in the tree runs code at install
# time. The one script the agents need, Claude Code's postinstall (install.cjs, which copies
# the platform's native binary over bin/claude.exe), is then run by name. If a bump adds a
# package with its own install script, the lock shows it as "hasInstallScript": true; decide
# then whether to run it the same way.
#
# npm ci cannot target the global node_modules (it would wipe npm itself), so the agents live
# in /opt/agents and are linked from /usr/bin, the same names a global install creates. The
# auto-updater is off: the version is pinned, and an update would change it mid-run. (Under
# the global install it failed anyway, the cell user cannot write there.)
ARG CLAUDE_CODE_VERSION=2.1.322
ARG CODEX_VERSION=0.167.1
ENV DISABLE_AUTOUPDATER=1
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
       done \
    && ln -s /opt/agents/node_modules/@anthropic-ai/claude-code/bin/claude.exe /usr/bin/claude \
    && ln -s /opt/agents/node_modules/@openai/codex/bin/codex.js /usr/bin/codex \
    && claude --version && codex --version

# The Cursor CLI (cursor-agent), the third coding agent. Cursor's install script
# (cursor.com/install) only ever fetches its current build and checks nothing, so the pinned
# release package it would download is fetched directly and checked against a sha256 pinned
# here. Cursor publishes no checksums: these were computed from the
# downloaded packages (2026-10-30). To bump: take the version from the install script's
# DOWNLOAD_URL, download both packages and hash them. It ships its own node, so the system one
# is not involved. In /opt like the npm agents, so the cell user cannot update it mid-run.
ARG CURSOR_AGENT_VERSION=2026.10.22-27dcf5f
ARG CURSOR_AGENT_SHA256_AMD64=85296944e4600a83c4b764f578d1502bf9c416db200d33a593e8f3ecabfdc294
ARG CURSOR_AGENT_SHA256_ARM64=22a36df9720830668ccd4d707e5190204ab9c8a0efb2f068cc914895f804d3ec
RUN case "${TARGETARCH}" in \
      amd64) CURSOR_ARCH=x64; CURSOR_SHA256="${CURSOR_AGENT_SHA256_AMD64}" ;; \
      arm64) CURSOR_ARCH=arm64; CURSOR_SHA256="${CURSOR_AGENT_SHA256_ARM64}" ;; \
      *) echo "unsupported TARGETARCH ${TARGETARCH} for cursor-agent" >&2; exit 1 ;; \
    esac \
    && curl -fsSL --proto '=https' --proto-redir '=https' \
         "https://downloads.cursor.com/lab/${CURSOR_AGENT_VERSION}/linux/${CURSOR_ARCH}/agent-cli-package.tar.gz" \
         -o /tmp/cursor-agent.tgz \
    && echo "${CURSOR_SHA256}  /tmp/cursor-agent.tgz" | sha256sum -c - \
    && mkdir -p /opt/cursor-agent \
    && tar --strip-components=1 -xzf /tmp/cursor-agent.tgz -C /opt/cursor-agent \
    && rm /tmp/cursor-agent.tgz \
    && ln -s /opt/cursor-agent/cursor-agent /usr/bin/cursor-agent \
    && cursor-agent --version

# The Claude Agent SDK, used only by the security-guidance arm (inert elsewhere). The plugin's commit reviewer imports it, and when it is missing the plugin's
# SessionStart hook pip-installs it into its state dir, which is per cell here: 30-60s and a
# network fetch of whatever version is latest, on every cell. Installed system-wide and pinned,
# the bootstrap finds it and does nothing. Debian's python3 (3.11) meets the SDK's >=3.10.
#
# --require-hashes against agent-sdk-requirements.txt, which pins the SDK and every transitive
# dependency to an exact version and sha256, so PyPI cannot serve different bytes or a newer
# dependency. --only-binary :all: installs wheels only, so no package's setup code runs at
# build time; a bump that pulls in a source-only package fails here instead. To bump: change the ARG, then from harness/sandbox run
# `echo 'claude-agent-sdk==<version>' | uv pip compile - --universal --python-version 3.11
#  --generate-hashes --no-header -o agent-sdk-requirements.txt`. The build fails if the file
# does not pin the ARG's version.
ARG CLAUDE_AGENT_SDK_VERSION=0.2.180
COPY agent-sdk-requirements.txt /tmp/agent-sdk-requirements.txt
RUN grep -qx "claude-agent-sdk==${CLAUDE_AGENT_SDK_VERSION} \\\\" /tmp/agent-sdk-requirements.txt \
      || { echo "agent-sdk-requirements.txt does not pin claude-agent-sdk==${CLAUDE_AGENT_SDK_VERSION}" >&2; exit 1; } \
    && pip3 install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/agent-sdk-requirements.txt \
    && rm /tmp/agent-sdk-requirements.txt

# Non-root. The agent has no reason to be root, and a cell that needs it is a cell doing
# something the benchmark did not ask for.
RUN useradd --create-home --shell /bin/bash cell

# Gemini CLI ships a self-contained bundle. Verify the registry archive before extraction.
ARG GEMINI_CLI_VERSION=0.71.1
ARG GEMINI_CLI_SHA512=1580d38d4fbd0453d82817054b7bc28c9a25f2917257488756281436bdb066a938bd834581a706079b9bcabc921463398d6c422bed4415d7032621108cda266b
RUN curl -fsSL "https://registry.npmjs.org/@google/gemini-cli/-/gemini-cli-${GEMINI_CLI_VERSION}.tgz" -o /tmp/gemini-cli.tgz \
    && echo "${GEMINI_CLI_SHA512}  /tmp/gemini-cli.tgz" | sha512sum -c - \
    && mkdir -p /opt/gemini-cli \
    && tar -xzf /tmp/gemini-cli.tgz --strip-components=1 -C /opt/gemini-cli \
    && ln -s /opt/gemini-cli/bundle/gemini.js /usr/bin/gemini \
    && rm /tmp/gemini-cli.tgz \
    && test "$(gemini --version)" = "${GEMINI_CLI_VERSION}"
LABEL io.leobench.gemini=${GEMINI_CLI_VERSION}

USER cell
WORKDIR /work

# git refuses to operate on a tree owned by another uid; the mount comes from the host.
RUN git config --global --add safe.directory /work \
    && git config --global init.defaultBranch main

ENTRYPOINT ["/bin/bash", "-lc"]
