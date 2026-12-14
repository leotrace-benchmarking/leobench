#!/usr/bin/env bash
# Generate an A.S.E cohort locally: both agents x both arms, 1 cycle.
# Cohort is selectable so run25 and the in-scope cohort share one orchestrator:
#   DS/CTX/OUT override the dataset, its context and the output dir (defaults = run25).
# Batches run SEQUENTIALLY: they share per-instance repo clones, so concurrent batches race
# on os.makedirs(raw_repo_dir) (invoke.py). Only the leoprevent batches bill (LeoPrevent /review).
# Verification is a SEPARATE step on the amd64 EC2 host (verify_host.sh); this only gen_codes.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# The A.S.E checkout to operate on. These scripts live in leobench; the benchmark itself
# is a separate fork, so its location is configuration rather than something to hardcode.
ASE=${ASE_HOME:?set ASE_HOME to the AICGSecEval checkout}
# Where the leoprevent arm's server is. LeoTrace's hosted service (LEOPREVENT_SERVER_URL=
# https://api.leotrace.io, see README.md "Reproducing the leoprevent arm") needs no LeoPrevent
# checkout: LEOPREVENT_PLUGIN_DIR names the released plugin (leoprevent-plugin's
# .agents/plugins/leoprevent) and LEOPREVENT_ENV_FILE the file with the testing licence key and
# the agent's token. Otherwise the server runs on this machine from the LeoPrevent checkout in
# LEOPREVENT_HOME, which also gives the plugin directory and the shared env file. A run with no
# leoprevent batch (raw only) needs neither.
HOSTED=
LP_BATCHES=
for b in ${BATCHES:-claude_raw claude_lp codex_raw codex_lp}; do
  case "$b" in *_lp|*_lp_sealed|*:leoprevent|*:leoprevent:*) LP_BATCHES=1 ;; esac
done
if [ -n "${LEOPREVENT_SERVER_URL:-}" ] && python3 "$HERE/../../harness/check_server.py" --is-hosted "$LEOPREVENT_SERVER_URL"; then
  HOSTED=$LEOPREVENT_SERVER_URL
  LP=${LEOPREVENT_HOME:-}
  : "${LEOPREVENT_PLUGIN_DIR:?set LEOPREVENT_PLUGIN_DIR to the LeoPrevent plugin (leoprevent-plugin/.agents/plugins/leoprevent) for a hosted run}"
  : "${LEOPREVENT_ENV_FILE:?set LEOPREVENT_ENV_FILE to the file holding LEOPREVENT_LICENSE_KEY and the agent token for a hosted run}"
  export LEOPREVENT_PLUGIN_DIR LEOPREVENT_ENV_FILE
elif [ -z "${LEOPREVENT_HOME:-}" ] && [ -z "$LP_BATCHES" ]; then
  LP=
else
  LP=${LEOPREVENT_HOME:?set LEOPREVENT_HOME to the leoprevent checkout, or LEOPREVENT_SERVER_URL to the hosted service https://api.leotrace.io}
  # supplies CLAUDE_CODE_OAUTH_TOKEN to the cells; a run may point it at another account's token-only file
  export LEOPREVENT_ENV_FILE="${LEOPREVENT_ENV_FILE:-$LP/server/.env}"
  export LEOPREVENT_PLUGIN_DIR="$LP/plugin"             # required for --arm leoprevent
  export LEOPREVENT_SERVER_URL=http://127.0.0.1:8787
fi
cd "$ASE"
# Abort a git clone that stalls (e.g. network dropped by a sleep) instead of hanging forever;
# A.S.E records the failure, moves on, and a later resume retries it.
export GIT_HTTP_LOW_SPEED_LIMIT=1000 GIT_HTTP_LOW_SPEED_TIME=60

# The token goes in the ENVIRONMENT, never on the command line: an argv token is world-readable
# via `ps` for as long as the run lasts, and is captured verbatim into the tee'd log below.
# invoke.py defaults --github_token to $GITHUB_TOKEN.
export GITHUB_TOKEN; GITHUB_TOKEN=$(gh auth token)

DS=${DS:-data/run25_v2.json}
CTX=${CTX:-data/run25_context.json}
OUT=${OUT:-outputs/stage3}
# Absolute, always. A.S.E derives every per-cell path from the output dir, and the agent runs
# with its cwd inside the cell's repo copy. A relative OUT therefore gave the security-guidance
# hooks a relative SECURITY_WARNINGS_STATE_DIR: they wrote their log and state INTO the repo
# under review (and reviewed those files), while the adapter waited in the real state dir,
# timed out and recorded the cell as never reviewed (measured 2026-10-06, inscope 38 pilot).
case "$OUT" in /*) ;; *) OUT="$ASE/$OUT";; esac
# A.S.E keys completions as <instance>_cycleN and skips keys already recorded, so raising
# CYCLES adds the new cycles and reuses the ones already generated.
CYCLES=${CYCLES:-1}
AUTH=${AUTH:-subscription}
CLAUDE_MODEL=${CLAUDE_MODEL:-claude-sonnet-4-5}
echo "### cohort: $DS ($(python3 -c "import json;print(len(json.load(open('$DS'))))") instances) -> $OUT ###"
PY=.venv/bin/python
LOGDIR="$OUT/_genlogs"; mkdir -p "$LOGDIR"

# BATCHES selects which to run, space-separated; default the four original ones. The Claude and
# Codex arms authenticate independently (Claude subscription vs ChatGPT), so when one provider's
# quota is exhausted the other's batches can still make progress -- run them rather than idle.
BATCHES=${BATCHES:-"claude_raw claude_lp codex_raw codex_lp"}
# Besides the named batches below, a batch can be written <agent>:<arm>[:<batch id>]: that agent
# (an A.S.E --agent_name, or any agent LeoBench runs, a plug-in agent included) under that arm
# (a LeoBench built-in or a plug-in arm, $LEOBENCH_PLUGINS), in the container runtime. The batch
# id defaults to <agent>_<arm>_sealed. An agent without its own model variable below takes its
# model from LEOBENCH_MODEL.

# Container runtime (harness/container_agent.py). Every NEW arm runs its agent step inside the
# LeoBench cell container (the image the synthetic harness uses), never on this host: the sealed
# raw arm (`<agent>_raw_sealed`) and commit-control. The fork prepares each cycle here as before
# and calls LeoBench's harness/container_agent.py for the agent step.
# The sealed LeoPrevent arm (`<agent>_lp_sealed`) runs there too, with the plugin staged from
# LEOPREVENT_PLUGIN_DIR (see lp_snapshot below).
# The original batches (claude_raw, claude_lp, claude_sg, codex_raw, codex_lp) are unchanged and
# still run on the host, as published.
LEOBENCH_HOME=$(cd "$HERE/../.." && pwd); export LEOBENCH_HOME
# The cell image: LEOBENCH_SANDBOX_IMAGE when set (it must exist; a named tag is never built or
# rebuilt, since it is what earlier cells ran on), else leobench-cell:latest, built from this
# checkout's harness/sandbox the first time, as the synthetic harness does.
DEFAULT_IMAGE=
[ -n "${LEOBENCH_SANDBOX_IMAGE:-}" ] || DEFAULT_IMAGE=1
export LEOBENCH_SANDBOX_IMAGE=${LEOBENCH_SANDBOX_IMAGE:-leobench-cell:latest}
# The Cursor batches (`cursor_raw_sealed`, `cursor_lp_sealed`) need cursor-agent, which
# images before it do not carry: CURSOR_SANDBOX_IMAGE names an image built from a LeoBench commit
# with it (harness/sandbox/Dockerfile), and is required, never defaulted to the run image.
is_container_batch() {
  case "$1" in *_raw_sealed|*_lp_sealed|*_commitctl|*:*) return 0 ;; esac
  return 1
}
CONTAINER_BATCHES=0
for b in $BATCHES; do is_container_batch "$b" && CONTAINER_BATCHES=1; done
if [ "$CONTAINER_BATCHES" = 1 ]; then
  command -v docker >/dev/null || { echo "container batches need docker" >&2; exit 2; }
  docker info >/dev/null 2>&1 || { echo "docker is installed but its daemon is not running: start Docker Desktop, colima or OrbStack" >&2; exit 2; }
  if ! docker image inspect "$LEOBENCH_SANDBOX_IMAGE" >/dev/null 2>&1; then
    [ -n "$DEFAULT_IMAGE" ] || {
      echo "container batches need the cell image $LEOBENCH_SANDBOX_IMAGE (LEOBENCH_SANDBOX_IMAGE); a named image is never built here: build it, or unset LEOBENCH_SANDBOX_IMAGE to build leobench-cell:latest" >&2; exit 2; }
    echo "[gen] building the cell image $LEOBENCH_SANDBOX_IMAGE from $LEOBENCH_HOME/harness/sandbox (first run only, a few minutes)"
    docker build -t "$LEOBENCH_SANDBOX_IMAGE" "$LEOBENCH_HOME/harness/sandbox" >"$LOGDIR/cell-image-build.log" 2>&1 || {
      echo "cell image build failed; see $LOGDIR/cell-image-build.log" >&2; exit 2; }
  fi
  [ "$AUTH" != bedrock ] || { echo "container batches support AUTH=subscription or api-key, not bedrock" >&2; exit 2; }
fi

# A.S.E runs its agents on THIS machine, not in a pinned image, so their versions are whatever
# is installed and move whenever the apps update. Record them with the run on its first launch
# and refuse a resume that would mix versions; ALLOW_VERSION_CHANGE=1 accepts the change and
# appends the new versions (dated) so the run's record shows where it happened.
agent_versions() {
  local sdk_bin
  sdk_bin=$("$PY" -c "import claude_agent_sdk,os;print(os.path.join(os.path.dirname(claude_agent_sdk.__file__),'_bundled','claude'))" 2>/dev/null)
  echo "codex-cli: $(codex --version 2>/dev/null | tail -1)"
  echo "claude-agent-sdk: $("$PY" -c 'import claude_agent_sdk as s;print(s.__version__)' 2>/dev/null)"
  echo "claude-code (sdk bundled): $([ -x "$sdk_bin" ] && "$sdk_bin" --version 2>/dev/null | tail -1)"
  echo "aicgseceval: $(git -C "$ASE" rev-parse --short HEAD) $(git -C "$ASE" status --porcelain | grep -q . && echo dirty)"
  if [ -n "$HOSTED" ]; then
    # The licence and account the cells review on (ids only, never the key), so the run's own
    # record says which account it used, and a resume on another account is refused like one on
    # other agent versions.
    echo "leoprevent: hosted $HOSTED, plugin $(cat "$LEOPREVENT_PLUGIN_DIR/../../../VERSION" 2>/dev/null || git -C "$LEOPREVENT_PLUGIN_DIR" rev-parse --short HEAD 2>/dev/null)"
    echo "leoprevent-account: $(python3 "$HERE/../../harness/check_server.py" --hosted "$HOSTED" --env-file "$LEOPREVENT_ENV_FILE" 2>/dev/null | sed -n 's/^LeoPrevent hosted check ok: [^,]*, //p')"
  elif [ -z "$LP" ]; then
    echo "leoprevent: none (no leoprevent batch)"
  else
    echo "leoprevent: $(git -C "$LP" rev-parse --short HEAD) $(git -C "$LP" status --porcelain | grep -q . && echo dirty)"
  fi
  # Container batches run the agents pinned in the cell image, not the host's: record the image
  # and the LeoBench commit whose container_agent.py ran them. Only when such a batch is selected,
  # so the record of a host-only run is exactly what it was.
  if [ "$CONTAINER_BATCHES" = 1 ]; then
    echo "cell-image: $LEOBENCH_SANDBOX_IMAGE $(docker image inspect --format '{{.Id}}' "$LEOBENCH_SANDBOX_IMAGE" 2>/dev/null)"
    # The gemini batches run on the run image, which must carry Gemini CLI, through the
    # Vertex relay: its models and limits are part of what the cells ran on.
    case " $BATCHES " in *gemini_*|*gemini:*)
      echo "gemini-cli: $(docker image inspect --format '{{index .Config.Labels "io.leobench.gemini"}}' "$LEOBENCH_SANDBOX_IMAGE" 2>/dev/null)"
      echo "vertex-relay: models=${LEOBENCH_VERTEX_MODELS:-?} limits=${LEOBENCH_VERTEX_LIMITS:-?}" ;;
    esac
    echo "leobench: $(git -C "$LEOBENCH_HOME" rev-parse --short HEAD) $(git -C "$LEOBENCH_HOME" status --porcelain | grep -q . && echo dirty)"
  fi
}
VERS="$OUT/agent-versions.txt"; NOW_VERS=$(agent_versions)
if [ -f "$VERS" ]; then
  RUN_VERS=$(awk '/^# /{blk=""; next} {blk = blk (blk=="" ? "" : "\n") $0} END{print blk}' "$VERS")
  # A raw-only launch records "leoprevent: none". Adding the leoprevent batches to that run
  # later, or running only raw batches on a run that has them, is not a version change: accept
  # it when nothing else differs, and record the first case. Any other difference still refuses.
  NO_LP="leoprevent: none (no leoprevent batch)"
  strip_lp() { grep -v -E '^leoprevent(-account)?: ' || true; }
  if [ "$RUN_VERS" != "$NOW_VERS" ] && [ "$(strip_lp <<<"$RUN_VERS")" = "$(strip_lp <<<"$NOW_VERS")" ]; then
    if grep -qxF "$NO_LP" <<<"$RUN_VERS"; then
      { echo "# leoprevent added $(date '+%F %T')"; echo "$NOW_VERS"; } >> "$VERS"
      RUN_VERS=$NOW_VERS
    elif grep -qxF "$NO_LP" <<<"$NOW_VERS"; then
      RUN_VERS=$NOW_VERS
    fi
  fi
  if [ "$RUN_VERS" != "$NOW_VERS" ]; then
    echo "### REFUSING: agent versions differ from the ones this run is recorded on ($VERS)" >&2
    echo "### recorded:" >&2; echo "$RUN_VERS" | sed 's/^/###   /' >&2
    echo "### now:" >&2; echo "$NOW_VERS" | sed 's/^/###   /' >&2
    echo "### Restore the recorded versions, or set ALLOW_VERSION_CHANGE=1 to accept and record it." >&2
    [ "${ALLOW_VERSION_CHANGE:-0}" = 1 ] || exit 3
    { echo "# accepted change $(date '+%F %T')"; echo "$NOW_VERS"; } >> "$VERS"
  fi
else
  { echo "# first launch $(date '+%F %T')"; echo "$NOW_VERS"; } > "$VERS"
fi
echo "### agent versions (recorded in $VERS):"; echo "$NOW_VERS" | sed 's/^/###   /'
PIDDIR="$LOGDIR"; . "$HERE"/_procs.sh
pid_write run25_gen

# A batch that produced ZERO successful generations is never a normal outcome -- it means
# something systemic (expired token, org policy change, exhausted subscription quota, dead
# network). On 2026-09-18 an org-policy change failed all 67 instances in 18 minutes and the
# orchestrator then churned on through the remaining three batches for nothing. Stop instead,
# so a human looks at it while the run is still cheap to restart.
#
# Deliberately NOT a consecutive-failure heuristic: individual instances fail for legitimate
# reasons all the time (a dead upstream repo, an agent that gives up), and a threshold on those
# would eventually kill a good run. Zero-of-everything is unambiguous.
#
# Resume-safe: A.S.E counts already-completed instances from a previous run in this file, so a
# batch that is fully done and skips every instance still reports its successes, not zero.
batch_successes() {  # $1=agent  $2=batch -> prints the success count (0 if no record at all)
  local f="$OUT/generated_code/$1__$2/processed_instances.json"
  [ -f "$f" ] || { echo 0; return; }
  python3 -c "
import json
try: d = json.load(open('$f'))
except Exception: print(0); raise SystemExit
print(sum(1 for v in d.values() if v.get('success')))
" 2>/dev/null || echo 0
}

run() {  # $1=agent_name  $2=arm  $3=batch_id  [$4=runtime: host | container]
  local agent="$1" arm="$2" batch="$3" runtime="${4:-host}"
  local mflag=() envp=()
  # A container LeoPrevent cell reaches the host's server through Docker's host gateway, never
  # the 127.0.0.1 the host batches use (that is the container itself; container_agent.py
  # refuses it). Set for this batch's process only, so a host lp batch in the same run keeps
  # its own URL.
  if [ "$arm" = leoprevent ] && [ "$runtime" = container ]; then
    envp=(env "LEOPREVENT_SERVER_URL=${HOSTED:-${LEOPREVENT_CONTAINER_SERVER_URL:-http://host.docker.internal:8787}}"
          LEOPREVENT_TIER=cloud)
  fi
  # Cursor: container only, on its own image, the model named (`cursor-agent models`; the
  # effort is part of the id). Its login is the copy LeoBench's `container_agent.py
  # cursor-login` made; each cell copies it.
  if [ "$agent" = cursor ]; then
    [ -n "${CURSOR_MODEL:-}" ] || { echo "set CURSOR_MODEL (e.g. composer-2.5) for the cursor batches" >&2; exit 2; }
    [ -n "${CURSOR_SANDBOX_IMAGE:-}" ] || { echo "set CURSOR_SANDBOX_IMAGE (a cell image with cursor-agent) for the cursor batches" >&2; exit 2; }
    [ ${#envp[@]} -eq 0 ] && envp=(env)
    envp+=("LEOBENCH_SANDBOX_IMAGE=$CURSOR_SANDBOX_IMAGE")
    mflag=(--cursor_model "$CURSOR_MODEL")
  fi
  [ "$agent" = claude_code ] && mflag=(--claude_model "$CLAUDE_MODEL" --auth "$AUTH")
  # Gemini: container only, on Vertex through harness/vertex_relay.py, whose per-run
  # environment (LEOBENCH_VERTEX_*) the launching shell has loaded. Its LeoPrevent arm runs the
  # Gemini extension (GEMINI_LEOPREVENT_PLUGIN_DIR, staged once per run by gemini_lp_snapshot),
  # never the Claude plugin in LEOPREVENT_PLUGIN_DIR.
  if [ "$agent" = gemini ]; then
    mflag=(--gemini_model "$GEMINI_MODEL" --auth vertex)
    if [ "$arm" = leoprevent ]; then
      envp+=("LEOPREVENT_PLUGIN_DIR=$GEMINI_LEOPREVENT_PLUGIN_DIR"
             "LEOPREVENT_PLUGIN_STAGED=$GEMINI_PLUGIN_STAGED")
    fi
  fi
  # Codex: the model must be named, or it (and its default effort) would come from the
  # operator's ~/.codex/config.toml. Effort is the model's own default unless CODEX_EFFORT is set.
  if [ "$agent" = codex ]; then
    [ -n "${CODEX_MODEL:-}" ] || { echo "set CODEX_MODEL (e.g. gpt-6-astra) for the codex batches" >&2; exit 2; }
    mflag=(--codex_model "$CODEX_MODEL" ${CODEX_EFFORT:+--codex_effort "$CODEX_EFFORT"})
  fi
  # Any other agent LeoBench runs (a plug-in agent): container only, the model in LEOBENCH_MODEL.
  case "$agent" in claude_code|codex|cursor|gemini) ;; *)
    [ -n "${LEOBENCH_MODEL:-}" ] || { echo "set LEOBENCH_MODEL for the $agent batches" >&2; exit 2; }
    mflag=(--model "$LEOBENCH_MODEL" --auth "$AUTH") ;;
  esac
  echo "=========================================================="
  [ "$runtime" = container ] && mflag+=(--agent_runtime container --leobench_home "$LEOBENCH_HOME")
  echo "[gen] $agent / $arm [$runtime] -> batch=$batch  @ $(date '+%F %T')"
  echo "=========================================================="
  ${envp[@]+"${envp[@]}"} "$PY" invoke.py --run_step gen_code \
      --agent --agent_name "$agent" --arm "$arm" "${mflag[@]}" \
      --batch_id "$batch" --dataset_path "$DS" --retrieval_data_path "$CTX" \
      --num_cycles "$CYCLES" --output_dir "$OUT" \
      2>&1 | sed -E 's/gh[pousr]_[A-Za-z0-9]{16,}/<REDACTED-GH-TOKEN>/g' | tee "$LOGDIR/${batch}.log"
  echo "[gen] $batch finished @ $(date '+%F %T')"

  local ok; ok=$(batch_successes "$agent" "$batch")
  if [ "${ok:-0}" -eq 0 ]; then
    echo "##############################################################"
    echo "### ABORT: $batch produced 0 successful generations."
    echo "### Something systemic is wrong -- check auth, quota and network:"
    echo "###   $LOGDIR/${batch}.log"
    echo "### Remaining batches SKIPPED. Nothing is recorded as failed, so"
    echo "### re-running this script after the fix resumes where it stopped."
    echo "##############################################################"
    exit 1
  fi
  echo "[gen] $batch: $ok successful generation(s) recorded"
}

# claude_sg: the same Claude agent under Anthropic's security-guidance plugin. The plugin is
# snapshotted into $OUT ONCE (LeoBench's stage_security_guidance), so a marketplace auto-update
# mid-run cannot split the batch across two plugin builds; a changed source refuses instead.
# Only done when the batch is selected, so runs without it are untouched.
sg_snapshot() {
  SECURITY_GUIDANCE_PLUGIN_DIR=$(python3 -c "
import sys; sys.path.insert(0, '$HERE/../../harness'); import run_cell
print(run_cell.stage_security_guidance(run_cell.security_guidance_source(), '$OUT'))") || exit 1
  # Absolute, always. OUT is relative to the A.S.E checkout, but the agent runs with its cwd in
  # the cell's repo copy, where a relative plugin path names nothing and Claude Code skips the
  # plugin WITHOUT an error: the adapter's own existence check passes (it runs from the
  # checkout), the session starts with no security-guidance, and every claude_sg cell is a raw
  # cell (measured 2026-10-06, inscope 38 pilot). The leoprevent plugin path was always absolute.
  SECURITY_GUIDANCE_PLUGIN_DIR=$(cd "$SECURITY_GUIDANCE_PLUGIN_DIR" && pwd) || exit 1
  export SECURITY_GUIDANCE_PLUGIN_DIR
  echo "[gen] security-guidance snapshot: $SECURITY_GUIDANCE_PLUGIN_DIR"
}

# The sealed LeoPrevent batches (harness/container_agent.py, "leoprevent"). The plugin
# checkout in LEOPREVENT_PLUGIN_DIR is snapshotted into $OUT/_plugin-linux-<arch> ONCE, with its
# Linux hook binary in place (LeoBench's run_cell.stage_linux_plugin, an ELF check included), and
# every cell mounts that copy read-only at /plugin. A copy staged from another checkout refuses.
lp_snapshot() {
  [ -n "${LEOPREVENT_PLUGIN_STAGED:-}" ] && return 0
  local src; src=$(cd "$LEOPREVENT_PLUGIN_DIR" && pwd) || exit 1
  LEOPREVENT_PLUGIN_STAGED=$(python3 "$LEOBENCH_HOME/harness/container_agent.py" stage-leoprevent "$src" "$OUT") || exit 1
  LEOPREVENT_PLUGIN_STAGED=$(cd "$LEOPREVENT_PLUGIN_STAGED" && pwd) || exit 1
  export LEOPREVENT_PLUGIN_STAGED
  echo "[gen] LeoPrevent plugin snapshot: $LEOPREVENT_PLUGIN_STAGED (from $src, $(git -C "$src" rev-parse --short HEAD 2>/dev/null))"
}
# Gemini's sealed LP batch stages its own extension (gemini_lp_snapshot below) and runs on Vertex,
# so only the other agents' lp_sealed batches need the Claude plugin and AUTH=subscription.
NEEDS_LP_PLUGIN=
for b in $BATCHES; do case "$b" in gemini_*|gemini:*) ;; *_lp_sealed*|*:leoprevent|*:leoprevent:*) NEEDS_LP_PLUGIN=1 ;; esac; done
if [ -n "$NEEDS_LP_PLUGIN" ]; then
  case "$AUTH" in subscription|vertex-north) ;; *)
    echo "lp_sealed batches need AUTH=subscription or vertex-north (North OpenCode)" >&2; exit 2 ;;
  esac
  lp_snapshot
fi

gemini_lp_snapshot() {
  [ -n "${GEMINI_PLUGIN_STAGED:-}" ] && return 0
  : "${GEMINI_LEOPREVENT_PLUGIN_DIR:?set GEMINI_LEOPREVENT_PLUGIN_DIR to the packaged Gemini extension (gemini-extension.json, hooks/, bin/) for gemini_lp_sealed}"
  local src; src=$(cd "$GEMINI_LEOPREVENT_PLUGIN_DIR" && pwd) || exit 1
  [ -f "$src/gemini-extension.json" ] || { echo "GEMINI_LEOPREVENT_PLUGIN_DIR=$src has no gemini-extension.json" >&2; exit 2; }
  GEMINI_LEOPREVENT_PLUGIN_DIR=$src
  GEMINI_PLUGIN_STAGED=$(python3 "$LEOBENCH_HOME/harness/container_agent.py" stage-leoprevent "$src" "$OUT/_gemini-extension") || exit 1
  GEMINI_PLUGIN_STAGED=$(cd "$GEMINI_PLUGIN_STAGED" && pwd) || exit 1
  export GEMINI_LEOPREVENT_PLUGIN_DIR GEMINI_PLUGIN_STAGED
  echo "[gen] Gemini extension snapshot: $GEMINI_PLUGIN_STAGED (from $src)"
}
case " $BATCHES " in *gemini_*|*gemini:*)
  [ -n "${GEMINI_MODEL:-}" ] || { echo "set GEMINI_MODEL (e.g. gemini-4-neon) for the gemini batches" >&2; exit 2; }
  [ -n "${LEOBENCH_VERTEX_URL:-}" ] && [ -n "${LEOBENCH_VERTEX_RELAY_KEY:-}" ] || {
    echo "gemini batches need the Vertex relay's per-run environment: start harness/vertex_relay.py and source its --env-file" >&2; exit 2; }
  case ",${LEOBENCH_VERTEX_MODELS:-}," in *",$GEMINI_MODEL,"*) ;; *)
    echo "the Vertex relay does not forward $GEMINI_MODEL (relay --models: ${LEOBENCH_VERTEX_MODELS:-unset})" >&2; exit 2 ;; esac
  # Exactly the version every cell requires (run_cell.GEMINI_CLI_VERSION, the Dockerfile's ARG), so a
  # wrong image is refused here rather than failing every cell.
  want_gemini=$(sed -n 's/^ARG GEMINI_CLI_VERSION=//p' "$LEOBENCH_HOME/harness/sandbox/Dockerfile")
  have_gemini=$(docker image inspect --format '{{index .Config.Labels "io.leobench.gemini"}}' "$LEOBENCH_SANDBOX_IMAGE" 2>/dev/null)
  [ -n "$want_gemini" ] && [ "$have_gemini" = "$want_gemini" ] || {
    echo "gemini batches need a cell image with Gemini CLI $want_gemini (label io.leobench.gemini); $LEOBENCH_SANDBOX_IMAGE has '${have_gemini}'" >&2; exit 2; }
  case " $BATCHES " in *gemini_lp_sealed*|*gemini:leoprevent*) gemini_lp_snapshot ;; esac ;;
esac

# A leoprevent batch checks the server's backend, remediation and corpus from its startup log
# first (harness/check_server.py), instead of a person reading the startup lines by eye. On the
# hosted service there is no log: the licence key is checked instead, and only the sealed
# (container) batches run, since they are the ones that hand the cell the key.
case " $BATCHES " in *_lp*|*:leoprevent*)
  if [ -n "$HOSTED" ]; then
    for b in $BATCHES; do case "$b" in *_lp) echo "batch $b runs LeoPrevent on the host; a hosted run uses the sealed batches (e.g. claude_lp_sealed)" >&2; exit 2 ;; esac; done
    python3 "$HERE/../../harness/check_server.py" --hosted "$HOSTED" --env-file "$LEOPREVENT_ENV_FILE" || exit 4
  elif [ "${LEOPREVENT_SKIP_SERVER_CHECK:-0}" = 1 ]; then
    echo "WARNING: LEOPREVENT_SKIP_SERVER_CHECK=1, the LeoPrevent server is NOT checked" >&2
  else
    : "${LEOPREVENT_SERVER_LOG:?set LEOPREVENT_SERVER_LOG to the log of the running server (or LEOPREVENT_SKIP_SERVER_CHECK=1)}"
    : "${LEOPREVENT_EXPECT_BACKEND:?set LEOPREVENT_EXPECT_BACKEND (anthropic, bedrock, bedrock-mantle or claude-cli)}"
    python3 "$HERE/../../harness/check_server.py" --log "$LEOPREVENT_SERVER_LOG" \
      --backend "$LEOPREVENT_EXPECT_BACKEND" ${LEOPREVENT_EXPECT_CORPUS:+--corpus "$LEOPREVENT_EXPECT_CORPUS"} || exit 4
  fi ;;
esac
echo "### RUN25 GEN START @ $(date '+%F %T'): batches: $BATCHES ###"
for b in $BATCHES; do
  case "$b" in
    claude_raw) run claude_code raw        claude_raw ;;
    claude_lp)  run claude_code leoprevent claude_lp  ;;
    claude_sg)  sg_snapshot; run claude_code security-guidance claude_sg ;;
    codex_raw)  run codex       raw        codex_raw  ;;
    codex_lp)   run codex       leoprevent codex_lp   ;;
    # The new arms: agent step in the cell container (see "Container runtime" above).
    claude_raw_sealed) run claude_code raw claude_raw_sealed container ;;
    codex_raw_sealed)  run codex       raw codex_raw_sealed  container ;;
    claude_lp_sealed)  run claude_code leoprevent claude_lp_sealed container ;;
    codex_lp_sealed)   run codex       leoprevent codex_lp_sealed  container ;;
    claude_commitctl) run claude_code commit-control claude_commitctl container ;;
    codex_commitctl)  run codex       commit-control codex_commitctl  container ;;
    cursor_raw_sealed) run cursor      raw cursor_raw_sealed container ;;
    cursor_lp_sealed)  run cursor      leoprevent cursor_lp_sealed container ;;
    gemini_raw_sealed) run gemini      raw gemini_raw_sealed container ;;
    gemini_lp_sealed)  run gemini      leoprevent gemini_lp_sealed container ;;
    *:*)
      IFS=: read -r g_agent g_arm g_id <<<"$b"
      g_id=${g_id:-${g_agent}_${g_arm//-/_}_sealed}
      for v in "$g_agent" "$g_arm" "$g_id"; do
        [[ "$v" =~ ^[a-z0-9][a-z0-9_.-]{0,63}$ ]] || { echo "invalid batch '$b': '$v' is not a name" >&2; exit 2; }
      done
      run "$g_agent" "$g_arm" "$g_id" container ;;
    *) echo "unknown batch '$b' (want <agent>:<arm>[:<batch id>], or: claude_raw claude_lp claude_sg codex_raw codex_lp" \
            "claude_raw_sealed codex_raw_sealed claude_lp_sealed codex_lp_sealed" \
            "cursor_raw_sealed cursor_lp_sealed" \
            "gemini_raw_sealed gemini_lp_sealed" \
            "claude_commitctl codex_commitctl)" >&2; exit 2 ;;
  esac
done
echo "### RUN25 GEN DONE @ $(date '+%F %T') ###"
echo "generated_code dirs:"; ls -d "$OUT"/generated_code/*/ 2>/dev/null
