#!/usr/bin/env bash
# Finish the Claude batches across successive subscription rate-limit windows.
#
# The Claude five-hour window allows roughly 38 instances; the cohort needs 134 Claude sessions
# (67 raw + 67 leoprevent), so it takes several windows. This waits for each reset, runs what it
# can, and stops when run25_gen.sh finds both batches complete.
#
# It goes on until the account refuses a cell. That costs nothing, and the refusal says when the
# window resets. It holds no quota floor: the cells report no usage. grid_guard.sh beside it does.
#
# TWO HARD CONSTRAINTS:
#  1. Batches must never run concurrently. They share per-instance repo clones and race on
#     os.makedirs(raw_repo_dir) in invoke.py. So wait for any running orchestrator to exit first.
#  2. run25_gen.sh exits non-zero while cells are missing. During a spent window that is EXPECTED,
#     not fatal -- so a non-zero exit here means "wait". Fatal are a genuine auth failure, and
#     IDLE_LIMIT attempts in a row that finish nothing without a word on a reset. The default, 12, is
#     about six hours: an outage passes in that time, a missing token does not. A usage limit always
#     passes, also when Claude does not say when, so it does not count.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# The A.S.E checkout to operate on. These scripts live in leobench; the benchmark itself
# is a separate fork, so its location is configuration rather than something to hardcode.
ASE=${ASE_HOME:?set ASE_HOME to the AICGSecEval checkout}
cd "$ASE" || exit 2
DS=${DS:-$HERE/../cohorts/inscope_v2.json}
CTX=${CTX:-$HERE/../cohorts/inscope_context.json}
OUT=${OUT:-outputs/inscope}
LOG="$OUT/_genlogs/claude_windows.log"
# A.S.E records one entry per instance PER CYCLE, so the completion target scales with
# CYCLES. Without this the scheduler declares victory at 67 of 201 and stops early.
CYCLES=${CYCLES:-1}
AUTH=${AUTH:-subscription}
CLAUDE_MODEL=${CLAUDE_MODEL:-claude-sonnet-4-5}
# Which Claude batches to finish. This used to be hardcoded to raw and lp, so a caller's BATCHES
# was silently ignored and asking for one arm regenerated both.
BATCHES=${BATCHES:-"claude_raw_sealed claude_lp_sealed"}
[[ "$BATCHES" == *[![:space:]]* ]] || { echo "BATCHES names no batch" >&2; exit 2; }
IDLE_LIMIT=${IDLE_LIMIT:-12}
[[ "$IDLE_LIMIT" =~ ^[1-9][0-9]*$ ]] || { echo "IDLE_LIMIT=$IDLE_LIMIT is not a number of attempts" >&2; exit 2; }
for b in $BATCHES; do
  case "$AUTH:$b" in
    subscription:claude_raw_sealed|subscription:claude_lp_sealed|subscription:claude_commitctl) ;;
    api-key:claude_raw_sealed|api-key:claude_commitctl) ;;
    *) echo "claude_windows.sh cannot finish '$b' with AUTH=$AUTH. It takes claude_raw_sealed and claude_commitctl" \
            "(AUTH=subscription or api-key) and claude_lp_sealed (AUTH=subscription)" >&2
       exit 2 ;;
  esac
done
if [ -n "${WINDOW_STOP_AT:-}${WINDOW_STOP_AT_5H:-}${WINDOW_STOP_AT_7D:-}" ]; then
  echo "claude_windows.sh holds no quota floor, so WINDOW_STOP_AT, _5H and _7D would do nothing: unset them, and run" \
       "grid_guard.sh beside it to keep part of the plan free (ase/README.md, Quota floors)" >&2
  exit 2
fi
read -r TOTAL _ < <(python3 "$HERE"/_attempts.py "$DS" "$CYCLES") || exit 2
PIDDIR="$OUT/_genlogs"; . "$HERE"/_procs.sh
pid_claim claude_windows

say() { echo "[$(date '+%F %T')] $*" | tee -a "$LOG"; }

successes() {  # $1=batch
  local n; read -r _ n _ < <(python3 "$HERE"/_attempts.py "$DS" "$CYCLES" "$OUT/generated_code/claude_code__$1")
  echo "${n:-0}"
}

progress() {  # "claude_raw_sealed 3/114, claude_lp_sealed 2/114"
  local b out=""; for b in $BATCHES; do out="$out${out:+, }$b $(successes "$b")/$TOTAL"; done; echo "$out"
}

say "=== claude scheduler starting (batches: $BATCHES; need $TOTAL each, auth=$AUTH, model=$CLAUDE_MODEL) ==="

attempt=0
idle=0                                        # attempts in a row that finished no cell and named no reset
STARTED=$(date +%Y%m%d-%H%M%S)_$$             # in the name of each attempt's log, so no other scheduler writes to it
while :; do
  before=$(progress)
  say "progress: $before"

  # Constraint 1: never overlap with another orchestrator.
  if pid_alive run25_gen run25_gen.sh; then
    say "another batch run is active; waiting for it to finish before touching Claude"
    sleep 120
    continue                                # it may be finishing these very batches
  fi

  attempt=$((attempt+1))
  genlog="$OUT/_genlogs/gen_claude_${STARTED}_w${attempt}.log"
  say "--- window attempt $attempt: running $BATCHES (log: $genlog) ---"
  BATCHES="$BATCHES" DS="$DS" CTX="$CTX" OUT="$OUT" \
    AUTH="$AUTH" CLAUDE_MODEL="$CLAUDE_MODEL" \
    "$HERE"/run25_gen.sh >> "$genlog" 2>&1
  rc=$?

  # Why the account refused a cell (harness/container_agent.py prints it), unless a later cell got through.
  # A later one that failed for another reason, such as Docker or a server error, tells nothing about that.
  refused=$(grep -aE -e 'container_agent: claude ended on (rate_limit, resets|authentication_failed|oauth_org_not_allowed)' \
                     -e 'container agent status=[a-z-]+ rc=0 ' "$genlog" | tail -1 |
            sed -n 's/.*container_agent: claude ended on //p')
  say "run25_gen.sh exited $rc${refused:+; the account refused a cell: $refused}"
  case "$refused" in authentication_failed*|oauth_org_not_allowed*)
    say "!! AUTH FAILURE ($refused), not a quota wall -- stopping for a human"
    osascript -e 'display notification "Claude auth is broken, not just rate-limited" with title "A.S.E run STOPPED" sound name "Basso"' 2>/dev/null
    exit 1 ;;
  esac

  # run25_gen.sh decides, not a count: it also refuses a batch that was started on another model. This
  # is checked BEFORE any wait: on 2026-09-18 a finished run slept 98 minutes before it said so.
  if [ "$rc" -eq 0 ]; then
    say "=== all Claude batches COMPLETE: $(progress) ==="
    osascript -e "display notification \"$(progress)\" with title \"A.S.E Claude arms complete\" sound name \"Glass\"" 2>/dev/null
    exit 0
  fi

  # A spent window: wait for its reset, and two minutes. Whatever else ended the attempt (Docker down):
  # look again in 30 min, but not for good.
  now=$(date +%s) wait_s=1800 reset=${refused##* }
  if [[ "$reset" =~ ^[0-9]+$ ]] && [ "$reset" -gt "$now" ]; then wait_s=$((reset - now + 120)) idle=0
  elif [ "$(progress)" != "$before" ] || grep -aq 'claude ended on rate_limit' "$genlog"; then idle=0
  else idle=$((idle+1)); fi
  if [ "$idle" -ge "$IDLE_LIMIT" ]; then
    say "!! NOTHING FINISHED in $idle attempts in a row -- stopping for a human (last log: $genlog)"
    osascript -e 'display notification "No attempt finished a cell for hours" with title "A.S.E run STOPPED" sound name "Basso"' 2>/dev/null
    exit 1
  fi
  say "sleeping $((wait_s/60)) min until $(date -r $((now + wait_s)) '+%F %T')"
  sleep "$wait_s"
done
