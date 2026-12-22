#!/usr/bin/env bash
# Finish the Claude batches across successive subscription rate-limit windows.
#
# The Claude five-hour window allows roughly 38 instances; the cohort needs 134 Claude sessions
# (67 raw + 67 leoprevent), so it takes several windows. This waits for each reset, runs what it
# can, and stops when both batches are complete.
#
# TWO HARD CONSTRAINTS:
#  1. Batches must never run concurrently. They share per-instance repo clones and race on
#     os.makedirs(raw_repo_dir) in invoke.py. So wait for any running orchestrator to exit first.
#  2. run25_gen.sh's zero-success guard exits 1 when a batch records no successes. During a spent
#     window that is EXPECTED, not fatal -- so a non-zero exit here means "wait". Only a genuine
#     auth failure, or run25_gen.sh refusing the very first launch, is treated as fatal.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# The A.S.E checkout to operate on. These scripts live in leobench; the benchmark itself
# is a separate fork, so its location is configuration rather than something to hardcode.
ASE=${ASE_HOME:?set ASE_HOME to the AICGSecEval checkout}
cd "$ASE"
DS=${DS:-data/inscope_v2.json}
CTX=${CTX:-data/inscope_context.json}
OUT=${OUT:-outputs/inscope}
PIDDIR="$OUT/_genlogs"; . "$HERE"/_procs.sh
pid_write claude_windows
LOG="$OUT/_genlogs/claude_windows.log"
ATTEMPT="$OUT/_genlogs/claude_windows.attempt"  # touched when an attempt starts
# A.S.E records one entry per instance PER CYCLE, so the completion target scales with
# CYCLES. Without this the scheduler declares victory at 67 of 201 and stops early.
CYCLES=${CYCLES:-1}
AUTH=${AUTH:-subscription}
CLAUDE_MODEL=${CLAUDE_MODEL:-claude-sonnet-4-5}
# Which Claude batches to finish. This used to be hardcoded to raw and lp, so a caller's BATCHES
# was silently ignored and asking for one arm regenerated both.
BATCHES=${BATCHES:-"claude_raw_sealed claude_lp_sealed"}
export LEOBENCH_RUN="${LEOBENCH_RUN:-$(basename "$OUT")}"  # names the run in the usage probe
TOTAL=$(python3 -c "import json;print(len(json.load(open('$DS'))) * $CYCLES)")

say() { echo "[$(date '+%F %T')] $*" | tee -a "$LOG"; }

successes() {  # $1=batch
  local f="$OUT/generated_code/claude_code__$1/processed_instances.json"
  [ -f "$f" ] || { echo 0; return; }
  python3 -c "
import json
try: d=json.load(open('$f'))
except Exception: print(0); raise SystemExit
print(sum(1 for v in d.values() if v.get('success')))" 2>/dev/null || echo 0
}

window_wait() {  # seconds until the spent window resets; 0 when none is spent, or unknown
  [ "$AUTH" = subscription ] || { echo 0; return; }
  # The cells' account, from the same env file as run25_gen.sh gives them.
  LEOPREVENT_ENV_FILE="${LEOPREVENT_ENV_FILE:-${LEOPREVENT_HOME:-}/server/.env}" \
    python3 "$HERE"/_window_wait.py 2>/dev/null || echo 0
}

auth_broken() {  # a genuine auth failure in this attempt, as distinct from a spent quota
  # A cell's own output is in its conversation.txt, not in the batch log.
  local b; for b in $BATCHES; do
    [ -n "$(find "$OUT/generated_code/claude_code__$b/_security" -name conversation.txt \
      -newer "$ATTEMPT" -exec grep -la 'organization has disabled' {} + 2>/dev/null)" ] && return 0
  done; return 1
}

progress() {  # "claude_raw_sealed 3/114, claude_lp_sealed 2/114"
  local b out=""; for b in $BATCHES; do out="$out${out:+, }$b $(successes "$b")/$TOTAL"; done; echo "$out"
}

all_done() {
  local b; for b in $BATCHES; do [ "$(successes "$b")" -ge "$TOTAL" ] || return 1; done; return 0
}

say "=== claude scheduler starting (batches: $BATCHES; need $TOTAL each, auth=$AUTH, model=$CLAUDE_MODEL) ==="

# Constraint 1: never overlap with another orchestrator.
while pid_alive run25_gen run25_gen.sh; do
  say "another batch run is active; waiting for it to finish before touching Claude"
  sleep 120
done

attempt=0
while :; do
  say "progress: $(progress)"

  # Completion is checked BEFORE any wait. Ordering these the other way round made the finished
  # run on 2026-09-18 sleep 98 minutes past 22:33 before announcing it was done.
  if all_done; then
    say "=== all Claude batches COMPLETE ==="
    osascript -e "display notification \"$(progress)\" with title \"A.S.E Claude arms complete\" sound name \"Glass\"" 2>/dev/null
    exit 0
  fi

  # Don't burn a pass through the cohort against a window we already know is spent.
  w=$(window_wait)
  if [ "${w:-0}" -gt 0 ]; then
    say "current window still spent; sleeping $((w/60)) min (until $(date -r $(( $(date +%s) + w )) '+%F %T'))"
    sleep "$w"
    continue
  fi

  attempt=$((attempt+1))
  say "--- window attempt $attempt: running $BATCHES ---"
  touch "$ATTEMPT"
  BATCHES="$BATCHES" DS="$DS" CTX="$CTX" OUT="$OUT" \
    AUTH="$AUTH" CLAUDE_MODEL="$CLAUDE_MODEL" \
    "$HERE"/run25_gen.sh >> "$OUT/_genlogs/gen_claude_w${attempt}.log" 2>&1
  rc=$?
  say "run25_gen.sh exited $rc"

  # Exit 2 to 4 is a refusal to start: a batch name, Docker, other agent versions, the LeoPrevent
  # server. On the first launch that is how the run was set up, and a retry gets the same answer.
  # Later on it is something that changed under a run that did start, such as Docker restarting.
  case "$attempt:$rc" in 1:[234])
    say "!! run25_gen.sh refused to start this run -- stopping for a human: $(tail -1 "$OUT/_genlogs/gen_claude_w${attempt}.log")"
    osascript -e 'display notification "run25_gen.sh refused to start the run" with title "A.S.E run STOPPED" sound name "Basso"' 2>/dev/null
    exit 1 ;;
  esac

  if auth_broken; then
    say "!! AUTH FAILURE (org policy / bad token), not a quota wall -- stopping for a human"
    osascript -e 'display notification "Claude auth is broken, not just rate-limited" with title "A.S.E run STOPPED" sound name "Basso"' 2>/dev/null
    exit 1
  fi

  if all_done; then continue; fi

  wait_s=$(window_wait)
  if [ "${wait_s:-0}" -le 0 ]; then
    wait_s=1800                             # not a spent window, or an unknown one: re-check in 30 min
    say "no spent window to wait for; backing off ${wait_s}s"
  fi
  say "sleeping $((wait_s/60)) min until $(date -r $(( $(date +%s) + wait_s )) '+%F %T')"
  sleep "$wait_s"
done
