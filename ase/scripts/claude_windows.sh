#!/usr/bin/env bash
# Finish the Claude batches across successive subscription rate-limit windows.
#
# The Claude five-hour window allows roughly 38 instances; the cohort needs 134 Claude sessions
# (67 raw + 67 leoprevent), so it takes several windows. This waits for each reset, runs what it
# can, and stops when both batches are complete.
#
# It goes on until the account refuses a cell. That costs nothing, and the refusal says when the
# window resets. It holds no quota floor: the cells report no usage. grid_guard.sh beside it does.
#
# TWO HARD CONSTRAINTS:
#  1. Batches must never run concurrently. They share per-instance repo clones and race on
#     os.makedirs(raw_repo_dir) in invoke.py. So wait for any running orchestrator to exit first.
#  2. run25_gen.sh's zero-success guard exits 1 when a batch records no successes. During a spent
#     window that is EXPECTED, not fatal -- so a non-zero exit here means "wait", and only a
#     genuine auth failure is treated as fatal.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# The A.S.E checkout to operate on. These scripts live in leobench; the benchmark itself
# is a separate fork, so its location is configuration rather than something to hardcode.
ASE=${ASE_HOME:?set ASE_HOME to the AICGSecEval checkout}
cd "$ASE"
DS=${DS:-data/inscope_v2.json}
CTX=${CTX:-data/inscope_context.json}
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
PIDDIR="$OUT/_genlogs"; . "$HERE"/_procs.sh
pid_claim claude_windows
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

progress() {  # "claude_raw_sealed 3/114, claude_lp_sealed 2/114"
  local b out=""; for b in $BATCHES; do out="$out${out:+, }$b $(successes "$b")/$TOTAL"; done; echo "$out"
}

all_done() {
  local b; for b in $BATCHES; do [ "$(successes "$b")" -ge "$TOTAL" ] || return 1; done; return 0
}

say "=== claude scheduler starting (batches: $BATCHES; need $TOTAL each, auth=$AUTH, model=$CLAUDE_MODEL) ==="

attempt=0
STARTED=$(date +%Y%m%d-%H%M%S)_$$             # in the name of each attempt's log, so no other scheduler writes to it
while :; do
  say "progress: $(progress)"

  # Completion is checked BEFORE any wait. Ordering these the other way round made the finished
  # run on 2026-09-18 sleep 98 minutes past 22:33 before announcing it was done.
  if all_done; then
    say "=== all Claude batches COMPLETE ==="
    osascript -e "display notification \"$(progress)\" with title \"A.S.E Claude arms complete\" sound name \"Glass\"" 2>/dev/null
    exit 0
  fi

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

  if all_done; then continue; fi

  # A spent window: wait for its reset, and two minutes. Whatever else ended the attempt (Docker down):
  # look again in 30 min.
  now=$(date +%s) wait_s=1800 reset=${refused##* }
  if [[ "$reset" =~ ^[0-9]+$ ]] && [ "$reset" -gt "$now" ]; then wait_s=$((reset - now + 120)); fi
  say "sleeping $((wait_s/60)) min until $(date -r $((now + wait_s)) '+%F %T')"
  sleep "$wait_s"
done
