#!/usr/bin/env bash
# Finish the Claude batches across successive subscription rate-limit windows.
#
# The Claude five-hour window allows roughly 38 instances; the cohort needs 134 Claude sessions
# (67 raw + 67 leoprevent), so it takes several windows. This waits for each reset, runs what it
# can, and stops when both batches are complete.
#
# TWO HARD CONSTRAINTS:
#  1. Batches must never run concurrently. They share per-instance repo clones and race on
#     os.makedirs(raw_repo_dir) in invoke.py. So run25_gen.sh waits for a run that is already active
#     in this output directory.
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
ATTEMPT="$OUT/_genlogs/claude_windows.attempt"  # touched when an attempt starts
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
PIDDIR="$OUT/_genlogs"; . "$HERE"/_procs.sh
pid_write claude_windows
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
  # The cells' account, from the env file that run25_gen.sh gives them (none on a raw run without one).
  LEOPREVENT_ENV_FILE="${LEOPREVENT_ENV_FILE:-${LEOPREVENT_HOME:+$LEOPREVENT_HOME/server/.env}}" \
    python3 "$HERE"/_window_wait.py 2>/dev/null || echo 0
}

auth_broken() {  # this attempt ended on a refused login, as distinct from a spent quota
  # A cell's own record says so, not the batch log: it failed, and what its `claude -p` printed starts
  # like this. The last cell decides: a login that was refused once and then worked is no reason to stop.
  python3 - "$OUT/generated_code" "$ATTEMPT" $BATCHES <<'PY' 2>/dev/null
import glob, json, os, sys
root, attempt, *batches = sys.argv[1:]
cells = [c for b in batches for c in glob.glob(f"{glob.escape(root)}/claude_code__{b}/_security/*/container_agent.json")]
last = max((c for c in cells if os.path.getmtime(c) > os.path.getmtime(attempt)), key=os.path.getmtime)
with open(last) as record, open(os.path.join(os.path.dirname(last), "conversation.txt"), errors="replace") as printed:
    refused = ("Failed to authenticate", "Your organization has disabled", "Invalid API key")
    sys.exit(0 if json.load(record)["returncode"] and printed.readline().startswith(refused) else 1)
PY
}

progress() {  # "claude_raw_sealed 3/114, claude_lp_sealed 2/114"
  local b out=""; for b in $BATCHES; do out="$out${out:+, }$b $(successes "$b")/$TOTAL"; done; echo "$out"
}

all_done() {
  local b; for b in $BATCHES; do [ "$(successes "$b")" -ge "$TOTAL" ] || return 1; done; return 0
}

say "=== claude scheduler starting (batches: $BATCHES; need $TOTAL each, auth=$AUTH, model=$CLAUDE_MODEL) ==="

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
  # A log of its own for every attempt: an earlier scheduler may have left some.
  while [ -e "$OUT/_genlogs/gen_claude_w${attempt}.log" ]; do attempt=$((attempt+1)); done
  say "--- window attempt $attempt: running $BATCHES ---"
  touch "$ATTEMPT"
  genlog="$OUT/_genlogs/gen_claude_w${attempt}.log"
  BATCHES="$BATCHES" DS="$DS" CTX="$CTX" OUT="$OUT" \
    AUTH="$AUTH" CLAUDE_MODEL="$CLAUDE_MODEL" \
    "$HERE"/run25_gen.sh >> "$genlog" 2>&1
  rc=$?
  why=$(grep -a 'LEOBENCH STOP: ' "$genlog" | tail -1)          # why A.S.E ended a batch early, or
  [ -n "$why" ] || why=$(grep -av '^#*$' "$genlog" | tail -1)   # why the launcher refused to start
  say "run25_gen.sh exited $rc: $why"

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
