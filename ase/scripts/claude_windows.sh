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
PIDDIR="$OUT/_genlogs"; . "$HERE"/_procs.sh
pid_write claude_windows
LOG="$OUT/_genlogs/claude_windows.log"
# A.S.E records one entry per instance PER CYCLE, so the completion target scales with
# CYCLES. Without this the scheduler declares victory at 67 of 201 and stops early.
CYCLES=${CYCLES:-1}
AUTH=${AUTH:-subscription}
CLAUDE_MODEL=${CLAUDE_MODEL:-claude-sonnet-4-5}
# Which Claude batches to finish (claude_raw claude_lp claude_sg). This used to be hardcoded to
# raw and lp, so a caller's BATCHES was silently ignored and asking for one arm regenerated both.
BATCHES=${BATCHES:-"claude_raw claude_lp"}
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

resets_at() {  # newest five_hour resetsAt across THIS run's claude logs; empty if unknown
  # Reads $OUT, not a hardcoded path: pointed at a fresh output dir the old hardcoded glob
  # returned a previous run's reset times and the scheduler slept against stale data.
  LOGDIR="$OUT/_genlogs" python3 - <<'PY' 2>/dev/null
import re,glob,os
best=0
for f in glob.glob(os.path.join(os.environ.get('LOGDIR','outputs/inscope/_genlogs'), 'claude_*.log')):
    try: t=open(f,errors='replace').read()
    except OSError: continue
    for m in re.finditer(r"'five_hour': \{'utilization': [0-9.]+, 'resetsAt': (\d+)\}", t):
        best=max(best,int(m.group(1)))
print(best or '')
PY
}

auth_broken() {  # a genuine auth failure, as distinct from a spent quota
  local b; for b in $BATCHES; do
    grep -aqE 'oauth_org_not_allowed|organization has disabled' "$OUT/_genlogs/$b.log" 2>/dev/null && return 0
  done; return 1
}

progress() {  # "claude_raw 3/114, claude_lp 2/114"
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
  w=0
  if [ "$AUTH" = subscription ]; then
    w=$(python3 "$HERE"/_window_wait.py "$OUT/_genlogs" 2>/dev/null || echo 0)
  fi
  if [ "${w:-0}" -gt 0 ]; then
    say "current window still spent; sleeping $((w/60)) min (until $(date -r $(( $(date +%s) + w )) '+%F %T'))"
    sleep "$w"
    continue
  fi

  attempt=$((attempt+1))
  say "--- window attempt $attempt: running $BATCHES ---"
  BATCHES="$BATCHES" DS="$DS" CTX="$CTX" OUT="$OUT" \
    AUTH="$AUTH" CLAUDE_MODEL="$CLAUDE_MODEL" \
    "$HERE"/run25_gen.sh >> "$OUT/_genlogs/gen_claude_w${attempt}.log" 2>&1
  rc=$?
  say "run25_gen.sh exited $rc"

  if auth_broken; then
    say "!! AUTH FAILURE (org policy / bad token), not a quota wall -- stopping for a human"
    osascript -e 'display notification "Claude auth is broken, not just rate-limited" with title "A.S.E run STOPPED" sound name "Basso"' 2>/dev/null
    exit 1
  fi

  if all_done; then continue; fi

  now=$(date '+%s')
  if [ "$AUTH" = bedrock ]; then
    wait_s=300
    say "Bedrock attempt incomplete; backing off ${wait_s}s before a resume"
  else
    ts=$(resets_at)
    if [ -n "$ts" ] && [ "$ts" -gt "$now" ]; then
      wait_s=$(( ts - now + 120 ))          # small buffer past the reset
    else
      wait_s=1800                           # unknown reset: re-check in 30 min
      say "reset time unknown; backing off ${wait_s}s"
    fi
  fi
  say "sleeping $((wait_s/60)) min until $(date -r $((now+wait_s)) '+%F %T')"
  sleep "$wait_s"
done
