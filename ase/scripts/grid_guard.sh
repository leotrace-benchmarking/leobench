#!/usr/bin/env bash
# Stop an output directory's generation when its agent reaches a quota floor.
#
# run25_gen.sh and claude_windows.sh have no quota gate of their own: they go on until the account
# refuses, or on paid overage. This polls the live quota (quota_gate.py) every GUARD_INTERVAL
# seconds while the orchestrator for $OUT is alive, and on a floor stops it: claude_windows.sh first
# (so it cannot relaunch), then run25_gen.sh and every process under it. A.S.E keys completions per
# instance and cycle, so a later relaunch resumes; only the instance in flight is lost and regenerated.
#
# Usage: OUT=<output dir> AGENT=codex|claude [ENV_FILE=...] grid_guard.sh
# Three consecutive unreadable quotas also stop the run: fail closed, a person looks.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ASE=${ASE_HOME:?set ASE_HOME to the AICGSecEval checkout}
cd "$ASE"
OUT=${OUT:?set OUT}; AGENT=${AGENT:?set AGENT to codex or claude}
INTERVAL=${GUARD_INTERVAL:-900}
PIDDIR="$OUT/_genlogs"; . "$HERE"/_procs.sh
pid_write grid_guard
LOG="$OUT/_genlogs/grid_guard.log"
say() { echo "[$(date '+%F %T')] $*" >> "$LOG"; }

kill_tree() {  # $1 = pid; children first, so nothing is reparented and missed. Frozen before that, or
               # run25_gen.sh starts its next batch as soon as the one at work is gone.
  local c
  kill -STOP "$1" 2>/dev/null
  for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done
  kill "$1" 2>/dev/null; kill -CONT "$1" 2>/dev/null
}

stop_run() {  # $1 = reason
  say "STOPPING: $1"
  local p
  for name in claude_windows:claude_windows.sh run25_gen:run25_gen.sh; do
    if pid_alive "${name%%:*}" "${name##*:}"; then
      p=$(pid_of "${name%%:*}"); kill_tree "$p"; say "stopped ${name%%:*} (pid $p)"
    fi
  done
  echo "$(date '+%F %T') $1" > "$OUT/_genlogs/STOPPED_BY_GUARD"
  osascript -e "display notification \"$1\" with title \"A.S.E $(basename "$OUT") stopped\" sound name \"Basso\"" 2>/dev/null
  exit 0
}

export LEOBENCH_RUN="${LEOBENCH_RUN:-$(basename "$OUT")}"  # names the run in the probe prompt
args=(--agent "$AGENT")
[ "$AGENT" = claude ] && args+=(--env-file "${ENV_FILE:?set ENV_FILE for claude}")
[ "$AGENT" = codex ] && args+=(--model "${GUARD_CODEX_MODEL:-gpt-6.1-sol}")

say "guard started: agent=$AGENT interval=${INTERVAL}s floors 5h=${QUOTA_FLOOR_5H:-5}% week=${QUOTA_FLOOR_WEEK:-5}%"
fails=0
for _ in $(seq 60); do  # the guard may be started a moment before the orchestrator writes its pid
  pid_alive run25_gen run25_gen.sh || pid_alive claude_windows claude_windows.sh && break
  sleep 5
done
while :; do
  if ! pid_alive run25_gen run25_gen.sh && ! pid_alive claude_windows claude_windows.sh; then
    say "no orchestrator alive for $OUT; guard exiting"; exit 0
  fi
  reading=$(python3 "$HERE"/quota_gate.py "${args[@]}" 2>&1); rc=$?
  say "$(echo "$reading" | tr '\n' ';') rc=$rc"
  case $rc in
    0) fails=0 ;;
    3) stop_run "$AGENT quota at floor: $(echo "$reading" | grep 'AT FLOOR' | head -1)" ;;
    *) fails=$((fails+1)); [ "$fails" -ge 3 ] && stop_run "$AGENT quota unreadable 3 times in a row" ;;
  esac
  sleep "$INTERVAL"
done
