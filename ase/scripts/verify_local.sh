#!/usr/bin/env bash
# Verify batches locally (QEMU on arm64), sequentially. Usage: verify_local.sh [batch ...]
# Sequential by design: batches share the Docker daemon and the image cache, and A.S.E already
# parallelises inside a batch via --max_workers.
# Exit code 0 means that every cell asked for (DS, CYCLES) is verified in every batch.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# The A.S.E checkout to operate on. These scripts live in leobench; the benchmark itself
# is a separate fork, so its location is configuration rather than something to hardcode.
ASE=${ASE_HOME:?set ASE_HOME to the AICGSecEval checkout}
cd "$ASE" || exit 2
DS=${DS:-$HERE/../cohorts/inscope_v2.json}; OUT=${OUT:-outputs/inscope}; W=${W:-8}; CYCLES=${CYCLES:-1}
read -r WANT _ < <(python3 "$HERE"/_attempts.py "$DS" "$CYCLES") || exit 2      # per batch
mkdir -p "$OUT/_genlogs" || exit 2
BATCHES=${*:-"claude_raw_sealed claude_lp_sealed codex_raw_sealed codex_lp_sealed"}
[[ "$BATCHES" == *[![:space:]]* ]] || { echo "no batch named" >&2; exit 2; }
say() { echo "[$(date '+%F %T')] $*" | tee -a "$OUT/_genlogs/verify_local.log"; }
# The agents that have this batch, by the directories <agent>__<batch>; without one, by the batch name's prefix.
# Both names can contain "__": batch.json says where the agent's ends, and before there was one it had none.
agents_of() {
  local d a found=
  for d in "$OUT"/generated_code/*__"$1"; do
    [ -d "$d" ] || continue
    a=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["agent"])' "$d/batch.json" 2>/dev/null)
    d=${d##*/}; a=${a:-${d%%__*}}
    [ "$d" != "${a}__$1" ] || found="$found $a"
  done
  if [ -n "$found" ]; then echo $found; return; fi
  case "$1" in claude_*) echo claude_code;; codex_*) echo codex;; cursor_*) echo cursor;; gemini_*) echo gemini;; esac
}

# Counted by cell, not by result file: a file can be of an earlier attempt, of another task (an OUT
# verified wave by wave holds earlier waves' results: 2026-10-09, A.S.E wave 4) or of another cycle.
count() {  # $1=<agent>__<batch>
  read -r _ made n < <(python3 "$HERE"/_attempts.py "$DS" "$CYCLES" "$OUT/generated_code/$1")
  made=${made:-0} n=${n:-0}
}

say "=== local verification: $BATCHES ==="
LEFT=
for b in $BATCHES; do
  # The batch name comes from the command line and goes into a path: allow only a plain name.
  if [[ ! "$b" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    say "ERROR: invalid batch name '$b'"; exit 1
  fi
  a=$(agents_of "$b")
  case "$a" in *' '*) say "ERROR: more than one agent has a batch '$b': $a"; exit 1 ;; esac
  count "${a}__$b"
  if [ "$n" -ge "$WANT" ]; then say "$b already scanned ($n/$WANT) - skipping"; continue; fi
  say "--- $b: scanning ---"
  S=$(date +%s)
  .venv/bin/python invoke.py --run_step security_scan --agent --agent_name "$a" \
    --batch_id "$b" --dataset_path "$DS" --num_cycles "$CYCLES" --output_dir "$OUT" \
    --max_workers "$W" --github_token unused \
    >> "$OUT/_genlogs/verify_local_${b}.log" 2>&1
  rc=$?
  count "${a}__$b"
  say "$b finished in $(( ($(date +%s)-S)/60 ))m$(( ($(date +%s)-S)%60 ))s (exit $rc): $n of $WANT cells verified, $made generated"
  [ "$n" -ge "$WANT" ] || LEFT="$LEFT${LEFT:+, }$b $n/$WANT"
done
if [ -z "$LEFT" ]; then
  say "=== all requested batches done ==="
else
  say "=== NOT all verified: $LEFT ==="
fi
osascript -e "display notification \"${LEFT:-All batches verified locally}\" with title \"A.S.E verification ${LEFT:+NOT }complete\" sound name \"Glass\"" 2>/dev/null
[ -z "$LEFT" ]
