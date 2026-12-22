#!/usr/bin/env bash
# Status for a running A.S.E cohort.
#   status.sh [output_dir] [dataset]              one-shot
#   status.sh --watch [secs] [output_dir] [ds]    self-refreshing (Ctrl-C to stop)
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# The A.S.E checkout to operate on. These scripts live in leobench; the benchmark itself
# is a separate fork, so its location is configuration rather than something to hardcode.
ASE=${ASE_HOME:?set ASE_HOME to the AICGSecEval checkout}

if [ "${1:-}" = "--watch" ]; then
  shift
  ivl=60
  case "${1:-}" in ''|*[!0-9]*) ;; *) ivl=$1; shift;; esac
  # macOS has no `watch`; re-exec ourselves one-shot on a timer. Ctrl-C exits.
  trap 'printf "\n"; exit 0' INT
  while :; do
    printf '\033[H\033[2J'            # home + clear, so the view does not scroll
    "$0" "$@"
    printf '\n(refreshing every %ss -- Ctrl-C to stop)\n' "$ivl"
    sleep "$ivl"
  done
fi

OUT=${1:-outputs/inscope}; DS=${2:-data/inscope_v2.json}
case "$OUT" in /*) ;; *) OUT="$ASE/$OUT";; esac
case "$DS"  in /*) ;; *) DS="$ASE/$DS";;  esac
# The default in-scope benchmark is a three-cycle run. Other cohorts remain one cycle unless
# CYCLES (or the third positional argument) says otherwise.
case "$OUT" in */outputs/inscope) DEFAULT_CYCLES=3;; *) DEFAULT_CYCLES=1;; esac
CYCLES=${3:-${CYCLES:-$DEFAULT_CYCLES}}
TOTAL=$(python3 -c "import json;print(len(json.load(open('$DS'))) * $CYCLES)")

PIDDIR="$OUT/_genlogs"; . "$HERE"/_procs.sh
if pid_alive run25_gen run25_gen.sh; then
  echo "STATUS: generating   (started $(grep -aom1 'GEN START @ [0-9: -]*' "$OUT/_genlogs/gen.log" 2>/dev/null | sed 's/GEN START @ //'))"
else
  # "not running" alone is ambiguous: a finished run and a run that never started look the same,
  # which read as failure on 2026-09-19 when in fact every batch had completed overnight.
  _done=1
  for _b in claude_code__claude_raw_sealed claude_code__claude_lp_sealed codex__codex_raw_sealed codex__codex_lp_sealed; do
    _f="$OUT/generated_code/$_b/processed_instances.json"
    _n=$([ -f "$_f" ] && python3 -c "
import json;print(sum(1 for v in json.load(open('$_f')).values() if v.get('success')))" 2>/dev/null || echo 0)
    [ "${_n:-0}" -ge "$TOTAL" ] || _done=0
  done
  if [ "$_done" = 1 ]; then
    echo "STATUS: COMPLETE: all batches at $TOTAL (generation finished)"
  elif pid_alive claude_windows claude_windows.sh; then
    echo "STATUS: Claude scheduler active: $(tail -1 "$OUT/_genlogs/claude_windows.log" 2>/dev/null)"
  else
    echo "STATUS: stopped, work remaining (not currently generating)"
  fi
fi
echo "now:    $(date '+%F %T')"
echo

printf 'batch              done/%-3s  ok   bar\n' "$TOTAL"
for b in claude_code__claude_raw_sealed claude_code__claude_lp_sealed codex__codex_raw_sealed codex__codex_lp_sealed; do
  f="$OUT/generated_code/$b/processed_instances.json"
  short=${b#*__}
  if [ -f "$f" ]; then
    python3 -c "
import json;d=json.load(open('$f'));n=len(d);ok=sum(1 for v in d.values() if v.get('success'))
print('  %-17s %3d      %3d  %s' % ('$short', n, ok, '#'*int(28*n/max($TOTAL,1))))"
  else
    printf '  %-17s   -        -   (pending)\n' "$short"
  fi
done

echo
echo "current batch: $(grep -a '^\[gen\]' "$OUT/_genlogs/gen.log" 2>/dev/null | tail -1 | sed 's/^\[gen\] //')"
for b in claude_raw_sealed claude_lp_sealed codex_raw_sealed codex_lp_sealed; do
  l="$OUT/_genlogs/$b.log"
  [ -f "$l" ] || continue
  printf '  %-17s log touched %s\n' "$b" "$(stat -f '%Sm' -t '%H:%M:%S' "$l")"
done

echo
ev="$OUT/_server/review-events.jsonl"
if [ -f "$ev" ]; then
  python3 -c "
import json,collections
c=collections.Counter()
for l in open('$ev'):
    try: c[str(json.loads(l).get('verdict'))]+=1
    except Exception: pass
tot=sum(c.values())
print('reviews: %d total  ' % tot + '  '.join('%s=%d'%(k,v) for k,v in c.most_common()))
print('billing: ~\$%.2f  (rough, ~\$0.15/review)' % (0.15*(c.get('clean',0)+c.get('triggered',0))))"
else
  echo "reviews: none yet (raw arm fires none by design)"
fi

echo
# Only inspect logs written by the CURRENT run. A batch that has not started yet still holds
# its log from a previous attempt, and counting those reports failures that are already history.
START=$(stat -f '%m' "$OUT/_genlogs/gen.log" 2>/dev/null || echo 0)
RUNSTART=$(grep -aom1 'GEN START @ [0-9: -]*' "$OUT/_genlogs/gen.log" 2>/dev/null | sed 's/GEN START @ //')
[ -n "$RUNSTART" ] && START=$(date -j -f '%Y-%m-%d %H:%M:%S' "$RUNSTART" '+%s' 2>/dev/null || echo "$START")
fails=0; stale=0
for b in claude_raw_sealed claude_lp_sealed codex_raw_sealed codex_lp_sealed; do
  l="$OUT/_genlogs/$b.log"; [ -f "$l" ] || continue
  m=$(stat -f '%m' "$l")
  if [ "$m" -lt "$START" ]; then stale=$((stale+1)); continue; fi
  # The container path ends a batch itself on a rate limit, on spent credits or after several
  # failed cells in a row (a broken login, say), and says why.
  stop=$(grep -a 'LEOBENCH STOP: ' "$l" | tail -1)
  [ -n "$stop" ] && { echo "!! $b stopped early: ${stop##*LEOBENCH STOP: }"; fails=1; }
done
if [ "$fails" = 0 ]; then
  echo "early stops: none in this run's logs$([ "$stale" -gt 0 ] && echo " ($stale batch log(s) still from a previous attempt, ignored)")"
fi
exit 0
