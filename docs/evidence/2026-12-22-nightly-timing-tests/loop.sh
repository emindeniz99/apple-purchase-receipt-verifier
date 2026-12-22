#!/usr/bin/env bash
# loop.sh <label> <runs> <test-classes-dir> <java> <kind:name> [jvm options...]
# Runs one JUnit selector <runs> times through junit.sh, each in a fresh
# JVM, and prints one line per run: pass or FAIL and the lines the two
# timing tests print. PIN=1 pins the JVM to CPU 0; HOGS=<n> keeps n busy
# loops on CPU 0 for the whole loop. Full output: $SCRATCH/loops/<label>/.
HERE=$(cd "$(dirname "$0")" && pwd)
LABEL=$1; N=$2; TCDIR=$3; JAVA=$4; SEL=$5; shift 5
mkdir -p "$SCRATCH/loops/$LABEL"
PIDS=()
for _ in $(seq 1 "${HOGS:-0}"); do taskset -c 0 sh -c 'while :; do :; done' & PIDS+=($!); done
PRE=(); [ "${PIN:-0}" = 1 ] && PRE=(taskset -c 0)
pass=0; fail=0
for i in $(seq 1 "$N"); do
  out="$SCRATCH/loops/$LABEL/run-$i.txt"
  TC=$TCDIR timeout 900 "${PRE[@]}" "$HERE/junit.sh" "$JAVA" "$SEL" "$@" > "$out" 2>&1
  if grep -q "tests failed *\]" "$out" && ! grep -q "\[ *0 tests failed" "$out"; then r=FAIL; fail=$((fail+1)); else r=pass; pass=$((pass+1)); fi
  summary=$(grep -E "^1\.3\.36\.3\.2\.1 |^1\.3\.36\.3\.3\.1\.2 |best time over 2\.16|59 deep: |cap-sized nested SETs: |=> " "$out" \
    | sed -E 's/ +/ /g' | cut -c1-140 | paste -sd'|')
  echo "$LABEL run $i: $r | $summary"
done
for p in "${PIDS[@]}"; do kill "$p"; done
echo "$LABEL: $pass passed, $fail failed"
